package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/ai-builder/controller/internal/capabilities/messaging"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control/sessions"
	"github.com/ai-builder/controller/internal/kernel"
	"github.com/ai-builder/controller/internal/pgutil"

	"github.com/jackc/pgx/v5"
)

func (p *casePorts) hint(ctx context.Context, kind, id string, seq int64) {
	p.publish(ctx, contract.CommittedChanges{{Kind: kind, ID: contract.EntityID(id), LastSequence: seq}})
}
func (p *casePorts) interaction(ctx context.Context, tx pgx.Tx, s kernel.ScopeRef, owner, kind, id, ref, title string, details any, options []kernel.Option) error {
	if p.app.messageStore == nil {
		return nil
	}
	opts := []contract.PermissionOption{}
	for _, o := range options {
		opts = append(opts, contract.PermissionOption{ID: o.ID, Name: o.Label, ExternalAllowed: true})
	}
	key := "int_" + id
	if kind == "case" {
		key = fmt.Sprintf("int_%x", []byte(ref))
	}
	tag, e := tx.Exec(ctx, `insert into aib_interactions(id,scope,project_id,owner_id,subject_kind,subject_id,request_ref,title,details,options,created_at,updated_at,interaction_kind,event_type) values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$11,'decision',$12) on conflict(subject_kind,subject_id,request_ref) do nothing`, key, s.Scope, projectID(s), owner, kind, id, ref, title, details, opts, p.cfg.Now(), kind+".decision_requested")
	if e != nil || tag.RowsAffected() == 0 {
		return e
	}
	payload, e := json.Marshal(map[string]string{"interactionId": key})
	if e != nil {
		return e
	}
	event := messaging.PlatformEvent{ID: "event_" + key, SourceID: "src_" + kind + "_" + id, SubjectKind: kind, SubjectID: id, Scope: s.Scope, ProjectID: projectID(s), EventType: kind + ".decision_requested", Summary: title, RootEventID: "event_" + key, CreatedAt: p.cfg.Now(), Payload: payload}
	if e = p.app.messageStore.PublishCaseNotification(ctx, tx, owner, title, event, key); e != nil {
		return e
	}
	pgutil.AfterCommit(ctx, p.app.messageStore.Signal)
	return nil
}
func (p *casePorts) DraftTx(ctx context.Context, tx pgx.Tx, s kernel.ScopeRef, d kernel.Draft) error {
	var user string
	if e := tx.QueryRow(ctx, "select created_by from aib_automation_drafts where id=$1", d.DraftID).Scan(&user); e != nil {
		return e
	}
	if s.Scope == "project" {
		if e := tx.QueryRow(ctx, "select user_id from aib_cp_project_members where project_id=$1 and role='owner'", s.ID).Scan(&user); e != nil {
			return e
		}
	}
	if e := p.interaction(ctx, tx, s, user, "draft", d.DraftID, d.CandidateHash, "Review automation draft", d, []kernel.Option{{ID: "approve", Label: "Approve"}, {ID: "reject", Label: "Reject"}}); e != nil {
		return e
	}
	p.hint(ctx, "draft", d.DraftID, 1)
	return nil
}
func (p *casePorts) Deliver(ctx context.Context, x kernel.Effect) error {
	return pgutil.WithTransaction(ctx, p.app.state, func(ctx context.Context, tx pgx.Tx) error {
		c, e := kernel.Load(ctx, tx, x.CaseID, false)
		if e != nil {
			return e
		}
		if p.app.messageStore != nil {
			var ref string
			if c.Packet != nil {
				ref = c.Packet.ID
				if e = p.interaction(ctx, tx, c.Scope, c.RunAs, "case", c.ID, ref, c.Title, c.Packet, c.Packet.Options); e != nil {
					return e
				}
			}
			if _, e = tx.Exec(ctx, "update aib_interactions set status='superseded',version=version+1,updated_at=$3 where subject_kind='case' and subject_id=$1 and request_ref<>$2 and status='open'", c.ID, ref, p.cfg.Now()); e != nil {
				return e
			}
		}
		if e = p.deliverCaseCallbackTx(ctx, tx, c, x); e != nil {
			return e
		}
		p.hint(ctx, "case", c.ID, c.LastSeq)
		return nil
	})
}

func caseCallbackReceipt(c kernel.Case) (string, bool) {
	if c.ParentCaseID != "" {
		return "", false
	}
	switch c.Status {
	case "succeeded", "failed", "canceled":
		return "case_cb_" + c.ID + "_" + c.Status, true
	case "blocked":
		return fmt.Sprintf("case_cb_%s_blocked_%d", c.ID, c.Attempt), true
	case "waiting_human":
		if c.Packet != nil && c.Packet.ExpectedSeq > 0 {
			return fmt.Sprintf("case_cb_%s_wait_%d", c.ID, c.Packet.ExpectedSeq), true
		}
		return fmt.Sprintf("case_cb_%s_wait_%d_%d", c.ID, c.Attempt, c.LastSeq), true
	default:
		return "", false
	}
}

func caseStatusLabel(status string) string {
	switch status {
	case "succeeded":
		return "已完成"
	case "failed":
		return "执行失败"
	case "blocked":
		return "已阻塞"
	case "waiting_human":
		return "正在等待人工决策"
	case "canceled":
		return "已取消"
	default:
		return status
	}
}

func caseChildProgress(c kernel.Case) (done, total int) {
	total = len(c.Children)
	for _, child := range c.Children {
		if child.Status == "succeeded" {
			done++
		}
	}
	return done, total
}

func formatCaseCallback(c kernel.Case) string {
	title := strings.TrimSpace(c.Title)
	if title == "" {
		title = c.ID
	}
	var lines []string
	lines = append(lines, fmt.Sprintf("后台事项「%s」（%s）%s。", title, c.ID, caseStatusLabel(c.Status)))
	if c.Snapshot.Code {
		if c.IntegrationBranch != "" {
			lines = append(lines, "集成分支："+c.IntegrationBranch)
		}
		if c.Candidate != "" {
			lines = append(lines, "候选提交："+c.Candidate)
		}
	}
	if done, total := caseChildProgress(c); total > 0 {
		lines = append(lines, fmt.Sprintf("子里程碑：已完成 %d/%d", done, total))
	}
	reason := c.QueueReason
	if reason == "" {
		reason = c.CompletionReason
	}
	switch c.Status {
	case "succeeded":
		if c.Snapshot.Code && c.Candidate != "" && c.MergedBackCommit == "" {
			branch := c.IntegrationBranch
			if branch == "" {
				branch = "aib/case-" + c.ID
			}
			lines = append(lines, fmt.Sprintf("请核对验收结果后执行 `aib case merge-back %s` 将候选提交合回目标工作区；若返回 `ORIGIN_DIRTY`，切勿覆盖未提交改动，请直接告知用户处理；若返回 `MERGE_CONFLICT`，请基于 `%s` 解决冲突、完成验证后再向用户汇报。", c.ID, branch))
		} else {
			lines = append(lines, "请向用户简明汇报后台事项的完成结果。")
		}
	case "failed", "blocked":
		if reason != "" {
			lines = append(lines, "原因："+reason)
		}
		lines = append(lines, "请向用户总结失败或阻塞原因，并说明建议的下一步处理方案。")
	case "waiting_human":
		if c.Packet != nil {
			if detail := strings.TrimSpace(c.Packet.Reason); detail != "" {
				lines = append(lines, "决策说明："+detail)
			}
			if len(c.Packet.Options) > 0 {
				labels := make([]string, 0, len(c.Packet.Options))
				for _, opt := range c.Packet.Options {
					label := strings.TrimSpace(opt.Label)
					if label == "" {
						label = opt.ID
					}
					labels = append(labels, label)
				}
				lines = append(lines, "可选项："+strings.Join(labels, " / "))
			}
		} else if reason != "" {
			lines = append(lines, "原因："+reason)
		}
		lines = append(lines, "请向用户简明说明当前需要确认的决策要点，引导用户在「事项总览」或审批通知中完成决策。")
	case "canceled":
		if reason != "" {
			lines = append(lines, "原因："+reason)
		}
		lines = append(lines, "请按需向用户同步后台事项已取消的状态。")
	}
	return strings.Join(lines, "\n")
}

func caseCallbackAttributes(c kernel.Case) (json.RawMessage, error) {
	attrs := map[string]any{
		"kind":       "case_callback",
		"caseId":     c.ID,
		"title":      c.Title,
		"status":     c.Status,
		"protocolId": c.ProtocolID,
		"attempt":    c.Attempt,
	}
	if c.WorkspaceID != "" {
		attrs["workspaceId"] = c.WorkspaceID
	}
	if c.IntegrationBranch != "" {
		attrs["integrationBranch"] = c.IntegrationBranch
	}
	if c.Candidate != "" {
		attrs["candidateCommit"] = c.Candidate
	}
	if c.MergedBackCommit != "" {
		attrs["mergedBackCommit"] = c.MergedBackCommit
	}
	if c.MergedBackBranch != "" {
		attrs["mergedBackBranch"] = c.MergedBackBranch
	}
	if c.QueueReason != "" {
		attrs["queueReason"] = c.QueueReason
	}
	if c.CompletionReason != "" {
		attrs["completionReason"] = c.CompletionReason
	}
	if c.Packet != nil {
		if c.Packet.ID != "" {
			attrs["decisionPacketId"] = c.Packet.ID
		}
		if c.Packet.Reason != "" {
			attrs["decisionReason"] = c.Packet.Reason
		}
	}
	if done, total := caseChildProgress(c); total > 0 {
		attrs["childSucceeded"] = done
		attrs["childTotal"] = total
	}
	raw, err := json.Marshal(attrs)
	if err != nil {
		return nil, err
	}
	return raw, nil
}

func sessionEndedStatus(status string) bool {
	return status == "closed" || status == "error" || status == "interrupted" || status == "closing"
}

func (p *casePorts) deliverCaseCallbackTx(ctx context.Context, tx pgx.Tx, c kernel.Case, x kernel.Effect) error {
	receipt, ok := caseCallbackReceipt(c)
	if !ok {
		return nil
	}
	var meta struct {
		Type string `json:"type"`
	}
	if len(x.Input) > 0 && json.Unmarshal(x.Input, &meta) == nil && meta.Type == "case.merged_back" {
		return nil
	}
	callbackText := formatCaseCallback(c)
	attrsJSON, err := caseCallbackAttributes(c)
	if err != nil {
		return err
	}

	if c.SourceSessionID != "" {
		targetSessionID, err := p.resolveCaseCallbackSessionTx(ctx, tx, c.SourceSessionID)
		if err != nil || targetSessionID == "" {
			return err
		}
		var delivered bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_session_receipts WHERE session_id=$1 AND kind='inbox' AND receipt_id=$2)`, targetSessionID, receipt).Scan(&delivered); err != nil {
			return err
		}
		if delivered {
			return nil
		}
		_, changes, err := p.app.control.Sessions.EnqueueInboxTx(ctx, tx, targetSessionID, receipt, sessions.InboxEntry{
			Kind:         "message",
			Text:         callbackText,
			Source:       "case_callback",
			SenderUserID: c.RunAs,
			Attributes:   attrsJSON,
		}, p.cfg.Now())
		if err != nil {
			var prob *contract.Problem
			if errors.As(err, &prob) && (prob.Code == "SESSION_TERMINAL" || prob.Code == "NOT_FOUND" || prob.Code == "INBOX_CONFLICT") {
				return nil
			}
			return err
		}
		if len(changes) > 0 {
			p.publish(ctx, changes)
		}
		return nil
	}

	if p.app.messageStore == nil {
		return nil
	}
	if c.Status == "waiting_human" && c.Packet != nil {
		// p.interaction already published the interactive case.decision_requested event.
		return nil
	}
	eventID := "event_" + receipt
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_events WHERE id=$1)`, eventID).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return nil
	}
	title := strings.TrimSpace(c.Title)
	if title == "" {
		title = c.ID
	}
	event := messaging.PlatformEvent{
		ID:          eventID,
		SourceID:    "src_case_" + c.ID,
		SubjectKind: "case",
		SubjectID:   c.ID,
		Scope:       c.Scope.Scope,
		ProjectID:   projectID(c.Scope),
		EventType:   "case." + c.Status,
		Summary:     callbackText,
		RootEventID: eventID,
		CreatedAt:   p.cfg.Now(),
		Payload:     attrsJSON,
	}
	if err := p.app.messageStore.PublishCaseNotification(ctx, tx, c.RunAs, title, event, ""); err != nil {
		return err
	}
	pgutil.AfterCommit(ctx, p.app.messageStore.Signal)
	return nil
}

func (p *casePorts) resolveCaseCallbackSessionTx(ctx context.Context, tx pgx.Tx, sourceSessionID string) (string, error) {
	var archived bool
	var status, residentID string
	err := tx.QueryRow(ctx, `SELECT archived_at IS NOT NULL, status, coalesce(resident_id, meta#>>'{session,residentAgentId}', '') FROM aib_cp_sessions WHERE id=$1`, sourceSessionID).Scan(&archived, &status, &residentID)
	found := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", err
	}
	if residentID == "" {
		err := tx.QueryRow(ctx, `SELECT id FROM aib_cp_resident_agents WHERE active_session_id=$1 LIMIT 1`, sourceSessionID).Scan(&residentID)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return "", err
		}
	}
	if residentID != "" {
		var activeSessionID string
		var enabled, residentCircuitBroken bool
		err := tx.QueryRow(ctx, `SELECT active_session_id, coalesce((record->>'enabled')::boolean, false), coalesce((record->>'circuitBroken')::boolean, false) FROM aib_cp_resident_agents WHERE id=$1`, residentID).Scan(&activeSessionID, &enabled, &residentCircuitBroken)
		if errors.Is(err, pgx.ErrNoRows) {
			return "", nil
		}
		if err != nil {
			return "", err
		}
		if !enabled || residentCircuitBroken || activeSessionID == "" {
			return "", nil
		}
		var targetArchived, targetCircuitBroken bool
		var targetStatus string
		err = tx.QueryRow(ctx, `SELECT archived_at IS NOT NULL, status, coalesce((meta#>>'{session,circuitBroken}')::boolean, false) FROM aib_cp_sessions WHERE id=$1`, activeSessionID).Scan(&targetArchived, &targetStatus, &targetCircuitBroken)
		if errors.Is(err, pgx.ErrNoRows) {
			return "", nil
		}
		if err != nil {
			return "", err
		}
		if targetArchived || targetCircuitBroken || sessionEndedStatus(targetStatus) {
			return "", nil
		}
		return activeSessionID, nil
	}
	if !found || archived || sessionEndedStatus(status) {
		return "", nil
	}
	return sourceSessionID, nil
}

func (m *messagePorts) decisionAccess(ctx context.Context, user string, item messaging.MessageInteraction) (bool, bool, error) {
	s := kernel.ScopeRef{Scope: item.Scope, ID: item.ProjectID}
	if item.Scope == "personal" {
		s.ID = item.OwnerID
	}
	op := "decision"
	if item.SubjectKind == "draft" {
		op = "publish"
	}
	e := pgx.BeginFunc(ctx, m.app.state, func(tx pgx.Tx) error { return m.kernel.AuthorizeTx(ctx, tx, kernel.Actor{UserID: user}, s, op) })
	var problem *contract.Problem
	if errors.As(e, &problem) && (problem.Status == 403 || problem.Status == 404) {
		return false, false, nil
	}
	return e == nil, e == nil && item.Status == "open", e
}
func (m *messagePorts) decide(ctx context.Context, tx pgx.Tx, in messaging.ResponseSubmission, id messaging.ResponseIdentity) error {
	if in.Via != "web" && !(in.Via == "feishu" && id.AppID != "" && id.OpenID != "") {
		return messagingDenied()
	}
	a := kernel.Actor{UserID: id.UserID, Via: in.Via}
	if a.Via == "web" {
		a.Via = "interaction"
	}
	item := in.Interaction
	raw, e := json.Marshal(item.Details)
	if e != nil {
		return e
	}
	if item.SubjectKind == "draft" {
		var d kernel.Draft
		if e = json.Unmarshal(raw, &d); e != nil {
			return e
		}
		_, e = m.kernel.DecideDraftTx(ctx, tx, a, kernel.DraftDecision{DraftID: item.SubjectID, CandidateHash: d.CandidateHash, ExpectedVersion: d.BaseVersion, OptionID: in.OptionID})
		return e
	}
	var packet kernel.DecisionPacket
	if e = json.Unmarshal(raw, &packet); e != nil {
		return e
	}
	_, e = m.kernel.RecordDecisionTx(ctx, tx, a, item.SubjectID, kernel.DecisionInput{PacketID: item.RequestRef, ExpectedSeq: packet.ExpectedSeq, OptionID: in.OptionID}, in.Key)
	return e
}

func (p *casePorts) DraftDecidedTx(ctx context.Context, tx pgx.Tx, id, via string) error {
	if p.app.messageStore != nil && via == "web" {
		if _, e := tx.Exec(ctx, "update aib_interactions set status='resolved',version=version+1,updated_at=$2 where subject_kind='draft' and subject_id=$1 and status='open'", id, p.cfg.Now()); e != nil {
			return e
		}
	}
	p.hint(ctx, "draft", id, 2)
	return nil
}
