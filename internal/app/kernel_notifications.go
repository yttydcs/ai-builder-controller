package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/ai-builder/controller/internal/capabilities/messaging"
	"github.com/ai-builder/controller/internal/contract"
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
		p.hint(ctx, "case", c.ID, c.LastSeq)
		return nil
	})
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
