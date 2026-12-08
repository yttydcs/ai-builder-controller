package agentplatform

import (
	"context"
	"log/slog"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

const maxFailoverAttemptsPerTurn = 3
const accountContinuationPrompt = "刚才执行途中因上游账号配额或认证限制中断，平台已自动切换新账号并恢复当前原生线程。请结合当前线程上下文与工作区实际状态，直接继续完成刚才未收尾的任务，不要重复已完成的操作。"

type AccountFailureInfo struct {
	Kind              string `json:"kind"`
	Code              string `json:"code,omitempty"`
	Message           string `json:"message"`
	TurnHadProgress   bool   `json:"turnHadProgress,omitempty"`
	RetryAfterSeconds int    `json:"retryAfterSeconds,omitempty"`
}
type pendingSessionPrompt struct {
	Text           string                  `json:"text"`
	RawUserText    string                  `json:"rawUserText"`
	Attachments    []MessageAttachment     `json:"attachments,omitempty"`
	FileReferences []string                `json:"fileReferences,omitempty"`
	ModelID        string                  `json:"modelId,omitempty"`
	SkillIDs       []string                `json:"skillIds,omitempty"`
	CloudSkills    []CloudSkillCommandItem `json:"cloudSkills,omitempty"`
	ConfigOptions  map[string]string       `json:"configOptions,omitempty"`
	AutoApprove    *bool                   `json:"autoApprove,omitempty"`
}
type pendingPoolSwitch struct {
	AccountSyncOpID    string         `json:"accountSyncOpId"`
	TargetAccountID    string         `json:"targetAccountId"`
	TargetAccountLabel string         `json:"targetAccountLabel"`
	FromAccountID      string         `json:"fromAccountId,omitempty"`
	FromAccountLabel   string         `json:"fromAccountLabel,omitempty"`
	PoolID             string         `json:"poolId"`
	PoolName           string         `json:"poolName"`
	Phase              string         `json:"phase"`
	Reason             string         `json:"reason"`
	Attempt            int            `json:"attempt"`
	ContinuationMode   string         `json:"continuationMode"`
	ResumeID           string         `json:"resumeId,omitempty"`
	OpenPayload        map[string]any `json:"openPayload,omitempty"`
	MessagePayload     map[string]any `json:"messagePayload,omitempty"`
	OpenCommandID      string         `json:"openCommandId,omitempty"`
	CloseCommandID     string         `json:"closeCommandId,omitempty"`
	WaitingForSlot     bool           `json:"waitingForSlot,omitempty"`
	NeedsClose         bool           `json:"needsClose,omitempty"`
}

var accountRPCFailureCode = regexp.MustCompile(`\b(?:(?:code|status)["']?\s*:\s*["']?|rpc(?:\s+error)?\s+)(401|429)(?:["']?(?:$|[\s,}:;\]\)]))`)

func classifyAccountFailureText(message string) *AccountFailureInfo {
	text := strings.ToLower(message)
	for _, rule := range []struct {
		kind    string
		phrases []string
	}{
		{"quota_exhausted", []string{"usage_limit_reached", "hit your usage limit", "usage limit", "insufficient_quota", "rate_limit_exceeded", "resource_exhausted", "quota exceeded", "quota_exceeded", "too many requests", "http 429", "status 429", "429 too many", "credit balance is too low", "billing_hard_limit", "plan limit", "monthly limit", "weekly limit", "daily limit"}},
		{"auth_required", []string{"unauthenticated", "unauthorized", "http 401", "status 401", "invalid_api_key", "incorrect api key", "authentication_error", "invalid_grant", "token has been expired or revoked", "login required", "not logged in", "please log in", "missing credentials", "no api key found", "re-authenticate"}},
	} {
		for _, phrase := range rule.phrases {
			if strings.Contains(text, phrase) {
				return &AccountFailureInfo{Kind: rule.kind, Code: phrase, Message: message}
			}
		}
	}
	if code := accountRPCFailureCode.FindStringSubmatch(text); code != nil {
		kind := "quota_exhausted"
		if code[1] == "401" {
			kind = "auth_required"
		}
		return &AccountFailureInfo{Kind: kind, Code: code[1], Message: message}
	}
	if strings.Contains(text, "please run") && strings.Contains(text, "login") {
		return &AccountFailureInfo{Kind: "auth_required", Message: message}
	}
	return nil
}
func (s *Server) effectiveSessionPool(st *state, record *sessionRecord) *AccountPool {
	m := st.Machines[executionMachineID(record)]
	if m == nil {
		return nil
	}
	h, ok := findHarness(m.Machine, record.Session.HarnessID)
	if !ok {
		return nil
	}
	provider := accountVendor(h)
	id := ""
	if p := st.Projects[record.Session.ProjectID]; p != nil {
		id = p.Project.AccountPoolIDs[provider]
	}
	projectPool := id != ""
	if id == "" {
		if logical := st.Machines[record.Session.MachineID]; logical != nil && logical.Machine.ClusterConfig != nil {
			id = logical.Machine.ClusterConfig.AccountPoolIDs[provider]
		}
	}
	if id == "" {
		if b := st.AccountBindings[m.Machine.ID+":"+h.ID]; b != nil {
			id = b.PoolID
		}
	}
	s.resources.mu.Lock()
	defer s.resources.mu.Unlock()
	pool, ok := s.resources.state.AccountPools[id]
	if !ok || pool.OwnerID != m.Machine.OwnerID || pool.Provider != provider || projectPool && !manageable(projectRole(st, pool.OwnerID, record.Session.ProjectID)) {
		return nil
	}
	return &pool
}
func promptPayload(prompt *pendingSessionPrompt) map[string]any {
	if prompt == nil {
		return nil
	}
	p := map[string]any{"text": prompt.Text, "controllerMessage": true}
	if len(prompt.Attachments) > 0 {
		p["attachments"] = prompt.Attachments
	}
	if len(prompt.FileReferences) > 0 {
		p["fileReferences"] = prompt.FileReferences
	}
	if prompt.ModelID != "" {
		p["modelId"] = prompt.ModelID
	}
	if len(prompt.SkillIDs) > 0 {
		p["skillIds"] = prompt.SkillIDs
	}
	if len(prompt.CloudSkills) > 0 {
		p["cloudSkills"] = prompt.CloudSkills
	}
	if len(prompt.ConfigOptions) > 0 {
		p["configOptions"] = prompt.ConfigOptions
	}
	if prompt.AutoApprove != nil {
		p["autoApprove"] = *prompt.AutoApprove
	}
	return p
}
func (s *Server) provisionSessionPool(st *state, record *sessionRecord, live bool, resumeID string, message map[string]any) (bool, error) {
	pool := s.effectiveSessionPool(st, record)
	m := st.Machines[executionMachineID(record)]
	if pool == nil || !m.Machine.AccountSync || !machineOnline(m.Machine, s.now()) {
		return false, nil
	}
	if !poolSlotBusy(st, record) && s.reusablePoolAccount(st, record, pool, nil).ID != "" {
		return false, nil
	}
	if live && record.Session.NativeSessionID != "" && !record.Session.Capabilities.Resume {
		return false, conflict("当前会话不支持原生线程恢复，无法自动切换账号，请新建会话。")
	}
	if live {
		resumeID = record.Session.NativeSessionID
	}
	pending := &pendingPoolSwitch{PoolID: pool.ID, PoolName: pool.Name, Phase: "pre_open", Reason: "pre_allocation", ContinuationMode: "open_only", NeedsClose: live, ResumeID: resumeID, OpenPayload: sessionOpenPayload(st, record, resumeID), MessagePayload: message}
	if message != nil {
		pending.ContinuationMode = "replay"
	}
	if err := s.startPoolSwitch(st, record, pool, pending); err != nil {
		return false, err
	}
	return true, nil
}
func accountLabel(account personalResource) string {
	if account.Subscription != nil && account.Subscription.Email != "" {
		return account.Name + " (" + account.Subscription.Email + ")"
	}
	return account.Name
}
func poolSlotKey(record *sessionRecord) string {
	return executionMachineID(record) + ":" + record.Session.HarnessID
}
func poolSlotBusy(st *state, record *sessionRecord) bool {
	if worker := st.Machines[executionMachineID(record)]; worker != nil && worker.CatalogProbeLease != nil {
		return true
	}
	for _, other := range st.Sessions {
		if other != record && poolSlotKey(other) == poolSlotKey(record) && other.PendingPoolSwitch != nil && !other.PendingPoolSwitch.WaitingForSlot {
			return true
		}
	}
	return false
}
func (s *Server) reusablePoolAccount(st *state, record *sessionRecord, pool *AccountPool, exclude map[string]bool) personalResource {
	b := st.AccountBindings[poolSlotKey(record)]
	if b == nil || b.SyncedPayloadHash == "" || !slices.Contains(pool.AccountIDs, b.CloudAccountID) || exclude[b.CloudAccountID] {
		return personalResource{}
	}
	s.resources.mu.Lock()
	defer s.resources.mu.Unlock()
	if !s.hasUsablePoolBinding(b, pool.OwnerID, pool.Provider) {
		return personalResource{}
	}
	return s.resources.state.Records[b.CloudAccountID]
}

// The caller holds the resource store lock.
func (s *Server) hasUsablePoolBinding(b *MachineAccountBinding, owner, provider string) bool {
	a := s.resources.state.Records[b.CloudAccountID]
	return b.SyncedPayloadHash != "" && a.Kind == "subscription_account" && a.OwnerID == owner && a.Subscription != nil &&
		a.Subscription.HasPayload && a.Subscription.Provider == provider && a.Subscription.PayloadHash == b.SyncedPayloadHash &&
		accountHealthy(s.resources.state.AccountHealth[a.ID], s.now()) && !quotaExhausted(a.Subscription.LastQuota, s.now())
}
func (s *Server) startPoolSwitch(st *state, record *sessionRecord, pool *AccountPool, pending *pendingPoolSwitch) error {
	record.PendingPoolSwitch = pending
	record.Session.Status = "opening"
	if pending.MessagePayload != nil {
		record.Session.Status = "running"
	}
	record.Session.Error = ""
	record.TurnStarted = false
	record.Hibernated = false
	record.PendingPermissions = map[string][]string{}
	record.UnderlyingStatus = ""
	record.Session.UpdatedAt = s.now().UTC()
	pending.WaitingForSlot = poolSlotBusy(st, record)
	if pending.WaitingForSlot {
		return s.systemEvent(record, "notice", "正在等待账号池「"+pool.Name+"」的机器槽位完成账号切换...", map[string]any{"kind": "account_failover", "phase": pending.Phase, "poolId": pool.ID, "waitingForSlot": true})
	}
	return s.activatePoolSwitch(st, record)
}

// A slot remains owned through the deferred open receipt. Its credentials may
// only change after that session's old subprocess has confirmed close.
func (s *Server) activatePoolSwitch(st *state, record *sessionRecord) error {
	pending := record.PendingPoolSwitch
	pool := s.effectiveSessionPool(st, record)
	m := st.Machines[executionMachineID(record)]
	if pool == nil || m == nil || m.Machine.Revoked || record.InstanceID != m.Machine.InstanceID || record.Session.Status == "closing" || terminal(record.Session.Status) || record.Session.ArchivedAt != nil {
		return s.failPoolSession(record, pending.PoolName, "账号池绑定或会话状态已变更")
	}
	pending.PoolID, pending.PoolName = pool.ID, pool.Name
	if pending.NeedsClose {
		command, err := s.queue(st, record, "close", map[string]any{})
		if err != nil {
			return err
		}
		pending.CloseCommandID = command.ID
		return s.systemEvent(record, "notice", "正在关闭旧会话进程，完成后从账号池「"+pool.Name+"」分配账号...", map[string]any{"kind": "account_failover", "phase": pending.Phase, "poolId": pool.ID, "closeCommandId": command.ID})
	}
	// Cancellation may release another switch while its close is still in flight.
	// Share that receipt barrier before allowing any writer on the slot.
	for _, c := range st.Commands {
		other := st.Sessions[c.Command.SessionID]
		if c.Command.Type == "close" && !c.Retired && c.Result == nil && other != nil && poolSlotKey(other) == poolSlotKey(record) {
			pending.CloseCommandID = c.Command.ID
			return nil
		}
	}
	exclude := map[string]bool{}
	for _, id := range record.TurnTriedAccounts {
		exclude[id] = true
	}
	if account := s.reusablePoolAccount(st, record, pool, exclude); account.ID != "" {
		pending.TargetAccountID, pending.TargetAccountLabel = account.ID, accountLabel(account)
		return s.queuePoolSwitchOpen(st, record)
	}
	candidate, err := s.poolCandidate(st, pool, m.Machine.ID, record.Session.HarnessID, exclude)
	if err != nil {
		return err
	}
	if candidate.ID == "" {
		if project := record.Session.ProjectID; project != "" {
			s.emitHealth(healthEvent{scope: "project", project: project, kind: "project_health", ref: project, eventType: "account_pool.exhausted", severity: "warning", subjectKind: "account_pool", subjectID: pool.ID}.causedBy(record))
		}
		return s.failPoolSession(record, pool.Name, "暂无可用健康账号")
	}
	op, err := s.queuePoolAccountPush(st, m, record.Session.HarnessID, candidate)
	if err != nil {
		return err
	}
	st.AccountSync[op.ID].PoolID = pool.ID
	pending.AccountSyncOpID, pending.TargetAccountID, pending.TargetAccountLabel = op.ID, candidate.ID, accountLabel(candidate)
	pending.Attempt++
	pending.OpenCommandID = ""
	if !slices.Contains(record.TurnTriedAccounts, candidate.ID) {
		record.TurnTriedAccounts = append(record.TurnTriedAccounts, candidate.ID)
	}
	text := "已从账号池「" + pool.Name + "」自动分配账号 " + pending.TargetAccountLabel + "，正在同步凭据..."
	if pending.Phase == "failover" {
		text = "账号池「" + pool.Name + "」正在自动切换至账号 " + pending.TargetAccountLabel + "，同步后继续当前任务..."
	}
	s.resources.mu.Lock()
	health := s.resources.state.AccountHealth[pending.FromAccountID]
	s.resources.mu.Unlock()
	return s.systemEvent(record, "notice", text, map[string]any{"kind": "account_failover", "phase": pending.Phase, "poolId": pool.ID, "poolName": pool.Name, "provider": pool.Provider, "fromAccountId": pending.FromAccountID, "fromLabel": pending.FromAccountLabel, "toAccountId": candidate.ID, "toLabel": pending.TargetAccountLabel, "reason": pending.Reason, "cooldownUntil": health.CooldownUntil, "attempt": pending.Attempt, "maxAttempts": maxFailoverAttemptsPerTurn, "continuationMode": pending.ContinuationMode})
}
func (s *Server) queuePoolSwitchOpen(st *state, record *sessionRecord) error {
	pending := record.PendingPoolSwitch
	preparePoolContinuation(record, pending)
	command, err := s.queueRuntimeOpenPayload(st, record, pending.ResumeID, maps.Clone(pending.OpenPayload))
	if err != nil {
		return err
	}
	pending.OpenCommandID = command.ID
	if pending.MessagePayload != nil {
		record.TurnHadProgress = false
		if _, err := s.queue(st, record, "message", pending.MessagePayload); err != nil {
			return err
		}
	}
	return nil
}
func (s *Server) completePoolSwitchClose(st *state, commandID string, ok bool) (bool, error) {
	handled := false
	for _, record := range st.Sessions {
		pending := record.PendingPoolSwitch
		if pending == nil || pending.CloseCommandID != commandID {
			continue
		}
		handled = true
		if !ok {
			if err := s.failPoolSession(record, pending.PoolName, "旧会话进程关闭失败，未切换凭据"); err != nil {
				return true, err
			}
			continue
		}
		pending.CloseCommandID = ""
		pending.NeedsClose = false
		if err := s.activatePoolSwitch(st, record); err != nil {
			return true, err
		}
	}
	return handled, nil
}

// Called inside the route's state transaction after completions and cancellations.
func (s *Server) advanceWaitingPoolSwitches(st *state) error {
	busy := map[string]bool{}
	var waiting []string
	for id, r := range st.Sessions {
		if p := r.PendingPoolSwitch; p != nil {
			if p.WaitingForSlot {
				waiting = append(waiting, id)
			} else {
				busy[poolSlotKey(r)] = true
			}
		}
	}
	sort.Strings(waiting)
	for _, id := range waiting {
		r := st.Sessions[id]
		p := r.PendingPoolSwitch
		if p == nil || !p.WaitingForSlot || busy[poolSlotKey(r)] {
			continue
		}
		p.WaitingForSlot = false
		if err := s.activatePoolSwitch(st, r); err != nil {
			return err
		}
		busy[poolSlotKey(r)] = r.PendingPoolSwitch != nil
	}
	return nil
}
func (s *Server) failPoolSession(record *sessionRecord, poolName, reason string) error {
	record.PendingPoolSwitch = nil
	record.Session.Status = "error"
	record.Session.Error = "账号池「" + poolName + "」内已无可用健康账号（" + reason + "），请添加新账号或等待冷却恢复后重试。"
	record.Session.UpdatedAt = s.now().UTC()
	return s.systemEvent(record, "error", record.Session.Error, nil)
}
func (s *Server) advancePendingPoolSwitches(st *state, opID string, ok bool) error {
	for _, record := range st.Sessions {
		pending := record.PendingPoolSwitch
		if pending == nil || pending.WaitingForSlot || pending.CloseCommandID != "" || pending.AccountSyncOpID != opID || pending.OpenCommandID != "" {
			continue
		}
		m := st.Machines[executionMachineID(record)]
		if m == nil || m.Machine.Revoked || record.Session.Status == "closing" || record.Session.ArchivedAt != nil {
			record.PendingPoolSwitch = nil
			continue
		}
		pool := s.effectiveSessionPool(st, record)
		if pool == nil {
			if err := s.failPoolSession(record, pending.PoolName, "账号池绑定已变更"); err != nil {
				return err
			}
			continue
		}
		// A bind made during an active transfer takes effect on the next turn;
		// finish the existing close/sync/open barrier before changing credentials again.
		if ok {
			if err := s.queuePoolSwitchOpen(st, record); err != nil {
				return err
			}
			continue
		}
		// A failed local transfer is not evidence of an upstream auth failure.
		// Exclude it for this turn without poisoning the shared health ledger.
		if pending.Attempt < maxFailoverAttemptsPerTurn && record.FailoverAttemptsInTurn < maxFailoverAttemptsPerTurn {
			if pending.Phase == "failover" {
				record.FailoverAttemptsInTurn++
			}
			pending.AccountSyncOpID = ""
			if err := s.activatePoolSwitch(st, record); err != nil {
				return err
			}
			continue
		}
		if err := s.failPoolSession(record, pool.Name, "凭据同步失败或已达到单回合切换上限"); err != nil {
			return err
		}
	}
	return nil
}
func (s *Server) cancelPoolSwitches(st *state, machine, harness, pool string) error {
	for id, op := range st.AccountSync {
		if op.PoolID == "" || op.Operation.Status != "pending" || machine != "" && (op.Operation.MachineID != machine || op.Operation.HarnessID != harness) || pool != "" && op.PoolID != pool {
			continue
		}
		op.Operation.Status, op.Operation.Error = "failed", "账号池切换已取消。"
		for _, c := range st.Commands {
			if c.Command.ID == id {
				c.Retired = true
			}
		}
	}

	for _, r := range st.Sessions {
		p := r.PendingPoolSwitch
		if p == nil || machine != "" && (executionMachineID(r) != machine || r.Session.HarnessID != harness) || pool != "" && p.PoolID != pool {
			continue
		}
		if err := s.cancelSessionPoolSwitch(st, r); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) tryAccountFailover(st *state, command *commandRecord, failure *AccountFailureInfo) (bool, error) {
	if failure == nil {
		return false, nil
	}
	record := st.Sessions[command.Command.SessionID]
	if record == nil {
		return false, nil
	}
	m := st.Machines[executionMachineID(record)]
	if record.Session.Status == "closing" || record.Session.ArchivedAt != nil || m == nil || m.Machine.Revoked || !machineOnline(m.Machine, s.now()) || !m.Machine.AccountSync {
		return false, nil
	}
	h, ok := findHarness(m.Machine, record.Session.HarnessID)
	if !ok || record.Session.NativeSessionID != "" && !h.Capabilities.Resume {
		return false, nil
	}
	pool := s.effectiveSessionPool(st, record)
	if pool == nil || !pool.AutoFailover {
		return false, nil
	}
	b := st.AccountBindings[m.Machine.ID+":"+h.ID]
	failedID := ""
	if b != nil {
		failedID = b.CloudAccountID
	}
	s.resources.mu.Lock()
	failed := s.resources.state.Records[failedID]
	s.resources.mu.Unlock()
	if failedID != "" {
		if err := s.recordAccountFailure(pool, failedID, failure); err != nil {
			return false, err
		}
		if !slices.Contains(record.TurnTriedAccounts, failedID) {
			record.TurnTriedAccounts = append(record.TurnTriedAccounts, failedID)
		}
	}
	// Retire any deferred prompt after a failed open, before it can be replayed
	// again by a later poll. Close is queued exactly once for each failed process.
	for _, c := range st.Commands {
		if c != command && c.Command.SessionID == record.Session.ID && (c.Command.Type == "open" || c.Command.Type == "message") && c.Result == nil {
			c.Retired = true
		}
	}
	if record.FailoverAttemptsInTurn >= maxFailoverAttemptsPerTurn {
		if _, err := s.queue(st, record, "close", map[string]any{}); err != nil {
			return false, err
		}
		return true, s.failPoolSession(record, pool.Name, "已达到单回合切换上限")
	}
	pending := &pendingPoolSwitch{PoolID: pool.ID, PoolName: pool.Name, Phase: "failover", NeedsClose: true, Reason: failure.Kind, FromAccountID: failedID, FromAccountLabel: accountLabel(failed), Attempt: record.FailoverAttemptsInTurn, ResumeID: record.Session.NativeSessionID, OpenPayload: sessionOpenPayload(st, record, record.Session.NativeSessionID)}
	pending.ContinuationMode = "replay"
	pending.MessagePayload = promptPayload(record.LastTurnPrompt)
	// Once the user's turn had side effects, later failed continuation attempts
	// must not downgrade to replaying the original user request.
	record.FailoverHadProgressInTurn = record.FailoverHadProgressInTurn || failure.TurnHadProgress || record.TurnHadProgress
	if command.Command.Type == "open" && record.LastTurnPrompt == nil {
		pending.ContinuationMode = "open_only"
	}
	preparePoolContinuation(record, pending)
	record.FailoverAttemptsInTurn++
	return true, s.startPoolSwitch(st, record, pool, pending)
}
func preparePoolContinuation(record *sessionRecord, pending *pendingPoolSwitch) {
	if pending.Phase != "failover" || pending.ContinuationMode == "open_only" {
		return
	}
	record.FailoverHadProgressInTurn = record.FailoverHadProgressInTurn || record.TurnHadProgress
	if !record.FailoverHadProgressInTurn || record.Session.NativeSessionID == "" {
		return
	}
	pending.ContinuationMode = "continue"
	pending.MessagePayload = map[string]any{"text": accountContinuationPrompt, "controllerMessage": true}
	for _, key := range []string{"modelId", "configOptions", "autoApprove"} {
		if value, ok := promptPayload(record.LastTurnPrompt)[key]; ok {
			pending.MessagePayload[key] = value
		}
	}
}
func (s *Server) recordAccountFailure(pool *AccountPool, id string, failure *AccountFailureInfo) error {
	s.resources.mu.Lock()
	defer s.resources.mu.Unlock()
	account := s.resources.state.Records[id]
	if account.OwnerID != pool.OwnerID || account.Subscription == nil {
		return nil
	}
	now := s.now().UTC()
	health := AccountHealthState{Status: "auth_invalid", LastFailureKind: failure.Kind, LastFailureError: failureSummary(failure.Kind), LastFailedAt: &now}
	if failure.Kind == "quota_exhausted" {
		health.Status = "cooldown"
		until := now.Add(time.Duration(pool.CooldownMinutes) * time.Minute)
		if failure.RetryAfterSeconds > 0 {
			until = now.Add(time.Duration(failure.RetryAfterSeconds) * time.Second)
		} else if reset := futureQuotaReset(account.Subscription.LastQuota, now, true); reset != nil {
			until = *reset
		}
		health.CooldownUntil = &until
	}
	next := cloneAccountResources(s.resources.state)
	next.AccountHealth[id] = health
	if err := s.resources.save(next); err != nil {
		return err
	}
	if failure.Kind == "quota_exhausted" && account.Subscription.AuthKind == "oauth_session" && (account.Subscription.Provider == "codex" || account.Subscription.Provider == "antigravity") {
		s.poolQuotaWG.Add(1)
		go func() {
			defer s.poolQuotaWG.Done()
			s.refreshFailedAccountQuota(pool.OwnerID, id, account.Subscription.PayloadHash, now)
		}()
	}
	return nil
}

// Provider diagnostics may contain tokens or echoed headers. The health ledger
// stores a useful bounded category, never the raw upstream response.
func failureSummary(kind string) string {
	if kind == "auth_required" {
		return "上游账号认证失效，请重新上传凭据。"
	}
	return "上游账号配额耗尽，等待额度重置或冷却恢复。"
}
func (s *Server) refreshFailedAccountQuota(owner, id, payloadHash string, failedAt time.Time) {
	s.resources.mu.Lock()
	account := s.resources.state.Records[id]
	if account.OwnerID != owner || account.Subscription == nil || account.Subscription.PayloadHash != payloadHash {
		s.resources.mu.Unlock()
		return
	}
	content, err := s.readInventoryContent(account)
	clientID, clientSecret := s.readOwnerAntigravityOAuthVars(owner)
	s.resources.mu.Unlock()
	if err != nil {
		slog.Warn("read failed-account quota credentials", "accountId", id)
		return
	}
	if content.AccountPayload == nil {
		return
	}
	ctx, cancel := context.WithTimeout(s.poolQuotaContext, 15*time.Second)
	defer cancel()
	var fetched cloudQuotaFetchResult
	switch content.AccountPayload.Format {
	case "antigravity_oauth_token_v1":
		fetched, err = s.fetchCloudAntigravityQuota(ctx, content.AccountPayload.Token, clientID, clientSecret)
	case "codex_auth_json_v1":
		fetched, err = s.fetchCloudCodexQuota(ctx, content.AccountPayload.RawJSON)
	default:
		return
	}
	if err != nil {
		slog.Warn("refresh failed-account quota unavailable", "accountId", id)
		return
	}
	s.resources.mu.Lock()
	defer s.resources.mu.Unlock()
	current := s.resources.state.Records[id]
	health := s.resources.state.AccountHealth[id]
	if current.OwnerID != owner || current.Subscription == nil || current.Subscription.PayloadHash != payloadHash || health.Status != "cooldown" || health.LastFailedAt == nil || !health.LastFailedAt.Equal(failedAt) {
		return
	}
	quota := &AccountQuotaSummary{QuotaStatus: "available", Quotas: fetched.Quotas, CheckedAt: s.now().UTC().Format(time.RFC3339Nano), MachineID: "cloud"}
	if len(fetched.Quotas) == 0 {
		return
	}
	next := cloneAccountResources(s.resources.state)
	meta := *current.Subscription
	meta.LastQuota = quota
	current.Subscription = &meta
	next.Records[id] = current
	if reset := futureQuotaReset(quota, s.now(), true); reset != nil {
		health.CooldownUntil = reset
		next.AccountHealth[id] = health
	}
	if err := s.resources.save(next); err != nil {
		slog.Error("persist failed-account quota", "accountId", id, "error", err)
	}
}

func validateAccountFailure(info *AccountFailureInfo) error {
	if info != nil && (info.Kind != "quota_exhausted" && info.Kind != "auth_required" || strings.TrimSpace(info.Message) == "" || !bounded(info.Message, 2048) || !bounded(info.Code, 128) || info.RetryAfterSeconds < 0 || int64(info.RetryAfterSeconds) > int64((1<<63-1)/time.Second)) {
		return invalid("Invalid structured account failure.")
	}
	return nil
}

func (s *Server) cancelSessionPoolSwitch(st *state, r *sessionRecord) error {
	p := r.PendingPoolSwitch
	if p == nil {
		return nil
	}
	for _, c := range st.Commands {
		if (c.Command.ID == p.AccountSyncOpID || c.Command.SessionID == r.Session.ID && (c.Command.Type == "open" || c.Command.Type == "message")) && c.Result == nil {
			c.Retired = true
		}
	}
	if op := st.AccountSync[p.AccountSyncOpID]; op != nil && op.Operation.Status == "pending" {
		op.Operation.Status, op.Operation.Error = "failed", "账号池切换已取消。"
	}
	if p.OpenCommandID != "" {
		if _, err := s.queue(st, r, "close", map[string]any{}); err != nil {
			return err
		}
	}
	return s.failPoolSession(r, p.PoolName, "账号池切换已取消")
}

func hasPendingPoolSwitch(st *state, machine string) bool {
	for _, r := range st.Sessions {
		if executionMachineID(r) == machine && r.PendingPoolSwitch != nil {
			return true
		}
	}
	return false
}
func (s *Server) advanceExpiredPoolSwitches(st *state, machine string) error {
	for _, r := range st.Sessions {
		p := r.PendingPoolSwitch
		if executionMachineID(r) != machine || p == nil || p.WaitingForSlot || p.CloseCommandID != "" || p.OpenCommandID != "" {
			continue
		}
		op := st.AccountSync[p.AccountSyncOpID]
		if op != nil && op.Operation.Status == "pending" && s.now().Before(op.Operation.ExpiresAt) {
			continue
		}
		if op != nil {
			op.Operation.Status, op.Operation.Error = "expired", "账号凭据同步超时或已取消。"
		}
		for _, c := range st.Commands {
			if c.Command.ID == p.AccountSyncOpID {
				c.Retired = true
			}
		}
		if err := s.advancePendingPoolSwitches(st, p.AccountSyncOpID, false); err != nil {
			return err
		}
	}
	return nil
}
