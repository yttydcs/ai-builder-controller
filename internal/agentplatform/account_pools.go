package agentplatform

import (
	"encoding/json"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"
)

type AccountPool struct {
	ID               string    `json:"id"`
	OwnerID          string    `json:"ownerId,omitempty"`
	Name             string    `json:"name"`
	Provider         string    `json:"provider"`
	AccountIDs       []string  `json:"accountIds"`
	Strategy         string    `json:"strategy"`
	AutoFailover     bool      `json:"autoFailover"`
	CooldownMinutes  int       `json:"cooldownMinutes"`
	Notes            string    `json:"notes,omitempty"`
	RoundRobinCursor int       `json:"roundRobinCursor,omitempty"`
	Version          int       `json:"version"`
	CreatedAt        time.Time `json:"createdAt"`
	UpdatedAt        time.Time `json:"updatedAt"`
}

type AccountHealthState struct {
	Status           string     `json:"status"`
	CooldownUntil    *time.Time `json:"cooldownUntil,omitempty"`
	LastFailureKind  string     `json:"lastFailureKind,omitempty"`
	LastFailureError string     `json:"lastFailureError,omitempty"`
	LastFailedAt     *time.Time `json:"lastFailedAt,omitempty"`
}

type AccountLeaseRef struct {
	MachineID   string `json:"machineId"`
	MachineName string `json:"machineName"`
	HarnessID   string `json:"harnessId"`
	Busy        bool   `json:"busy"`
}
type AccountPoolMemberView struct {
	AccountID        string               `json:"accountId"`
	Name             string               `json:"name"`
	Email            string               `json:"email,omitempty"`
	Plan             string               `json:"plan,omitempty"`
	AuthKind         string               `json:"authKind"`
	HasPayload       bool                 `json:"hasPayload"`
	HealthStatus     string               `json:"healthStatus"`
	CooldownUntil    *time.Time           `json:"cooldownUntil,omitempty"`
	LastFailureKind  string               `json:"lastFailureKind,omitempty"`
	LastFailureError string               `json:"lastFailureError,omitempty"`
	LastQuota        *AccountQuotaSummary `json:"lastQuota"`
	ActiveBindings   []AccountLeaseRef    `json:"activeBindings"`
}
type AccountPoolView struct {
	AccountPool
	Members []AccountPoolMemberView `json:"members"`
}

func supportedAccountProvider(provider string) bool {
	switch provider {
	case "codex", "antigravity", "claude", "pi", "opencode", "copilot", "qwen":
		return true
	}
	return false
}
func validateAccountPool(rs resourceState, pool AccountPool) error {
	if !label(pool.Name, 128) || !supportedAccountProvider(pool.Provider) || !bounded(pool.Notes, 4096) || pool.CooldownMinutes < 1 || pool.CooldownMinutes > 10080 || len(pool.AccountIDs) > 128 {
		return invalid("Use a name of 1..128 characters, a supported provider, at most 128 accounts, cooldownMinutes 1..10080 and notes up to 4096 characters.")
	}
	if pool.Strategy != "quota_first" && pool.Strategy != "priority" && pool.Strategy != "round_robin" {
		return invalid("strategy must be quota_first, priority or round_robin.")
	}
	seen := map[string]bool{}
	for _, id := range pool.AccountIDs {
		a := rs.Records[id]
		if !safeID(id) || seen[id] || a.OwnerID != pool.OwnerID || a.Kind != "subscription_account" || a.Subscription == nil || !a.Subscription.HasPayload || a.Subscription.Provider != pool.Provider {
			return invalid("Pool members must be unique owned subscription accounts with managed credentials and a matching provider.")
		}
		seen[id] = true
	}
	return nil
}
func validateProjectAccountPools(rs resourceState, owner string, ids map[string]string, otherOwners ...string) error {
	for provider, id := range ids {
		pool, exists := rs.AccountPools[id]
		if !supportedAccountProvider(provider) || id != "" && (!exists || pool.OwnerID != owner && !slices.Contains(otherOwners, pool.OwnerID) || pool.Provider != provider) {
			return invalid("accountPoolIds must map supported providers to matching pools owned by the caller or project owner.")
		}
	}
	return nil
}
func removePoolAccount(rs *resourceState, owner, accountID string, now time.Time) {
	delete(rs.AccountHealth, accountID)
	for id, pool := range rs.AccountPools {
		if pool.OwnerID == owner && slices.Contains(pool.AccountIDs, accountID) {
			pool.AccountIDs = slices.DeleteFunc(pool.AccountIDs, func(id string) bool { return id == accountID })
			pool.Version++
			pool.UpdatedAt = now.UTC()
			rs.AccountPools[id] = pool
		}
	}
}
func accountHealthy(h AccountHealthState, now time.Time) bool {
	return h.Status == "" || h.Status == "healthy" || h.Status == "cooldown" && h.CooldownUntil != nil && !now.Before(*h.CooldownUntil)
}
func bindingBusy(st *state, machine, harness string) bool {
	for _, r := range st.Sessions {
		if executionMachineID(r) == machine && r.Session.HarnessID == harness && !r.Hibernated && (r.Session.Status == "opening" || r.Session.Status == "running" || r.Session.Status == "waiting_permission") {
			return true
		}
	}
	return false
}
func accountLeases(st *state, owner, id string) []AccountLeaseRef {
	leases := []AccountLeaseRef{}
	for _, key := range sortedKeys(st.AccountBindings) {
		b := st.AccountBindings[key]
		m := st.Machines[b.MachineID]
		if b.CloudAccountID == id && m != nil && m.Machine.OwnerID == owner && !m.Machine.Revoked {
			leases = append(leases, AccountLeaseRef{b.MachineID, m.Machine.Name, b.HarnessID, bindingBusy(st, b.MachineID, b.HarnessID)})
		}
	}
	return leases
}
func accountPoolView(st *state, rs resourceState, pool AccountPool, now time.Time) AccountPoolView {
	view := AccountPoolView{AccountPool: pool, Members: []AccountPoolMemberView{}}
	view.OwnerID, view.RoundRobinCursor = "", 0
	view.AccountIDs = append([]string{}, pool.AccountIDs...)
	for _, id := range pool.AccountIDs {
		a := rs.Records[id]
		if a.OwnerID != pool.OwnerID || a.Subscription == nil {
			continue
		}
		meta := a.Subscription
		health := rs.AccountHealth[id]
		status, until := health.Status, health.CooldownUntil
		if accountHealthy(health, now) {
			status, until = "healthy", nil
		}
		view.Members = append(view.Members, AccountPoolMemberView{id, a.Name, meta.Email, meta.Plan, meta.AuthKind, meta.HasPayload, status, until, health.LastFailureKind, health.LastFailureError, meta.LastQuota, accountLeases(st, pool.OwnerID, id)})
	}
	return view
}

func (s *Server) accountPoolRoutes() {
	s.route("GET /api/v1/account-pools", "admin", false, s.listAccountPools)
	s.route("POST /api/v1/account-pools", "admin", true, s.accountPoolMutation(s.createAccountPool))
	s.route("PATCH /api/v1/account-pools/{id}", "admin", true, s.accountPoolMutation(s.patchAccountPool))
	s.route("POST /api/v1/account-pools/{id}/delete", "admin", true, s.accountPoolMutation(s.deleteAccountPool))
	s.route("POST /api/v1/account-pools/{id}/members/{accountId}/reset-health", "admin", true, s.accountPoolMutation(s.resetPoolHealth))
	s.route("POST /api/v1/account-pools/bind", "admin", true, s.bindAccountPool)
}
func (s *Server) listAccountPools(st *state, r *http.Request, _ []byte) (int, any, error) {
	s.resources.mu.Lock()
	defer s.resources.mu.Unlock()
	views := []AccountPoolView{}
	for _, pool := range s.resources.state.AccountPools {
		if pool.OwnerID == actor(r).UserID {
			views = append(views, accountPoolView(st, s.resources.state, pool, s.now()))
		}
	}
	sort.Slice(views, func(i, j int) bool {
		if views[i].CreatedAt.Equal(views[j].CreatedAt) {
			return views[i].ID < views[j].ID
		}
		return views[i].CreatedAt.Before(views[j].CreatedAt)
	})
	return 200, map[string]any{"accountPools": views}, nil
}
func (s *Server) createAccountPool(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct {
		Name            string   `json:"name"`
		Provider        string   `json:"provider"`
		AccountIDs      []string `json:"accountIds"`
		Strategy        string   `json:"strategy"`
		AutoFailover    *bool    `json:"autoFailover"`
		CooldownMinutes *int     `json:"cooldownMinutes"`
		Notes           string   `json:"notes"`
	}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	now := s.now().UTC()
	pool := AccountPool{OwnerID: actor(r).UserID, Name: input.Name, Provider: input.Provider, AccountIDs: append([]string{}, input.AccountIDs...), Strategy: input.Strategy, AutoFailover: true, CooldownMinutes: 30, Notes: input.Notes, Version: 1, CreatedAt: now, UpdatedAt: now}
	if pool.Strategy == "" {
		pool.Strategy = "quota_first"
	}
	if input.AutoFailover != nil {
		pool.AutoFailover = *input.AutoFailover
	}
	if input.CooldownMinutes != nil {
		pool.CooldownMinutes = *input.CooldownMinutes
	}
	s.resources.mu.Lock()
	defer s.resources.mu.Unlock()
	count := 0
	for _, p := range s.resources.state.AccountPools {
		if p.OwnerID == pool.OwnerID {
			count++
		}
	}
	if count >= 256 {
		return 0, nil, problem(409, "RESOURCE_QUOTA", "At most 256 account pools are allowed per owner.")
	}
	if err := validateAccountPool(s.resources.state, pool); err != nil {
		return 0, nil, err
	}
	id, err := newID("pool_")
	if err != nil {
		return 0, nil, err
	}
	pool.ID = id
	next := cloneAccountResources(s.resources.state)
	next.AccountPools[id] = pool
	return s.savePoolResources(next, r, raw, 201, map[string]any{"accountPool": accountPoolView(st, next, pool, s.now())})
}
func ownedAccountPool(rs resourceState, owner, id string) (AccountPool, error) {
	p, ok := rs.AccountPools[id]
	if !safeID(id) || !ok || p.OwnerID != owner {
		return AccountPool{}, missing()
	}
	return p, nil
}
func poolVersion(pool AccountPool, version int) error {
	return versionMatches(personalResource{Version: pool.Version}, version)
}
func (s *Server) patchAccountPool(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct {
		ExpectedVersion int       `json:"expectedVersion"`
		Name            *string   `json:"name"`
		AccountIDs      *[]string `json:"accountIds"`
		Strategy        *string   `json:"strategy"`
		AutoFailover    *bool     `json:"autoFailover"`
		CooldownMinutes *int      `json:"cooldownMinutes"`
		Notes           *string   `json:"notes"`
	}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	s.resources.mu.Lock()
	defer s.resources.mu.Unlock()
	pool, err := ownedAccountPool(s.resources.state, actor(r).UserID, r.PathValue("id"))
	if err != nil {
		return 0, nil, err
	}
	if err := poolVersion(pool, input.ExpectedVersion); err != nil {
		return 0, nil, err
	}
	if input.Name != nil {
		pool.Name = *input.Name
	}
	if input.AccountIDs != nil {
		pool.AccountIDs = append([]string{}, (*input.AccountIDs)...)
	}
	if input.Strategy != nil {
		pool.Strategy = *input.Strategy
	}
	if input.AutoFailover != nil {
		pool.AutoFailover = *input.AutoFailover
	}
	if input.CooldownMinutes != nil {
		pool.CooldownMinutes = *input.CooldownMinutes
	}
	if input.Notes != nil {
		pool.Notes = *input.Notes
	}
	if err := validateAccountPool(s.resources.state, pool); err != nil {
		return 0, nil, err
	}
	pool.Version++
	pool.UpdatedAt = s.now().UTC()
	next := cloneAccountResources(s.resources.state)
	next.AccountPools[pool.ID] = pool
	return s.savePoolResources(next, r, raw, 200, map[string]any{"accountPool": accountPoolView(st, next, pool, s.now())})
}
func (s *Server) deleteAccountPool(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct {
		ExpectedVersion int `json:"expectedVersion"`
	}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	s.resources.mu.Lock()
	defer s.resources.mu.Unlock()
	pool, err := ownedAccountPool(s.resources.state, actor(r).UserID, r.PathValue("id"))
	if err != nil {
		return 0, nil, err
	}
	if err := poolVersion(pool, input.ExpectedVersion); err != nil {
		return 0, nil, err
	}
	if err := s.clearPoolReferences(st, pool.ID); err != nil {
		return 0, nil, err
	}
	next := cloneAccountResources(s.resources.state)
	delete(next.AccountPools, pool.ID)
	return s.savePoolResources(next, r, raw, 200, map[string]bool{"ok": true})
}
func (s *Server) resetPoolHealth(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct{}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	s.resources.mu.Lock()
	defer s.resources.mu.Unlock()
	pool, err := ownedAccountPool(s.resources.state, actor(r).UserID, r.PathValue("id"))
	if err != nil {
		return 0, nil, err
	}
	id := r.PathValue("accountId")
	if !slices.Contains(pool.AccountIDs, id) {
		return 0, nil, missing()
	}
	next := cloneAccountResources(s.resources.state)
	delete(next.AccountHealth, id)
	return s.savePoolResources(next, r, raw, 200, map[string]any{"accountPool": accountPoolView(st, next, pool, s.now())})
}
func (s *Server) bindAccountPool(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct {
		MachineID string `json:"machineId"`
		HarnessID string `json:"harnessId"`
		PoolID    string `json:"poolId"`
		SyncNow   bool   `json:"syncNow"`
	}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	m, err := ownedSyncMachine(st, actor(r).UserID, input.MachineID, input.HarnessID)
	if err != nil {
		return 0, nil, err
	}
	if input.PoolID == "" {
		b := s.accountBinding(st, input.MachineID, input.HarnessID, "")
		b.PoolID = ""
		if err := s.cancelPoolSwitches(st, input.MachineID, input.HarnessID, ""); err != nil {
			return 0, nil, err
		}
		return 200, map[string]any{"ok": true, "binding": b}, nil
	}
	s.resources.mu.Lock()
	pool, err := ownedAccountPool(s.resources.state, actor(r).UserID, input.PoolID)
	s.resources.mu.Unlock()
	if err != nil {
		return 0, nil, err
	}
	h, ok := findHarness(m.Machine, input.HarnessID)
	if !ok || accountVendor(h) != pool.Provider {
		return 0, nil, problem(422, "ACCOUNT_PROVIDER_MISMATCH", "The pool provider must match the advertised Harness vendor.")
	}
	b := s.accountBinding(st, input.MachineID, input.HarnessID, pool.Provider)
	b.PoolID = pool.ID
	if input.SyncNow && accountPoolSlotActive(st, m, input.HarnessID) {
		return 200, map[string]any{"ok": true, "binding": b, "deferred": true}, nil
	}
	if input.SyncNow && machineOnline(m.Machine, s.now()) && m.Machine.AccountSync {
		candidate, err := s.poolCandidate(st, &pool, input.MachineID, input.HarnessID, nil)
		if err != nil {
			return 0, nil, err
		}
		if candidate.ID != "" && (candidate.ID != b.CloudAccountID || candidate.Subscription.PayloadHash != b.SyncedPayloadHash) {
			op, err := s.queuePoolAccountPush(st, m, input.HarnessID, candidate)
			if err != nil {
				return 0, nil, err
			}
			return 202, map[string]any{"ok": true, "binding": b, "operation": op}, nil
		}
	}
	return 200, map[string]any{"ok": true, "binding": b}, nil
}

// NativeAccountQuota stores usedPercent/resetsAt; remaining is 100-usedPercent.
func quotaReset(q NativeAccountQuota) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, q.ResetsAt)
	return t
}
func minRemainingPercent(q *AccountQuotaSummary) float64 {
	if q == nil || len(q.Quotas) == 0 {
		return 50
	}
	score := 100.0
	for _, w := range q.Quotas {
		score = min(score, 100-w.UsedPercent)
	}
	return score
}
func futureQuotaReset(q *AccountQuotaSummary, now time.Time, onlyExhausted bool) *time.Time {
	var earliest *time.Time
	if q != nil {
		for _, w := range q.Quotas {
			t := quotaReset(w)
			if t.After(now) && (!onlyExhausted || 100-w.UsedPercent <= 5) && (earliest == nil || t.Before(*earliest)) {
				earliest = &t
			}
		}
	}
	return earliest
}
func quotaExhausted(q *AccountQuotaSummary, now time.Time) bool {
	if q != nil {
		for _, w := range q.Quotas {
			if w.UsedPercent >= 100 && quotaReset(w).After(now) {
				return true
			}
		}
	}
	return false
}

// Caller holds resources.mu; pool's cursor is committed by poolCandidate.
func (s *Server) selectPoolAccount(st *state, owner string, pool *AccountPool, machineID, harnessID string, excludeIDs map[string]bool, now time.Time) personalResource {
	tiers := [2][]int{}
	for i, id := range pool.AccountIDs {
		a := s.resources.state.Records[id]
		if excludeIDs[id] || a.Kind != "subscription_account" || a.OwnerID != owner || a.Subscription == nil || a.Subscription.Provider != pool.Provider || !a.Subscription.HasPayload || !accountHealthy(s.resources.state.AccountHealth[id], now) || quotaExhausted(a.Subscription.LastQuota, now) {
			continue
		}
		tier := 0
		for _, lease := range accountLeases(st, owner, id) {
			if lease.Busy && (lease.MachineID != machineID || lease.HarnessID != harnessID) {
				tier = 1
				break
			}
		}
		for _, record := range st.Sessions {
			p := record.PendingPoolSwitch
			if p != nil && !p.WaitingForSlot && p.TargetAccountID == id && (executionMachineID(record) != machineID || record.Session.HarnessID != harnessID) {
				tier = 1
				break
			}
		}
		tiers[tier] = append(tiers[tier], i)
	}
	indices := tiers[0]
	if len(indices) == 0 {
		indices = tiers[1]
	}
	if len(indices) == 0 {
		return personalResource{}
	}
	switch pool.Strategy {
	case "round_robin":
		cursor := pool.RoundRobinCursor % len(pool.AccountIDs)
		sort.SliceStable(indices, func(i, j int) bool {
			return (indices[i]-cursor+len(pool.AccountIDs))%len(pool.AccountIDs) < (indices[j]-cursor+len(pool.AccountIDs))%len(pool.AccountIDs)
		})
		pool.RoundRobinCursor = (indices[0] + 1) % len(pool.AccountIDs)
	case "quota_first":
		sort.SliceStable(indices, func(i, j int) bool {
			a, b := s.resources.state.Records[pool.AccountIDs[indices[i]]].Subscription.LastQuota, s.resources.state.Records[pool.AccountIDs[indices[j]]].Subscription.LastQuota
			sa, sb := minRemainingPercent(a), minRemainingPercent(b)
			if sa != sb {
				return sa > sb
			}
			ta, tb := futureQuotaReset(a, now, false), futureQuotaReset(b, now, false)
			if ta == nil {
				return false
			}
			return tb == nil || ta.Before(*tb)
		})
	}
	return s.resources.state.Records[pool.AccountIDs[indices[0]]]
}
func (s *Server) poolCandidate(st *state, pool *AccountPool, machine, harness string, exclude map[string]bool) (personalResource, error) {
	s.resources.mu.Lock()
	defer s.resources.mu.Unlock()
	current, ok := s.resources.state.AccountPools[pool.ID]
	if !ok || current.OwnerID != pool.OwnerID {
		return personalResource{}, missing()
	}
	*pool = current
	candidate := s.selectPoolAccount(st, pool.OwnerID, pool, machine, harness, exclude, s.now())
	if pool.RoundRobinCursor != current.RoundRobinCursor {
		next := cloneAccountResources(s.resources.state)
		next.AccountPools[pool.ID] = *pool
		if err := s.resources.save(next); err != nil {
			return personalResource{}, err
		}
	}
	return candidate, nil
}
func (s *Server) queuePoolAccountPush(st *state, m *machineRecord, harness string, account personalResource) (AccountSyncOperation, error) {
	return s.queueAccountSync(st, m, accountSyncRecord{PoolID: poolBindingID(st, m.Machine.ID, harness), Vendor: account.Subscription.Provider, PayloadHash: account.Subscription.PayloadHash, SelectedProviders: account.Subscription.SubProviders, Operation: AccountSyncOperation{Action: "push", MachineID: m.Machine.ID, HarnessID: harness, AccountID: account.ID, AccountVersion: account.Version}})
}

func poolBindingID(st *state, machine, harness string) string {
	if b := st.AccountBindings[machine+":"+harness]; b != nil {
		return b.PoolID
	}
	return ""
}

// The resource manifest commits before main state. Keep the mutation receipt in
// that same commit, as for account pulls, so crash retries cannot duplicate a pool.
func (s *Server) accountPoolMutation(fn endpoint) endpoint {
	return func(st *state, r *http.Request, raw []byte) (int, any, error) {
		s.resources.mu.Lock()
		receipt, ok := s.resources.state.Replays[actor(r).UserID+":account-pool:"+r.Header.Get("Idempotency-Key")]
		s.resources.mu.Unlock()
		if ok && s.now().Before(receipt.Expires) {
			if receipt.Hash != digest(append([]byte(r.Method+" "+r.URL.Path+"\n"), raw...)) {
				return 0, nil, problem(409, "IDEMPOTENCY_CONFLICT", "This key was used for a different account-pool request.")
			}
			var value any
			if err := json.Unmarshal(receipt.Body, &value); err != nil {
				return 0, nil, err
			}
			if strings.HasSuffix(r.URL.Path, "/delete") {
				if err := s.clearPoolReferences(st, r.PathValue("id")); err != nil {
					return 0, nil, err
				}
			}
			return receipt.Status, value, nil
		}
		return fn(st, r, raw)
	}
}
func (s *Server) savePoolResources(next resourceState, r *http.Request, raw []byte, status int, value any) (int, any, error) {
	for key, receipt := range next.Replays {
		if !s.now().Before(receipt.Expires) {
			delete(next.Replays, key)
		}
	}
	if len(next.Replays) >= maximumResourceReplays {
		return 0, nil, errStateLimit
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return 0, nil, err
	}
	next.Replays[actor(r).UserID+":account-pool:"+r.Header.Get("Idempotency-Key")] = resourceReplay{OwnerID: actor(r).UserID, Hash: digest(append([]byte(r.Method+" "+r.URL.Path+"\n"), raw...)), Status: status, Body: encoded, Expires: s.now().UTC().Add(7 * 24 * time.Hour)}
	if err := s.resources.save(next); err != nil {
		return 0, nil, err
	}
	return status, value, nil
}
func (s *Server) clearPoolReferences(st *state, id string) error {
	for _, m := range st.Machines {
		if m.Machine.ClusterConfig != nil {
			for provider, pool := range m.Machine.ClusterConfig.AccountPoolIDs {
				if pool == id {
					delete(m.Machine.ClusterConfig.AccountPoolIDs, provider)
				}
			}
		}
	}

	for _, b := range st.AccountBindings {
		if b.PoolID == id {
			b.PoolID = ""
		}
	}
	for _, p := range st.Projects {
		for provider, poolID := range p.Project.AccountPoolIDs {
			if poolID == id {
				delete(p.Project.AccountPoolIDs, provider)
			}
		}
	}
	return s.cancelPoolSwitches(st, "", "", id)
}

func accountPoolSlotActive(st *state, machine *machineRecord, harness string) bool {
	for _, r := range st.Sessions {
		if executionMachineID(r) != machine.Machine.ID || r.Session.HarnessID != harness {
			continue
		}
		if !terminal(r.Session.Status) && !r.Hibernated && r.InstanceID == machine.Machine.InstanceID || r.PendingPoolSwitch != nil {
			return true
		}
	}
	for _, c := range st.Commands {
		if c.Command.MachineID != machine.Machine.ID || c.Retired || c.Result != nil {
			continue
		}
		if r := st.Sessions[c.Command.SessionID]; r != nil && r.Session.HarnessID == harness && c.Command.Type == "close" {
			return true
		}
		if op := st.AccountSync[c.Command.ID]; op != nil && op.Operation.HarnessID == harness && op.Operation.Status == "pending" {
			return true
		}
	}
	return false
}
