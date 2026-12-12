package resourceshttp

import (
	"context"
	"net/http"
	"slices"
	"sort"
	"time"

	"github.com/ai-builder/controller/internal/capabilities/resources"
	"github.com/jackc/pgx/v5"
)

type PoolScope struct {
	Commit          func(resources.State) error
	Owner           string
	Leases          func(owner, id string) []AccountLeaseRef
	ClearReferences func(id string) error
	Receipt         func(context.Context, pgx.Tx, int, any) error
}

type AccountLeaseRef struct {
	MachineID   string `json:"machineId"`
	MachineName string `json:"machineName"`
	HarnessID   string `json:"harnessId"`
	Busy        bool   `json:"busy"`
}
type AccountPoolMemberView struct {
	AccountID        string                         `json:"accountId"`
	Name             string                         `json:"name"`
	Email            string                         `json:"email,omitempty"`
	Plan             string                         `json:"plan,omitempty"`
	AuthKind         string                         `json:"authKind"`
	HasPayload       bool                           `json:"hasPayload"`
	HealthStatus     string                         `json:"healthStatus"`
	CooldownUntil    *time.Time                     `json:"cooldownUntil,omitempty"`
	LastFailureKind  string                         `json:"lastFailureKind,omitempty"`
	LastFailureError string                         `json:"lastFailureError,omitempty"`
	LastQuota        *resources.AccountQuotaSummary `json:"lastQuota"`
	ActiveBindings   []AccountLeaseRef              `json:"activeBindings"`
}
type AccountPoolView struct {
	resources.AccountPool
	Members []AccountPoolMemberView `json:"members"`
}

func accountPoolView(rs resources.State, pool resources.AccountPool, now time.Time, leases func(owner, id string) []AccountLeaseRef) AccountPoolView {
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
		if resources.AccountHealthy(health, now) {
			status, until = "healthy", nil
		}
		view.Members = append(view.Members, AccountPoolMemberView{id, a.Name, meta.Email, meta.Plan, meta.AuthKind, meta.HasPayload, status, until, health.LastFailureKind, health.LastFailureError, meta.LastQuota, leases(pool.OwnerID, id)})
	}
	return view
}

func (s *Handler) ListAccountPools(scope PoolScope, r *http.Request, _ []byte) (int, any, error) {
	defer s.lockPool(scope)()
	views := []AccountPoolView{}
	for _, pool := range s.resources.Current().AccountPools {
		if pool.OwnerID == scope.Owner {
			views = append(views, accountPoolView(s.resources.Current(), pool, s.now(), scope.Leases))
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

func (s *Handler) CreateAccountPool(scope PoolScope, r *http.Request, raw []byte) (int, any, error) {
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
	pool := resources.AccountPool{OwnerID: scope.Owner, Name: input.Name, Provider: input.Provider, AccountIDs: append([]string{}, input.AccountIDs...), Strategy: input.Strategy, AutoFailover: true, CooldownMinutes: 30, Notes: input.Notes, Version: 1, CreatedAt: now, UpdatedAt: now}
	if pool.Strategy == "" {
		pool.Strategy = "quota_first"
	}
	if input.AutoFailover != nil {
		pool.AutoFailover = *input.AutoFailover
	}
	if input.CooldownMinutes != nil {
		pool.CooldownMinutes = *input.CooldownMinutes
	}
	defer s.lockPool(scope)()
	count := 0
	for _, p := range s.resources.Current().AccountPools {
		if p.OwnerID == pool.OwnerID {
			count++
		}
	}
	if count >= 256 {
		return 0, nil, problem(409, "RESOURCE_QUOTA", "At most 256 account pools are allowed per owner.")
	}
	if err := resources.ValidateAccountPool(s.resources.Current(), pool); err != nil {
		return 0, nil, err
	}
	id, err := newID("pool_")
	if err != nil {
		return 0, nil, err
	}
	pool.ID = id
	next := resources.CloneState(s.resources.Current())
	next.AccountPools[id] = pool
	return s.savePoolResources(next, scope, 201, map[string]any{"accountPool": accountPoolView(next, pool, s.now(), scope.Leases)})
}

func (s *Handler) PatchAccountPool(scope PoolScope, r *http.Request, raw []byte) (int, any, error) {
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
	defer s.lockPool(scope)()
	pool, err := resources.OwnedAccountPool(s.resources.Current(), scope.Owner, r.PathValue("id"))
	if err != nil {
		return 0, nil, err
	}
	if err := resources.PoolVersion(pool, input.ExpectedVersion); err != nil {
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
	if err := resources.ValidateAccountPool(s.resources.Current(), pool); err != nil {
		return 0, nil, err
	}
	pool.Version++
	pool.UpdatedAt = s.now().UTC()
	next := resources.CloneState(s.resources.Current())
	next.AccountPools[pool.ID] = pool
	return s.savePoolResources(next, scope, 200, map[string]any{"accountPool": accountPoolView(next, pool, s.now(), scope.Leases)})
}

func (s *Handler) DeleteAccountPool(scope PoolScope, r *http.Request, raw []byte) (int, any, error) {
	var input struct {
		ExpectedVersion int `json:"expectedVersion"`
	}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	defer s.lockPool(scope)()
	pool, err := resources.OwnedAccountPool(s.resources.Current(), scope.Owner, r.PathValue("id"))
	if err != nil {
		return 0, nil, err
	}
	if err := resources.PoolVersion(pool, input.ExpectedVersion); err != nil {
		return 0, nil, err
	}
	if err := scope.ClearReferences(pool.ID); err != nil {
		return 0, nil, err
	}
	next := resources.CloneState(s.resources.Current())
	delete(next.AccountPools, pool.ID)
	return s.savePoolResources(next, scope, 200, map[string]bool{"ok": true})
}

func (s *Handler) ResetPoolHealth(scope PoolScope, r *http.Request, raw []byte) (int, any, error) {
	var input struct{}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	defer s.lockPool(scope)()
	pool, err := resources.OwnedAccountPool(s.resources.Current(), scope.Owner, r.PathValue("id"))
	if err != nil {
		return 0, nil, err
	}
	id := r.PathValue("accountId")
	if !slices.Contains(pool.AccountIDs, id) {
		return 0, nil, missing()
	}
	next := resources.CloneState(s.resources.Current())
	delete(next.AccountHealth, id)
	return s.savePoolResources(next, scope, 200, map[string]any{"accountPool": accountPoolView(next, pool, s.now(), scope.Leases)})
}

func (s *Handler) lockPool(scope PoolScope) func() {
	if scope.Commit != nil {
		return func() {}
	}
	s.resources.Lock()
	return s.resources.Unlock
}

func (s *Handler) savePoolResources(next resources.State, scope PoolScope, status int, value any) (int, any, error) {
	if scope.Commit != nil {
		return status, value, scope.Commit(next)
	}
	if err := s.resources.SaveTransaction(next, func(ctx context.Context, tx pgx.Tx) error {
		return scope.Receipt(ctx, tx, status, value)
	}); err != nil {
		return 0, nil, err
	}
	return status, value, nil
}
