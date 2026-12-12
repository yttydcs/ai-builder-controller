package controlhttp

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control/fleet"
)

type AccountPoolPorts struct {
	Lock                               func() func()
	List, Create, Patch, Delete, Reset Endpoint
	Provider                           func(context.Context, string, string) (string, error)
	Select                             fleet.SelectAccount
}

func (h *Handler) RegisterAccountPools(r api.Registrar, p AccountPoolPorts) {
	h.account(r, "GET /api/v1/account-pools", Account, false, p.List)
	h.accountWithLock(r, "POST /api/v1/account-pools", Account, true, p.Lock, p.Create)
	h.accountWithLock(r, "PATCH /api/v1/account-pools/{id}", Account, true, p.Lock, p.Patch)
	h.accountWithLock(r, "POST /api/v1/account-pools/{id}/delete", Account, true, p.Lock, p.Delete)
	h.accountWithLock(r, "POST /api/v1/account-pools/{id}/members/{accountId}/reset-health", Account, true, p.Lock, p.Reset)
	h.accountWithLock(r, "POST /api/v1/account-pools/bind", Account, true, p.Lock, func(req *http.Request, a Actor, raw []byte) (int, any, error) {
		var in struct {
			MachineID string `json:"machineId"`
			HarnessID string `json:"harnessId"`
			PoolID    string `json:"poolId"`
			SyncNow   bool   `json:"syncNow"`
		}
		if err := decode(raw, &in); err != nil {
			return 0, nil, err
		}
		ctx, owner := req.Context(), a.Principal.UserID
		now := h.now()
		repo := h.Control.Fleet
		m, err := repo.Machine(ctx, owner, in.MachineID, now)
		if err != nil {
			return 0, nil, err
		}
		vendor := fleet.AccountVendor(m, in.HarnessID)
		if in.PoolID != "" {
			provider, err := p.Provider(ctx, owner, in.PoolID)
			if err != nil {
				return 0, nil, err
			}
			if provider != vendor {
				return 0, nil, problem(422, "ACCOUNT_PROVIDER_MISMATCH", "The pool provider must match the Harness.")
			}
		}
		key := fleet.SyncKey{Domain: fleet.AccountSync, MachineID: in.MachineID, HarnessID: in.HarnessID, Purpose: "default"}
		binding, active, err := repo.SetBindingPool(ctx, owner, key, in.PoolID, vendor, now)
		if err != nil {
			return 0, nil, err
		}
		out := map[string]any{"ok": true, "binding": binding}
		h.changed(req, "machine", m.ID)
		if !in.SyncNow || in.PoolID == "" {
			return 200, out, nil
		}
		if active || !m.Online || !m.AccountSync {
			out["deferred"] = true
			return 200, out, nil
		}
		target, err := repo.SyncState(ctx, owner, key)
		if err != nil {
			return 0, nil, err
		}
		op, _, changes, err := repo.QueuePoolFailover(ctx, owner, fleet.AccountRequest{MachineID: m.ID, HarnessID: in.HarnessID, Purpose: "default", InstanceID: m.InstanceID, PoolID: in.PoolID,
			Action: "push", Vendor: vendor, ExpectedVersion: target.DesiredVersion, ExpectedBindingVersion: binding.Version, ExpiresAt: now.Add(10 * time.Minute)}, p.Select, now)
		if err != nil {
			var issue *contract.Problem
			if errors.As(err, &issue) && issue.Code == "ACCOUNT_UNAVAILABLE" {
				out["deferred"] = true
				return 200, out, nil
			}
			return 0, nil, err
		}
		h.changes(req, changes)
		out["operation"] = op
		return 202, out, nil
	})
}

func (h *Handler) RegisterConfigurationVariables(r api.Registrar, lock func() func(), endpoint Endpoint) {
	h.account(r, "GET /api/v1/configuration-variables", Account, false, endpoint)
	h.accountWithLock(r, "POST /api/v1/configuration-variables", Account, true, lock, endpoint)
}
