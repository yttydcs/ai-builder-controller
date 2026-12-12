package controlhttp

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/jackc/pgx/v5"
	"net/http"
	"sort"
	"time"

	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/capabilities/resources"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control/fleet"
)

type AccountResource func(context.Context, string, string, int64) (fleet.AccountSelection, error)

func (h *Handler) registerFleetSync(r api.Registrar) {
	f := h.Control.Fleet
	for _, action := range []string{"targets", "preview", "apply", "rollback"} {
		h.account(r, "POST /api/v1/resource-sync/"+action, Account, true, h.resourceSync(action))
	}
	h.account(r, "GET /api/v1/account-sync/bindings", Account, false, func(req *http.Request, a Actor, _ []byte) (int, any, error) {
		data, err := f.Bindings(req.Context(), a.Principal.UserID, req.URL.Query().Get("machineId"))
		if err != nil {
			return 0, nil, err
		}
		items := make([]map[string]any, 0, len(data))
		for _, binding := range data {
			meta, err := h.AccountBindingMeta(req.Context(), a.Principal.UserID, binding.AccountID)
			if err != nil {
				return 0, nil, err
			}
			items = append(items, bindingOperation(binding, meta))
		}
		return 200, map[string]any{"bindings": items}, nil
	})
	h.account(r, "GET /api/v1/configurations/{id}/sync-policy", Account, false, func(req *http.Request, a Actor, _ []byte) (int, any, error) {
		if err := requireConfigPolicyAccount(req, a); err != nil {
			return 0, nil, err
		}
		owner, id := a.Principal.UserID, req.PathValue("id")
		if _, err := h.ConfigurationResource(req.Context(), owner, id, false); err != nil {
			return 0, nil, err
		}
		policy, err := f.ConfigurationPolicy(req.Context(), owner, id)
		if err != nil {
			return 0, nil, err
		}
		items, err := f.ConfigurationDeployments(req.Context(), owner, policy, h.now())
		return 200, map[string]any{"policy": policy, "deployments": items}, err
	})
	h.account(r, "POST /api/v1/configurations/{id}/sync-policy", Account, true, func(req *http.Request, a Actor, raw []byte) (int, any, error) {
		if err := requireConfigPolicyAccount(req, a); err != nil {
			return 0, nil, err
		}
		var in struct {
			ExpectedVersion *int64                       `json:"expectedVersion"`
			AutoSync        *bool                        `json:"autoSync"`
			Scope           string                       `json:"scope"`
			MachineIDs      []string                     `json:"machineIds"`
			Harnesses       []fleet.ConfigurationHarness `json:"harnesses"`
		}
		if err := decode(raw, &in); err != nil {
			return 0, nil, err
		}
		if in.ExpectedVersion == nil || in.AutoSync == nil {
			return 0, nil, invalid("expectedVersion and autoSync are required.")
		}
		value, changes, err := f.SetConfigurationPolicy(req.Context(), a.Principal.UserID, fleet.ConfigurationPolicy{ResourceID: req.PathValue("id"), Version: *in.ExpectedVersion, AutoSync: *in.AutoSync, Scope: in.Scope, MachineIDs: in.MachineIDs, Harnesses: in.Harnesses}, func(ctx context.Context, tx pgx.Tx, owner, id string) error {
			rec, err := h.ConfigurationResource(ctx, owner, id, true)
			if err == nil && *in.AutoSync && (rec.SkillBundle || resources.Category(rec) != "skill" && resources.Category(rec) != "mcp") {
				return problem(422, "SYNC_TARGET_UNSUPPORTED", "Only native Skills and MCP configurations support automatic synchronization.")
			}
			return err
		}, h.now())
		if err != nil {
			return 0, nil, err
		}
		h.changes(req, changes)
		items, err := f.ConfigurationDeployments(req.Context(), a.Principal.UserID, value, h.now())
		return 200, map[string]any{"policy": value, "deployments": items}, err
	})
	h.node(r, "POST /api/v1/machines/{id}/account-quota", api.BodyPolicy{Limit: 64 << 10}, h.receiveAccountQuota)
	for _, action := range []string{"inspect", "pull", "clear", "rollback", "push"} {
		h.account(r, "POST /api/v1/account-sync/"+action, Account, true, h.accountSync(action))
	}
	h.node(r, "GET /api/v1/machines/{id}/account-sync/{opId}/payload", api.BodyPolicy{}, func(req *http.Request, n fleet.Node, _ []byte) (int, any, error) {
		ctx := req.Context()
		value, err := f.SyncDelivery(ctx, n, req.PathValue("opId"), h.now())
		if err != nil {
			return 0, nil, err
		}
		if value.Intent.Domain != fleet.AccountSync || value.Intent.Action != "push" {
			return 0, nil, missing()
		}
		var desired struct {
			AccountID      string `json:"accountId"`
			AccountVersion int64  `json:"accountVersion"`
			PayloadHash    string `json:"payloadHash"`
		}
		if err := json.Unmarshal(value.Intent.Desired, &desired); err != nil {
			return 0, nil, err
		}
		machine, err := f.Authenticate(ctx, n, h.now())
		if err != nil {
			return 0, nil, err
		}
		current, err := h.AccountResource(ctx, machine.OwnerID, desired.AccountID, desired.AccountVersion)
		if err != nil {
			return 0, nil, err
		}
		if current.PayloadHash != desired.PayloadHash {
			return 0, nil, problem(409, "RESOURCE_CHANGED", "The account changed. Request a new push.")
		}
		return 200, map[string]any{"accountId": current.AccountID, "accountVersion": current.AccountVersion, "payload": json.RawMessage(value.Secret)}, nil
	})
	h.node(r, "POST /api/v1/machines/{id}/account-sync/{opId}/payload", api.BodyPolicy{Limit: 256 << 10}, func(req *http.Request, node fleet.Node, raw []byte) (int, any, error) {
		var input struct {
			Payload *resources.AccountPayloadEnvelope `json:"payload"`
			State   *resources.CapturedAccountState   `json:"state"`
		}
		if err := decode(raw, &input); err != nil {
			return 0, nil, err
		}
		result, err := h.CaptureAccount(req.Context(), node, req.PathValue("opId"), input.Payload, input.State)
		return 200, map[string]any{"ok": true, "accountId": result.AccountID, "accountVersion": result.AccountVersion, "payloadHash": result.PayloadHash}, err
	})
}

func (h *Handler) accountSync(action string) Endpoint {
	type target struct {
		MachineID         string   `json:"machineId"`
		HarnessID         string   `json:"harnessId"`
		SelectedProviders []string `json:"selectedProviders,omitempty"`
	}
	return func(r *http.Request, a Actor, raw []byte) (int, any, error) {
		var in struct {
			target
			fleet.CaptureTarget
			AccountID string   `json:"accountId"`
			BackupID  string   `json:"backupId"`
			Targets   []target `json:"targets"`
		}
		if err := decode(raw, &in); err != nil {
			return 0, nil, err
		}
		if action != "push" {
			in.Targets = []target{in.target}
		}
		if len(in.Targets) < 1 || len(in.Targets) > 256 {
			return 0, nil, invalid("Select 1..256 account sync targets.")
		}
		user, ctx := a.Principal.UserID, r.Context()
		var selection fleet.AccountSelection
		if action == "push" {
			var err error
			selection, err = h.AccountResource(ctx, user, in.AccountID, in.Version)
			if err != nil {
				return 0, nil, err
			}
		}
		repo := h.Control.Fleet
		sort.Slice(in.Targets, func(i, j int) bool {
			if in.Targets[i].MachineID != in.Targets[j].MachineID {
				return in.Targets[i].MachineID < in.Targets[j].MachineID
			}
			return in.Targets[i].HarnessID < in.Targets[j].HarnessID
		})
		out := make([]map[string]any, 0, len(in.Targets))
		// Every target participates in the same mutation transaction.
		for _, t := range in.Targets {
			machine, err := repo.Machine(ctx, user, t.MachineID, h.now())
			if err != nil {
				return 0, nil, err
			}
			vendor := fleet.AccountVendor(machine, t.HarnessID)
			if vendor == "" {
				return 0, nil, problem(422, "HARNESS_UNAVAILABLE", "The harness does not support account synchronization.")
			}
			binding, err := repo.Binding(ctx, user, machine.ID, t.HarnessID, "default")
			if err != nil {
				return 0, nil, err
			}
			state, err := repo.SyncState(ctx, user, fleet.SyncKey{Domain: fleet.AccountSync, MachineID: machine.ID, HarnessID: t.HarnessID, Purpose: "default"})
			if err != nil {
				var p *contract.Problem
				if !errors.As(err, &p) || p.Status != 404 {
					return 0, nil, err
				}
			}
			now := h.now()
			value, _, changes, err := repo.QueueAccount(ctx, user, fleet.AccountRequest{MachineID: machine.ID, HarnessID: t.HarnessID, InstanceID: machine.InstanceID, Purpose: "default", Action: action,
				Vendor: vendor, Selection: selection, ExpectedVersion: state.DesiredVersion, ExpectedBindingVersion: binding.Version, ExpiresAt: now.Add(10 * time.Minute), Capture: captureTarget(action, in.CaptureTarget),
				BackupID: in.BackupID, SelectedProviders: t.SelectedProviders}, now)
			if err != nil {
				return 0, nil, err
			}
			h.changes(r, changes)
			out = append(out, accountOperation(value))
		}
		if action == "push" {
			return 202, map[string]any{"operations": out, "warnings": []string{}}, nil
		}
		return 202, map[string]any{"operation": out[0]}, nil
	}
}

func (h *Handler) receiveAccountQuota(req *http.Request, node fleet.Node, raw []byte) (int, any, error) {
	var in struct {
		HarnessID         string                   `json:"harnessId"`
		AccountID         string                   `json:"accountId"`
		BindingGeneration string                   `json:"bindingGeneration"`
		PayloadHash       string                   `json:"payloadHash"`
		Plan              string                   `json:"plan,omitempty"`
		Quotas            []resources.AccountQuota `json:"quotas"`
		CheckedAt         time.Time                `json:"checkedAt"`
	}
	if err := decode(raw, &in); err != nil {
		return 0, nil, err
	}
	if len(in.Plan) > 4096 || len(in.Quotas) == 0 || len(in.Quotas) > 32 {
		return 0, nil, invalid("Invalid account quota report.")
	}
	for _, q := range in.Quotas {
		if !contract.EntityID(q.ID).Valid() || q.UsedPercent < 0 || q.UsedPercent > 100 || q.WindowMinutes < 0 || len(q.Name) > 256 {
			return 0, nil, invalid("Invalid account quota window.")
		}
		if _, err := time.Parse(time.RFC3339Nano, q.ResetsAt); err != nil {
			return 0, nil, invalid("Provide a valid resetsAt timestamp.")
		}
	}
	summary, err := json.Marshal(in)
	if err != nil {
		return 0, nil, err
	}
	changes, err := h.ReportAccountQuota(req.Context(), node, fleet.QuotaObservation{HarnessID: in.HarnessID, AccountID: in.AccountID,
		BindingGeneration: in.BindingGeneration, PayloadHash: in.PayloadHash, ObservedAt: in.CheckedAt, Summary: summary}, in.Plan, in.Quotas)
	if err == nil {
		h.changes(req, changes)
	}
	return 200, map[string]bool{"applied": len(changes) != 0}, err
}

type AccountCapture func(context.Context, fleet.Node, string, *resources.AccountPayloadEnvelope, *resources.CapturedAccountState) (fleet.AccountSelection, error)

func captureTarget(action string, target fleet.CaptureTarget) *fleet.CaptureTarget {
	if action == "pull" {
		return &target
	}
	return nil
}

type AccountQuotaReport func(context.Context, fleet.Node, fleet.QuotaObservation, string, []resources.AccountQuota) (contract.CommittedChanges, error)

type AccountBindingMeta func(context.Context, string, string) (*resources.SubscriptionAccount, error)

func accountOperation(op fleet.SyncIntent) map[string]any {
	v := map[string]any{"id": op.ID, "action": op.Action, "status": op.Status, "machineId": op.MachineID, "harnessId": op.HarnessID,
		"createdAt": op.CreatedAt, "expiresAt": op.ExpiresAt}
	id, version := op.AccountID, op.AccountVersion
	if id == "" {
		var x struct {
			ID      string `json:"accountId"`
			Version int64  `json:"accountVersion"`
		}
		_ = json.Unmarshal(op.Desired, &x)
		id, version = x.ID, x.Version
	}
	if id != "" {
		v["accountId"], v["accountVersion"] = id, version
	}
	if len(op.Result) > 0 {
		v["result"] = op.Result
	}
	if op.Error != "" {
		v["error"] = op.Error
	}
	return v
}

func bindingOperation(b fleet.Binding, account *resources.SubscriptionAccount) map[string]any {
	v := map[string]any{}
	_ = json.Unmarshal(b.Details, &v)
	v["machineId"], v["harnessId"], v["poolId"], v["cloudAccountId"], v["cloudAccountVersion"], v["syncedPayloadHash"] = b.MachineID, b.HarnessID, b.PoolID, b.AccountID, b.AccountVersion, b.PayloadHash
	state := "unlinked"
	if account != nil {
		var observed struct {
			State resources.CapturedAccountState `json:"lastObserved"`
		}
		_ = json.Unmarshal(b.Details, &observed)
		state = "synced"
		switch {
		case len(observed.State.EnvOverrides) > 0 && account.AuthKind == "oauth_session":
			state = "env_overridden"
		case b.PayloadHash != "" && b.PayloadHash != account.PayloadHash:
			state = "cloud_outdated"
		case observed.State.LocalPayloadHash != "" && observed.State.LocalPayloadHash != account.PayloadHash:
			state = "local_drifted"
		}
	}
	v["syncState"] = state
	return v
}

func requireConfigPolicyAccount(req *http.Request, a Actor) error {
	if len(req.URL.Query()) != 0 {
		return invalid("Configuration synchronization policies do not accept query parameters.")
	}
	if a.PAT {
		return problem(403, "ACCOUNT_REQUIRED", "Configuration synchronization requires an account sign-in.")
	}
	return nil
}
