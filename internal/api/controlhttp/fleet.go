package controlhttp

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control"
	"github.com/ai-builder/controller/internal/control/fleet"
	"github.com/ai-builder/controller/internal/control/sessions"
	"github.com/ai-builder/controller/internal/control/workspaces"
	"github.com/ai-builder/controller/internal/pgutil"
)

type NodeExtensions interface {
	Commands(context.Context, fleet.Node) ([]sessions.Command, error)
	Result(context.Context, fleet.Node, string, []byte) (bool, error)
}

func (h *Handler) changes(r *http.Request, changes contract.CommittedChanges) {
	pgutil.AfterCommit(r.Context(), func() { h.Control.Publish(changes) })
}

func (h *Handler) changed(r *http.Request, kind, id string) {
	h.changes(r, contract.CommittedChanges{{Kind: kind, ID: contract.EntityID(id)}})
}

func (h *Handler) Node(r *http.Request) (fleet.Node, error) {
	node := fleet.Node{Instance: fleet.Instance{MachineID: r.PathValue("id")}, Token: bearer(r)}
	m, err := h.Control.Fleet.Authenticate(r.Context(), node, h.now())
	node.InstanceID = m.InstanceID
	if requested := r.Header.Get("X-AIBuilder-Node-Instance"); err == nil && requested != "" && requested != node.InstanceID {
		return fleet.Node{}, problem(409, "INSTANCE_CHANGED", "The Node instance is no longer current.")
	}
	if err == nil {
		api.SetActorHeader(r, "node")
	}
	return node, err
}

type nodeEndpoint func(*http.Request, fleet.Node, []byte) (int, any, error)

func (h *Handler) node(r api.Registrar, pattern string, policy api.BodyPolicy, fn nodeEndpoint) {
	r.Handle(pattern, policy, func(w http.ResponseWriter, req *http.Request, raw []byte) {
		n, err := h.Node(req)
		if err != nil {
			api.WriteError(w, err)
			return
		}
		status, value, err := fn(req, n, raw)
		respond(w, status, value, err)
	})
}

func (h *Handler) registerFleet(r api.Registrar) {
	h.account(r, "PATCH /api/v1/machines/{id}/case-labels", SiteAdmin, true, func(req *http.Request, a Actor, raw []byte) (int, any, error) {
		var in struct {
			ExpectedVersion int64    `json:"expectedVersion"`
			CaseLabels      []string `json:"caseLabels"`
		}
		if err := decode(raw, &in); err != nil {
			return 0, nil, err
		}
		if in.CaseLabels == nil {
			return 0, nil, invalid("caseLabels is required")
		}
		m, changes, err := h.Control.Fleet.SetCaseLabels(req.Context(), a.Principal.UserID, req.PathValue("id"), in.ExpectedVersion, in.CaseLabels, h.now())
		if err == nil {
			h.changes(req, changes)
		}
		return 200, map[string]any{"machine": m}, err
	})

	f := h.Control.Fleet
	h.account(r, "GET /api/v1/machines", Account, false, func(req *http.Request, a Actor, _ []byte) (int, any, error) {
		out, err := f.List(req.Context(), a.Principal.UserID, h.now())
		if err != nil {
			return 0, nil, err
		}
		for i := range out {
			if err := h.clusterView(req.Context(), &out[i]); err != nil {
				return 0, nil, err
			}
		}
		return 200, map[string]any{"machines": out}, err
	})
	h.account(r, "POST /api/v1/enrollment-tokens", Account, true, func(req *http.Request, a Actor, raw []byte) (int, any, error) {
		var in struct {
			Name             string `json:"name"`
			ExpiresInSeconds int    `json:"expiresInSeconds"`
		}
		if err := decode(raw, &in); err != nil {
			return 0, nil, err
		}
		if in.ExpiresInSeconds == 0 {
			in.ExpiresInSeconds = 900
		}
		e, err := f.IssueEnrollment(req.Context(), a.Principal.UserID, in.Name, time.Duration(in.ExpiresInSeconds)*time.Second, h.now())
		return 201, e, err
	})
	r.Handle("POST /api/v1/machines/enroll", nodeJSON, func(w http.ResponseWriter, req *http.Request, raw []byte) {
		var in struct {
			Name string `json:"name"`
			fleet.NodeReport
		}
		if err := decode(raw, &in); err != nil {
			api.WriteError(w, err)
			return
		}
		api.SetActorHeader(req, "enrollment")
		out, err := f.Register(req.Context(), bearer(req), in.Name, in.NodeReport, h.now())
		if err == nil {
			h.changes(req, out.Changes)
		}
		respond(w, 201, out, err)
	})
	r.Handle("POST /api/v1/machines/{id}/heartbeat", nodeJSON, func(w http.ResponseWriter, req *http.Request, raw []byte) {
		var in fleet.NodeReport
		if err := decode(raw, &in); err != nil {
			api.WriteError(w, err)
			return
		}
		_, err := h.Control.Heartbeat(req.Context(), req.PathValue("id"), bearer(req), in, h.now())
		if err == nil {
			api.SetActorHeader(req, "node")
		}
		respond(w, 200, map[string]bool{"ok": true}, err)
	})
	h.account(r, "POST /api/v1/machines/{id}/metadata", MachineOwner, true, func(req *http.Request, a Actor, raw []byte) (int, any, error) {
		var in struct {
			fleet.Metadata
			ExpectedVersion int64 `json:"expectedVersion"`
		}
		if err := decode(raw, &in); err != nil {
			return 0, nil, err
		}
		m, changes, err := f.UpdateMetadata(req.Context(), a.Principal.UserID, req.PathValue("id"), in.ExpectedVersion, in.Metadata, h.now())
		if err == nil {
			h.changes(req, changes)
		}
		return 200, m, err
	})
	h.account(r, "POST /api/v1/machines/{id}/revoke", MachineOwner, true, func(req *http.Request, a Actor, _ []byte) (int, any, error) {
		_, err := h.Control.RevokeMachine(req.Context(), a.Principal.UserID, req.PathValue("id"), h.now())
		return 200, map[string]bool{"ok": true}, err
	})
	h.account(r, "POST /api/v1/machines/{id}/settings", MachineOwner, true, func(req *http.Request, a Actor, raw []byte) (int, any, error) {
		var in struct {
			Capacity           *int   `json:"capacity"`
			ExpectedVersion    *int64 `json:"expectedVersion"`
			ExpectedInstanceID string `json:"expectedInstanceId"`
		}
		if err := decode(raw, &in); err != nil {
			return 0, nil, err
		}
		if in.Capacity == nil || in.ExpectedVersion == nil || !contract.EntityID(in.ExpectedInstanceID).Valid() {
			return 0, nil, invalid("Choose capacity, the current settings version and Node instance.")
		}
		value := fleet.SettingsRequest{MachineID: req.PathValue("id"), InstanceID: in.ExpectedInstanceID, Capacity: *in.Capacity,
			ExpectedVersion: *in.ExpectedVersion, ExpiresAt: h.now().Add(2 * time.Minute)}
		op, _, changes, err := f.QueueSettings(req.Context(), a.Principal.UserID, value, h.now())
		if err == nil {
			h.changes(req, changes)
		}
		return 202, map[string]any{"operation": settingsOperation(op, *in.Capacity)}, err
	})
	for path, domain := range map[string]fleet.SyncDomain{
		"/api/v1/machine-settings/operations/{id}": fleet.MachineSettingsSync,
		"/api/v1/account-sync/operations/{id}":     fleet.AccountSync,
		"/api/v1/resource-sync/operations/{id}":    fleet.ResourceSync,
	} {
		h.account(r, "GET "+path, Account, false, func(req *http.Request, a Actor, _ []byte) (int, any, error) {
			op, err := f.SyncOperation(req.Context(), a.Principal.UserID, req.PathValue("id"))
			if err != nil {
				return 0, nil, err
			}
			if op.Domain != domain {
				return 0, nil, missing()
			}
			if op.Status == "pending" && !op.ExpiresAt.After(h.now()) {
				op.Status = "expired"
			}
			if domain == fleet.ResourceSync {
				var spec fleet.ResourceIntent
				if err := json.Unmarshal(op.Desired, &spec); err != nil {
					return 0, nil, err
				}
				return 200, map[string]any{"operation": resourceOperation(op, spec)}, nil
			}
			if domain == fleet.MachineSettingsSync {
				var desired struct {
					Capacity int `json:"capacity"`
				}
				if err := json.Unmarshal(op.Desired, &desired); err != nil {
					return 0, nil, err
				}
				return 200, map[string]any{"operation": settingsOperation(op, desired.Capacity)}, nil
			}
			return 200, map[string]any{"operation": accountOperation(op)}, nil
		})
	}
	h.account(r, "POST /api/v1/machines/{id}/harnesses/{harnessId}/inspect", Account, true, func(req *http.Request, a Actor, raw []byte) (int, any, error) {
		var in fleet.InspectionRequest
		if err := decode(raw, &in); err != nil {
			return 0, nil, err
		}
		in.MachineID, in.HarnessID, in.ExpiresAt = req.PathValue("id"), req.PathValue("harnessId"), h.now().Add(time.Minute)
		op, _, changes, err := f.QueueInspection(req.Context(), a.Principal.UserID, in, h.now())
		if err == nil {
			h.changes(req, changes)
		}
		return 202, map[string]any{"operation": op}, err
	})
	h.account(r, "GET /api/v1/operations/{id}", Account, false, func(req *http.Request, a Actor, _ []byte) (int, any, error) {
		op, err := f.Inspection(req.Context(), a.Principal.UserID, req.PathValue("id"), h.now())
		var p *contract.Problem
		if errors.As(err, &p) && p.Status == 404 {
			op, err := h.Control.Sessions.Operation(req.Context(), a.Principal.UserID, req.PathValue("id"))
			return 200, map[string]any{"operation": op}, err
		}
		return 200, map[string]any{"operation": op}, err
	})
	h.account(r, "POST /api/v1/operations/{id}/cancel", Account, true, func(req *http.Request, a Actor, _ []byte) (int, any, error) {
		changes, err := f.CancelInspection(req.Context(), a.Principal.UserID, req.PathValue("id"), h.now())
		if err == nil {
			h.changes(req, changes)
		}
		return 200, map[string]bool{"ok": true}, err
	})
	h.node(r, "GET /api/v1/machines/{id}/commands", api.BodyPolicy{}, h.commands)
	h.node(r, "POST /api/v1/machines/{id}/sessions/{sessionId}/catalog-observed", nodeJSON, func(req *http.Request, node fleet.Node, raw []byte) (int, any, error) {
		var in struct {
			EventID   string                   `json:"eventId"`
			Type      string                   `json:"type"`
			CreatedAt time.Time                `json:"createdAt"`
			Text      string                   `json:"text"`
			Data      fleet.CatalogObservation `json:"data"`
		}
		if len(raw) > 128<<10 || decode(raw, &in) != nil || in.Type != "catalog_observed" || in.Text != "" {
			return 200, map[string]bool{"ok": true, "dropped": true}, nil
		}
		dropped, changes, err := f.ObserveCatalog(req.Context(), node, req.PathValue("sessionId"), in.EventID, digest(raw), in.Data, h.now())
		if err == nil {
			h.changes(req, changes)
		}
		return 200, map[string]bool{"ok": true, "dropped": dropped}, err
	})
	h.node(r, "POST /api/v1/machines/{id}/commands/{commandId}/result", nodeJSON, h.commandResult)

}

type WorkspaceCredentials func(context.Context, fleet.Node, sessions.Command) error

func (h *Handler) commands(r *http.Request, n fleet.Node, _ []byte) (int, any, error) {
	ctx := r.Context()
	list, err := h.Control.PendingCommands(ctx, n, 256, h.now())
	if err != nil {
		return 0, nil, err
	}
	if len(list) == 0 && r.URL.Query().Get("waitSeconds") != "" {
		seconds, err := strconv.Atoi(r.URL.Query().Get("waitSeconds"))
		if err != nil || seconds < 0 || seconds > 30 {
			return 0, nil, invalid("waitSeconds must be between 0 and 30.")
		}
		if seconds > 0 {
			wait, cancel := context.WithTimeout(ctx, time.Duration(seconds)*time.Second)
			defer cancel()
			list, err = h.Control.WaitCommands(wait, n, 256)
			if err != nil && !errors.Is(err, context.DeadlineExceeded) {
				return 0, nil, err
			}
		}
	}
	if h.NodeExtensions != nil {
		extra, err := h.NodeExtensions.Commands(ctx, n)
		if err != nil {
			return 0, nil, err
		}
		list = append(extra, list...)
	}
	out := newCommandBatch()
	for _, c := range list {
		if len(out.Commands) >= 256 {
			break
		}
		if c.Type == "account_sync" || c.Type == "harness_sync" {
			d, err := h.Control.Fleet.SyncDelivery(ctx, n, c.ID, h.now())
			if err != nil {
				var p *contract.Problem
				if errors.As(err, &p) && p.Code == "ACK_STALE" {
					continue
				}
				return 0, nil, err
			}
			if c.Type == "harness_sync" && len(d.Secret) > 0 {
				current, err := h.currentSyncResource(r, n, d.Intent)
				if err != nil {
					return 0, nil, err
				}
				if !current {
					continue
				}
				c.Payload["content"] = string(d.Secret)
			}
		}
		if c.Type == "workspace_prepare" && c.Payload["repoManifest"] != nil {
			if err := h.WorkspaceCredentials(ctx, n, c); err != nil {
				var p *contract.Problem
				if errors.As(err, &p) && p.Code == "ACK_STALE" {
					continue
				}
				return 0, nil, err
			}
		}
		full, err := out.add(c)
		if err != nil {
			return 0, nil, err
		}
		if full {
			break
		}
	}
	return 200, out, nil
}

type commandBatch struct {
	Commands []json.RawMessage `json:"commands"`
	size     int
}

func newCommandBatch() commandBatch {
	return commandBatch{Commands: []json.RawMessage{}, size: len(`{"commands":[]}`)}
}

func (b *commandBatch) add(c sessions.Command) (bool, error) {
	data, err := json.Marshal(c)
	if err != nil {
		return false, err
	}
	if len(data) > 960<<10 {
		slog.Error("Skipping oversized Node command", "commandId", c.ID, "bytes", len(data))
		return false, nil
	}
	size := b.size + len(data)
	// A single command may use the remaining headroom below the Node limit.
	if len(b.Commands) > 0 {
		size++ // separating comma
		if size > 900<<10 {
			return true, nil
		}
	}
	b.Commands = append(b.Commands, data)
	b.size = size
	return size >= 900<<10, nil
}

func (h *Handler) commandResult(r *http.Request, n fleet.Node, raw []byte) (int, any, error) {
	ctx, id := r.Context(), r.PathValue("commandId")
	var b struct {
		OK                *bool                     `json:"ok"`
		Error             string                    `json:"error"`
		Restarting        bool                      `json:"restarting"`
		Version           string                    `json:"version"`
		SettingsErrorCode string                    `json:"settingsErrorCode"`
		Data              json.RawMessage           `json:"data"`
		CaseGit           json.RawMessage           `json:"caseGit"`
		WorkspaceResult   json.RawMessage           `json:"workspaceResult"`
		GitDiff           json.RawMessage           `json:"gitDiff"`
		Probe             json.RawMessage           `json:"workspaceProbe"`
		Files             json.RawMessage           `json:"workspaceFiles"`
		Settings          json.RawMessage           `json:"settingsResult"`
		Sync              json.RawMessage           `json:"syncResult"`
		Account           json.RawMessage           `json:"accountSyncResult"`
		Failure           *sessions.AccountFailure  `json:"accountFailure"`
		Native            *fleet.NativeConfigResult `json:"configResult"`
	}
	if err := decode(raw, &b); err != nil {
		return 0, nil, err
	}
	if b.OK == nil || len(b.Error) > 2048 || *b.OK && b.Error != "" {
		return 0, nil, invalid("A boolean ok and an optional error are required.")
	}
	if b.Failure != nil && (*b.OK || !b.Failure.Valid()) {
		return 0, nil, invalid("Invalid structured account failure.")
	}
	if h.NodeExtensions != nil {
		claimed, err := h.NodeExtensions.Result(ctx, n, id, raw)
		if claimed || err != nil {
			return commandResultResponse(err)
		}
	}

	t, err := h.Control.Fleet.CommandTarget(ctx, n, id, h.now())
	if err != nil {
		return commandResultResponse(err)
	}
	outcome := fleet.CommandResult{OK: *b.OK, Error: b.Error, DataHash: digest(raw)}
	kind := t.Kind
	if t.WorkspaceID != "" && kind == "git_diff" {
		kind = "case_diff"
	}
	switch kind {
	case "git_diff":
		changes, e := h.Control.Fleet.AcknowledgeGitDiff(ctx, n, id, outcome, b.GitDiff, h.now())
		if e == nil {
			h.changes(r, changes)
		}
		err = e
	case "inspect":
		_, changes, e := h.Control.Fleet.AcknowledgeInspection(ctx, n, fleet.InspectionACK{CommandID: id, Result: b.Data, Outcome: outcome}, h.now())
		if e == nil {
			h.changes(r, changes)
		}
		err = e
	case "inspect_cancel":
		err = h.Control.Fleet.AcknowledgeInspectionCancel(ctx, n, id, outcome, h.now())
	case "self_update":
		changes, e := h.Control.Fleet.AcknowledgeNodeUpdate(ctx, n, id, outcome, h.now())
		if e == nil {
			h.changes(r, changes)
		}
		err = e
	case "machine_settings", "account_sync", "harness_sync":
		value := b.Sync
		if t.Kind == "machine_settings" {
			value = b.Settings
		}
		if t.Kind == "account_sync" {
			value = b.Account
		}
		_, err = h.Control.AcknowledgeSync(ctx, n, fleet.SyncACK{CommandID: id, Version: t.Version, Outcome: outcome, Result: value}, h.now())
	default:
		if t.WorkspaceID != "" {
			value := b.WorkspaceResult
			switch t.Kind {
			case "git_diff", "case_merge", "case_prepare":
				value = b.CaseGit
			case "workspace_probe":
				value = b.Probe
			case "workspace_files":
				value = b.Files
			}
			w, e := h.Control.Workspaces.Settle(ctx, workspaces.Node{MachineID: n.MachineID, InstanceID: n.InstanceID}, id, workspaces.Result{OK: *b.OK, Error: b.Error, DataHash: outcome.DataHash, Value: value}, h.now())
			if e == nil {
				h.changes(r, contract.CommittedChanges{{Kind: "workspace", ID: contract.EntityID(w.ID), MachineID: contract.EntityID(w.MachineID)}, {Kind: "operation", ID: contract.EntityID(id)}})
			}
			err = e
		} else {
			if t.Kind == "workspace_probe" {
				b.Data = b.Probe
			}
			if t.Kind == "workspace_files" {
				b.Data = b.Files
			}
			_, err = h.Control.AcknowledgeSession(ctx, n, control.SessionACK{ACK: sessions.ACK{CommandID: id, CommandResult: sessions.CommandResult{OK: *b.OK, Error: b.Error, DataHash: outcome.DataHash}, Data: b.Data, AccountFailure: b.Failure}, NativeConfig: b.Native}, h.now())
		}
	}
	return commandResultResponse(err)
}

// A retired execution can leave final receipts in the authenticated Node's durable outbox.
func staleOutboxReceipt(err error) bool {
	var p *contract.Problem
	return errors.As(err, &p) && (p.Code == "CASE_LEASE_STALE" || p.Code == "INSTANCE_CHANGED" || p.Code == "NOT_FOUND" ||
		p.Status == 409 && p.Code == "WORKSPACE_OPERATION_INTERRUPTED")
}

func commandResultResponse(err error) (int, any, error) {
	var problem *contract.Problem
	if staleOutboxReceipt(err) || errors.As(err, &problem) && problem.Code == "ACK_STALE" {
		err = nil
	}
	return 200, map[string]bool{"ok": true}, err
}

func settingsOperation(op fleet.SyncIntent, capacity int) map[string]any {
	value := map[string]any{"id": op.ID, "machineId": op.MachineID, "instanceId": op.InstanceID, "status": op.Status,
		"requestedCapacity": capacity, "createdAt": op.CreatedAt, "expiresAt": op.ExpiresAt}
	if len(op.Result) != 0 {
		value["result"] = op.Result
	}
	if op.Status == "expired" {
		value["errorCode"] = "SETTINGS_EXPIRED"
	}
	if op.Error != "" {
		value["error"] = op.Error
	}
	return value
}
