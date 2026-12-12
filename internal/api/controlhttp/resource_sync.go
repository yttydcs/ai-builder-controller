package controlhttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control/fleet"
)

type ResourceSnapshot struct {
	Name, Kind, Filename, Category string
	Version                        int64
	Content                        []byte
}
type LoadResourceSnapshot func(context.Context, string, string, fleet.Machine, string) (ResourceSnapshot, error)

func (h *Handler) resourceSync(action string) Endpoint {
	return func(req *http.Request, a Actor, raw []byte) (int, any, error) {
		var in struct {
			MachineID   string `json:"machineId"`
			HarnessID   string `json:"harnessId"`
			ResourceID  string `json:"resourceId"`
			Version     int64  `json:"expectedVersion"`
			TargetID    string `json:"targetId"`
			Scope       string `json:"scope"`
			PreviewID   string `json:"previewId"`
			OperationID string `json:"operationId"`
		}
		if err := decode(raw, &in); err != nil {
			return 0, nil, err
		}
		ctx, owner := req.Context(), a.Principal.UserID
		repo := h.Control.Fleet
		now := h.now()
		expires := now.Add(10 * time.Minute)
		key := fleet.SyncKey{Domain: fleet.ResourceSync, MachineID: in.MachineID, HarnessID: in.HarnessID, ResourceID: in.ResourceID, Purpose: "targets"}
		var spec fleet.ResourceIntent
		var source fleet.SyncIntent
		var result fleet.ResourceResult
		if action == "apply" || action == "rollback" {
			id, sourceAction := in.PreviewID, "preview"
			if action == "rollback" {
				id, sourceAction = in.OperationID, "apply"
			}
			var err error
			source, err = repo.SyncOperation(ctx, owner, id)
			if err != nil {
				return 0, nil, err
			}
			if source.Domain != fleet.ResourceSync || source.Action != sourceAction || source.Status != "succeeded" || !source.ExpiresAt.After(now) {
				return 0, nil, problem(409, "SYNC_RECEIPT_UNAVAILABLE", "Request a fresh synchronization preview.")
			}
			if err := json.Unmarshal(source.Desired, &spec); err != nil {
				return 0, nil, err
			}
			if err := json.Unmarshal(source.Result, &result); err != nil {
				return 0, nil, err
			}
			if !result.Supported || action == "apply" && !result.CanApply || action == "rollback" && result.BackupID == "" {
				return 0, nil, problem(409, "SYNC_RECEIPT_UNAVAILABLE", "The device did not confirm a compatible write or backup.")
			}
			key, expires = source.SyncKey, source.ExpiresAt
			spec.SourceOperationID = id
			if action == "apply" {
				spec.ExpectedTargetHash, spec.ExpectedResultHash = result.CurrentHash, result.ResultHash
			} else {
				spec.ExpectedTargetHash, spec.ExpectedResultHash, spec.BackupID = result.AppliedHash, "", result.BackupID
			}
		}
		m, err := repo.Machine(ctx, owner, key.MachineID, now)
		if err != nil {
			return 0, nil, err
		}
		if m.OwnerID != owner {
			return 0, nil, missing()
		}
		if source.ID != "" && m.InstanceID != source.InstanceID {
			return 0, nil, problem(409, "INSTANCE_CHANGED", "The device restarted after this operation.")
		}
		var content []byte
		switch action {
		case "targets":
			if in.ResourceID != "" || in.TargetID != "" || in.Scope != "" || in.Version != 0 {
				return 0, nil, invalid("Target discovery accepts only machineId and harnessId.")
			}
		case "preview", "apply":
			if action == "preview" {
				if !contract.EntityID(in.ResourceID).Valid() || !contract.EntityID(in.TargetID).Valid() || in.Scope != "user" && in.Scope != "workspace" {
					return 0, nil, invalid("Choose a saved configuration, advertised target and supported scope.")
				}
				spec.TargetID, spec.Scope, spec.ResourceVersion = in.TargetID, in.Scope, in.Version
				key.Purpose = in.TargetID + "." + in.Scope
			}
			snapshot, err := h.ResourceSnapshot(ctx, owner, key.ResourceID, m, h.resourceOrigin(req))
			if err != nil {
				return 0, nil, err
			}
			content = snapshot.Content
			hash := digest(content)
			if spec.ResourceVersion != snapshot.Version || action == "apply" && spec.ContentHash != hash {
				return 0, nil, problem(409, "RESOURCE_CHANGED", "The saved configuration changed. Request a new sync preview.")
			}
			if action == "preview" {
				discovered, err := repo.ResourceTargets(ctx, owner, m.ID, key.HarnessID, m.InstanceID, now)
				if err != nil {
					return 0, nil, err
				}
				i := slices.IndexFunc(discovered, func(v fleet.ResourceTarget) bool {
					return v.ID == spec.TargetID && slices.Contains(v.Scopes, spec.Scope) && slices.Contains(v.Kinds, snapshot.Kind)
				})
				if i < 0 {
					return 0, nil, problem(422, "SYNC_TARGET_UNSUPPORTED", "Discover a compatible target before syncing.")
				}
				if len(content) > min(64<<10, discovered[i].MaxBytes) {
					return 0, nil, problem(413, "SYNC_CONTENT_TOO_LARGE", "The configuration exceeds the selected target's sync limit.")
				}
			}
			spec.ResourceName, spec.ResourceKind, spec.Filename, spec.ContentHash = snapshot.Name, snapshot.Kind, snapshot.Filename, hash
		}
		state, err := repo.SyncState(ctx, owner, key)
		if err != nil {
			var p *contract.Problem
			if !errors.As(err, &p) || p.Status != 404 {
				return 0, nil, err
			}
		}
		desired, err := json.Marshal(spec)
		if err != nil {
			return 0, nil, err
		}
		op, _, changes, err := repo.QueueSync(ctx, owner, fleet.SyncRequest{Key: key, InstanceID: m.InstanceID, ExpectedVersion: state.DesiredVersion, Action: action,
			Desired: desired, Secret: content, ExpiresAt: expires}, now)
		if err == nil {
			h.changes(req, changes)
		}
		return 202, map[string]any{"operation": resourceOperation(op, spec)}, err
	}
}

func resourceOperation(op fleet.SyncIntent, spec fleet.ResourceIntent) map[string]any {
	return map[string]any{"id": op.ID, "machineId": op.MachineID, "harnessId": op.HarnessID, "status": op.Status, "action": op.Action, "createdAt": op.CreatedAt,
		"expiresAt": op.ExpiresAt, "targetId": spec.TargetID, "scope": spec.Scope, "resourceId": op.ResourceID, "resourceVersion": spec.ResourceVersion, "sourceOperationId": spec.SourceOperationID, "result": op.Result, "error": op.Error}
}

func (h *Handler) currentSyncResource(r *http.Request, n fleet.Node, op fleet.SyncIntent) (bool, error) {
	ctx := r.Context()
	var spec fleet.ResourceIntent
	if err := json.Unmarshal(op.Desired, &spec); err != nil {
		return false, err
	}
	m, err := h.Control.Fleet.Authenticate(ctx, n, h.now())
	if err != nil {
		return false, err
	}
	snapshot, err := h.ResourceSnapshot(ctx, m.OwnerID, op.ResourceID, m, h.resourceOrigin(r))
	var p *contract.Problem
	if errors.As(err, &p) && (p.Status == 404 || p.Status == 422) {
		return false, nil
	}
	return err == nil && snapshot.Version == spec.ResourceVersion && digest(snapshot.Content) == spec.ContentHash, err
}

func (h *Handler) resourceOrigin(r *http.Request) string {
	if h.security.publicOrigin != "" {
		return h.security.publicOrigin
	}
	if r.TLS != nil {
		return "https://" + r.Host
	}
	return "http://" + r.Host
}
