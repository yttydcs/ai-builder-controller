package controlhttp

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control/fleet"
	"github.com/ai-builder/controller/internal/control/identity"
	"github.com/ai-builder/controller/internal/control/sessions"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

func residentView(a sessions.Resident) any {
	return struct {
		ID              string `json:"id"`
		Scope           string `json:"scope"`
		OwnerID         string `json:"ownerId"`
		ProjectID       string `json:"projectId,omitempty"`
		MachineID       string `json:"machineId"`
		Epoch           int64  `json:"epoch"`
		ActiveSessionID string `json:"activeSessionId,omitempty"`
		sessions.ResidentDetails
	}{a.ID, a.Scope, a.OwnerID, a.ProjectID, a.MachineID, a.Epoch, a.ActiveSessionID, a.Details}
}

func (h *Handler) registerResident(r api.Registrar) {
	repo := h.Control.Sessions
	h.account(r, "GET /api/v1/resident-agents", Account, false, func(req *http.Request, a Actor, _ []byte) (int, any, error) {
		list, err := repo.ListResidents(req.Context(), sessions.Viewer{UserID: a.Principal.UserID, SiteAdmin: a.SiteAdmin}, req.URL.Query().Get("projectId"))
		out := make([]any, 0, len(list))
		for _, v := range list {
			if scope := req.URL.Query().Get("scope"); scope == "" || scope == v.Scope {
				out = append(out, residentView(v))
			}
		}
		return 200, map[string]any{"agents": out}, err
	})
	r.Handle("POST /api/v1/resident-agents", controlJSON, func(w http.ResponseWriter, req *http.Request, raw []byte) {
		actor, err := h.Actor(req, "")
		if err != nil {
			api.WriteError(w, err)
			return
		}
		var in struct {
			Scope, ProjectID, MachineID string
			OpenSession                 bool `json:"openSession"`
			sessions.ResidentDetails
		}
		in.Enabled, in.RoleKind = true, "specialist"
		if err := decode(raw, &in); err != nil {
			api.WriteError(w, err)
			return
		}
		if in.Scope == "" {
			in.Scope = "personal"
			if in.ProjectID != "" {
				in.Scope = "project"
			}
		}
		now := h.now()
		var tr pgx.Tx
		result, err := h.mutation.Execute(req.Context(), req, actor.Principal.UserID, raw, now, func(ctx context.Context, tx pgx.Tx) error {
			tr = tx
			if err := h.requireScope(ctx, tx, req, actor, Account, raw); err != nil {
				return err
			}
			if in.Scope == "system" && !actor.SiteAdmin {
				return adminRequired()
			}
			if in.Scope == "project" {
				_, err := h.Control.Identity.AuthorizeProjectWrite(ctx, tx, actor.Principal, in.ProjectID, identity.Admin, now)
				return err
			}
			return nil
		}, func(ctx context.Context) (int, any, error) {
			if err := h.authorizeResidentDevices(ctx, tr, actor.Principal.UserID, in.BoundDevices, nil); err != nil {
				return 0, nil, err
			}
			if err := h.validateResidentDetails(ctx, tr, "", actor.Principal.UserID, in.Scope, in.ProjectID, in.ResidentDetails); err != nil {
				return 0, nil, err
			}
			var machine fleet.Machine
			if in.MachineID != "" {
				var err error
				machine, err = h.residentMachine(ctx, actor.Principal.UserID, in.MachineID, in.Cwd, now)
				if err != nil {
					return 0, nil, err
				}
			}

			value, changes, err := repo.CreateResidentTx(ctx, tr, sessions.Resident{Scope: in.Scope, OwnerID: actor.Principal.UserID, ProjectID: in.ProjectID, MachineID: in.MachineID, Details: in.ResidentDetails}, now)
			if err != nil {
				return 0, nil, err
			}
			reply := map[string]any{}
			if in.OpenSession {
				attempt, err := h.openResident(ctx, value, machine, value.Epoch, "")
				if err != nil {
					return 0, nil, err
				}
				value, reply["session"] = attempt.Resident, attempt.Session
				changes = append(changes, attempt.Changes...)
			}
			reply["agent"] = residentView(value)
			h.changes(req.WithContext(ctx), changes)
			return 201, reply, nil
		})
		respond(w, result.Status, result.Body, err)
	})
	for _, ensure := range []bool{false, true} {
		path := "rollover"
		if ensure {
			path = "ensure-session"
		}
		h.account(r, "POST /api/v1/resident-agents/{id}/"+path, ResidentOwner, true, func(req *http.Request, a Actor, raw []byte) (int, any, error) {
			var in struct {
				ExpectedEpoch *int64 `json:"expectedEpoch"`
				Note          string `json:"note"`
			}
			if err := decode(raw, &in); err != nil {
				return 0, nil, err
			}
			current, err := repo.Resident(req.Context(), req.PathValue("id"))
			if err != nil {
				return 0, nil, err
			}
			if ensure && current.ActiveSessionID != "" {
				view, err := repo.View(req.Context(), h.Viewer(a, ""), current.ActiveSessionID, h.now())
				if err != nil {
					return 0, nil, err
				}
				if view.ArchivedAt == nil && view.Status != "closed" && view.Status != "error" && view.Status != "interrupted" {
					return 200, map[string]any{"agent": residentView(current), "session": view}, nil
				}
			}
			epoch := current.Epoch
			if in.ExpectedEpoch != nil {
				epoch = *in.ExpectedEpoch
			}
			m, err := h.residentMachine(req.Context(), a.Principal.UserID, current.MachineID, current.Details.Cwd, h.now())
			if err != nil {
				return 0, nil, err
			}
			out, err := h.openResident(req.Context(), current, m, epoch, in.Note)
			if err != nil {
				return 0, nil, err
			}
			h.changes(req, out.Changes)
			return 200, map[string]any{"agent": residentView(out.Resident), "session": out.Session, "previousSessionId": out.PreviousSessionID}, nil
		})
	}
	h.account(r, "PATCH /api/v1/resident-agents/{id}", ResidentOwner, true, func(req *http.Request, a Actor, raw []byte) (int, any, error) {
		ctx := req.Context()
		tx := pgutil.CurrentTransaction(ctx, h.mutation.Pool)
		current, err := repo.LockResident(ctx, tx, req.PathValue("id"))
		if err != nil {
			return 0, nil, err
		}
		previousDevices := slices.Clone(current.Details.BoundDevices)
		input := struct {
			MachineID *string `json:"machineId"`
			sessions.ResidentDetails
		}{ResidentDetails: current.Details}
		if err := decode(raw, &input); err != nil {
			return 0, nil, err
		}
		current.Details = input.ResidentDetails
		if err := h.authorizeResidentDevices(ctx, tx, a.Principal.UserID, current.Details.BoundDevices, previousDevices); err != nil {
			return 0, nil, err
		}
		if input.MachineID != nil {
			current.MachineID = *input.MachineID
		}
		if current.MachineID != "" {
			if _, err := h.residentMachine(ctx, a.Principal.UserID, current.MachineID, current.Details.Cwd, h.now()); err != nil {
				return 0, nil, err
			}
		}
		if err := h.validateResidentDetails(ctx, tx, current.ID, current.OwnerID, current.Scope, current.ProjectID, current.Details); err != nil {
			return 0, nil, err
		}
		if input.MachineID != nil {
			if _, err := tx.Exec(ctx, `UPDATE aib_cp_resident_agents SET machine_id=$2 WHERE id=$1`, current.ID, current.MachineID); err != nil {
				return 0, nil, err
			}
		}
		value, changes, err := repo.ChangeResident(ctx, a.Principal.UserID, current.ID, &current.Details, h.now())
		if err != nil {
			return 0, nil, err
		}
		h.changes(req, changes)
		return 200, map[string]any{"agent": residentView(value)}, nil
	})
	h.account(r, "POST /api/v1/resident-agents/{id}/delete", ResidentOwner, true, func(req *http.Request, a Actor, _ []byte) (int, any, error) {
		_, changes, err := repo.ChangeResident(req.Context(), a.Principal.UserID, req.PathValue("id"), nil, h.now())
		if err == nil {
			h.changes(req, changes)
		}
		return 200, map[string]bool{"ok": true}, err
	})
}

func (h *Handler) residentMachine(ctx context.Context, owner, id, cwd string, now time.Time) (fleet.Machine, error) {
	m, err := h.Control.Fleet.Machine(ctx, owner, id, now)
	if err != nil {
		return m, err
	}
	if m.Revoked || m.OwnerID != owner {
		return m, missing()
	}
	if cwd == "" {
		return m, nil
	}
	for _, root := range m.Roots {
		if contract.MachinePathWithin(cwd, root, m.OS == "windows") {
			return m, nil
		}
	}
	return m, problem(403, "ROOT_DENIED", "Use a directory within the owned Node roots.")
}

func (h *Handler) openResident(ctx context.Context, v sessions.Resident, m fleet.Machine, epoch int64, note string) (sessions.Rolled, error) {
	if !m.Online || v.Details.HarnessID == "" || v.Details.Cwd == "" {
		return sessions.Rolled{}, problem(409, "RESIDENT_TARGET_UNAVAILABLE", "Choose an online Node, a Harness, and a workspace for this Resident.")
	}
	var workspace string
	managed := false
	if v.ProjectID != "" {
		items, err := h.Control.Workspaces.List(ctx, v.OwnerID, v.ProjectID)
		if err != nil {
			return sessions.Rolled{}, err
		}
		for _, x := range items {
			if x.MachineID == m.ID && x.Status == "ready" && !x.NeedsRebuild && contract.MachinePathWithin(v.Details.Cwd, x.Path, m.OS == "windows") {
				workspace, managed = x.ID, len(x.BootstrapManifest) > 0
				break
			}
		}
		if workspace == "" {
			return sessions.Rolled{}, problem(403, "PROJECT_DIRECTORY_DENIED", "Choose an authorized project workspace.")
		}
	}
	endpoint := ""
	if m.AIBRuntime {
		endpoint = m.ControllerURL
		if endpoint == "" {
			endpoint = h.security.publicOrigin
		}
		if endpoint == "" {
			return sessions.Rolled{}, invalid("The Node must report controllerUrl before using the session runtime.")
		}
	}
	id := newID("session_")
	payload := map[string]any{"cwd": v.Details.Cwd, "harnessId": v.Details.HarnessID, "modelId": v.Details.ModelID, "configOptions": v.Details.ConfigOptions, "title": v.Details.Name}
	var expected string
	if v.Details.DefaultWorktree {
		if !m.AIBRuntime {
			return sessions.Rolled{}, problem(409, "WORKTREE_UNAVAILABLE", "The Node does not advertise worktree support.")
		}
		expected = m.WorktreePath(v.Details.Cwd, id, managed)
		payload["worktree"], payload["locationMode"] = true, "attached"
		if managed {
			payload["locationMode"] = "managed"
		}
	}
	return h.Control.Sessions.Rollover(ctx, sessions.Rollover{AutomationScopes: v.Details.AutomationScopes, SessionID: id, AgentID: v.ID, OwnerID: v.OwnerID, ExpectedEpoch: epoch,
		Target: sessions.Instance{MachineID: m.ID, InstanceID: m.InstanceID}, Note: note, WorkspaceID: workspace, RuntimeEndpoint: endpoint, OpenPayload: payload,
		ExpectedWorktreePath: expected}, h.now())
}

func (h *Handler) validateResidentDetails(ctx context.Context, tx pgx.Tx, id, owner, scope, project string, in sessions.ResidentDetails) error {
	if in.AutomationScopes != nil {
		for _, grant := range *in.AutomationScopes {
			if grant != "automation_config" && !(grant == "project_delegate" && scope == "personal" && in.ParentAgentID == "" && in.RoleKind == "router") {
				return invalid("Invalid Resident automation grant.")
			}
		}
	}
	if strings.TrimSpace(in.Name) == "" || len(in.Name) > 128 || len(in.Instructions) > 16000 || len(in.Description) > 4000 ||
		in.RoleKind != "" && in.RoleKind != "router" && in.RoleKind != "healer" && in.RoleKind != "specialist" || in.SortOrder < -1000000 || in.SortOrder > 1000000 {
		return invalid("Invalid Resident name, role, instructions or ordering.")
	}
	if in.ParentAgentID == "" {
		return nil
	}
	var valid bool
	err := tx.QueryRow(ctx, `WITH RECURSIVE ancestry(id,parent) AS (
        SELECT id,coalesce(record->>'parentAgentId','') FROM aib_cp_resident_agents
            WHERE id=$1 AND record->>'scope'=$2 AND project_id=$3 AND ($2<>'personal' OR owner_id=$4) AND record->>'roleKind'='router'
        UNION
        SELECT a.id,coalesce(a.record->>'parentAgentId','') FROM aib_cp_resident_agents a JOIN ancestry p ON p.parent=a.id
    ) SELECT EXISTS(SELECT 1 FROM ancestry) AND NOT EXISTS(SELECT 1 FROM ancestry WHERE id=$5)`, in.ParentAgentID, scope, project, owner, id).Scan(&valid)
	if err == nil && !valid {
		return invalid("Choose a Router in the same scope without creating a Resident cycle.")
	}
	return err
}

func (h *Handler) authorizeResidentDevices(ctx context.Context, tx pgx.Tx, owner string, devices, previous []sessions.ResidentDevice) error {
	if len(devices) > 64 {
		return invalid("A Resident can bind up to 64 devices.")
	}
	seen := map[string]bool{}
	prior := map[string]time.Time{}
	for _, d := range previous {
		if d.OwnerID == owner {
			prior[d.DeviceID] = d.AddedAt
		}
	}
	for i := range devices {
		d := &devices[i]
		if !contract.EntityID(d.DeviceID).Valid() || seen[d.DeviceID] || d.Mode != "read_only" && d.Mode != "ask" && d.Mode != "allow" {
			return invalid("Choose unique device IDs and a mode of read_only, ask or allow.")
		}
		seen[d.DeviceID] = true
		var owned bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_res_records WHERE id=$1 AND record->>'kind'='device_resource'
            AND record->>'ownerId'=$2 FOR SHARE)`, d.DeviceID, owner).Scan(&owned); err != nil {
			return err
		}
		if !owned {
			return invalid("Each bound device must belong to the authorizing account.")
		}
		d.OwnerID, d.AddedAt = owner, prior[d.DeviceID]
		if d.AddedAt.IsZero() {
			d.AddedAt = h.now()
		}
	}
	return nil
}
