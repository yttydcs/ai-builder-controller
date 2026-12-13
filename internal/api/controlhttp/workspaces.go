package controlhttp

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control"
	"github.com/ai-builder/controller/internal/control/identity"
	"github.com/ai-builder/controller/internal/control/workspaces"
	"github.com/jackc/pgx/v5"
	"net/http"
	"slices"
	"strings"
	"time"
)

func (h *Handler) workspaceACL(a Actor) workspaces.Authorize {
	return func(ctx context.Context, tx pgx.Tx, scope workspaces.Scope, write bool) error {
		repo := h.Control.Identity
		now := h.now()
		if scope.ProjectID != "" && write {
			_, err := repo.AuthorizeProjectWrite(ctx, tx, a.Principal, scope.ProjectID, identity.Editor, now)
			return err
		}
		if write {
			if err := repo.RequireTx(ctx, tx, a.Principal, "", now); err != nil {
				return err
			}
		} else {
			if _, err := repo.BrowserTx(ctx, tx, a.Principal.CredentialID(), now); err != nil {
				return err
			}
		}
		allowed := scope.OwnerID == a.Principal.UserID
		if scope.ProjectID != "" {
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_project_members WHERE project_id=$1 AND user_id=$2)`, scope.ProjectID, a.Principal.UserID).Scan(&allowed); err != nil {
				return err
			}
		}
		if !allowed {
			return missing()
		}
		return nil
	}
}

func (h *Handler) registerWorkspaces(r api.Registrar) {
	w := h.Control.Workspaces
	h.account(r, "GET /api/v1/workspaces", Account, false, func(req *http.Request, a Actor, _ []byte) (int, any, error) {
		items, err := w.List(req.Context(), a.Principal.UserID, req.URL.Query().Get("projectId"))
		if machine := req.URL.Query().Get("machineId"); machine != "" {
			items = slices.DeleteFunc(items, func(w workspaces.Record) bool { return w.MachineID != machine })
		}
		return 200, map[string]any{"workspaces": items}, err
	})
	h.account(r, "GET /api/v1/workspaces/{id}", Account, false, func(req *http.Request, a Actor, _ []byte) (int, any, error) {
		item, err := w.Get(req.Context(), req.PathValue("id"), h.workspaceACL(a))
		return 200, item, err
	})
	h.account(r, "POST /api/v1/workspaces", Account, true, h.createWorkspace(false))
	h.account(r, "POST /api/v1/workspaces/ensure-personal", Account, true, h.createWorkspace(true))
	h.account(r, "PATCH /api/v1/workspaces/{id}", Account, true, func(req *http.Request, a Actor, raw []byte) (int, any, error) {
		var in struct {
			Name string `json:"name"`
		}
		if err := decode(raw, &in); err != nil {
			return 0, nil, err
		}
		result, err := w.Rename(req.Context(), req.PathValue("id"), strings.TrimSpace(in.Name), h.workspaceACL(a), h.now())
		if err == nil {
			h.changed(req, "workspace", result.ID)
		}
		return 200, result, err
	})
	r.Handle("DELETE /api/v1/workspaces/{id}", controlJSON, h.workspaceMutation(workspaces.Delete))
	r.Handle("POST /api/v1/workspaces/{id}/merge-back", controlJSON, h.workspaceMutation(workspaces.MergeBack))
	h.account(r, "POST /api/v1/workspaces/{id}/rebuild", Account, true, func(req *http.Request, a Actor, _ []byte) (int, any, error) {
		item, err := w.Get(req.Context(), req.PathValue("id"), h.workspaceACL(a))
		if err != nil {
			return 0, nil, err
		}
		if !item.NeedsRebuild {
			return 0, nil, problem(409, "WORKSPACE_NOT_REBUILDABLE", "The workspace does not need rebuilding.")
		}
		m, err := h.Control.Fleet.Machine(req.Context(), a.Principal.UserID, item.MachineID, h.now())
		if err != nil {
			return 0, nil, err
		}
		if m.Kind == "kubernetes_cluster" {
			err = h.Control.RetryClusterWorkspace(req.Context(), item.ID, item.MachineID, h.workspaceACL(a), h.now())
			return 202, map[string]any{"workspace": item}, err
		}
		kind := workspaces.Prepare
		if item.Kind == "branch" {
			kind = workspaces.Derive
		}
		cmd, err := h.workspaceQueue(req, a, item, kind, nil)
		return 202, map[string]any{"workspace": item, "commandId": cmd.ID}, err
	})
	r.Handle("POST /api/v1/sessions/{id}/diff", controlJSON, h.sessionGitDiff)
	r.Handle("POST /api/v1/sessions/{id}/git-diff", controlJSON, h.sessionGitDiff)
	r.Handle("POST /api/v1/sessions/{id}/worktree/cleanup", controlJSON, h.worktreeCleanup)
	r.Handle("POST /api/v1/projects/{id}/locations/{locationId}/diff", controlJSON, h.locationDiff)
	h.account(r, "POST /api/v1/projects/{id}/locations/{locationId}/sync", ProjectEditor, true, h.syncLocationWorkspace)
	r.Handle("GET /api/v1/workspaces/{id}/diff", api.BodyPolicy{}, h.workspaceTicket(workspaces.Diff))
	r.Handle("POST /api/v1/machines/{id}/workspace-probe", controlJSON, h.workspaceTicket(workspaces.Probe))
	r.Handle("POST /api/v1/machines/{id}/workspace-files", controlJSON, h.workspaceTicket(workspaces.Files))
}

func (h *Handler) createWorkspace(personal bool) Endpoint {
	return func(r *http.Request, a Actor, raw []byte) (int, any, error) {
		var in struct {
			workspaces.Workspace
			Cwd                   string `json:"cwd"`
			IncludeUncommitted    bool   `json:"includeUncommitted"`
			BootstrapFromManifest bool   `json:"bootstrapFromManifest"`
		}
		if err := decode(raw, &in); err != nil {
			return 0, nil, err
		}
		ctx := r.Context()
		owner := a.Principal.UserID
		if personal {
			in.ProjectID, in.Kind = "", "main"
			in.IsDefault = true
			if in.Name == "" {
				in.Name = "Personal"
			}
			records, err := h.Control.Workspaces.List(ctx, owner, "")
			if err != nil {
				return 0, nil, err
			}
			for _, w := range records {
				if w.IsDefault && w.MachineID == in.MachineID && w.IsPersonal {
					return 200, w, nil
				}
			}
		}
		in.ID = newID("ws_")
		if in.Kind == "branch" {
			parent, err := h.Control.Workspaces.Get(ctx, in.ParentWorkspaceID, h.workspaceACL(a))
			if err != nil {
				return 0, nil, err
			}
			if in.Path != "" || in.BootstrapFromManifest || in.ProjectID != "" && parent.ProjectID != in.ProjectID || in.MachineID != "" && parent.MachineID != in.MachineID {
				return 0, nil, invalid("A branch workspace must inherit the parent workspace target.")
			}
			in.ProjectID, in.MachineID, in.OriginPath = parent.ProjectID, parent.MachineID, parent.Path
		}
		m, err := h.Control.Fleet.Machine(ctx, owner, in.MachineID, h.now())
		if err != nil {
			return 0, nil, err
		}
		cluster := m.Kind == "kubernetes_cluster" && !m.Revoked
		if !m.Online && !cluster || !m.WorkspaceRuntime {
			return 0, nil, problem(409, "MACHINE_UNAVAILABLE", "Choose an online Node that supports workspaces.")
		}
		if in.Kind == "branch" {
			separator := "/"
			if m.OS == "windows" {
				separator = `\`
			}
			in.Path = strings.TrimRight(in.OriginPath, `/\`) + separator + ".aib-workspaces" + separator + in.ID
		}
		if in.Path == "" {
			in.Path = in.Cwd
		}
		if in.Path == "" && personal && len(m.Roots) > 0 {
			in.Path = m.Roots[0]
		}
		allowed := false
		for _, root := range m.Roots {
			allowed = allowed || contract.MachinePathWithin(in.Path, root, m.OS == "windows")
		}
		if !allowed {
			return 0, nil, problem(403, "ROOT_DENIED", "Use a directory within the owned Node roots.")
		}
		if in.Kind == "main" && in.ProjectID != "" && m.OwnerID != owner {
			return 0, nil, problem(403, "WORKSPACE_BIND_DENIED", "Only the machine owner can bind a main workspace.")
		}
		kind := workspaces.Prepare
		if in.Kind == "branch" {
			kind = workspaces.Derive
		}
		item := workspaces.Record{Workspace: in.Workspace, OwnerID: owner, IncludeUncommitted: in.IncludeUncommitted}
		if in.BootstrapFromManifest && in.ProjectID != "" {
			project, err := h.Control.Identity.Project(ctx, a.Principal, in.ProjectID, h.now())
			if err != nil {
				return 0, nil, err
			}
			if project.RepoManifest == nil {
				return 0, nil, invalid("Configure a project repository manifest first.")
			}
			item.BootstrapManifest, err = json.Marshal(project.RepoManifest)
			if err != nil {
				return 0, nil, err
			}
		}
		item, err = h.Control.Workspaces.Create(ctx, item, h.workspaceACL(a), h.now())
		if err != nil {
			return 0, nil, err
		}
		if cluster {
			if err := h.Control.Fleet.WakeReconciliation(ctx, m.ID, h.now()); err != nil {
				return 0, nil, err
			}
			h.changed(r, "workspace", item.ID)
			return 201, map[string]any{"workspace": item}, nil
		}
		cmd, err := h.workspaceQueue(r, a, item, kind, map[string]any{"includeUncommitted": in.IncludeUncommitted})
		return 201, map[string]any{"workspace": item, "commandId": cmd.ID}, err
	}
}

func (h *Handler) workspaceQueue(r *http.Request, a Actor, item workspaces.Record, kind workspaces.Kind, payload map[string]any) (workspaces.Command, error) {
	machine := item.MachineID
	if item.WorkerMachineID != "" {
		machine = item.WorkerMachineID
	}
	m, err := h.Control.Fleet.Machine(r.Context(), a.Principal.UserID, machine, h.now())
	if err != nil {
		return workspaces.Command{}, err
	}
	cmd, err := h.Control.Workspaces.Queue(r.Context(), workspaces.Request{WorkspaceID: item.ID, Target: workspaces.Node{MachineID: m.ID, InstanceID: m.InstanceID}, Version: item.Version, Kind: kind, Payload: payload}, h.workspaceACL(a), h.now())
	if err == nil {
		h.changes(r, contract.CommittedChanges{{Kind: "workspace", ID: contract.EntityID(item.ID), MachineID: contract.EntityID(m.ID)}})
	}
	return cmd, err
}

func (h *Handler) workspaceTicket(kind workspaces.Kind) func(http.ResponseWriter, *http.Request, []byte) {
	return func(w http.ResponseWriter, r *http.Request, raw []byte) {
		actor, err := h.Actor(r, "")
		if err != nil {
			api.WriteError(w, err)
			return
		}
		var item workspaces.Record
		extra := map[string]any{}
		if kind == workspaces.Diff {
			item, err = h.Control.Workspaces.Get(r.Context(), r.PathValue("id"), h.workspaceACL(actor))
		} else {
			var in struct {
				WorkspaceID string `json:"workspaceId"`
				ProjectID   string `json:"projectId"`
				Cwd         string `json:"cwd"`
				Query       string `json:"query"`
				Limit       int    `json:"limit"`
			}
			if err = decode(raw, &in); err == nil {
				if in.WorkspaceID == "" && in.ProjectID == "" {
					value, err := h.Control.PersonalWorkspaceQuery(r.Context(), actor.Principal, r.PathValue("id"), string(kind), in.Cwd, in.Query, in.Limit, h.now())
					respond(w, 200, value, err)
					return
				}
				var candidates []workspaces.Record
				candidates, err = h.Control.Workspaces.List(r.Context(), actor.Principal.UserID, in.ProjectID)
				for _, c := range candidates {
					// A location-only probe keeps its existing response unless a workspace was requested.
					if kind == workspaces.Probe && in.WorkspaceID == "" && c.SourceLocationID != "" && in.Cwd == c.Path && c.Kind == "main" {
						continue
					}
					if c.MachineID == r.PathValue("id") && (in.WorkspaceID != "" && c.ID == in.WorkspaceID || in.WorkspaceID == "" && (in.Cwd == "" || contract.MachinePathWithin(in.Cwd, c.Path, false) || contract.MachinePathWithin(in.Cwd, c.Path, true))) {
						item = c
						break
					}
				}
				if err == nil && item.ID == "" && kind == workspaces.Probe && in.WorkspaceID == "" && in.ProjectID != "" && in.Cwd != "" {
					locations, e := h.Control.Identity.Locations(r.Context(), actor.Principal, in.ProjectID, h.now())
					if e != nil {
						api.WriteError(w, e)
						return
					}
					machine := r.PathValue("id")
					for _, l := range locations {
						if l.MachineID == machine && l.Cwd == in.Cwd {
							api.WriteJSON(w, 200, map[string]any{"workspace": nil})
							return
						}
					}
					m, e := h.Control.Fleet.Machine(r.Context(), actor.Principal.UserID, machine, h.now())
					if e != nil {
						api.WriteError(w, e)
						return
					}
					if m.OwnerID == actor.Principal.UserID {
						for _, root := range m.Roots {
							if contract.MachinePathWithin(in.Cwd, root, m.OS == "windows") {
								api.WriteJSON(w, 200, map[string]any{"workspace": nil})
								return
							}
						}
					}
				}
				if err == nil && item.ID == "" {
					err = missing()
				}
				extra["cwd"] = in.Cwd
				if kind == workspaces.Files {
					extra["query"], extra["limit"] = in.Query, in.Limit
				}
			}
		}
		if err != nil {
			api.WriteError(w, err)
			return
		}
		cmd, err := h.workspaceQueue(r, actor, item, kind, extra)
		if err != nil {
			api.WriteError(w, err)
			return
		}
		value, err := h.waitWorkspace(r, actor, cmd.ID, 10*time.Second)
		respond(w, 200, value, err)
	}
}

func workspaceOptions(r *http.Request, raw []byte, kind workspaces.Kind) (map[string]any, error) {
	if kind == workspaces.Delete {
		var in struct {
			Force bool `json:"force"`
		}
		if err := decode(raw, &in); err != nil {
			return nil, err
		}
		return map[string]any{"force": in.Force || r.URL.Query().Get("force") == "true"}, nil
	}
	var in struct {
		Strategy      string `json:"strategy"`
		IncludeNonGit bool   `json:"includeNonGit"`
	}
	if err := decode(raw, &in); err != nil {
		return nil, err
	}
	if in.Strategy == "" {
		in.Strategy = "ff-only"
	}
	if in.Strategy != "ff-only" && in.Strategy != "merge" {
		return nil, invalid("Use ff-only or merge as the merge strategy.")
	}
	return map[string]any{"strategy": in.Strategy, "includeNonGit": in.IncludeNonGit}, nil
}

func (h *Handler) workspaceMutation(kind workspaces.Kind) func(http.ResponseWriter, *http.Request, []byte) {
	return func(w http.ResponseWriter, r *http.Request, raw []byte) {
		a, err := h.Actor(r, "")
		if err != nil {
			api.WriteError(w, err)
			return
		}
		id := r.PathValue("id")
		// Commit the command before waiting so the Node can see it and retries reuse it.
		res, err := h.mutation.Execute(r.Context(), r, a.Principal.UserID, raw, h.now(), func(ctx context.Context, tx pgx.Tx) error {
			return h.requireScope(ctx, tx, r, a, Account, raw)
		}, func(ctx context.Context) (int, any, error) {
			payload, err := workspaceOptions(r, raw, kind)
			if err != nil {
				return 0, nil, err
			}
			item, err := h.Control.Workspaces.Get(ctx, id, h.workspaceACL(a))
			if err != nil {
				return 0, nil, err
			}
			if kind == workspaces.Delete && item.Kind == "main" {
				err = h.Control.Workspaces.DeleteMain(ctx, id, h.workspaceACL(a), h.now())
				if err == nil {
					h.changed(r.WithContext(ctx), "workspace", id)
				}
				return 200, map[string]string{"commandId": ""}, err
			}
			cmd, err := h.workspaceQueue(r.WithContext(ctx), a, item, kind, payload)
			return 200, map[string]string{"commandId": cmd.ID}, err
		})
		if err != nil {
			api.WriteError(w, err)
			return
		}
		var receipt struct {
			CommandID string `json:"commandId"`
		}
		if err := json.Unmarshal(res.Body, &receipt); err != nil {
			api.WriteError(w, err)
			return
		}
		if receipt.CommandID != "" {
			timeout := 30 * time.Second
			if kind == workspaces.MergeBack {
				timeout = 60 * time.Second
			}
			// Allow the timeout response to outlive the server's 30-second write deadline.
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(timeout + 5*time.Second))
			value, err := h.waitWorkspace(r, a, receipt.CommandID, timeout)
			if err != nil || kind == workspaces.MergeBack {
				respond(w, 200, value, err)
				return
			}
		}
		respond(w, 200, map[string]any{"ok": true, "deleted": true, "id": id}, nil)
	}
}

func (h *Handler) waitWorkspace(r *http.Request, actor Actor, id string, timeout time.Duration) (json.RawMessage, error) {
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	for {
		wake, release := h.Control.Runtime.Watch(control.WakeKey{Kind: "operation", ID: id})
		value, err := h.Control.Workspaces.Outcome(ctx, id, h.workspaceACL(actor))
		var p *contract.Problem
		if errors.As(err, &p) && p.Code == "WORKSPACE_OPERATION_PENDING" {
			select {
			case <-ctx.Done():
			case <-wake:
				release()
				continue
			}
		}
		release()
		if ctx.Err() != nil {
			return nil, problem(504, "WORKSPACE_TIMEOUT", "The Node did not answer in time.")
		}
		if err != nil {
			return nil, err
		}
		if value.OK {
			return value.Value, nil
		}
		var failure struct {
			Code    contract.ErrorCode `json:"code"`
			Details json.RawMessage    `json:"details"`
		}
		if json.Unmarshal(value.Value, &failure) == nil && failure.Code != "" {
			return nil, &contract.Problem{Status: 409, Code: failure.Code, Message: value.Error, Details: map[string]any{"details": failure.Details}}
		}
		return nil, problem(409, "WORKSPACE_COMMAND_FAILED", value.Error)
	}
}

func (h *Handler) sessionGitDiff(w http.ResponseWriter, req *http.Request, _ []byte) {
	a, err := h.Actor(req, "")
	if err != nil {
		api.WriteError(w, err)
		return
	}
	value, err := h.Control.SessionGitDiff(req.Context(), h.Viewer(a, req.Header.Get("X-Share-View-Token")), req.PathValue("id"), "", "", nil)
	respond(w, 200, value, err)
}

func (h *Handler) locationWorkspace(req *http.Request, a Actor) (workspaces.Record, error) {
	project, id := req.PathValue("id"), req.PathValue("locationId")
	rows, err := h.Control.Workspaces.List(req.Context(), a.Principal.UserID, project)
	if err != nil {
		return workspaces.Record{}, err
	}
	for _, w := range rows {
		if w.ProjectID == project && w.SourceLocationID == id && w.Kind == "main" {
			return w, nil
		}
	}
	locations, err := h.Control.Identity.Locations(req.Context(), a.Principal, project, h.now())
	if err != nil {
		return workspaces.Record{}, err
	}
	for _, loc := range locations {
		if loc.ID != id {
			continue
		}
		windows := len(loc.Cwd) > 1 && loc.Cwd[1] == ':'
		path, ok := contract.MachinePath(loc.Cwd, windows)
		for _, w := range rows {
			if w.ProjectID == project && w.Kind == "main" && w.MachineID == loc.MachineID {
				if candidate, valid := contract.MachinePath(w.Path, windows); ok && valid && candidate == path {
					return w, nil
				}
			}
		}
	}
	return workspaces.Record{}, missing()
}

func (h *Handler) locationDiff(w http.ResponseWriter, req *http.Request, raw []byte) {
	a, err := h.Actor(req, "")
	if err != nil {
		api.WriteError(w, err)
		return
	}
	item, err := h.locationWorkspace(req, a)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	req.SetPathValue("id", item.ID)
	h.workspaceTicket(workspaces.Diff)(w, req, raw)
}

func (h *Handler) syncLocationWorkspace(req *http.Request, a Actor, raw []byte) (int, any, error) {
	var in struct{}
	if err := decode(raw, &in); err != nil {
		return 0, nil, err
	}
	w, err := h.locationWorkspace(req, a)
	if err != nil {
		return 0, nil, err
	}
	ctx, project := req.Context(), req.PathValue("id")
	p, err := h.Control.Identity.Project(ctx, a.Principal, project, h.now())
	if err != nil {
		return 0, nil, err
	}
	if p.RepoManifest == nil {
		return 0, nil, invalid("Configure a project repository manifest first.")
	}
	locations, err := h.Control.Identity.Locations(ctx, a.Principal, project, h.now())
	if err != nil {
		return 0, nil, err
	}
	for _, loc := range locations {
		if loc.ID != req.PathValue("locationId") {
			continue
		}
		cmd, err := h.workspaceQueue(req, a, w, workspaces.Prepare, map[string]any{"repoManifest": p.RepoManifest, "createDirectory": true})
		return 202, map[string]any{"location": loc, "commandId": cmd.ID}, err
	}
	return 0, nil, missing()
}

func (h *Handler) worktreeCleanup(w http.ResponseWriter, r *http.Request, raw []byte) {
	a, err := h.Actor(r, "")
	if err != nil {
		api.WriteError(w, err)
		return
	}
	var in struct {
		Force bool `json:"force,omitempty"`
	}
	if err := decode(raw, &in); err != nil {
		api.WriteError(w, err)
		return
	}
	id, user := r.PathValue("id"), a.Principal.UserID
	res, err := h.mutation.Execute(r.Context(), r, user, raw, h.now(), func(ctx context.Context, tx pgx.Tx) error {
		return h.requireScope(ctx, tx, r, a, SessionOwner, raw)
	}, func(ctx context.Context) (int, any, error) {
		_, cmd, changes, err := h.Control.Sessions.QueueWorktreeCleanup(ctx, user, id, in.Force, h.now())
		if err == nil {
			h.changes(r.WithContext(ctx), changes)
		}
		return 200, map[string]any{"ok": true, "commandId": cmd.ID}, err
	})
	if err != nil {
		api.WriteError(w, err)
		return
	}
	var body struct {
		CommandID string `json:"commandId"`
	}
	if err := json.Unmarshal(res.Body, &body); err != nil {
		api.WriteError(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	for {
		wake, release := h.Control.Runtime.Watch(control.WakeKey{Kind: "operation", ID: body.CommandID})
		op, err := h.Control.Sessions.Operation(ctx, user, body.CommandID)
		if err != nil || op.Status != "pending" {
			release()
			if err == nil {
				_, err = h.Control.Sessions.View(ctx, h.Viewer(a, ""), id, h.now())
				if err == nil && op.Status != "succeeded" {
					err = problem(409, "WORKTREE_DIRTY", op.Error)
				}
			}
			respond(w, 200, res.Body, err)
			return
		}
		select {
		case <-ctx.Done():
			release()
			api.WriteError(w, problem(504, "WORKTREE_CLEANUP_TIMEOUT", "Node did not confirm worktree cleanup within 10 seconds."))
			return
		case <-wake:
			release()
		}
	}
}
