package controlhttp

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control/fleet"
	"github.com/ai-builder/controller/internal/control/sessions"
	"github.com/ai-builder/controller/internal/control/workspaces"
	"github.com/jackc/pgx/v5"
)

type RuntimeDevice struct {
	OwnerID   string `json:"-"`
	Version   int    `json:"-"`
	ID        string `json:"id"`
	Name      string `json:"name"`
	Type      string `json:"type"`
	Endpoint  string `json:"endpoint"`
	Namespace string `json:"namespace,omitempty"`
	Mode      string `json:"mode"`
	Source    string `json:"source"`
}
type RuntimeDevices func(context.Context, string, *sessions.Session) ([]RuntimeDevice, error)

func (h *Handler) registerRuntimeInventory(r api.Registrar) {
	for _, action := range []string{"query", "logs", "exec"} {
		r.Handle("POST /api/v1/runtime/devices/{id}/"+action, api.BodyPolicy{Limit: 256 << 10}, h.runtimeDeviceAction(action))
	}
	r.HandleHTTP("GET /api/v1/runtime/devices", func(w http.ResponseWriter, req *http.Request) {
		actor, err := h.runtimeActor(req)
		if err != nil {
			api.WriteError(w, err)
			return
		}
		user := actor.account.Principal.UserID
		var source *sessions.Session
		if actor.secret != "" {
			source = &actor.source
			user = source.OwnerID
		}
		devices, err := h.RuntimeDevices(req.Context(), user, source)
		respond(w, 200, map[string]any{"devices": devices}, err)
	})
	r.HandleHTTP("GET /api/v1/runtime/targets", h.runtimeTargets)
	r.HandleHTTP("GET /api/v1/runtime/workspace", h.runtimeWorkspace)
	r.Handle("POST /api/v1/runtime/workspace/fork", controlJSON, h.forkRuntimeWorkspace)
	r.Handle("POST /api/v1/runtime/git-credential", controlJSON, h.gitCredentialHTTP)
}

type runtimeTarget struct {
	MachineID      string          `json:"machineId"`
	MachineName    string          `json:"machineName"`
	OS             string          `json:"os"`
	Online         bool            `json:"online"`
	Capacity       int             `json:"capacity"`
	ActiveSessions int             `json:"activeSessions"`
	Cwd            string          `json:"cwd"`
	Harnesses      []fleet.Harness `json:"harnesses"`
}

func (h *Handler) runtimeTargets(w http.ResponseWriter, r *http.Request) {
	actor, err := h.runtimeActor(r)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	ctx := r.Context()
	project, user := r.URL.Query().Get("projectId"), actor.account.Principal.UserID
	if actor.secret != "" {
		if project != "" && project != actor.source.ProjectID {
			api.WriteError(w, problem(403, "RUNTIME_SCOPE_DENIED", "Session tokens cannot select another project."))
			return
		}
		project, user = actor.source.ProjectID, actor.source.OwnerID
	}
	if project != "" {
		role, err := h.Control.Identity.Role(ctx, user, project)
		if err != nil {
			api.WriteError(w, err)
			return
		}
		if role == "" {
			api.WriteError(w, missing())
			return
		}
	}
	machines, err := h.Control.Fleet.List(ctx, user, h.now())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	targetID := r.URL.Query().Get("machineId")
	directories := map[string]string{}
	if project != "" {
		ws, err := h.Control.Workspaces.List(ctx, user, project)
		if err != nil {
			api.WriteError(w, err)
			return
		}
		for _, space := range ws {
			if space.ProjectID == project && space.Status == "ready" && !space.NeedsRebuild && directories[space.MachineID] == "" {
				directories[space.MachineID] = space.Path
			}
		}
	}
	targets := []runtimeTarget{}
	for _, m := range machines {
		if !m.Online || targetID != "" && targetID != m.ID {
			continue
		}
		cwd := directories[m.ID]
		if project == "" && m.OwnerID == user && len(m.Roots) > 0 {
			cwd = m.Roots[0]
		}
		if actor.secret != "" && actor.source.MachineID == m.ID && actor.source.Cwd != "" && cwd != "" {
			cwd = actor.source.Cwd
		}
		if cwd != "" {
			targets = append(targets, runtimeTarget{m.ID, m.Name, m.OS, true, m.Capacity, len(m.ActiveSessionIDs), cwd, m.Harnesses})
		}
	}
	respond(w, 200, map[string]any{"targets": targets, "projectId": project}, nil)
}

func (h *Handler) authorizeRuntimeWorkspace(secret, project, owner string) workspaces.Authorize {
	return func(ctx context.Context, tx pgx.Tx, scope workspaces.Scope, write bool) error {
		source, err := h.Control.Sessions.RuntimeTx(ctx, tx, secret, write)
		if err != nil {
			return err
		}
		if source.ProjectID != project || source.OwnerID != owner || scope.ProjectID != project || project == "" && scope.OwnerID != owner {
			return missing()
		}
		return nil
	}
}

func (h *Handler) runtimeWorkspace(w http.ResponseWriter, r *http.Request) {
	ctx, secret := r.Context(), bearer(r)
	source, err := h.Control.Sessions.Runtime(ctx, secret)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	workspace, err := h.Control.Workspaces.Get(ctx, source.WorkspaceID, h.authorizeRuntimeWorkspace(secret, source.ProjectID, source.OwnerID))
	if err != nil {
		api.WriteError(w, err)
		return
	}
	if workspace.MachineID != source.MachineID || workspace.Status != "ready" || workspace.NeedsRebuild {
		api.WriteError(w, problem(409, "WORKSPACE_BUSY", "The session workspace is unavailable."))
		return
	}
	policy := "approve"
	if source.ProjectID != "" {
		value, err := h.Control.Identity.GitPushPolicy(ctx, source.OwnerID, source.ProjectID)
		if err != nil {
			api.WriteError(w, err)
			return
		}
		if value != "" {
			policy = value
		}
	}
	respond(w, 200, map[string]any{"workspace": workspace, "gitPushPolicy": policy}, nil)
}

func (h *Handler) forkRuntimeWorkspace(w http.ResponseWriter, r *http.Request, raw []byte) {
	var in struct {
		Name               string `json:"name"`
		Branch             string `json:"branch"`
		BranchName         string `json:"branchName"`
		IncludeUncommitted bool   `json:"includeUncommitted"`
	}
	if err := decode(raw, &in); err != nil {
		api.WriteError(w, err)
		return
	}
	if in.Branch != "" && in.BranchName != "" && in.Branch != in.BranchName {
		api.WriteError(w, invalid("Provide one Git branch name."))
		return
	}
	if in.BranchName == "" {
		in.BranchName = in.Branch
	}
	secret := bearer(r)
	source, err := h.Control.Sessions.Runtime(r.Context(), secret)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	if source.CaseRole == "reviewer" || in.IncludeUncommitted && (source.CaseID != "" || source.ResidentID != "") {
		api.WriteError(w, problem(403, "RUNTIME_SCOPE_DENIED", "This runtime is not authorized for that workspace fork."))
		return
	}
	auth := h.authorizeRuntimeWorkspace(secret, source.ProjectID, source.OwnerID)
	res, err := h.mutation.Execute(r.Context(), r, "runtime:"+source.ID, raw, h.now(), func(ctx context.Context, tx pgx.Tx) error {
		current, err := h.Control.Sessions.RuntimeTx(ctx, tx, secret, true)
		if err != nil {
			return err
		}
		if current.WorkspaceID != source.WorkspaceID {
			return missing()
		}
		return nil
	}, func(ctx context.Context) (int, any, error) {
		repo := h.Control.Workspaces
		parent, err := repo.Get(ctx, source.WorkspaceID, auth)
		if err != nil {
			return 0, nil, err
		}
		if parent.MachineID != source.MachineID || parent.Status != "ready" || parent.NeedsRebuild {
			return 0, nil, problem(409, "WORKSPACE_BUSY", "The session workspace is unavailable.")
		}
		target := source.Target()
		node, err := h.Control.Fleet.Machine(ctx, source.OwnerID, target.MachineID, h.now())
		if err != nil {
			return 0, nil, err
		}
		if !node.Online || !node.WorkspaceRuntime || node.InstanceID != target.InstanceID {
			return 0, nil, problem(409, "MACHINE_UNAVAILABLE", "The workspace Node is unavailable.")
		}
		id := newID("ws_")
		separator := "/"
		if node.OS == "windows" {
			separator = "\\"
		}
		path := strings.TrimRight(parent.Path, "/\\") + separator + ".aib-workspaces" + separator + id
		item, err := repo.Create(ctx, workspaces.Record{Workspace: workspaces.Workspace{
			ID: id, ProjectID: parent.ProjectID, MachineID: parent.MachineID, Name: in.Name, Kind: "branch", Path: path,
			ParentWorkspaceID: parent.ID, OriginPath: parent.Path, BranchName: in.BranchName}, OwnerID: source.OwnerID}, auth, h.now())
		if err != nil {
			return 0, nil, err
		}
		cmd, err := repo.Queue(ctx, workspaces.Request{WorkspaceID: item.ID, Target: workspaces.Node{MachineID: node.ID, InstanceID: node.InstanceID},
			Version: item.Version, Kind: workspaces.Derive, Payload: map[string]any{"includeUncommitted": in.IncludeUncommitted}}, auth, h.now())
		if err != nil {
			return 0, nil, err
		}
		h.changes(r.WithContext(ctx), contract.CommittedChanges{{Kind: "workspace", ID: contract.EntityID(item.ID), MachineID: contract.EntityID(node.ID)}})
		return 201, map[string]any{"workspace": item, "commandId": cmd.ID}, nil
	})
	respond(w, res.Status, res.Body, err)
}

type GitCredentialRequest struct {
	Protocol  string `json:"protocol,omitempty"`
	Host      string `json:"host"`
	Path      string `json:"path,omitempty"`
	Operation string `json:"operation,omitempty"`
	Branch    string `json:"branch,omitempty"`
}
type GitCredential func(context.Context, string, GitCredentialRequest) (map[string]string, error)

func (h *Handler) gitCredentialHTTP(w http.ResponseWriter, r *http.Request, raw []byte) {
	var in GitCredentialRequest
	if err := decode(raw, &in); err != nil {
		api.WriteError(w, err)
		return
	}
	in.Host = strings.ToLower(strings.TrimSpace(in.Host))
	in.Branch = strings.TrimPrefix(strings.TrimSpace(in.Branch), "refs/heads/")
	in.Operation = strings.ToLower(strings.TrimSpace(in.Operation))
	if in.Operation == "" {
		in.Operation = "fetch"
	}
	u, err := url.Parse("https://" + in.Host)
	if in.Host == "" || len(in.Host) > 255 || strings.ContainsAny(in.Host, " /?#@\\\r\n\t\x00") || err != nil || u.Hostname() == "" ||
		in.Protocol != "" && in.Protocol != "http" && in.Protocol != "https" || in.Operation != "fetch" && in.Operation != "push" {
		api.WriteError(w, invalid("Provide a valid HTTP(S) Git host and fetch or push operation."))
		return
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			api.WriteError(w, invalid("Provide a valid Git host port."))
			return
		}
	}
	value, err := h.GitCredential(r.Context(), bearer(r), in)
	w.Header().Set("Cache-Control", "private, no-store")
	respond(w, 200, value, err)
}
