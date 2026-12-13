package controlhttp

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control/fleet"
	"github.com/ai-builder/controller/internal/control/sessions"
)

func queryInt(r *http.Request, name string, fallback int64) (int64, error) {
	raw := r.URL.Query().Get(name)
	if raw == "" {
		return fallback, nil
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 0 {
		return 0, invalid("Invalid " + name + ".")
	}
	return n, nil
}

func (h *Handler) registerSessions(r api.Registrar) {
	repo := h.Control.Sessions
	h.account(r, "GET /api/v1/sessions", Account, false, func(req *http.Request, a Actor, _ []byte) (int, any, error) {
		list, err := repo.List(req.Context(), h.Viewer(a, ""), req.URL.Query().Get("projectId"), h.now())
		return 200, map[string]any{"sessions": list}, err
	})
	h.account(r, "POST /api/v1/sessions", Account, true, h.startSession)
	for _, suffix := range []string{"", "/summary"} {
		h.account(r, "GET /api/v1/sessions/{id}"+suffix, Account, false, h.readSession)
	}
	h.account(r, "GET /api/v1/sessions/{id}/events", Account, false, h.sessionEvents)
	h.node(r, "POST /api/v1/machines/{id}/sessions/{sessionId}/events", nodeJSON, func(req *http.Request, n fleet.Node, raw []byte) (int, any, error) {
		var b sessions.Ingest
		if err := decode(raw, &b); err != nil {
			return 0, nil, err
		}
		result, err := h.Control.AppendEvents(req.Context(), n, req.PathValue("sessionId"), b, h.now())
		if staleOutboxReceipt(err) {
			return 200, map[string]any{"ok": true, "lastSequence": 0}, nil
		}
		return 200, map[string]any{"ok": true, "lastSequence": result.LastSeq}, err
	})
	r.Handle("POST /api/v1/sessions/{id}/messages", controlJSON, h.messageHTTP)
	for suffix, kind := range map[string]string{"interrupt": "interrupt", "permissions": "permission", "close": "close", "auto-approve": "set_auto_approve"} {
		h.account(r, "POST /api/v1/sessions/{id}/"+suffix, SessionOwner, true, h.sessionCommand(kind))
	}
	for _, archive := range []bool{false, true} {
		suffix := "unarchive"
		if archive {
			suffix = "archive"
		}
		h.account(r, "POST /api/v1/sessions/{id}/"+suffix, SessionOwner, true, func(req *http.Request, a Actor, _ []byte) (int, any, error) {
			changes, err := repo.ChangeArchive(req.Context(), a.Principal.UserID, req.PathValue("id"), archive, h.now())
			if err != nil {
				return 0, nil, err
			}
			h.changes(req, changes)
			return h.readSession(req, a, nil)
		})
	}
	h.account(r, "POST /api/v1/sessions/archived/purge", Account, true, func(req *http.Request, a Actor, raw []byte) (int, any, error) {
		var in struct {
			ProjectID string `json:"projectId"`
		}
		if err := decode(raw, &in); err != nil {
			return 0, nil, err
		}
		if in.ProjectID != "" && !contract.EntityID(in.ProjectID).Valid() {
			return 0, nil, invalid("projectId must be a valid identifier.")
		}
		ids, skipped, changes, err := repo.PurgeArchived(req.Context(), a.Principal.UserID, in.ProjectID, a.SiteAdmin)
		if err == nil {
			h.changes(req, changes)
		}
		return 200, map[string]any{"deletedIds": ids, "deletedCount": len(ids), "skippedCount": skipped}, err
	})
	h.account(r, "DELETE /api/v1/sessions/{id}", SessionOwner, true, func(req *http.Request, a Actor, _ []byte) (int, any, error) {
		changes, err := repo.Delete(req.Context(), a.Principal.UserID, req.PathValue("id"))
		if err == nil {
			h.changes(req, changes)
		}
		return 200, map[string]any{"ok": true, "deleted": true, "id": req.PathValue("id")}, err
	})
	h.account(r, "GET /api/v1/sessions/{id}/shares", Account, false, func(req *http.Request, a Actor, _ []byte) (int, any, error) {
		items, err := repo.Shares(req.Context(), a.Principal.UserID, req.PathValue("id"))
		if items == nil {
			items = []sessions.Share{}
		}
		return 200, map[string]any{"shares": items}, err
	})
	h.account(r, "POST /api/v1/sessions/{id}/shares", SessionOwner, true, func(req *http.Request, a Actor, raw []byte) (int, any, error) {
		var b struct {
			sessions.Share
			ExpiresInSeconds int `json:"expiresInSeconds"`
		}
		if err := decode(raw, &b); err != nil {
			return 0, nil, err
		}
		if b.ExpiresInSeconds < 0 || b.ExpiresInSeconds > 365*86400 {
			return 0, nil, invalid("Invalid share duration.")
		}
		if b.ExpiresInSeconds > 0 && !b.Permanent {
			expires := h.now().Add(time.Duration(b.ExpiresInSeconds) * time.Second)
			b.ExpiresAt = &expires
		}
		value, changes, err := repo.CreateShare(req.Context(), a.Principal.UserID, req.PathValue("id"), b.Share, h.now())
		if err == nil {
			h.changes(req, changes)
		}
		return 201, map[string]any{"share": value}, err
	})
	h.account(r, "POST /api/v1/sessions/{id}/shares/{shareId}/revoke", SessionOwner, true, func(req *http.Request, a Actor, _ []byte) (int, any, error) {
		return 200, map[string]bool{"ok": true}, h.Control.RevokeShare(req.Context(), a.Principal, req.PathValue("shareId"), h.now())
	})
	h.account(r, "POST /api/v1/sessions/{id}/open-share", Account, true, func(req *http.Request, a Actor, raw []byte) (int, any, error) {
		if err := decode(raw, &struct{}{}); err != nil {
			return 0, nil, err
		}
		token, err := repo.OpenProjectShare(req.Context(), sessions.Viewer{UserID: a.Principal.UserID, SiteAdmin: a.SiteAdmin}, req.PathValue("id"), h.now())
		return 200, map[string]any{"ok": true, "viewToken": token}, err
	})
	r.Handle("POST /api/v1/public-shares/open", controlJSON, h.publicShare)
	h.registerPublicShares(r)
	h.registerIngest(r)
	for _, pattern := range []string{"GET /api/v1/machines/{id}/sessions/{sessionId}/archive", "GET /api/v1/machines/{id}/workspace-commands/{commandId}/archive", "PUT /api/v1/machines/{id}/sessions/{sessionId}/archive"} {
		r.HandleHTTP(pattern, h.sessionArchive)
	}
}

func (h *Handler) startSession(r *http.Request, a Actor, raw []byte) (int, any, error) {
	var in struct {
		AutomationTargetScope string `json:"automationTargetScope,omitempty"`

		AutoApprove          bool              `json:"autoApprove,omitempty"`
		AutomationScopes     []string          `json:"automationScopes,omitempty"`
		Worktree             bool              `json:"worktree,omitempty"`
		Cwd                  string            `json:"cwd"`
		Title                string            `json:"title"`
		ModelID              string            `json:"modelId,omitempty"`
		ConfigOptions        map[string]string `json:"configOptions,omitempty"`
		MachineID            string            `json:"machineId"`
		HarnessID            string            `json:"harnessId"`
		ProjectID            string            `json:"projectId"`
		WorkspaceID          string            `json:"workspaceId"`
		ResumeSessionID      string            `json:"resumeSessionId,omitempty"`
		HandoffFromSessionID string            `json:"handoffFromSessionId,omitempty"`
		HandoffUpToSequence  int64             `json:"handoffUpToSequence,omitempty"`
		HandoffMode          string            `json:"handoffMode,omitempty"`
	}
	if err := decode(raw, &in); err != nil {
		return 0, nil, err
	}
	var scopes *[]string
	if in.AutomationScopes != nil {
		if len(in.AutomationScopes) != 1 || in.AutomationScopes[0] != "automation_config" {
			return 0, nil, invalid("Interactive sessions may only request automation_config.")
		}
		scopes = &in.AutomationScopes
		switch in.AutomationTargetScope {
		case "", "personal":
		case "project":
			if in.ProjectID == "" {
				return 0, nil, invalid("Project configuration requires a projectId.")
			}
		case "global":
			if !a.SiteAdmin {
				return 0, nil, problem(403, "FORBIDDEN", "Global configuration requires a site administrator.")
			}
		default:
			return 0, nil, invalid("Invalid automationTargetScope.")
		}
	} else {
		in.AutomationTargetScope = ""
	}
	m, err := h.Control.Fleet.Machine(r.Context(), a.Principal.UserID, in.MachineID, h.now())
	if err != nil {
		return 0, nil, err
	}
	cluster := m.Kind == "kubernetes_cluster" && !m.Revoked
	if !m.Online && !cluster {
		return 0, nil, problem(409, "MACHINE_OFFLINE", "The selected Node is offline.")
	}
	if in.HarnessID == "" || in.Cwd == "" {
		return 0, nil, invalid("Choose a harness and working directory.")
	}
	if in.HandoffMode != "" && in.HandoffMode != "handoff" && in.HandoffMode != "branch" || in.HandoffUpToSequence < 0 {
		return 0, nil, invalid("Invalid handoff mode or sequence.")
	}
	if in.HandoffFromSessionID != "" {
		source, err := h.Control.Sessions.View(r.Context(), h.Viewer(a, ""), in.HandoffFromSessionID, h.now())
		if err != nil {
			return 0, nil, err
		}
		if source.OwnerID != a.Principal.UserID || source.ProjectID != in.ProjectID || in.HandoffUpToSequence > source.LastSequence {
			return 0, nil, invalid("Choose an owned source session and a valid sequence in this project.")
		}
	} else if in.HandoffMode != "" || in.HandoffUpToSequence != 0 {
		return 0, nil, invalid("A handoff requires a source session.")
	}
	payload := map[string]any{"harnessId": in.HarnessID, "cwd": in.Cwd, "title": in.Title, "autoApprove": in.AutoApprove, "projectId": in.ProjectID}
	if in.ResumeSessionID != "" {
		payload["resumeSessionId"] = in.ResumeSessionID
	}
	if in.ModelID != "" {
		payload["modelId"] = in.ModelID
	}
	if len(in.ConfigOptions) != 0 {
		payload["configOptions"] = in.ConfigOptions
	}
	id := newID("session_")
	var expectedPath, source string
	if in.Worktree {
		if !m.AIBRuntime {
			return 0, nil, problem(409, "WORKTREE_UNAVAILABLE", "The Node does not advertise worktree support.")
		}
		managed := false
		if in.WorkspaceID != "" {
			w, err := h.Control.Workspaces.Get(r.Context(), in.WorkspaceID, h.workspaceACL(a))
			if err != nil {
				return 0, nil, err
			}
			managed = len(w.BootstrapManifest) > 0
		}
		expectedPath, source = m.WorktreePath(in.Cwd, id, managed), in.Cwd
		payload["worktree"], payload["locationMode"] = true, "attached"
		if managed {
			payload["locationMode"] = "managed"
		}
	}
	endpoint := ""
	if m.AIBRuntime {
		endpoint = m.ControllerURL
		if endpoint == "" {
			endpoint = h.security.publicOrigin
		}
		if endpoint == "" {
			return 0, nil, invalid("The Node must report controllerUrl before using the session runtime.")
		}
	}
	result, err := h.Control.StartSession(r.Context(), a.Principal, sessions.Start{ID: id, DeferredCluster: cluster, OwnerID: a.Principal.UserID, ProjectID: in.ProjectID, MachineID: in.MachineID, HarnessID: in.HarnessID, WorkspaceID: in.WorkspaceID, Target: sessions.Instance{MachineID: m.ID, InstanceID: m.InstanceID}, Details: sessions.Details{
		AutoApprove: in.AutoApprove, AutomationScopes: scopes, AutomationTargetScope: in.AutomationTargetScope, Worktree: in.Worktree, WorktreeSourceCwd: source, Cwd: in.Cwd, Title: in.Title, ModelID: in.ModelID, ConfigOptions: in.ConfigOptions,
		HandoffFromSessionID: in.HandoffFromSessionID, HandoffUpToSequence: in.HandoffUpToSequence, HandoffMode: in.HandoffMode,
	}, OpenPayload: payload, RuntimeEndpoint: endpoint, ExpectedWorktreePath: expectedPath}, h.now())
	return 201, result, err
}

func (h *Handler) readSession(r *http.Request, a Actor, _ []byte) (int, any, error) {
	result, err := h.Control.Sessions.View(r.Context(), h.Viewer(a, r.Header.Get("X-Share-View-Token")), r.PathValue("id"), h.now())
	return 200, result, err
}

func (h *Handler) sessionEvents(r *http.Request, a Actor, _ []byte) (int, any, error) {
	after, err := queryInt(r, "after", 0)
	if err != nil {
		return 0, nil, err
	}
	limit, err := queryInt(r, "limit", 200)
	if err != nil || limit == 0 || limit > 500 {
		return 0, nil, invalid("limit must be between 1 and 500.")
	}
	page, err := h.Control.Sessions.Events(r.Context(), h.Viewer(a, r.Header.Get("X-Share-View-Token")), r.PathValue("id"), after, int(limit), h.now())
	return 200, page, err
}

func (h *Handler) sessionCommand(kind string) Endpoint {
	return func(r *http.Request, a Actor, raw []byte) (int, any, error) {
		var payload map[string]any
		if err := json.Unmarshal(raw, &payload); err != nil || payload == nil {
			return 0, nil, invalid("Expected a JSON object.")
		}
		switch kind {
		case "permission":
			var in struct {
				RequestID string `json:"requestId"`
				OptionID  string `json:"optionId"`
			}
			if err := decode(raw, &in); err != nil {
				return 0, nil, err
			}
			if strings.HasPrefix(in.RequestID, "devperm_") {
				changes, err := h.Control.Sessions.ResolveDeviceApproval(r.Context(), a.Principal.UserID, r.PathValue("id"), in.RequestID, in.OptionID, false, h.now())
				if err == nil {
					h.changes(r, changes)
				}
				return 200, map[string]bool{"ok": true}, err
			}
			command, changes, err := h.Control.Sessions.Permission(r.Context(), a.Principal.UserID, r.PathValue("id"), in.RequestID, in.OptionID, false, h.now())
			if err == nil {
				h.changes(r, changes)
			}
			return 202, map[string]any{"commandId": command.ID}, err
		case "interrupt", "close":
			payload = nil
		case "set_auto_approve":
			if _, ok := payload["autoApprove"].(bool); !ok {
				return 0, nil, invalid("autoApprove must be a boolean.")
			}
		}
		value, cmd, changes, err := h.Control.Sessions.RequestCommand(r.Context(), a.Principal.UserID, r.PathValue("id"), kind, payload, h.now())
		if err == nil {
			h.changes(r, changes)
			if kind == "close" && cmd.ID == "" {
				return 200, map[string]any{"session": value}, nil
			}
		}
		switch kind {
		case "message", "interrupt", "permission", "close":
			return 202, map[string]any{"commandId": cmd.ID}, err
		default:
			return 200, map[string]any{"session": value}, err
		}
	}
}

func (h *Handler) publicShare(w http.ResponseWriter, r *http.Request, raw []byte) {
	if err := h.BrowserRequest(r, true, false); err != nil {
		api.WriteError(w, err)
		return
	}
	var in publicViewer
	if err := decode(raw, &in); err != nil {
		api.WriteError(w, err)
		return
	}
	if in.ShareToken == "" {
		api.WriteError(w, missing())
		return
	}
	value, err := h.Control.Sessions.OpenPublicShare(r.Context(), in.ShareToken, "public:"+in.VisitorID, h.now())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	in.ViewToken = value.ViewToken
	result, err := h.publicHistory(r, in)
	if err == nil {
		result["share"], result["viewToken"] = value.Share, value.ViewToken
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, 200, result, err)
}

func (h *Handler) sessionArchive(w http.ResponseWriter, r *http.Request) {
	n, err := h.Node(r)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	node := sessions.Node{Instance: sessions.Instance{MachineID: n.MachineID, InstanceID: n.InstanceID}, Token: n.Token}
	repo := h.Control.Sessions
	ctx, id := r.Context(), r.PathValue("sessionId")
	if r.Method == http.MethodPut {
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, sessions.MaxArchiveBytes))
		if err != nil {
			api.WriteError(w, problem(413, "ARCHIVE_TOO_LARGE", "Session archives must be at most 32 MiB."))
			return
		}
		changes, err := repo.PutArchive(ctx, node, id, b, h.now())
		if err == nil {
			h.changes(r, changes)
		}
		respond(w, 200, map[string]bool{"ok": true}, err)
		return
	}
	var body []byte
	if id != "" {
		body, err = repo.Archive(ctx, node, id)
	} else {
		body, err = repo.WorkspaceArchive(ctx, node, r.PathValue("commandId"))
	}
	if err != nil {
		api.WriteError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(body)
}
