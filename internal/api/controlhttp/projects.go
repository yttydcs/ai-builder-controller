package controlhttp

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control/identity"
	"github.com/ai-builder/controller/internal/control/workspaces"
)

func newID(prefix string) string {
	var value [16]byte
	rand.Read(value[:])
	return prefix + hex.EncodeToString(value[:])
}

func (h *Handler) registerProjects(r api.Registrar) {
	ids := h.Control.Identity
	h.account(r, "GET /api/v1/project-templates", Account, false, func(req *http.Request, _ Actor, _ []byte) (int, any, error) {
		items := []ProjectTemplateSummary{}
		if h.ProjectTemplates != nil {
			items = h.ProjectTemplates.List()
		}
		return 200, map[string]any{"templates": items}, nil
	})
	h.account(r, "GET /api/v1/projects", Account, false, func(req *http.Request, a Actor, _ []byte) (int, any, error) {
		items, err := ids.Projects(req.Context(), a.Principal.UserID)
		return 200, map[string]any{"projects": items}, err
	})
	h.account(r, "POST /api/v1/projects", Account, true, func(req *http.Request, a Actor, raw []byte) (int, any, error) {
		var in struct {
			identity.ProjectConfig
			InitialLocations []identity.Location `json:"initialLocations"`
			TemplateID       string              `json:"templateId"`
		}
		if err := decode(raw, &in); err != nil {
			return 0, nil, err
		}
		templateID := strings.TrimSpace(in.TemplateID)
		if templateID != "" && templateID != "blank" {
			if h.ProjectTemplates == nil {
				return 0, nil, problem(503, "KERNEL_STORE_UNAVAILABLE", "Project templates are unavailable.")
			}
			if err := h.ProjectTemplates.Validate(templateID); err != nil {
				return 0, nil, err
			}
		}
		project, err := ids.CreateProject(req.Context(), a.Principal, in.ProjectConfig, h.now())
		if err != nil {
			return 0, nil, err
		}
		for _, location := range in.InitialLocations {
			if _, _, err := h.addProjectLocation(req, a, project.ID, location); err != nil {
				return 0, nil, err
			}
		}
		if templateID != "" && templateID != "blank" {
			if err := h.ProjectTemplates.Apply(req.Context(), a.Principal.UserID, project.ID, templateID); err != nil {
				return 0, nil, err
			}
		}
		return 201, project, nil
	})
	h.account(r, "GET /api/v1/projects/{id}", Account, false, h.project)
	h.account(r, "PATCH /api/v1/projects/{id}", ProjectAdmin, true, func(req *http.Request, a Actor, raw []byte) (int, any, error) {
		ctx := req.Context()
		id := req.PathValue("id")
		project, err := ids.Project(ctx, a.Principal, id, h.now())
		if err != nil {
			return 0, nil, err
		}
		if err = decode(raw, &project.ProjectConfig); err != nil {
			return 0, nil, err
		}
		if err = ids.UpdateProject(ctx, a.Principal, id, project.ProjectConfig, h.now()); err != nil {
			return 0, nil, err
		}
		h.changed(req, "project", id)
		project, err = ids.Project(ctx, a.Principal, id, h.now())
		return 200, project, err
	})
	h.account(r, "POST /api/v1/projects/{id}/locations", ProjectAdmin, true, func(req *http.Request, a Actor, raw []byte) (int, any, error) {
		var location identity.Location
		if err := decode(raw, &location); err != nil {
			return 0, nil, err
		}
		location, created, err := h.addProjectLocation(req, a, req.PathValue("id"), location)
		if !created {
			return 200, location, err
		}
		return 201, location, err
	})
	h.account(r, "POST /api/v1/projects/{id}/locations/{locationId}/remove", ProjectAdmin, true, func(req *http.Request, a Actor, _ []byte) (int, any, error) {
		return 200, map[string]bool{"ok": true}, ids.RemoveLocation(req.Context(), a.Principal, req.PathValue("id"), req.PathValue("locationId"), h.now())
	})
	h.account(r, "POST /api/v1/projects/{id}/bound-devices", ProjectAdmin, true, func(req *http.Request, a Actor, raw []byte) (int, any, error) {
		var b identity.DeviceBinding
		if err := decode(raw, &b); err != nil {
			return 0, nil, err
		}
		b.OwnerID = a.Principal.UserID
		return 201, b, ids.BindDevice(req.Context(), a.Principal, req.PathValue("id"), b, h.now())
	})
	h.account(r, "POST /api/v1/projects/{id}/bound-devices/{deviceId}/remove", ProjectAdmin, true, func(req *http.Request, a Actor, _ []byte) (int, any, error) {
		return 200, map[string]bool{"ok": true}, ids.UnbindDevice(req.Context(), a.Principal, req.PathValue("id"), req.PathValue("deviceId"), h.now())
	})
	h.account(r, "PATCH /api/v1/projects/{id}/members/{userId}", ProjectAdmin, true, func(req *http.Request, a Actor, raw []byte) (int, any, error) {
		var in struct {
			Role identity.Role `json:"role"`
		}
		if err := decode(raw, &in); err != nil {
			return 0, nil, err
		}
		err := ids.SetMemberRole(req.Context(), a.Principal, req.PathValue("id"), req.PathValue("userId"), in.Role, h.now())
		return 200, map[string]bool{"ok": true}, err
	})
	h.account(r, "POST /api/v1/projects/{id}/members/{userId}/remove", ProjectAdmin, true, func(req *http.Request, a Actor, _ []byte) (int, any, error) {
		return 200, map[string]bool{"ok": true}, h.Control.RemoveMember(req.Context(), a.Principal, req.PathValue("id"), req.PathValue("userId"), h.now())
	})
	h.account(r, "POST /api/v1/projects/{id}/invitations", ProjectAdmin, true, func(req *http.Request, a Actor, raw []byte) (int, any, error) {
		var in struct {
			identity.Invitation
			ExpiresInSeconds int `json:"expiresInSeconds"`
		}
		if err := decode(raw, &in); err != nil {
			return 0, nil, err
		}
		in.ProjectID = req.PathValue("id")
		now := h.now()
		if !in.Permanent {
			if in.ExpiresInSeconds == 0 {
				in.ExpiresInSeconds = 86400
			}
			if in.ExpiresInSeconds < 1 || in.ExpiresInSeconds > 365*86400 {
				return 0, nil, invalid("Invalid invitation duration.")
			}
			expires := now.Add(time.Duration(in.ExpiresInSeconds) * time.Second)
			in.ExpiresAt = &expires
		}
		invite, secret, err := ids.IssueInvitation(req.Context(), a.Principal, in.Invitation, now)
		return 201, map[string]any{"invitation": invite, "inviteToken": secret}, err
	})
	h.account(r, "POST /api/v1/projects/{id}/invitations/{invitationId}/revoke", ProjectAdmin, true, func(req *http.Request, a Actor, _ []byte) (int, any, error) {
		return 200, map[string]bool{"ok": true}, ids.RevokeInvitation(req.Context(), a.Principal, req.PathValue("id"), req.PathValue("invitationId"), h.now())
	})
	h.account(r, "POST /api/v1/invitations/accept", Account, true, func(req *http.Request, a Actor, raw []byte) (int, any, error) {
		var in struct {
			InviteToken string `json:"inviteToken"`
		}
		if err := decode(raw, &in); err != nil {
			return 0, nil, err
		}
		id, err := ids.AcceptInvitation(req.Context(), a.Principal, in.InviteToken, h.now())
		if err != nil {
			return 0, nil, err
		}
		project, err := ids.Project(req.Context(), a.Principal, id, h.now())
		return 200, map[string]any{"ok": true, "project": project}, err
	})
	h.account(r, "GET /api/v1/system-settings", Account, false, func(req *http.Request, _ Actor, _ []byte) (int, any, error) {
		settings, err := ids.Settings(req.Context())
		return 200, map[string]any{"settings": settings}, err
	})
	h.account(r, "PUT /api/v1/system-settings", SiteAdmin, true, func(req *http.Request, a Actor, raw []byte) (int, any, error) {
		var in struct {
			ExpectedVersion int64           `json:"expectedVersion"`
			NodeUpdate      json.RawMessage `json:"nodeUpdate"`
		}
		if err := decode(raw, &in); err != nil {
			return 0, nil, err
		}
		current, err := ids.Settings(req.Context())
		if err != nil {
			return 0, nil, err
		}
		if err = decode(in.NodeUpdate, &current.NodeUpdate); err != nil {
			return 0, nil, err
		}
		settings, err := ids.UpdateSettings(req.Context(), a.Principal, in.ExpectedVersion, current.NodeUpdate, h.now())
		return 200, map[string]any{"settings": settings}, err
	})
}

func (h *Handler) addProjectLocation(req *http.Request, a Actor, project string, location identity.Location) (identity.Location, bool, error) {
	location.ProjectID, location.ID, location.CreatedAt = project, newID("loc_"), h.now()
	machine, err := h.Control.Fleet.Machine(req.Context(), a.Principal.UserID, location.MachineID, h.now())
	if err != nil {
		return location, false, err
	}
	ctx := req.Context()
	name := location.Name
	if name == "" {
		name = "Main"
	}
	item := workspaces.Record{OwnerID: a.Principal.UserID, Workspace: workspaces.Workspace{
		ID: newID("ws_"), Kind: "main", Name: name, ProjectID: project,
		SourceLocationID: location.ID, MachineID: machine.ID,
	}}
	if location.Mode == "managed" {
		if len(machine.Roots) == 0 || machine.Roots[0] == "" {
			return location, false, invalid("Configure a machine root first.")
		}
		p, err := h.Control.Identity.Project(ctx, a.Principal, project, h.now())
		if err != nil {
			return location, false, err
		}
		if p.RepoManifest == nil {
			return location, false, invalid("Configure a project repository manifest first.")
		}
		item.BootstrapManifest, err = json.Marshal(p.RepoManifest)
		if err != nil {
			return location, false, err
		}
		if location.Cwd == "" {
			location.Cwd = strings.TrimRight(machine.Roots[0], "/\\") + "/.aib-managed/" + project + "/" + location.ID
			if machine.OS == "windows" {
				location.Cwd = strings.ReplaceAll(location.Cwd, "/", "\\")
			}
		}
	}
	for _, root := range machine.Roots {
		if contract.MachinePathWithin(location.Cwd, root, machine.OS == "windows") {
			existing, err := h.Control.Identity.EnsureLocation(ctx, a.Principal, location, machine.OS == "windows", h.now())
			if err != nil {
				return location, false, err
			}
			if existing.ID != location.ID {
				return existing, false, nil
			}
			item.Path = location.Cwd
			item, err = h.Control.Workspaces.CreateLocation(ctx, item, h.workspaceACL(a), h.now())
			if err != nil {
				return location, false, err
			}
			if location.Mode == "managed" {
				_, err = h.workspaceQueue(req, a, item, workspaces.Prepare, nil)
			} else {
				h.changed(req, "workspace", item.ID)
			}
			return location, true, err
		}
	}
	return location, false, problem(403, "ROOT_DENIED", "Use a directory within the owned Node roots.")
}

func (h *Handler) project(r *http.Request, a Actor, _ []byte) (int, any, error) {
	ids := h.Control.Identity
	ctx, id := r.Context(), r.PathValue("id")
	project, err := ids.Project(ctx, a.Principal, id, h.now())
	if err != nil {
		return 0, nil, err
	}
	members, err := ids.Members(ctx, a.Principal.UserID, id)
	if err != nil {
		return 0, nil, err
	}
	locations, err := ids.Locations(ctx, a.Principal, id, h.now())
	if err != nil {
		return 0, nil, err
	}
	invitations, err := ids.Invitations(ctx, a.Principal.UserID, id)
	if err != nil {
		return 0, nil, err
	}
	bindings, err := ids.DeviceBindings(ctx, a.Principal, id, h.now())
	return 200, map[string]any{"project": project, "members": members, "locations": locations, "invitations": invitations, "boundDevices": bindings}, err
}
