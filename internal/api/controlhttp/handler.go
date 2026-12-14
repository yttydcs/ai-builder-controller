// Package controlhttp implements the control-plane wire protocol.
package controlhttp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/api/stream"
	"github.com/ai-builder/controller/internal/capabilities/resources"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control"
	"github.com/ai-builder/controller/internal/control/identity"
	"github.com/ai-builder/controller/internal/control/sessions"
	"github.com/jackc/pgx/v5"
)

type Config struct {
	Control           *control.Service
	Mutation          api.Mutation
	AdminToken        string
	PublicOrigin      string
	Origins           []string
	AllowInsecure     bool
	KnowledgeDisabled bool
	Now               func() time.Time
}

type Handler struct {
	presence              stream.Presence
	SynchronizeRelease    ReleaseSync
	knowledgeDisabled     bool
	Control               *control.Service
	mutation              api.Mutation
	security              browserSecurity
	now                   func() time.Time
	budget                *loginBudget
	Remote                *RemoteTransport
	NodeExtensions        NodeExtensions
	AccountResource       AccountResource
	CaptureAccount        AccountCapture
	ResourceSnapshot      LoadResourceSnapshot
	ConfigurationResource func(context.Context, string, string, bool) (resources.Record, error)
	RuntimeDevices        RuntimeDevices
	ReportAccountQuota    AccountQuotaReport
	AccountBindingMeta    AccountBindingMeta
	GitCredential         GitCredential
	WorkspaceCredentials  WorkspaceCredentials
	Assets                AssetLookup
	MessageReferences     ReferencedResources
	PrefetchReferences    PrefetchReferences
	PrefetchSkills        PrefetchSkills
	MessageSkills         MessageSkills
	MessageSkillsLock     func() func()
	ProjectTemplates      ProjectTemplates
}

type ProjectTemplateSummary struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Protocols   []string `json:"protocols"`
}

type ProjectTemplates interface {
	List() []ProjectTemplateSummary
	Validate(templateID string) error
	Apply(ctx context.Context, userID, projectID, templateID string) error
}

func New(c Config) *Handler {
	origins := make(map[string]bool, len(c.Origins))
	for _, origin := range c.Origins {
		origins[origin] = true
	}
	return &Handler{Control: c.Control, knowledgeDisabled: c.KnowledgeDisabled, mutation: c.Mutation, now: c.Now, budget: newLoginBudget(),
		security: browserSecurity{origins: origins, publicOrigin: c.PublicOrigin, allowInsecure: c.AllowInsecure, adminHash: digest([]byte(c.AdminToken))}}
}

func (h *Handler) Register(r api.Registrar) {
	h.registerAuth(r)
	h.registerProjects(r)
	h.registerFleet(r)
	h.registerFleetSync(r)
	h.registerClusters(r)
	h.registerSessions(r)
	h.registerAttachments(r)
	h.registerWorkspaces(r)
	h.registerReleases(r)
	h.registerRemote(r)
	h.registerResident(r)
	h.registerRuntime(r)
	h.registerRuntimeInventory(r)
	r.HandleHTTP("GET /api/v1/stream", h.Control.StreamHandler(h.AllowsOrigin, h.security.cookie).ServeHTTP)
}

var controlJSON = api.BodyPolicy{Limit: 1 << 20, EmptyObject: true, LimitMessage: "Request body exceeds 1 MiB.", ReadError: "Unable to read JSON body."}
var nodeJSON = api.BodyPolicy{Limit: 2 << 20, AllowGzip: true, EmptyObject: true, LimitMessage: "Request body exceeds 2 MiB.", ReadError: "Unable to read Node JSON body."}

type Actor struct {
	Principal identity.Principal
	Module    string
	Token     string
	PAT       bool
	SiteAdmin bool
}

type Endpoint func(*http.Request, Actor, []byte) (int, any, error)
type Scope int

const (
	Account Scope = iota
	ProjectEditor
	ProjectAdmin
	SessionOwner
	ResidentOwner
	MachineOwner
	SiteAdmin
)

func (h *Handler) account(r api.Registrar, pattern string, scope Scope, write bool, endpoint Endpoint) {
	h.accountWithLock(r, pattern, scope, write, nil, endpoint)
}

func (h *Handler) accountWithLock(r api.Registrar, pattern string, scope Scope, write bool, lock func() func(), endpoint Endpoint) {
	policy := api.BodyPolicy{}
	if write {
		policy = controlJSON
	}
	r.Handle(pattern, policy, func(w http.ResponseWriter, req *http.Request, raw []byte) {
		actor, err := h.Actor(req, "")
		if err != nil {
			api.WriteError(w, err)
			return
		}
		if !write {
			if scope == SiteAdmin && !actor.SiteAdmin {
				api.WriteError(w, adminRequired())
				return
			}
			status, body, err := endpoint(req, actor, raw)
			respond(w, status, body, err)
			return
		}
		response, err := func() (api.Response, error) {
			if lock != nil {
				defer lock()()
			}
			return h.mutation.Execute(req.Context(), req, actor.Principal.UserID, raw, h.now(),
				func(ctx context.Context, tx pgx.Tx) error { return h.requireScope(ctx, tx, req, actor, scope, raw) },
				func(ctx context.Context) (int, any, error) { return endpoint(req.WithContext(ctx), actor, raw) })
		}()
		if err == nil && req.Pattern == "POST /api/v1/device-resources/{id}/remote-sessions" {
			var out struct {
				Session struct {
					ID string `json:"id"`
				} `json:"session"`
			}
			if e := json.Unmarshal(response.Body, &out); e != nil {
				err = e
			} else {
				_, err = h.Remote.Repository.Session(req.Context(), actor.Principal.UserID, out.Session.ID, h.now())
			}
		}
		respond(w, response.Status, response.Body, err)
	})
}

func (h *Handler) requireScope(ctx context.Context, tx pgx.Tx, req *http.Request, actor Actor, scope Scope, raw []byte) error {
	ids := h.Control.Identity
	now := h.now()
	p := actor.Principal
	if err := ids.RequireTx(ctx, tx, p, actor.Module, now); err != nil {
		return err
	}
	id := req.PathValue("id")
	switch scope {
	case SiteAdmin:
		if !actor.SiteAdmin {
			return adminRequired()
		}
	case ProjectAdmin, ProjectEditor:
		role := identity.Editor
		if scope == ProjectAdmin {
			role = identity.Admin
		}
		_, err := ids.AuthorizeProjectWrite(ctx, tx, p, id, role, now)
		return err
	case SessionOwner:
		current, err := h.Control.Sessions.OwnedTx(ctx, tx, p.UserID, id)
		if err != nil {
			return err
		}
		if current.ProjectID != "" {
			_, err = ids.AuthorizeProjectWrite(ctx, tx, p, current.ProjectID, identity.Editor, now)
		}
		return err
	case ResidentOwner:
		var project, scope string
		err := tx.QueryRow(ctx, `SELECT project_id,record->>'scope' FROM aib_cp_resident_agents WHERE id=$1 AND owner_id=$2`, id, p.UserID).Scan(&project, &scope)
		if err == nil && scope == "system" && !actor.SiteAdmin {
			return adminRequired()
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return missing()
		}
		if err == nil && project != "" {
			_, err = ids.AuthorizeProjectWrite(ctx, tx, p, project, identity.Admin, now)
		}
		return err
	case MachineOwner:
		var found string
		err := tx.QueryRow(ctx, `SELECT id FROM aib_cp_machines WHERE id=$1 AND owner_id=$2`, id, p.UserID).Scan(&found)
		if errors.Is(err, pgx.ErrNoRows) {
			return missing()
		}
		return err
	}
	if isRemotePath(req.URL.Path) {
		if err := remoteTransport(req); err != nil {
			return err
		}
		if req.Header.Get("X-AIBuilder-Request") != "1" {
			return problem(403, "BROWSER_HEADER_REQUIRED", "Send X-AIBuilder-Request: 1.")
		}
	}
	if req.Pattern == "POST /api/v1/sessions" || req.Pattern == "POST /api/v1/workspaces" {
		var v struct {
			ProjectID string `json:"projectId"`
		}
		if err := json.Unmarshal(raw, &v); err != nil {
			return invalid("Invalid JSON body.")
		}
		if v.ProjectID != "" {
			_, err := ids.AuthorizeProjectWrite(ctx, tx, p, v.ProjectID, identity.Editor, now)
			return err
		}
	}
	return nil
}

func (h *Handler) Viewer(actor Actor, viewToken string) func(context.Context, pgx.Tx) (sessions.Viewer, error) {
	return func(ctx context.Context, tx pgx.Tx) (sessions.Viewer, error) {
		if actor.PAT {
			if err := h.Control.Identity.RequireTx(ctx, tx, actor.Principal, actor.Module, h.now()); err != nil {
				return sessions.Viewer{}, err
			}
			return sessions.Viewer{UserID: actor.Principal.UserID, ViewToken: viewToken}, nil
		}
		browser, err := h.Control.Identity.BrowserTx(ctx, tx, actor.Principal.CredentialID(), h.now())
		return sessions.Viewer{UserID: browser.UserID, SiteAdmin: browser.SiteAdmin, ViewToken: viewToken}, err
	}
}

func problem(status int, code contract.ErrorCode, message string) error {
	return contract.NewProblem(status, code, message)
}
func invalid(message string) error { return problem(400, "INVALID_ARGUMENT", message) }
func missing() error               { return problem(404, "NOT_FOUND", "The requested resource does not exist.") }
func adminRequired() error {
	return problem(403, "SITE_ADMIN_REQUIRED", "This action requires the site administrator.")
}
func unavailable() error {
	return problem(503, "DATA_STORE_UNCONFIGURED", "The datastore is not configured.")
}
func digest(b []byte) string { value := sha256.Sum256(b); return hex.EncodeToString(value[:]) }
func decode(raw []byte, to any) error {
	if err := api.DecodeJSON(raw, to); err != nil {
		return invalid("Invalid JSON body: " + err.Error())
	}
	return nil
}
func respond(w http.ResponseWriter, status int, body any, err error) {
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, status, body)
}
func ok() (int, any, error) { return 200, map[string]bool{"ok": true}, nil }

func exactOrigin(value string) (*url.URL, error) {
	u, err := url.Parse(value)
	if err != nil || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		u.Scheme != "http" && u.Scheme != "https" || strings.ContainsAny(value, "\r\n") {
		return nil, invalid("Expected an exact HTTP(S) origin.")
	}
	return u, nil
}
