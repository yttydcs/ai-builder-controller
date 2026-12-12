package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/api/controlhttp"
	"github.com/ai-builder/controller/internal/api/messaginghttp"
	"github.com/ai-builder/controller/internal/capabilities/messaging"
	"github.com/ai-builder/controller/internal/capabilities/scripts"
	"github.com/ai-builder/controller/internal/capabilities/tables"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control/identity"
	"github.com/ai-builder/controller/internal/control/sessions"
	"github.com/ai-builder/controller/internal/kernel"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

func tokenScope(actor controlhttp.Actor, t identity.PAT, scope, project string) bool {
	if !actor.PAT {
		return true
	}
	switch scope {
	case "system":
		return actor.SiteAdmin && (t.IncludeGlobal || t.AllScopes)
	case "project":
		return t.AllScopes || slices.Contains(t.ProjectIDs, project)
	case "personal":
		return true
	}
	return false
}

func (a *App) messaging(c Config, h *controlhttp.Handler, r api.Registrar, sc *scripts.Store, k *kernel.Store, seal, unseal func([]byte) ([]byte, error)) error {
	if c.DisableMessaging {
		messaginghttp.Register(r, func() *messaging.Store { return nil }, nil)
		return nil
	}
	m := messagePorts{app: a, config: c, scripts: sc, kernel: k}
	db, err := messaging.Open(a.data, c.AllowPrivateMessageEndpoints, c.Now, m.ports(h, seal, unseal))
	if err != nil {
		return err
	}
	m.store, a.messageStore = db, db
	messaginghttp.Register(r, func() *messaging.Store { return db }, func(req *http.Request, pattern string, body []byte) (int, any, error) {
		return m.request(h, req, pattern, body)
	})
	db.Start()
	a.shutdown = append(a.shutdown, db.Close)
	return nil
}

type messagePorts struct {
	app     *App
	config  Config
	scripts *scripts.Store
	store   *messaging.Store
	kernel  *kernel.Store
}

func (m *messagePorts) request(h *controlhttp.Handler, req *http.Request, pattern string, body []byte) (int, any, error) {
	ctx := req.Context()
	actor, t, err := modulePAT(req, h, "messages")
	var source sessions.Session
	var runtimeSecret string
	user := actor.Principal.UserID
	if value, ok := strings.CutPrefix(req.Header.Get("Authorization"), "Bearer asess_"); ok && strings.Contains(pattern, "/sessions/") {
		runtimeSecret = "asess_" + value
		source, err = m.app.control.Sessions.Runtime(ctx, runtimeSecret)
		if err == nil {
			err = m.app.caseModule(ctx, source, "messages", req.Method != http.MethodGet && req.Method != http.MethodHead)
		}
		user = source.OwnerID
	}
	if err != nil {
		if pattern == "GET /api/v1/messages/email-actions/{token}" {
			return m.store.EmailAction(ctx, messaging.Actor{}, messaginghttp.Request(req, pattern, body))
		}
		return 0, nil, err
	}
	roles, err := m.app.roles(ctx, user)
	if err != nil {
		return 0, nil, err
	}
	write := !actor.PAT || t.Mode == "write"
	if req.Method != http.MethodGet && req.Method != http.MethodHead && !write {
		return 0, nil, messagingDenied()
	}
	if actor.PAT && !t.AllowDelete && (req.Method == http.MethodDelete || strings.HasSuffix(pattern, "/delete")) {
		return 0, nil, messagingDenied()
	}
	role := func(scope, owner, project string) string {
		if source.CaseExecution != nil && (project != source.ProjectID || scope == "system") {
			return ""
		}
		if !tokenScope(actor, t, scope, project) {
			return ""
		}
		return roleFor(user, actor.SiteAdmin, roles, scope, owner, project)
	}
	a := messaging.Actor{UserID: user, Write: write, PAT: actor.PAT, Scopes: t.Scopes, Role: role, Visible: func(scope, project string) messaging.SourceAccess {
		v := messaging.SourceAccess{Projects: []string{}, Personal: (scope == "" || scope == "personal") && role("personal", user, "") != "", System: (scope == "" || scope == "system") && role("system", user, "") != ""}
		for id := range roles {
			if (scope == "" || scope == "project") && (project == "" || project == id) && role("project", "", id) != "" {
				v.Projects = append(v.Projects, id)
			}
		}
		return v
	}}
	if runtimeSecret != "" {
		a.Session = &messaging.SessionOrigin{ID: source.ID, CaseID: source.CaseID}
		a.CurrentSession = func() (messaging.SessionOrigin, error) {
			current, err := m.app.control.Sessions.Runtime(ctx, runtimeSecret)
			return messaging.SessionOrigin{ID: current.ID, CaseID: current.CaseID}, err
		}
	}
	input := messaginghttp.Request(req, pattern, body)
	target := func(ctx context.Context, src messaging.EventSource, sub messaging.EventSubscription) (string, error) {
		asset, err := m.asset(ctx, m.app.data, sub)
		if err != nil {
			return "", err
		}
		if role(asset.Scope, asset.Owner, asset.Project) == "" || asset.Scope != src.Scope || asset.Project != src.ProjectID {
			return "", messagingDenied()
		}
		return asset.Name, nil
	}
	switch {
	case strings.Contains(pattern, "/messages/routes") || pattern == "GET /api/v1/messages/topology":
		return m.store.Routes(ctx, a, input, messaging.RouteHooks{
			CanBindSession: func(id, project, scope string) bool {
				v, err := m.app.canReadSession(ctx, user, id, m.config.Now())
				actual := messageSessionScope(v.Session)
				return err == nil && v.ProjectID == project && (scope == "" || scope == actual) && role(actual, v.OwnerID, project) != "" &&
					(v.OwnerID == user || roles[project] == "owner" || roles[project] == "admin")
			},
			SourceVisible: func(kind, id string, route messaging.MessageRoute) bool {
				switch kind {
				case "resident_agent", "script", "table":
					asset, err := m.asset(ctx, m.app.data, messaging.EventSubscription{TargetKind: kind, TargetID: id})
					return err == nil && asset.Scope == route.Scope && asset.Project == route.ProjectID && role(asset.Scope, asset.Owner, asset.Project) != ""
				case "machine":
					if route.Scope == "project" {
						return false
					}
					if id == "all" {
						return true
					}
					device, err := m.app.control.Fleet.Machine(ctx, user, id, m.config.Now())
					return err == nil && role(route.Scope, device.OwnerID, route.ProjectID) != ""
				default:
					if route.Scope != "personal" {
						return false
					}
					if id == "all" {
						return true
					}
					var owned bool
					err := m.app.state.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_res_records WHERE id=$1 AND record->>'kind'='device_resource'
                         AND record->>'ownerId'=$2)`, id, user).Scan(&owned)
					return err == nil && owned
				}
			},
			SourceAsset: func(ctx context.Context, kind, id string) (messaging.MessageTargetAsset, error) {
				return m.asset(ctx, m.app.data, messaging.EventSubscription{TargetKind: kind, TargetID: id})
			},
			UserExists:    func(id string) bool { _, err := m.app.control.Identity.User(ctx, id); return err == nil },
			ProjectMember: func(id, project string) bool { return m.app.scopeAccess(ctx, id, project, false) == nil },
			Target:        target, Names: func(context.Context, *messaging.MessageRoute) {},
		})
	case strings.Contains(pattern, "/messages/events/"):
		return m.store.Trace(ctx, a, input.ID, func(ctx context.Context, target *messaging.EventDelivery) error {
			if target.TargetKind == "session" {
				view, err := m.app.canReadSession(ctx, user, target.TargetID, m.config.Now())
				if err == nil && role(messageSessionScope(view.Session), view.OwnerID, view.ProjectID) != "" {
					target.TargetName = view.Title
				}
				return nil
			}
			item, err := m.asset(ctx, m.app.data, messaging.EventSubscription{TargetKind: target.TargetKind, TargetID: target.TargetID})
			if err == nil && role(item.Scope, item.Owner, item.Project) != "" {
				target.TargetName = item.Name
			}
			return nil
		})
	case strings.Contains(pattern, "/messages/email-actions/"):
		return m.store.EmailAction(ctx, a, input)
	case strings.Contains(pattern, "/messages/identity-bindings"):
		return m.store.Identities(ctx, a, input)
	case strings.Contains(pattern, "/messages/runs"):
		return m.store.Runs(ctx, a, input, func(_ context.Context, in messaging.MessageBatchInput) (string, []messaging.MessageWorkItem, error) {
			return m.snapshotTable(req, actor, t, in)
		})
	case strings.Contains(pattern, "/messages/interactions"):
		return m.store.Interactions(ctx, a, input, func(_ context.Context, items []messaging.MessageInteraction) ([]messaging.MessageInteraction, error) {
			for i := range items {
				items[i].CanRespond = write && items[i].OwnerID == user
			}
			return items, nil
		})
	case strings.Contains(pattern, "/channels"):
		return m.store.Channels(ctx, a, input)
	case strings.Contains(pattern, "/sessions/"):
		return m.store.EmitAgentMessage(ctx, a, input, func(id string) (messaging.AgentSession, error) {
			session, err := m.app.canReadSession(ctx, user, id, m.config.Now())
			if err != nil {
				return messaging.AgentSession{}, err
			}
			if session.OwnerID != user || runtimeSecret != "" && source.ID != session.ID {
				return messaging.AgentSession{}, messagingDenied()
			}
			scope := session.ResidentScope
			if scope == "" {
				scope = "personal"
				if session.ProjectID != "" {
					scope = "project"
				}
			}
			return messaging.AgentSession{Snapshot: messaging.OutboxSnapshot{SessionID: session.ID, OwnerID: session.OwnerID, ProjectID: session.ProjectID, Title: session.Title, Scope: scope, ResidentID: session.ResidentID}}, nil
		})
	default:
		return m.store.Sources(ctx, a, input, messaging.SourceHooks{Target: target, StandardTable: func(ctx context.Context, source messaging.EventSource) (int, any, error) {
			return m.standardMessageTable(ctx, a, roles, source)
		}})
	}
}

func (m *messagePorts) asset(ctx context.Context, db pgutil.DB, sub messaging.EventSubscription) (messaging.MessageTargetAsset, error) {
	switch sub.TargetKind {
	case "table":
		if m.app.tableStore == nil {
			return messaging.MessageTargetAsset{}, unavailable()
		}
		t, err := tables.LoadTable(ctx, m.app.tableStore.Pg, sub.TargetID, false)
		return messaging.MessageTargetAsset{Name: t.Name, Owner: t.OwnerID, Scope: t.Scope, Project: t.ProjectID}, err
	case "channel":
		c, err := messaging.LoadChannel(ctx, db, sub.TargetID, false)
		return messaging.MessageTargetAsset{Name: c.Name, Scope: c.Scope, Owner: c.OwnerID, Project: c.ProjectID, Channel: c}, err
	case "script":
		s, err := scripts.Load(ctx, db, sub.TargetID, false)
		return messaging.MessageTargetAsset{Name: s.Name, Scope: s.Scope, Owner: s.OwnerID, Project: s.ProjectID, ScriptAuthor: s.AuthorizedBy}, err
	case "resident_agent":
		a, err := m.app.control.Sessions.Resident(ctx, sub.TargetID)
		return messaging.MessageTargetAsset{Name: a.Details.Name, Scope: a.Scope, Owner: a.OwnerID, Project: a.ProjectID}, err
	default:
		return messaging.MessageTargetAsset{}, unavailable()
	}
}

func (m *messagePorts) ports(h *controlhttp.Handler, seal, unseal func([]byte) ([]byte, error)) messaging.Control {
	a, c := m.app, m.config
	base := context.Background()
	isAdmin := func(id string) bool { u, err := a.control.Identity.User(base, id); return err == nil && u.IsSiteAdmin }
	return messaging.Control{
		AttachmentLimit: func() int64 { return c.MaxAssetBytes },
		MailAssets:      m.saveMailAssets,
		EmailApprover: func(ctx context.Context, address string, item messaging.MessageInteraction) (string, error) {
			var user string
			err := a.state.QueryRow(ctx, `SELECT id FROM aib_cp_users WHERE email=lower(btrim($1))`, address).Scan(&user)
			if errors.Is(err, pgx.ErrNoRows) {
				return "", nil
			}
			if err != nil {
				return "", err
			}
			allowed, open, err := m.interactionAccess(ctx, user, item)
			if !allowed || !open {
				return "", err
			}
			return user, err
		},
		EmailView: m.interactionAccess,
		ResolveBinding: func(ctx context.Context, provider, app, id string) (string, error) {
			var user string
			err := a.data.QueryRow(ctx, `SELECT user_id FROM aib_identity_bindings WHERE provider=$1 AND app_id=$2 AND external_id=$3 AND revoked_at IS NULL AND verified_via IN ('bot_code','oauth')`, provider, app, id).Scan(&user)
			if err != nil {
				return "", err
			}
			_, err = a.control.Identity.User(ctx, user)
			return user, err
		},
		WithResponse: func(ctx context.Context, id messaging.ResponseIdentity, interaction string, work func(messaging.MessageInteraction, messaging.ResponseSession) (int, any, error)) (int, any, error) {
			if id.PAT {
				return 0, nil, messagingDenied()
			}
			if id.AppID != "" {
				var user string
				err := a.data.QueryRow(ctx, `SELECT user_id FROM aib_identity_bindings WHERE provider='feishu' AND app_id=$1 AND external_id=$2
                AND revoked_at IS NULL AND (verified_via='bot_code' AND feishu_ws_verified OR verified_via='oauth')`, id.AppID, id.OpenID).Scan(&user)
				if err != nil || user != id.UserID {
					return 0, nil, messagingDenied()
				}
			}
			item, err := messaging.LoadMessageInteraction(ctx, a.data, interaction)
			if err != nil {
				return 0, nil, err
			}
			allowed, _, err := m.interactionAccess(ctx, id.UserID, item)
			if err != nil {
				return 0, nil, err
			}
			return work(item, messaging.ResponseSession{Allowed: allowed && !strings.HasPrefix(item.RequestRef, "devperm_"),
				Submit: func(in messaging.ResponseSubmission) (messaging.SubmissionResult, error) {
					return m.submitInteraction(ctx, in, id)
				}})
		},
		Seal: seal, Unseal: unseal, SigningKey: c.AdminToken, PublicOrigin: c.PublicOrigin, Decode: api.DecodeJSON, StrictDecode: api.DecodeJSON, ValidUUID: api.ValidUUIDKey, AuthFence: &sync.RWMutex{},
		DeliverSession: m.deliver,
		DeliverCase:    m.deliverCase, DeliverProtocol: m.deliverProtocol,
		DeliverTable: m.deliverTable,
		TargetAsset:  m.asset,
		AuthorizeDelivery: func(in messaging.DeliveryInput) error {
			user := in.Subscription.AuthorizedBy
			roles, err := a.roles(base, user)
			if err != nil {
				return err
			}
			if role := roleFor(user, isAdmin(user), roles, in.Asset.Scope, in.Asset.Owner, in.Asset.Project); role == "" || role == "viewer" {
				return messagingDenied()
			}
			return nil
		},
		ChannelContext:       m.channelContext,
		ReleaseInboxReceipt:  func(messaging.EventDelivery, string) {},
		FlushResidentChanges: m.flushResidents,
		FlushInboxes:         m.flushSessionOutbox,
		OutboxSnapshot:       func() []messaging.OutboxSnapshot { return nil },
		AcknowledgeOutbox:    func(map[string]map[string]bool) error { return nil },
		ChannelProofAllowed: func(id string, c messaging.MessageChannel) bool {
			return c.OwnerID == id || c.Scope == "system" && isAdmin(id)
		},
		SiteAdmin: isAdmin, SiteAdmins: func() []string {
			rows, err := a.state.Query(base, `SELECT id FROM aib_cp_users WHERE is_site_admin ORDER BY id`)
			if err != nil {
				return nil
			}
			ids, _ := pgx.CollectRows(rows, pgx.RowTo[string])
			return ids
		},
		WriteBack: m.writeBackItem,
		Script: func(ctx context.Context, db pgutil.DB, id string, lock bool) (messaging.Script, error) {
			d, err := scripts.Load(ctx, db, id, lock)
			return messaging.Script{ID: d.ID, Name: d.Name, Scope: d.Scope, ProjectID: d.ProjectID, OwnerID: d.OwnerID, Version: d.Version, AuthorizedBy: d.AuthorizedBy, ConcurrencyPolicy: d.ConcurrencyPolicy,
				Enqueue: func(ctx context.Context, tx pgx.Tx, x messaging.ScriptLaunch) (string, func(), error) {
					run, err := m.scripts.EnqueueScript(ctx, tx, d, scripts.RunInput{Input: x.Input}, scripts.Origin{User: x.User, Kind: x.Kind, TriggerEvent: x.Trigger, RootEvent: x.Root, Hop: x.Hop, Scopes: x.Scopes, Bulk: x.Bulk}, nil)
					return run.ID, m.scripts.Signal, err
				}}, err
		},
		ScriptAuthorized: func(user string, d messaging.Script) bool {
			roles, err := a.roles(base, user)
			role := roleFor(user, isAdmin(user), roles, d.Scope, d.OwnerID, d.ProjectID)
			return err == nil && role != "" && role != "viewer"
		},
		CancelScripts: func(ctx context.Context, tx pgx.Tx, ids []string) error {
			return m.scripts.CancelScripts(ctx, tx, nil, "id=ANY($2)", "batch canceled", ids)
		},
		WakeScripts: m.scripts.Signal,
		ScriptOutcome: func(ctx context.Context, id string) (string, string, error) {
			run, err := scripts.LoadRun(ctx, a.data, id, false)
			return run.Status, run.ErrorMessage, err
		},
		ScriptStdout: m.scripts.RecentStdout,
	}
}

func (m *messagePorts) interactionAccess(ctx context.Context, user string, item messaging.MessageInteraction) (bool, bool, error) {
	if user != "" && (item.SubjectKind == "case" || item.SubjectKind == "draft") {
		return m.decisionAccess(ctx, user, item)
	}
	if user == "" || item.SubjectKind != "session" {
		return false, false, nil
	}
	if err := m.app.scopeAccess(ctx, user, item.ProjectID, true); err != nil {
		var issue *contract.Problem
		if errors.As(err, &issue) && (issue.Status == 403 || issue.Status == 404) {
			return false, false, nil
		}
		return false, false, err
	}
	if item.Scope == "system" {
		u, err := m.app.control.Identity.User(ctx, user)
		if err != nil || !u.IsSiteAdmin {
			return false, false, err
		}
	}
	if user != item.OwnerID {
		if item.ProjectID == "" || strings.HasPrefix(item.RequestRef, "devperm_") {
			return false, false, nil
		}
		rows, err := m.app.state.Query(ctx, `SELECT user_id FROM aib_cp_project_members WHERE project_id=$1 AND (role IN ('owner','admin') OR user_id=$2 AND role='editor')`, item.ProjectID, item.OwnerID)
		if err != nil {
			return false, false, err
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return false, false, err
		}
		allowed, err := m.store.AllowsRoutedResponse(ctx, user, item.SubjectID, item.ProjectID, ids, item)
		if err != nil || !allowed {
			return false, false, err
		}
	}
	if item.Status != "open" || item.ExpiresAt != nil && !item.ExpiresAt.After(m.config.Now()) || strings.HasPrefix(item.RequestRef, "devperm_") {
		return true, false, nil
	}
	if item.InteractionKind == "agent" {
		var live bool
		err := m.app.state.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_sessions WHERE id=$1 AND owner_id=$2 AND project_id=$3
            AND archived_at IS NULL AND status NOT IN('closed','error','interrupted'))`, item.SubjectID, item.OwnerID, item.ProjectID).Scan(&live)
		return true, live, err
	}
	var pending bool
	err := m.app.state.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_session_permissions p JOIN aib_cp_sessions s ON s.id=p.session_id
		WHERE p.session_id=$1 AND p.request_id=$2 AND s.owner_id=$3 AND s.archived_at IS NULL AND s.status IN('running','waiting_permission'))`,
		item.SubjectID, item.RequestRef, item.OwnerID).Scan(&pending)
	return true, pending, err
}

func (m *messagePorts) channelContext(id string, item messaging.MessageInteraction) messaging.ChannelContext {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var result messaging.ChannelContext
	if item.ID != "" {
		id = item.SubjectID
		_, result.Open, _ = m.interactionAccess(ctx, item.OwnerID, item)
	}
	if id != "" {
		_ = m.app.state.QueryRow(ctx, `SELECT coalesce(meta#>>'{session,caseId}',''),coalesce(meta#>>'{session,title}','') FROM aib_cp_sessions WHERE id=$1`, id).Scan(&result.CaseID, &result.Title)
	}
	return result
}

func (m *messagePorts) flushResidents(ctx context.Context) error {
	repo := m.app.control.Sessions
	rows, err := repo.PendingResidentChanges(ctx, 128)
	if err != nil {
		return err
	}
	for _, change := range rows {
		now := m.config.Now()
		err := pgx.BeginFunc(ctx, m.app.data, func(tx pgx.Tx) error {
			if change.DeletedAgentID != "" {
				return messaging.RetireResident(ctx, tx, change.DeletedAgentID, now)
			}
			if change.PreviousSessionID != "" {
				return messaging.RolloverConversation(ctx, tx, change.PreviousSessionID, change.SessionID)
			}
			return nil
		})
		if err != nil {
			return err
		}
		if _, err := repo.AcknowledgeResidentChange(ctx, change.ID, now); err != nil {
			return err
		}
	}
	return nil
}

func messageSessionScope(v sessions.Session) string {
	if v.ResidentScope != "" {
		return v.ResidentScope
	}
	if v.ProjectID != "" {
		return "project"
	}
	return "personal"
}

func (m *messagePorts) deliver(ctx context.Context, in messaging.DeliveryInput, release func()) (string, bool, error) {
	defer release()
	a := m.app
	target := in.Delivery.TargetID
	user := in.Subscription.AuthorizedBy
	if in.Subscription.TargetKind == "resident_agent" {
		resident, err := a.control.Sessions.Resident(ctx, in.Subscription.TargetID)
		if err != nil {
			return "", false, err
		}
		if resident.Scope != in.Source.Scope || resident.ProjectID != in.Source.ProjectID || resident.Scope == "personal" && resident.OwnerID != in.Source.OwnerID {
			return "", false, messagingDenied()
		}
		if !resident.Details.Enabled {
			return "", true, m.store.SkipEventDelivery(ctx, in.Delivery, "Resident agent is paused.")
		}
		target = resident.ActiveSessionID
	}
	if target == "" {
		return "", false, messaging.ErrInboxBackpressure
	}
	var entry sessions.InboxEntry
	err := pgutil.WithTransaction(ctx, a.state, func(ctx context.Context, tx pgx.Tx) error {
		var scope, project, owner string
		if err := tx.QueryRow(ctx, `SELECT coalesce(nullif(meta#>>'{session,residentScope}',''),
                CASE WHEN project_id='' THEN 'personal' ELSE 'project' END),project_id,owner_id FROM aib_cp_sessions WHERE id=$1`,
			target).Scan(&scope, &project, &owner); err != nil {
			return err
		}
		if scope != in.Source.Scope || project != in.Source.ProjectID || scope == "personal" && owner != in.Source.OwnerID {
			return messagingDenied()
		}
		if in.ThreadReply {
			if in.BoundVia != "oauth" && in.BoundVia != "bot_code" {
				return messagingDenied()
			}
			user = in.BoundUser
		}
		if user == "" || scope == "personal" && user != owner {
			return messagingDenied()
		}
		if err := lockMessagingScope(ctx, tx, user, scope, project); err != nil {
			return err
		}
		data, err := json.Marshal(in.Event)
		if err != nil {
			return err
		}
		var changes contract.CommittedChanges
		entry, changes, err = a.control.Sessions.EnqueueInboxTx(ctx, tx, target, in.Delivery.ID, sessions.InboxEntry{Kind: "message", Text: in.Event.Summary, Source: "messaging",
			SenderUserID: user, Attributes: data, RootEventID: in.Event.RootEventID, AutoHop: in.Event.HopCount}, m.config.Now())
		if err == nil {
			pgutil.AfterCommit(ctx, func() { a.control.Publish(changes) })
		}
		return err
	})
	if err == nil && in.Route.DeliveryClass == "conversation" && in.Source.ChannelID != "" && in.Delivery.IngressWSVerified {
		err = m.store.LinkResidentConversation(ctx, in.Source.ChannelID, in.Delivery.IngressAppID, target, in.Delivery.RouteTargetID, in.Event)
	}
	return entry.ID, false, err
}

func (m *messagePorts) flushSessionOutbox(ctx context.Context) error {
	var count int
	err := pgx.BeginFunc(ctx, m.app.data, func(tx pgx.Tx) error {
		var err error
		count, err = m.app.control.Sessions.ProjectMessageOutbox(ctx, tx, 128, func(row sessions.MessageOutboxRow) error {
			var item messaging.OutboxItem
			if err := json.Unmarshal(row.Payload, &item); err != nil {
				return err
			}
			snapshot := messaging.OutboxSnapshot{SessionID: row.SessionID, OwnerID: row.OwnerID, ProjectID: row.ProjectID, Title: row.Title, Scope: row.Scope, ResidentID: row.ResidentID}
			return m.store.ProjectOutboxItem(ctx, tx, snapshot, row.Scope, item)
		})
		return err
	})
	if err == nil && count > 0 {
		m.store.Signal()
	}
	return err
}

func (m *messagePorts) submitInteraction(ctx context.Context, in messaging.ResponseSubmission, id messaging.ResponseIdentity) (messaging.SubmissionResult, error) {
	item := in.Interaction
	var result messaging.SubmissionResult
	err := pgutil.WithTransaction(ctx, m.app.state, func(ctx context.Context, tx pgx.Tx) error {
		if err := lockMessagingScope(ctx, tx, id.UserID, item.Scope, item.ProjectID); err != nil {
			return err
		}
		if item.SubjectKind != "draft" && item.SubjectKind != "case" {
			var status string
			if err := tx.QueryRow(ctx, `SELECT status FROM aib_interactions WHERE id=$1 FOR UPDATE`, item.ID).Scan(&status); err != nil {
				return err
			}
			if status != "open" {
				result.Contended = true
				return nil
			}
		}
		var changes contract.CommittedChanges
		if item.SubjectKind == "case" || item.SubjectKind == "draft" {
			if e := m.decide(ctx, tx, in, id); e != nil {
				return e
			}
		} else if item.InteractionKind == "agent" {
			_, out, err := m.app.control.Sessions.EnqueueInboxTx(ctx, tx, item.SubjectID, "interaction_"+item.ID,
				sessions.InboxEntry{Kind: "message", Source: "interaction:" + item.ID, Text: in.Text, SenderUserID: id.UserID}, in.At)
			if err != nil {
				return err
			}
			changes = out
		} else {
			cmd, out, err := m.app.control.Sessions.PermissionFor(ctx, item.OwnerID, id.UserID, item.SubjectID, item.RequestRef, in.OptionID, in.Via, in.Via != "web", in.At)
			var problem *contract.Problem
			if errors.As(err, &problem) && problem.Code == "PERMISSION_NOT_PENDING" {
				result.Contended = true
				return nil
			}
			if err != nil {
				return err
			}
			result.CommandID, changes = cmd.ID, out
		}
		if err := messaging.UpdateMessageInteraction(ctx, tx, item.ID, "resolved", messaging.InteractionResolution{
			OptionID: in.OptionID, AnswerText: in.AnswerText, ActorUserID: id.UserID, Via: in.Via, CommandID: result.CommandID, ResolvedAt: in.At}); err != nil {
			return err
		}
		if err := m.store.RecordInteractionResponse(ctx, tx, item.ID, in.Key, id.UserID, in.Via, messaging.InteractionResponseChoice(in.OptionID, in.AnswerText), "won", result.CommandID); err != nil {
			return err
		}
		pgutil.AfterCommit(ctx, func() { m.app.control.Publish(changes) })
		return nil
	})
	return result, err
}
