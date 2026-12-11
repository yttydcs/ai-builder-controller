package agentplatform

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func messageDBError(err error) error {
	if err == nil {
		return nil
	}
	var api *apiError
	if errors.As(err, &api) {
		return api
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch {
		case strings.HasPrefix(pg.Code, "22"):
			return invalid("The message contains data PostgreSQL cannot store.")
		case pg.Code == "23503":
			return missing()
		}
	}
	return problem(503, "MESSAGE_STORE_UNAVAILABLE", "The messaging datastore is unavailable.")
}

func messageForbidden() error {
	return problem(403, "MESSAGE_FORBIDDEN", "Your current message access does not permit this action.")
}

func (s *Server) messageRoutes() {
	for _, pattern := range []string{
		"GET /api/v1/event-sources", "POST /api/v1/event-sources", "GET /api/v1/event-sources/{id}", "POST /api/v1/event-sources/{id}",
		"POST /api/v1/event-sources/{id}/delete", "POST /api/v1/event-sources/{id}/emit", "GET /api/v1/event-sources/{id}/events",
		"POST /api/v1/event-sources/{id}/create-standard-table", "GET /api/v1/events/{id}",
		"GET /api/v1/event-sources/{id}/subscriptions", "POST /api/v1/event-sources/{id}/subscriptions",
		"POST /api/v1/event-subscriptions/{id}", "POST /api/v1/event-subscriptions/{id}/delete",
		"GET /api/v1/event-deliveries", "POST /api/v1/event-deliveries/{id}/replay",
		"GET /api/v1/channels", "POST /api/v1/channels", "GET /api/v1/channels/{id}", "GET /api/v1/channels/{id}/sends", "POST /api/v1/channels/{id}",
		"POST /api/v1/channels/{id}/delete", "POST /api/v1/channels/{id}/send", "POST /api/v1/channels/{id}/test",
		"GET /api/v1/messages/routes", "POST /api/v1/messages/routes", "GET /api/v1/messages/routes/{id}",
		"POST /api/v1/messages/routes/{id}", "POST /api/v1/messages/routes/{id}/delete",
		"PATCH /api/v1/messages/routes/{id}", "DELETE /api/v1/messages/routes/{id}",
		"GET /api/v1/messages/topology",
		"GET /api/v1/messages/events/{id}/trace",
		"GET /api/v1/messages/runs", "POST /api/v1/messages/runs", "GET /api/v1/messages/runs/{id}",
		"POST /api/v1/messages/runs/{id}/pause", "POST /api/v1/messages/runs/{id}/resume", "POST /api/v1/messages/runs/{id}/cancel",
		"POST /api/v1/messages/runs/{id}/retry-failed",
		"GET /api/v1/messages/email-actions/{token}", "POST /api/v1/messages/email-actions/{token}",
		"GET /api/v1/messages/identity-bindings", "POST /api/v1/messages/identity-bindings",
		"POST /api/v1/messages/identity-bindings/{id}/delete", "POST /api/v1/messages/identity-bindings/challenge",
		"POST /api/v1/sessions/{id}/emit-event", "POST /api/v1/sessions/{id}/messages/emit",
		"GET /api/v1/messages/interactions", "POST /api/v1/messages/interactions/{id}/respond",
	} {
		s.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if s.messages == nil {
				writeError(w, problem(503, "DATA_STORE_UNCONFIGURED", "Configure PostgreSQL to use messages."))
				return
			}
			raw, err := s.readScriptBody(w, r)
			if err != nil {
				writeError(w, err)
				return
			}
			s.store.mu.Lock()
			var a moduleIdentity
			if pattern == "POST /api/v1/messages/email-actions/{token}" {
				a, err = s.emailConfirmationIdentity(&s.store.state, r)
			} else {
				a, err = s.scopedModuleIdentity(&s.store.state, r, "messages")
			}
			s.store.mu.Unlock()
			if err != nil && pattern != "GET /api/v1/messages/email-actions/{token}" {
				writeError(w, err)
				return
			}
			if strings.Contains(pattern, "/email-actions/") {
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Referrer-Policy", "no-referrer")
			}
			if (r.Method == http.MethodPost || r.Method == http.MethodPatch || r.Method == http.MethodDelete) && !a.canWrite() {
				writeError(w, messageForbidden())
				return
			}
			if (r.Method == http.MethodDelete || strings.HasSuffix(pattern, "/delete")) && a.token != nil && !a.token.AllowDelete {
				writeError(w, messageForbidden())
				return
			}
			if r.Method == http.MethodPatch || r.Method == http.MethodDelete || r.Method == http.MethodPost && (pattern == "POST /api/v1/event-sources/{id}/delete" ||
				pattern == "POST /api/v1/channels/{id}/delete" || strings.HasPrefix(pattern, "POST /api/v1/messages/routes") ||
				strings.HasSuffix(pattern, "/subscriptions") || strings.HasPrefix(pattern, "POST /api/v1/event-subscriptions/") ||
				pattern == "POST /api/v1/messages/identity-bindings/{id}/delete") {
				s.authFence.Lock()
				defer s.authFence.Unlock()
			}
			if r.URL.Query().Get("scope") == "system" {
				if err := s.authorizeMessageScope(a, "system", ""); err != nil {
					writeError(w, err)
					return
				}
			}
			status, data, err := s.dispatchMessageAPI(r, a, pattern, raw)
			if err != nil {
				var api *apiError
				if pattern == "POST /api/v1/messages/interactions/{id}/respond" && errors.As(err, &api) &&
					(api.code == "SESSION_OWNER_REQUIRED" || api.code == "WEB_CONFIRMATION_REQUIRED") {
					detail := map[string]string{"code": api.code, "message": api.message}
					writeJSON(w, api.status, map[string]any{"code": api.code, "message": api.message, "error": detail})
					return
				}
				writeError(w, messageDBError(err))
				return
			}
			writeJSON(w, status, data)
		})
	}
	s.mux.HandleFunc("POST /api/v1/hooks/{id}", s.handleMessageHook)
}

func defaultMessageScope(project string) string {
	if project != "" {
		return "project"
	}
	return "personal"
}

func sessionMessageScope(rec *sessionRecord) string {
	if rec.Session.ResidentScope == "system" {
		return "system"
	}
	return defaultMessageScope(rec.Session.ProjectID)
}

func (a moduleIdentity) messageRole(st *state, scope, owner, project string) string {
	if scope == "system" {
		if project == "" && a.run == nil && a.systemAssetAccess(st) {
			return "admin"
		}
		return ""
	}
	if scope != defaultMessageScope(project) || a.systemRuntime(st) {
		return ""
	}
	return a.scriptRole(st, owner, project)
}

func (s *Server) messageRole(a moduleIdentity, scope, owner, project string) string {
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	return a.messageRole(&s.store.state, scope, owner, project)
}

func (s *Server) authorizeMessageScope(a moduleIdentity, scope, project string) error {
	if scope == "system" && s.messageRole(a, scope, a.userID, project) == "" {
		return siteAdminRequired()
	}
	return nil
}

func messageScope(scope, project string) (string, error) {
	if scope == "" {
		scope = defaultMessageScope(project)
	}
	if (scope == "personal" || scope == "system") && project == "" || scope == "project" && safeID(project) {
		return scope, nil
	}
	return "", invalid("Use system or personal scope without a projectId, or project scope with a projectId.")
}

type messageSourceInput struct {
	Scope       string  `json:"scope"`
	ProjectID   string  `json:"projectId"`
	Name        *string `json:"name"`
	Description *string `json:"description"`
}

func (s *Server) dispatchMessageAPI(r *http.Request, a moduleIdentity, pattern string, raw []byte) (int, any, error) {
	ctx, id := r.Context(), r.PathValue("id")
	db := s.messages.pg
	switch {
	case strings.Contains(pattern, "/messages/routes") || pattern == "GET /api/v1/messages/topology":
		return s.dispatchRouteAPI(r, a, pattern, raw)
	case pattern == "GET /api/v1/messages/events/{id}/trace":
		return s.messageTrace(ctx, a, id)
	case pattern == "POST /api/v1/sessions/{id}/emit-event" || pattern == "POST /api/v1/sessions/{id}/messages/emit":
		return s.emitAgentMessage(r, a, raw)
	case strings.Contains(pattern, "/messages/identity-bindings"):
		return s.messageIdentityBindings(r, a, pattern, raw)
	case strings.Contains(pattern, "/messages/runs"):
		return s.messageRunsAPI(r, a, pattern, raw)
	case strings.Contains(pattern, "/messages/email-actions/"):
		return s.messageEmailActionAPI(r, a)
	case strings.Contains(pattern, "/messages/interactions"):
		return s.dispatchInteractionAPI(r, a, pattern, raw)
	case strings.Contains(pattern, "/channels"):
		return s.dispatchChannelAPI(r, a, pattern, raw)
	case pattern == "GET /api/v1/event-deliveries":
		scope, project := r.URL.Query().Get("scope"), r.URL.Query().Get("projectId")
		if (scope != "" || project != "") && !(scope == "project" && project == "") {
			var err error
			scope, err = messageScope(scope, project)
			if err != nil {
				return 0, nil, err
			}
			if s.messageRole(a, scope, a.userID, project) == "" {
				return 0, nil, messageForbidden()
			}
		}
		sources, err := s.visibleMessageSourcesInScope(ctx, a, false, scope, project)
		if err != nil {
			return 0, nil, err
		}
		list, err := listEventDeliveries(ctx, db, sources, r.URL.Query().Get("eventId"), r.URL.Query().Get("sourceId"), r.URL.Query().Get("subscriptionId"), messageLimit(r))
		return 200, map[string]any{"deliveries": list}, err
	case pattern == "POST /api/v1/event-deliveries/{id}/replay":
		return s.replayDelivery(ctx, a, id)
	case strings.Contains(pattern, "/event-subscriptions/"):
		sub, err := loadSubscription(ctx, db, id)
		if err != nil {
			return 0, nil, err
		}
		src, err := loadEventSource(ctx, db, sub.SourceID)
		if err != nil {
			return 0, nil, err
		}
		if err = s.authorizeSubscriptionEdit(a, src, sub); err != nil {
			return 0, nil, err
		}
		return s.changeSubscription(ctx, a, src, sub, raw, strings.HasSuffix(pattern, "/delete"))
	case pattern == "GET /api/v1/events/{id}":
		e, err := loadPlatformEvent(ctx, db, id)
		if err != nil {
			return 0, nil, err
		}
		src, err := loadEventSource(ctx, db, e.SourceID)
		if err != nil {
			return 0, nil, err
		}
		if s.messageRole(a, src.Scope, src.OwnerID, src.ProjectID) == "" {
			return 0, nil, missing()
		}
		e.SourceName = src.Name
		list, err := listEventDeliveries(ctx, db, []string{src.ID}, e.ID, "", "", 200)
		return 200, map[string]any{"event": e, "deliveries": list}, err
	}
	if id == "" {
		if r.Method == "GET" {
			project := r.URL.Query().Get("projectId")
			scope, err := messageScope(r.URL.Query().Get("scope"), project)
			if err != nil {
				return 0, nil, err
			}
			if err := s.authorizeMessageScope(a, scope, project); err != nil {
				return 0, nil, err
			}
			if s.messageRole(a, scope, a.userID, project) == "" {
				return 0, nil, messageForbidden()
			}
			rows, err := db.Query(ctx, sourceSelect+" WHERE s.deleted_at IS NULL AND s.project_id=$1 AND s.scope=$3 AND ($3<>'personal' OR s.owner_id=$2) ORDER BY s.created_at DESC,s.id", project, a.userID, scope)
			if err != nil {
				return 0, nil, err
			}
			sources, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (EventSource, error) { return scanEventSource(r) })
			return 200, map[string]any{"sources": sources}, err
		}
		var in messageSourceInput
		if err := decodeBody(raw, &in); err != nil {
			return 0, nil, err
		}
		scope, err := messageScope(in.Scope, in.ProjectID)
		if err != nil {
			return 0, nil, err
		}
		if err := s.authorizeMessageScope(a, scope, in.ProjectID); err != nil {
			return 0, nil, err
		}
		if !editable(s.messageRole(a, scope, a.userID, in.ProjectID)) {
			return 0, nil, messageForbidden()
		}
		id, err := newID("evsrc_")
		if err != nil {
			return 0, nil, err
		}
		now := s.now()
		src := EventSource{ID: id, Scope: scope, ProjectID: in.ProjectID, OwnerID: a.userID, Kind: "custom", CreatedAt: now, UpdatedAt: now}
		if err := applySourceInput(&src, in); err != nil {
			return 0, nil, err
		}
		err = insertEventSource(ctx, db, src)
		return 201, map[string]any{"source": src}, err
	}
	src, err := loadEventSource(ctx, db, id)
	if err != nil {
		return 0, nil, err
	}
	if err := s.authorizeMessageScope(a, src.Scope, src.ProjectID); err != nil {
		return 0, nil, err
	}
	role := s.messageRole(a, src.Scope, src.OwnerID, src.ProjectID)
	if role == "" {
		return 0, nil, missing()
	}
	canEdit := a.canWrite() && (manageable(role) || editable(role) && src.OwnerID == a.userID)
	canEmit := a.canWrite() && editable(role)
	switch pattern {
	case "GET /api/v1/event-sources/{id}":
		src, err = scanEventSource(db.QueryRow(ctx, sourceSelect+" WHERE s.id=$1 AND s.deleted_at IS NULL", id))
		if err != nil {
			return 0, nil, err
		}
		list, err := s.listSubscriptions(ctx, src.ID)
		return 200, map[string]any{"source": src, "permissions": map[string]bool{"canEdit": canEdit, "canEmit": canEmit}, "subscriptions": list}, err
	case "POST /api/v1/event-sources/{id}":
		if !canEdit {
			return 0, nil, messageForbidden()
		}
		var in messageSourceInput
		if err := decodeBody(raw, &in); err != nil {
			return 0, nil, err
		}
		if err := applySourceInput(&src, in); err != nil {
			return 0, nil, err
		}
		if _, err = db.Exec(ctx, "UPDATE aib_event_sources SET name=$2,description=$3,updated_at=$4 WHERE id=$1", id, src.Name, src.Description, s.now()); err != nil {
			return 0, nil, err
		}
		src, err = scanEventSource(db.QueryRow(ctx, sourceSelect+" WHERE s.id=$1 AND s.deleted_at IS NULL", id))
		return 200, map[string]any{"source": src}, err
	case "POST /api/v1/event-sources/{id}/delete":
		if !canEdit {
			return 0, nil, messageForbidden()
		}
		if src.ChannelID != "" {
			return 0, nil, conflict("Remove the associated channel to delete this source.")
		}
		err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
			return retireMessageAssets(ctx, tx, id, "", s.now())
		})
		if err == nil {
			s.messages.refreshConsumerIndexAfterWrite(ctx)
		}
		return 200, map[string]bool{"ok": true}, err
	case "POST /api/v1/event-sources/{id}/emit":
		if !canEmit {
			return 0, nil, messageForbidden()
		}
		var in eventEmitInput
		if err := decodeBody(raw, &in); err != nil {
			return 0, nil, err
		}
		in.Summary = strings.TrimSpace(in.Summary)
		if !validEventSeverity(in.Severity) {
			return 0, nil, invalid("Severity must be warning, error or critical.")
		}
		if in.Summary == "" || strings.ContainsRune(in.Summary, 0) || strings.ContainsRune(in.DedupKey, 0) {
			return 0, nil, invalid("Provide an event summary and a valid deduplication key.")
		}
		in.allowedScopes = a.allowedScopes()
		hop, root := 0, ""
		if a.run != nil {
			hop = a.run.HopCount + 1
			root, err = s.scriptRunRoot(ctx, db, *a.run)
		} else if a.session != nil {
			s.store.mu.Lock()
			if session := runtimeSource(&s.store.state, r); session != nil {
				hop, root = session.AutoHopCount+1, session.AutoRootEventID
				in.allowedScopes = sessionAutomationScopes(session)
				if !allowsModule(in.allowedScopes, "messages") {
					err = runtimeModuleDenied()
				}
			} else {
				err = memoryUnauthorized()
			}
			s.store.mu.Unlock()
		}
		if err != nil {
			return 0, nil, err
		}
		e, dedup, err := s.persistMessageEvent(ctx, src, in, hop, root)
		status := 201
		if dedup {
			status = 200
		} else if err == nil && a.session != nil {
			s.publishSessionResourceActivity(a.session.Session.ID, sessionResourceActivity{"event", "sent", e.ID, src.Name, src.Scope, src.ProjectID,
				map[string]any{"sourceId": src.ID, "summary": activityText(e.Summary, 120)}})
		}
		return status, map[string]any{"event": e, "deduplicated": dedup}, err
	case "GET /api/v1/event-sources/{id}/events":
		rows, err := db.Query(ctx, "SELECT "+eventFields+" FROM aib_events WHERE source_id=$1 AND scope=$3 ORDER BY created_at DESC,id LIMIT $2", id, messageLimit(r), src.Scope)
		if err != nil {
			return 0, nil, err
		}
		list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (PlatformEvent, error) {
			e, err := scanPlatformEvent(row)
			e.SourceName = src.Name
			return e, err
		})
		return 200, map[string]any{"events": list}, err
	case "GET /api/v1/event-sources/{id}/subscriptions":
		subs, err := s.listSubscriptions(ctx, id)
		return 200, map[string]any{"subscriptions": subs}, err
	case "POST /api/v1/event-sources/{id}/subscriptions":
		if !canEmit {
			return 0, nil, messageForbidden()
		}
		return s.changeSubscription(ctx, a, src, EventSubscription{}, raw, false)
	case "POST /api/v1/event-sources/{id}/create-standard-table":
		if !canEmit {
			return 0, nil, messageForbidden()
		}
		return s.createStandardMessageTable(ctx, a, src)
	}
	return 0, nil, missing()
}

func applySourceInput(src *EventSource, in messageSourceInput) error {
	assignScriptField(&src.Name, in.Name)
	assignScriptField(&src.Description, in.Description)
	src.Name = strings.TrimSpace(src.Name)
	if !label(src.Name, 200) || src.Name == "" || strings.ContainsRune(src.Description, 0) {
		return invalid("Provide a valid event source name and description.")
	}
	return nil
}

func (s *Server) eventRoot(ctx context.Context, db tableDB, id string) (root string, err error) {
	if id == "" {
		return "", nil
	}
	err = db.QueryRow(ctx, "SELECT root_event_id FROM aib_events WHERE id=$1", id).Scan(&root)
	if errors.Is(err, pgx.ErrNoRows) {
		return id, nil
	}
	return
}

func (s *Server) scriptRunRoot(ctx context.Context, db tableDB, run ScriptRun) (string, error) {
	if run.RootEventID != "" {
		return run.RootEventID, nil
	}
	return s.eventRoot(ctx, db, run.TriggerEventID)
}

func messageLimit(r *http.Request) int {
	n, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if n <= 0 {
		return 50
	}
	return min(n, 200)
}

func (s *Server) visibleMessageSources(ctx context.Context, a moduleIdentity, includeDeleted bool) ([]string, error) {
	return s.visibleMessageSourcesInScope(ctx, a, includeDeleted, "", "")
}

func (s *Server) visibleMessageSourcesInScope(ctx context.Context, a moduleIdentity, includeDeleted bool, scope, project string) ([]string, error) {
	projects := []string{}
	s.store.mu.Lock()
	st := &s.store.state
	for id := range tableProjectRoles(st, a.userID) {
		if (scope == "" || scope == "project" && (project == "" || id == project)) && a.messageRole(st, "project", "", id) != "" {
			projects = append(projects, id)
		}
	}
	personal := (scope == "" || scope == "personal") && a.messageRole(st, "personal", a.userID, "") != ""
	system := (scope == "" || scope == "system") && a.messageRole(st, "system", a.userID, "") != ""
	s.store.mu.Unlock()
	rows, err := s.messages.pg.Query(ctx, "SELECT id FROM aib_event_sources WHERE ($4 OR deleted_at IS NULL) AND (($1 AND scope='personal' AND project_id='' AND owner_id=$2) OR (scope='project' AND project_id=ANY($3)) OR ($5 AND scope='system' AND project_id=''))",
		personal, a.userID, projects, includeDeleted, system)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

func listEventDeliveries(ctx context.Context, db tableDB, sources []string, event, src, sub string, limit int) ([]EventDelivery, error) {
	rows, err := db.Query(ctx, "SELECT "+deliveryFields+` FROM aib_event_deliveries WHERE source_id=ANY($1)
 AND ($2='' OR event_id=$2) AND ($3='' OR source_id=$3) AND ($4='' OR subscription_id=$4)
 ORDER BY created_at DESC,id LIMIT $5`, sources, event, src, sub, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (EventDelivery, error) { d, err := scanDelivery(r); return d.wire(), err })
}

func (s *Server) listSubscriptions(ctx context.Context, id string) ([]EventSubscription, error) {
	rows, err := s.messages.pg.Query(ctx, "SELECT "+subscriptionFields+" FROM aib_event_subscriptions WHERE source_id=$1 ORDER BY created_at,id", id)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (EventSubscription, error) { return scanSubscription(r) })
}

func (s *Server) authorizeSubscriptionEdit(a moduleIdentity, src EventSource, sub EventSubscription) error {
	if err := s.authorizeMessageScope(a, src.Scope, src.ProjectID); err != nil {
		return err
	}
	role := s.messageRole(a, src.Scope, src.OwnerID, src.ProjectID)
	if role == "" {
		return missing()
	}
	if !editable(role) || sub.authorizedBy != a.userID && !manageable(role) {
		return messageForbidden()
	}
	return nil
}

func (s *Server) replayDelivery(ctx context.Context, a moduleIdentity, id string) (int, any, error) {
	db := s.messages.pg
	d, err := scanDelivery(db.QueryRow(ctx, "SELECT "+deliveryFields+" FROM aib_event_deliveries WHERE id=$1", id))
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil, missing()
	}
	if err != nil {
		return 0, nil, err
	}
	src, err := loadEventSource(ctx, db, d.SourceID)
	if err != nil {
		return 0, nil, err
	}
	var sub EventSubscription
	switch {
	case d.RouteTargetID != "":
		target, route, err := s.loadRouteTarget(ctx, db, d.RouteTargetID)
		if err != nil {
			return 0, nil, err
		}
		if err := s.authorizeMessageScope(a, route.Scope, route.ProjectID); err != nil {
			return 0, nil, err
		}
		role := s.messageRole(a, route.Scope, route.OwnerID, route.ProjectID)
		if !manageable(role) && !(editable(role) && route.OwnerID == a.userID) {
			return 0, nil, messageForbidden()
		}
		sub = target.asSubscription(route, src.ID)
	case d.ingressAppID != "":
		if !editable(s.messageRole(a, src.Scope, src.OwnerID, src.ProjectID)) {
			return 0, nil, messageForbidden()
		}
		sub = EventSubscription{Enabled: true, TargetKind: "session"}
	default:
		sub, err = loadSubscription(ctx, db, d.SubscriptionID)
		if err != nil {
			return 0, nil, err
		}
		if err = s.authorizeSubscriptionEdit(a, src, sub); err != nil {
			return 0, nil, err
		}
	}
	if err := authorizeSubscriptionModule(a, sub.TargetKind); err != nil {
		return 0, nil, err
	}
	if !sub.Enabled || sub.Status == "paused_auth" {
		return 0, nil, conflict("Enable and authorize the subscription before replaying the delivery.")
	}
	d, err = scanDelivery(db.QueryRow(ctx, `UPDATE aib_event_deliveries SET status='pending',attempts=0,next_retry_at=$2,updated_at=$2,last_error='',allowed_scopes=$3
 WHERE id=$1 AND status IN ('failed','paused_auth') RETURNING `+deliveryFields, id, s.now(), intersectModuleScopes(d.allowedScopes, a.allowedScopes())))
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil, conflict("Only failed or authorization-paused deliveries can be replayed.")
	}
	if err == nil {
		s.messages.signal()
		s.messages.signalBulk()
	}
	return 200, map[string]any{"delivery": d.wire()}, err
}
