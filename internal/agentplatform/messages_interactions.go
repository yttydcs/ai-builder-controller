package agentplatform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type InteractionResolution struct {
	AnswerText  string    `json:"answerText,omitempty"`
	OptionID    string    `json:"optionId,omitempty"`
	ActorUserID string    `json:"actorUserId,omitempty"`
	ActorName   string    `json:"actorName,omitempty"`
	Via         string    `json:"via,omitempty"`
	CommandID   string    `json:"commandId,omitempty"`
	ResolvedAt  time.Time `json:"resolvedAt,omitempty"`
}

type MessageInteraction struct {
	ID              string                 `json:"id"`
	Scope           string                 `json:"scope"`
	ProjectID       string                 `json:"projectId,omitempty"`
	OwnerID         string                 `json:"ownerId"`
	SubjectKind     string                 `json:"subjectKind"`
	SubjectID       string                 `json:"subjectId"`
	SubjectName     string                 `json:"subjectName,omitempty"`
	RequestRef      string                 `json:"requestRef"`
	Title           string                 `json:"title"`
	Summary         string                 `json:"summary"`
	Details         map[string]any         `json:"details,omitempty"`
	Options         []PermissionOptionMeta `json:"options"`
	Status          string                 `json:"status"` // open | resolved | expired | canceled | superseded
	Resolution      *InteractionResolution `json:"resolution,omitempty"`
	Version         int64                  `json:"version"`
	CanRespond      bool                   `json:"canRespond"`
	ExpiresAt       *time.Time             `json:"expiresAt,omitempty"`
	CreatedAt       time.Time              `json:"createdAt"`
	interactionKind string
	eventType       string
	UpdatedAt       time.Time `json:"updatedAt"`
}

func permissionOptionExternalAllowed(requestID, optionID, kind string) bool {
	if strings.HasPrefix(requestID, "devperm_") {
		return false
	}
	lowerKind := strings.ToLower(strings.TrimSpace(kind))
	lowerID := strings.ToLower(strings.TrimSpace(optionID))
	if strings.Contains(lowerKind, "always") || strings.Contains(lowerID, "always") {
		return false
	}
	return true
}

func pendingPermissionExternalAllowed(record *sessionRecord, requestID, optionID string) bool {
	if meta, ok := record.PendingPermissionDetails[requestID]; ok {
		return slices.ContainsFunc(meta.Options, func(option PermissionOptionMeta) bool {
			return option.ID == optionID && option.ExternalAllowed && permissionOptionExternalAllowed(requestID, optionID, option.Kind)
		})
	}
	for _, event := range slices.Backward(record.Events) {
		if event.Type != "permission_request" || event.Data["requestId"] != requestID {
			continue
		}
		var request nativePermissionRequest
		return decodeMap(event.Data, &request) == nil && slices.ContainsFunc(request.Options, func(option nativePermissionOption) bool {
			kind := option.Kind
			return option.ID == optionID && (kind == "allow_once" || kind == "reject_once") && permissionOptionExternalAllowed(requestID, optionID, kind)
		})
	}
	return false
}

func (s *Server) appendSessionOutbox(r *sessionRecord, item SessionMessageOutbox) {
	if s.messages == nil || item.Key == "" {
		return
	}
	for i := range r.MessageOutbox {
		if r.MessageOutbox[i].Key == item.Key {
			r.MessageOutbox[i] = item
			return
		}
	}
	r.MessageOutbox = append(r.MessageOutbox, item)

}

func (s *Server) markSessionOutboxDirty() {
	if s.messages != nil {
		s.messages.outboxDirty.Store(true)
	}
}

// submitNativePermissionLocked is the single authoritative permission transition
// shared by POST /api/v1/sessions/{id}/permissions and POST /api/v1/messages/interactions/{id}/respond.
func (s *Server) submitNativePermissionLocked(st *state, record *sessionRecord, requestID, optionID, actorUserID, via string) (Command, error) {
	if !record.Session.Capabilities.Permissions {
		return Command{}, problem(422, "UNSUPPORTED", "The negotiated Harness does not support permission responses.")
	}
	options := record.PendingPermissions[requestID]
	found := false
	for _, option := range options {
		if option == optionID {
			found = true
			break
		}
	}
	if !found || (record.Session.Status != "waiting_permission" && record.Session.Status != "running") {
		return Command{}, conflict("This request is not awaiting that option, or a response has already been submitted.")
	}
	command, err := s.queue(st, record, "permission", map[string]any{"requestId": requestID, "optionId": optionID})
	if err != nil {
		return Command{}, err
	}
	record.PendingPermissions[requestID] = nil
	delete(record.PendingPermissionDetails, requestID)
	s.appendSessionOutbox(record, SessionMessageOutbox{
		Key:         "session:" + record.Session.ID + ":perm:" + requestID + ":submitted",
		Kind:        "permission_resolved",
		RequestID:   requestID,
		OptionID:    optionID,
		ActorUserID: actorUserID,
		Via:         via,
		CommandID:   command.ID,
		CreatedAt:   s.now().UTC(),
	})
	s.markSessionOutboxDirty()
	return command, nil
}

func (s *Server) runSessionOutbox(ctx context.Context) {
	d := s.messages
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	// Recover the durable backlog even if the process restarted before signaling.
	d.outboxDirty.Store(true)
	for {
		if ctx.Err() != nil {
			return
		}
		if d.indexDirty.Swap(false) {
			d.refreshConsumerIndexAfterWrite(ctx)
		}
		if d.outboxDirty.Swap(false) {
			if err := s.flushSessionOutbox(ctx); err != nil && ctx.Err() == nil {
				d.outboxDirty.Store(true)
				log.Print("could not flush session message outbox")
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-d.outboxWake:
		}
	}
}

func (s *Server) appendSessionCancellation(rec *sessionRecord) {
	rec.PendingPermissionDetails = nil
	if s.messages == nil {
		return
	}
	now := s.now().UTC()
	s.appendSessionOutbox(rec, SessionMessageOutbox{
		Key:  fmt.Sprintf("session:%s:cancel:%d:%d", rec.Session.ID, rec.eventCount(), now.UnixNano()),
		Kind: "session_cancel", CreatedAt: now,
	})
	s.markSessionOutboxDirty()
}

type pendingOutboxSnapshot struct {
	sessionID  string
	projectID  string
	ownerID    string
	title      string
	scope      string
	residentID string
	items      []SessionMessageOutbox
}

func (s *Server) flushSessionOutbox(ctx context.Context) error {
	if s.messages == nil || s.messages.pg == nil {
		return nil
	}
	s.messages.outboxMu.Lock()
	defer s.messages.outboxMu.Unlock()
	if err := s.flushResidentMessageChanges(ctx); err != nil {
		return err
	}
	s.flushHealthEvents(ctx)
	if err := s.flushEventInboxes(ctx); err != nil {
		return err
	}
	s.store.mu.Lock()
	var snapshots []pendingOutboxSnapshot
	for _, rec := range s.store.state.Sessions {
		if len(rec.MessageOutbox) == 0 {
			continue
		}
		items := make([]SessionMessageOutbox, len(rec.MessageOutbox))
		copy(items, rec.MessageOutbox)
		snapshots = append(snapshots, pendingOutboxSnapshot{
			sessionID:  rec.Session.ID,
			projectID:  rec.Session.ProjectID,
			ownerID:    rec.Session.OwnerID,
			title:      rec.Session.Title,
			scope:      sessionMessageScope(rec),
			residentID: rec.Session.ResidentAgentID,
			items:      items,
		})
	}
	s.store.mu.Unlock()
	if len(snapshots) == 0 {
		return nil
	}

	db := s.messages.pg
	processedKeys := map[string]map[string]bool{}
	var syncErr error
	for _, snap := range snapshots {
		scope := snap.scope
		for _, item := range snap.items {
			if err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
				return s.syncOutboxItemPG(ctx, tx, snap, scope, item)
			}); err != nil {
				syncErr = errors.Join(syncErr, err)
				break
			}
			if processedKeys[snap.sessionID] == nil {
				processedKeys[snap.sessionID] = map[string]bool{}
			}
			processedKeys[snap.sessionID][item.Key] = true
		}
	}

	if len(processedKeys) == 0 {
		return syncErr
	}
	s.messages.signal()
	s.messages.signalBulk()

	// Prune successfully projected outbox entries from runtime state.
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	next, err := cloneState(s.store.state)
	if err != nil {
		return err
	}
	changed := false
	for sid, keys := range processedKeys {
		rec := next.Sessions[sid]
		if rec == nil || len(rec.MessageOutbox) == 0 {
			continue
		}
		kept := rec.MessageOutbox[:0]
		for _, item := range rec.MessageOutbox {
			if !keys[item.Key] {
				kept = append(kept, item)
			} else {
				changed = true
			}
		}
		if len(kept) == 0 {
			rec.MessageOutbox = nil
		} else {
			rec.MessageOutbox = kept
		}
	}
	if !changed {
		return syncErr
	}
	return errors.Join(s.saveRuntimeState(next), syncErr)
}

func (s *Server) syncOutboxItemPG(ctx context.Context, db pgx.Tx, snap pendingOutboxSnapshot, scope string, item SessionMessageOutbox) error {
	now := item.CreatedAt
	if now.IsZero() {
		now = s.now().UTC()
		item.CreatedAt = now
	}
	switch item.Kind {
	case "permission_open":
		id, err := newID("intr_")
		if err != nil {
			return err
		}
		summary := item.Title
		if snap.title != "" && !strings.Contains(summary, snap.title) {
			summary = snap.title + " · " + item.Title
		}
		var interactionID string
		err = db.QueryRow(ctx, `INSERT INTO aib_interactions
 (id,scope,project_id,owner_id,subject_kind,subject_id,request_ref,title,summary,details,options,status,resolution,version,created_at,updated_at)
 VALUES($1,$2,$3,$4,'session',$5,$6,$7,$8,$9,$10,'open','{}',1,$11,$11)
 ON CONFLICT (subject_kind,subject_id,request_ref) DO UPDATE
 SET title=EXCLUDED.title,summary=EXCLUDED.summary,details=EXCLUDED.details,options=EXCLUDED.options,updated_at=GREATEST(aib_interactions.updated_at,EXCLUDED.updated_at)
 RETURNING id`,
			id, scope, snap.projectID, snap.ownerID, snap.sessionID, item.RequestID, item.Title, summary, jsonRawOrEmpty(item.Details), item.Options, now).Scan(&interactionID)
		if err != nil {
			return err
		}
		// Zero-Cost When Unobserved Gate: only emit external route deliveries if at least one active route observes this session!
		if s.messages.hasScopedConsumer(scope, "session", snap.sessionID, snap.projectID, snap.ownerID, "session.permission.requested") {
			_, err := s.emitSessionMessage(ctx, db, snap, scope, interactionID, "session.permission.requested", item, summary)
			return err
		}
		return nil

	case "session.turn.completed", "session.failed":
		observed := s.messages.hasScopedConsumer(scope, "session", snap.sessionID, snap.projectID, snap.ownerID, item.Kind) ||
			snap.residentID != "" && s.messages.hasScopedConsumer(scope, "resident_agent", snap.residentID, snap.projectID, snap.ownerID, item.Kind)
		if observed {
			if _, err := s.emitSessionMessage(ctx, db, snap, scope, "", item.Kind, item, item.Title); err != nil {
				return err
			}
		}
		if !observed && scope == "project" && item.Kind == "session.failed" {
			return s.emitHealthTx(ctx, db, healthEvent{scope: scope, project: snap.projectID, owner: snap.ownerID, kind: "project_health", ref: snap.projectID, eventType: item.Kind, severity: item.Severity, subjectKind: "session", subjectID: snap.sessionID, dedup: item.Key, root: item.RootEventID, hop: item.HopCount, scopes: item.AllowedScopes, details: map[string]any{"residentAgentId": snap.residentID, "details": item.Details}})
		}
		return nil
	case "session_cancel":
		_, err := db.Exec(ctx, `WITH changed AS (
 UPDATE aib_interactions SET status='canceled', resolution=$3, version=version+1, updated_at=$2
 WHERE subject_kind='session' AND subject_id=$1 AND status='open' AND created_at<=$2 RETURNING id
 ) UPDATE aib_channel_sends SET card_retry_at=$2 WHERE op IN ('send','reply') AND provider_message_id<>'' AND provider_app_id<>''
 AND interaction_id IN (SELECT id FROM changed)`, snap.sessionID, now, InteractionResolution{Via: "system", ResolvedAt: now})
		return err
	case "permission_resolved", "permission_canceled":
		targetStatus := "resolved"
		if item.Kind == "permission_canceled" {
			targetStatus = "canceled"
		}
		res := InteractionResolution{
			OptionID:    item.OptionID,
			AnswerText:  item.AnswerText,
			ActorUserID: item.ActorUserID,
			Via:         item.Via,
			CommandID:   item.CommandID,
			ResolvedAt:  now,
		}
		var id string
		err := db.QueryRow(ctx, `SELECT id FROM aib_interactions WHERE subject_kind='session' AND subject_id=$1 AND request_ref=$2`,
			snap.sessionID, item.RequestID).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if err = updateMessageInteraction(ctx, db, id, targetStatus, res); err != nil {
			return err
		}
		if item.InteractionID == id && item.IdempotencyKey != "" {
			return s.recordInteractionResponse(ctx, db, id, item.IdempotencyKey, item.ActorUserID, item.Via, interactionResponseChoice(item.OptionID, item.AnswerText), "won", item.CommandID)
		}
		return nil
	}
	return nil
}

func (s *Server) emitSessionMessage(ctx context.Context, tx pgx.Tx, snap pendingOutboxSnapshot, scope, interactionID, eventType string, item SessionMessageOutbox, summary string) (PlatformEvent, error) {
	src, err := ensureAssetMessageSource(ctx, tx, scope, snap.projectID, snap.ownerID, "session", snap.sessionID, snap.title, "lifecycle", s.now())
	if err != nil {
		return PlatformEvent{}, err
	}
	payload := map[string]any{"sessionId": snap.sessionID, "sessionTitle": snap.title, "title": item.Title, "details": item.Details}
	if snap.residentID != "" {
		payload["residentAgentId"] = snap.residentID
	}
	if item.RouteKey != "" {
		payload["routeKey"] = item.RouteKey
	}
	if item.RootEventID != "" {
		payload["rootEventId"] = item.RootEventID
	}
	if interactionID != "" {
		payload["interactionId"], payload["requestId"], payload["options"] = interactionID, item.RequestID, item.Options
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return PlatformEvent{}, err
	}
	healthRef := ""
	if scope == "project" && eventType == "session.failed" {
		healthRef = snap.projectID
	}
	event, _, err := s.emitEventTx(ctx, tx, src, eventEmitInput{
		Summary: summary, Sender: snap.title, EventType: eventType, Severity: item.Severity, Payload: raw, DedupKey: item.Key, routeResidentRef: snap.residentID, routeHealthRef: healthRef,
		subjectKind: "session", subjectID: snap.sessionID, interactionID: interactionID,
		allowedScopes: item.AllowedScopes, causationID: item.CausationID,
	}, item.HopCount, item.RootEventID, item.CreatedAt)
	return event, err
}

func (item MessageInteraction) allowsFreeText() bool {
	return item.interactionKind == "agent" && (item.eventType == "agent.question" || item.eventType == "") && len(item.Options) == 0
}

func (s *Server) canRespondToSessionInteraction(ctx context.Context, st *state, userID string, rec *sessionRecord, item MessageInteraction) (bool, error) {
	if rec == nil || st.Users[userID] == nil || rec.Session.ArchivedAt != nil || rec.Session.ProjectID != item.ProjectID {
		return false, nil
	}
	project := rec.Session.ProjectID
	if rec.Session.OwnerID == userID {
		return project == "" || editable(projectRole(st, userID, project)), nil
	}
	if project == "" || !editable(projectRole(st, userID, project)) || strings.HasPrefix(item.RequestRef, "devperm_") {
		return false, nil
	}
	authorizers := []string{}
	for id, member := range st.Projects[project].Members {
		if st.Users[id] != nil && (manageable(member.Role) || id == rec.Session.OwnerID && editable(member.Role)) {
			authorizers = append(authorizers, id)
		}
	}
	eventType := item.eventType
	var emitted PlatformEvent
	if eventType == "" {
		switch {
		case item.interactionKind != "agent":
			eventType = "session.permission.requested"
		case item.allowsFreeText():
			eventType = "agent.question"
		default:
			// Older Agent interactions did not persist their event type. Recover it
			// only from a Controller-emitted event for that same Session and item.
			var err error
			emitted, err = s.interactionPlatformEvent(ctx, item)
			if err != nil || emitted.ID == "" {
				return false, err
			}
			eventType = emitted.EventType
		}
	}
	rows, err := s.messages.pg.Query(ctx, `SELECT rs.filter
 FROM aib_route_sources rs JOIN aib_message_routes r ON r.id=rs.route_id
 JOIN aib_route_targets rt ON rt.route_id=r.id
 WHERE r.enabled AND r.delivery_class='interaction' AND r.project_id=$3
 AND rt.enabled AND NOT rt.paused_auth AND rt.authorized_by=ANY($4)
 AND rt.target_kind='in_app' AND rt.target_id IN ($1,'project_editors')
 AND ((rs.source_kind='session' AND rs.source_ref=$2) OR (rs.source_kind='project_sessions' AND rs.source_ref=$3)
      OR (rs.source_kind='event_source' AND EXISTS(SELECT 1 FROM aib_event_sources es WHERE es.id=rs.source_ref
          AND es.origin_kind='session' AND es.origin_ref=$2 AND es.project_id=$3 AND es.deleted_at IS NULL)))
 AND (cardinality(rs.event_types)=0 OR $5=ANY(rs.event_types)
      OR ($5='session.permission.requested' AND 'permission_request'=ANY(rs.event_types)))`,
		userID, rec.Session.ID, project, authorizers, eventType)
	if err != nil {
		return false, err
	}
	filters, err := pgx.CollectRows(rows, pgx.RowTo[EventFilterConfig])
	if err != nil || len(filters) == 0 {
		return false, err
	}
	for _, filter := range filters {
		if filter.Keyword == "" && filter.FieldPath == "" && len(filter.Equals) == 0 {
			return true, nil
		}
	}
	if emitted.ID == "" {
		emitted, err = s.interactionPlatformEvent(ctx, item)
		if err != nil {
			return false, err
		}
	}
	if emitted.ID != "" {
		for _, filter := range filters {
			if matchesEvent(filter, emitted) {
				return true, nil
			}
		}
	}
	return false, nil
}

func (s *Server) interactionPlatformEvent(ctx context.Context, item MessageInteraction) (PlatformEvent, error) {
	event, err := scanPlatformEvent(s.messages.pg.QueryRow(ctx, "SELECT "+eventFields+` FROM aib_events
 WHERE subject_kind='session' AND subject_id=$1 AND payload ? 'interactionId' AND payload->>'interactionId'=$2
 AND event_type IN ('session.permission.requested','agent.question','agent.report','agent.notice')
 AND source_id IN (SELECT id FROM aib_event_sources WHERE kind='system' AND origin_kind='session' AND origin_ref=$1)
 ORDER BY created_at,id LIMIT 1`, item.SubjectID, item.ID))
	if errors.Is(err, pgx.ErrNoRows) {
		return PlatformEvent{}, nil
	}
	return event, err
}

func (a moduleIdentity) maySubmitMessageResponse() bool {
	return a.token == nil && a.run == nil && a.session == nil
}

func (s *Server) messageResponseAllowed(ctx context.Context, st *state, a moduleIdentity, item MessageInteraction) (bool, error) {
	if !a.maySubmitMessageResponse() || item.SubjectKind != "session" || !a.scope(item.ProjectID) {
		return false, nil
	}
	return s.canRespondToSessionInteraction(ctx, st, a.userID, st.Sessions[item.SubjectID], item)
}

func scanMessageInteraction(row pgx.Row) (MessageInteraction, error) {
	var item MessageInteraction
	var detailsRaw, optionsRaw, resRaw []byte
	err := row.Scan(
		&item.ID, &item.Scope, &item.ProjectID, &item.OwnerID, &item.SubjectKind, &item.SubjectID,
		&item.RequestRef, &item.Title, &item.Summary, &detailsRaw, &optionsRaw,
		&item.Status, &resRaw, &item.Version, &item.ExpiresAt, &item.CreatedAt, &item.UpdatedAt, &item.interactionKind, &item.eventType,
	)
	if err != nil {
		return item, err
	}
	if len(detailsRaw) > 0 && string(detailsRaw) != "{}" {
		_ = json.Unmarshal(detailsRaw, &item.Details)
	}
	if len(optionsRaw) > 0 {
		_ = json.Unmarshal(optionsRaw, &item.Options)
	}
	if item.Options == nil {
		item.Options = []PermissionOptionMeta{}
	}
	if len(resRaw) > 0 && string(resRaw) != "{}" {
		var res InteractionResolution
		if json.Unmarshal(resRaw, &res) == nil && (res.OptionID != "" || res.ActorUserID != "" || res.Via != "") {
			item.Resolution = &res
		}
	}
	return item, nil
}

const interactionFields = `id,scope,project_id,owner_id,subject_kind,subject_id,request_ref,title,summary,details,options,status,resolution,version,expires_at,created_at,updated_at,interaction_kind,event_type`

func (s *Server) dispatchInteractionAPI(r *http.Request, a moduleIdentity, pattern string, raw []byte) (int, any, error) {
	ctx := r.Context()
	db := s.messages.pg

	switch pattern {
	case "GET /api/v1/messages/interactions":
		if err := s.flushSessionOutbox(ctx); err != nil {
			return 0, nil, err
		}
		statusFilter := strings.TrimSpace(r.URL.Query().Get("status"))
		if statusFilter == "" {
			statusFilter = "open"
		}
		if statusFilter != "open" && statusFilter != "all" && statusFilter != "resolved" {
			return 0, nil, invalid("status must be open, resolved, or all.")
		}
		projectFilter := strings.TrimSpace(r.URL.Query().Get("projectId"))
		limit := messageLimit(r)

		// Collect visible project IDs for current user.
		s.store.mu.Lock()
		st := &s.store.state
		visibleProjects := []string{}
		for pid := range st.Projects {
			if a.scope(pid) && projectRole(st, a.userID, pid) != "" {
				visibleProjects = append(visibleProjects, pid)
			}
		}
		s.store.mu.Unlock()

		scope := r.URL.Query().Get("scope")
		if scope != "" && !(scope == "project" && projectFilter == "") {
			if _, err := messageScope(scope, projectFilter); err != nil {
				return 0, nil, err
			}
		}
		includeSystem := projectFilter == "" && (scope == "" || scope == "system") && s.messageRole(a, "system", a.userID, "") != ""
		if scope == "system" {
			if err := s.authorizeMessageScope(a, scope, projectFilter); err != nil {
				return 0, nil, err
			}
		}
		includePersonal := projectFilter == "" && (scope == "" || scope == "personal") && a.scope("") &&
			(a.session == nil || sessionMessageScope(a.session) != "system")
		if scope == "personal" || scope == "system" || a.session != nil && sessionMessageScope(a.session) == "system" {
			visibleProjects = []string{}
		}
		if projectFilter != "" {
			if !slices.Contains(visibleProjects, projectFilter) {
				return 0, nil, messageForbidden()
			}
			visibleProjects = []string{projectFilter}
		}
		const visible = `((scope='personal' AND project_id='' AND owner_id=$1 AND $3) OR (scope='project' AND project_id=ANY($2)) OR ($4 AND scope='system' AND project_id=''))`
		var openCount int64
		err := db.QueryRow(ctx, "SELECT count(*) FROM aib_interactions WHERE "+visible+" AND status='open'",
			a.userID, visibleProjects, includePersonal, includeSystem).Scan(&openCount)
		if err != nil {
			return 0, nil, err
		}
		rows, err := db.Query(ctx, "SELECT "+interactionFields+" FROM aib_interactions WHERE "+visible+`
 AND ($5='all' OR status=$5) ORDER BY CASE WHEN status='open' THEN 0 ELSE 1 END,updated_at DESC,id DESC LIMIT $6`,
			a.userID, visibleProjects, includePersonal, includeSystem, statusFilter, limit)
		if err != nil {
			return 0, nil, err
		}
		rawItems, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (MessageInteraction, error) {
			return scanMessageInteraction(row)
		})
		if err != nil {
			return 0, nil, err
		}

		items := make([]MessageInteraction, 0, len(rawItems))
		s.store.mu.Lock()
		defer s.store.mu.Unlock()
		st = &s.store.state
		for _, item := range rawItems {
			if item.SubjectKind == "session" {
				rec := st.Sessions[item.SubjectID]
				if rec != nil {
					item.SubjectName = rec.Session.Title
				}
				canAct, err := s.messageResponseAllowed(ctx, st, a, item)
				if err != nil {
					return 0, nil, err
				}
				if !canAct && item.Scope != "system" && (item.ProjectID == "" && item.OwnerID != a.userID ||
					item.ProjectID != "" && projectRole(st, a.userID, item.ProjectID) == "") {
					continue
				}
				item.CanRespond = (len(item.Options) != 0 || item.allowsFreeText()) && canAct && messageInteractionOpen(rec, item, s.now())
			} else {
				item.CanRespond = a.canWrite() && item.OwnerID == a.userID && item.Status == "open"
			}
			if item.Resolution != nil && item.Resolution.ActorUserID != "" {
				if u := st.Users[item.Resolution.ActorUserID]; u != nil {
					if strings.TrimSpace(u.User.Name) != "" {
						item.Resolution.ActorName = u.User.Name
					} else {
						item.Resolution.ActorName = u.User.Email
					}
				}
			}
			items = append(items, item)
		}

		return 200, map[string]any{"interactions": items, "openCount": openCount}, nil

	case "POST /api/v1/messages/interactions/{id}/respond":
		if !a.maySubmitMessageResponse() {
			return 0, nil, messageForbidden()
		}
		interactionID := r.PathValue("id")
		var in struct {
			AnswerText     string `json:"answerText"`
			OptionID       string `json:"optionId"`
			IdempotencyKey string `json:"idempotencyKey"`
			Via            string `json:"via"`
		}
		if err := decodeBody(raw, &in); err != nil {
			return 0, nil, err
		}
		idemKey := strings.TrimSpace(in.IdempotencyKey)
		if idemKey == "" {
			idemKey = strings.TrimSpace(r.Header.Get("Idempotency-Key"))
		}
		via := strings.TrimSpace(in.Via)
		if via == "" {
			via = "web"
		}
		if via != "web" && via != "feishu" && via != "email" && via != "dingtalk" {
			return 0, nil, invalid("Unsupported response via channel.")
		}

		return s.respondMessageInteraction(ctx, messageResponseIdentity{moduleIdentity: a}, interactionID, in.OptionID, strings.TrimSpace(in.AnswerText), idemKey, via)
	}
	return 0, nil, missing()
}

func loadMessageInteraction(ctx context.Context, db tableDB, id string) (MessageInteraction, error) {
	item, err := scanMessageInteraction(db.QueryRow(ctx, "SELECT "+interactionFields+" FROM aib_interactions WHERE id=$1", id))
	if errors.Is(err, pgx.ErrNoRows) {
		err = missing()
	}
	return item, err
}

type messageResponseIdentity struct {
	moduleIdentity
	appID, openID string
	expiresAt     *time.Time
}

func (s *Server) respondMessageInteraction(ctx context.Context, a messageResponseIdentity, id, optionID, answerText, idemKey, via string) (int, any, error) {
	if !safeID(id) || optionID != "" && !safeID(optionID) || !bounded(answerText, 8000) || !bounded(idemKey, 256) {
		return 0, nil, invalid("Provide a valid interaction, optionId and idempotency key.")
	}
	if err := s.flushSessionOutbox(ctx); err != nil {
		return 0, nil, err
	}
	db := s.messages.pg
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	st := &s.store.state
	if a.appID != "" {
		user, err := boundMessageUser(ctx, db, st, "feishu", a.appID, a.openID)
		if err != nil {
			return 0, nil, err
		}
		if user != a.userID {
			return 0, nil, problem(403, "IDENTITY_VERIFICATION_REQUIRED", "The Feishu binding is no longer active.")
		}
	}
	item, err := loadMessageInteraction(ctx, db, id)
	if err != nil {
		return 0, nil, err
	}
	if item.Scope == "system" && a.messageRole(st, item.Scope, item.OwnerID, item.ProjectID) == "" {
		return 0, nil, siteAdminRequired()
	}
	rec := st.Sessions[item.SubjectID]
	allowed, err := s.messageResponseAllowed(ctx, st, a.moduleIdentity, item)
	if err != nil {
		return 0, nil, err
	}
	if !allowed {
		if err := s.recordInteractionResponse(ctx, db, id, "", a.userID, via, optionID, "forbidden", "Session response denied."); err != nil {
			return 0, nil, err
		}
		return 0, nil, problem(403, "SESSION_OWNER_REQUIRED", "Only the session owner or an authorized route approver can respond to this request.")
	}
	var selected *PermissionOptionMeta
	for i := range item.Options {
		if item.Options[i].ID == optionID {
			selected = &item.Options[i]
			break
		}
	}
	if item.allowsFreeText() {
		if answerText == "" || optionID != "" {
			return 0, nil, invalid("This question requires answerText without optionId.")
		}
		if via != "web" {
			return 0, nil, problem(403, "WEB_CONFIRMATION_REQUIRED", "Answer this question in the Web Dashboard.")
		}
	} else if selected == nil || answerText != "" {
		return 0, nil, invalid("Select an option for this interaction without answerText.")
	}
	if selected != nil && (via != "web" || a.token != nil) && (!selected.ExternalAllowed || !permissionOptionExternalAllowed(item.RequestRef, optionID, selected.Kind)) {
		if err := s.recordInteractionResponse(ctx, db, id, "", a.userID, via, optionID, "forbidden", "Web confirmation required."); err != nil {
			return 0, nil, err
		}
		return 0, nil, problem(403, "WEB_CONFIRMATION_REQUIRED", "This high-risk option must be confirmed in the Web Dashboard.")
	}
	responseChoice := interactionResponseChoice(optionID, answerText)
	if idemKey != "" {
		legacyKey := idemKey
		idemKey = digest([]byte(id + "\x00" + a.userID + "\x00" + via + "\x00" + idemKey))
		var prevOption, outcome, detail string
		err := db.QueryRow(ctx, `SELECT option_id,outcome,detail FROM aib_interaction_responses
 WHERE idempotency_key IN ($1,$2) AND interaction_id=$3 AND actor_user_id=$4 AND via_kind=$5 AND outcome IN ('won','lost_race','expired')
 ORDER BY (idempotency_key=$1) DESC LIMIT 1`, idemKey, legacyKey, id, a.userID, via).Scan(&prevOption, &outcome, &detail)
		if err == nil {
			if prevOption != responseChoice {
				return 0, nil, problem(409, "IDEMPOTENCY_CONFLICT", "This key was used for a different response.")
			}
			if outcome == "won" {
				return 200, map[string]any{"interaction": item, "outcome": outcome, "commandId": detail, "replayed": true}, nil
			}
			return 409, map[string]any{"interaction": item, "outcome": outcome, "detail": detail, "replayed": true}, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return 0, nil, err
		}
	}

	// A native response is committed to runtime storage before PG. Recover a
	// committed response if a projection or the original HTTP request failed.
	for _, pending := range rec.MessageOutbox {
		if pending.Kind == "permission_resolved" && pending.RequestID == item.RequestRef {
			if err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
				return s.syncOutboxItemPG(ctx, tx, pendingOutboxSnapshot{sessionID: item.SubjectID}, item.Scope, pending)
			}); err != nil {
				return 0, nil, err
			}
			item, err = loadMessageInteraction(ctx, db, id)
			if err != nil {
				return 0, nil, err
			}
			if idemKey != "" && pending.IdempotencyKey == idemKey {
				if interactionResponseChoice(pending.OptionID, pending.AnswerText) != responseChoice {
					return 0, nil, problem(409, "IDEMPOTENCY_CONFLICT", "This key was used for a different response.")
				}
				return 200, map[string]any{"interaction": item, "outcome": "won", "commandId": pending.CommandID, "replayed": true}, nil
			}
			break
		}
	}
	if idemKey == "" {
		idemKey, err = newID("iresp_key_")
		if err != nil {
			return 0, nil, err
		}
	}
	now := s.now().UTC()
	if a.expiresAt != nil && !now.Before(*a.expiresAt) {
		detail := "This confirmation link has expired."
		err := s.recordInteractionResponse(ctx, db, id, idemKey, a.userID, via, responseChoice, "expired", detail)
		return 409, map[string]any{"interaction": item, "outcome": "expired", "detail": detail}, err
	}
	if item.Status != "open" || item.ExpiresAt != nil && !now.Before(*item.ExpiresAt) {
		outcome, detail := "lost_race", "This request has already been decided."
		if item.Status == "expired" || item.Status == "open" {
			outcome, detail = "expired", "This request has expired."
		}
		err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
			if item.Status == "open" {
				if err := updateMessageInteraction(ctx, tx, id, "expired", InteractionResolution{Via: "system", ResolvedAt: now}); err != nil {
					return err
				}
				item, err = loadMessageInteraction(ctx, tx, id)
				if err != nil {
					return err
				}
			}
			return s.recordInteractionResponse(ctx, tx, id, idemKey, a.userID, via, responseChoice, outcome, detail)
		})
		return 409, map[string]any{"interaction": item, "outcome": outcome, "detail": detail}, err
	}

	next, err := cloneState(*st)
	if err != nil {
		return 0, nil, err
	}
	nextRec, err := s.controlledSession(&next, item.SubjectID)
	if err != nil {
		err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
			if err := updateMessageInteraction(ctx, tx, id, "expired", InteractionResolution{Via: "system", ResolvedAt: now}); err != nil {
				return err
			}
			item, err = loadMessageInteraction(ctx, tx, id)
			if err != nil {
				return err
			}
			return s.recordInteractionResponse(ctx, tx, id, idemKey, a.userID, via, responseChoice, "expired", "The session is no longer available.")
		})
		return 409, map[string]any{"interaction": item, "outcome": "expired", "detail": "The session is no longer available."}, err
	}
	var commandID string
	switch {
	case item.interactionKind == "agent":
		answer := answerText
		if selected != nil {
			answer = fmt.Sprintf("%s: %s", item.Title, selected.Name)
		}
		env := InboxEnvelope{Kind: "interaction_answer", Source: "interaction:" + item.ID, SenderUserID: a.userID, Text: answer}
		if s.boundUserMayWriteSession(st, rec, a.userID) {
			env.Kind = "user"
		}
		if st.Users[a.userID] != nil {
			env.SenderName = st.Users[a.userID].User.Name
		}
		if _, _, err = s.appendInbox(&next, nextRec, env); err != nil {
			return 0, nil, err
		}
	case strings.HasPrefix(item.RequestRef, "devperm_"):
		if err = s.resolveDevicePermission(&next, nextRec, item.RequestRef, optionID); err != nil {
			return 0, nil, err
		}
	default:
		cmd, err := s.submitNativePermissionLocked(&next, nextRec, item.RequestRef, optionID, a.userID, via)
		if err != nil {
			var api *apiError
			if !errors.As(err, &api) || api.status != 409 {
				return 0, nil, err
			}
			detail := "This request is no longer awaiting a response."
			err = s.recordInteractionResponse(ctx, db, id, idemKey, a.userID, via, optionID, "lost_race", detail)
			return 409, map[string]any{"interaction": item, "outcome": "lost_race", "detail": detail}, err
		}
		commandID = cmd.ID
	}
	if item.interactionKind == "agent" {
		s.appendSessionOutbox(nextRec, SessionMessageOutbox{Key: id + ":submitted", Kind: "permission_resolved", RequestID: item.RequestRef,
			OptionID: optionID, AnswerText: answerText, ActorUserID: a.userID, Via: via, CreatedAt: now})
	}
	for i := range nextRec.MessageOutbox {
		pending := &nextRec.MessageOutbox[i]
		if pending.Kind == "permission_resolved" && pending.RequestID == item.RequestRef && (pending.Via == via || strings.HasPrefix(item.RequestRef, "devperm_")) {
			pending.IdempotencyKey, pending.InteractionID = idemKey, id
			pending.ActorUserID, pending.Via = a.userID, via
		}
	}
	s.markSessionOutboxDirty()
	if err := s.saveRuntimeState(next); err != nil {
		return 0, nil, err
	}
	res := InteractionResolution{OptionID: optionID, AnswerText: answerText, ActorUserID: a.userID, Via: via, CommandID: commandID, ResolvedAt: now}
	err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		if err := updateMessageInteraction(ctx, tx, id, "resolved", res); err != nil {
			return err
		}
		return s.recordInteractionResponse(ctx, tx, id, idemKey, a.userID, via, responseChoice, "won", commandID)
	})
	if err != nil {
		return 0, nil, err
	}
	item, err = loadMessageInteraction(ctx, db, id)
	return 200, map[string]any{"interaction": item, "outcome": "won", "commandId": commandID}, err
}

func updateMessageInteraction(ctx context.Context, db tableDB, id, status string, res InteractionResolution) error {
	_, err := db.Exec(ctx, `WITH changed AS (
 UPDATE aib_interactions SET status=$2,resolution=$3,version=version+1,updated_at=$4
 WHERE id=$1 AND status='open' RETURNING id
 ) UPDATE aib_channel_sends SET card_retry_at=$4 WHERE op IN ('send','reply') AND provider_message_id<>'' AND provider_app_id<>''
 AND interaction_id IN (SELECT id FROM changed)`, id, status, res, res.ResolvedAt)
	return err
}

func (s *Server) recordInteractionResponse(ctx context.Context, db tableDB, interactionID, idemKey, actorUserID, via, optionID, outcome, detail string) error {
	id, err := newID("iresp_")
	if err != nil {
		return err
	}
	_, err = db.Exec(ctx, `INSERT INTO aib_interaction_responses
 (id,interaction_id,idempotency_key,actor_user_id,via_kind,option_id,outcome,detail,created_at)
 VALUES($1,$2,nullif($3,''),$4,$5,$6,$7,$8,$9) ON CONFLICT (idempotency_key) DO NOTHING`,
		id, interactionID, idemKey, actorUserID, via, optionID, outcome, detail, s.now().UTC())
	return err
}

func interactionResponseChoice(optionID, answerText string) string {
	if answerText != "" {
		return "answer:" + digest([]byte(answerText))
	}
	return optionID
}
