package agentplatform

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// The published index is immutable. Personal routes always include the owner
// in their lookup key, and an empty event type represents an unfiltered source.
type messageConsumerKey struct {
	scope, kind, ref, project, owner, eventType string
}

type messageConsumerIndex map[messageConsumerKey]struct{}

func (idx messageConsumerIndex) add(scope, kind, ref, project, owner string, eventTypes []string) {
	if scope != "personal" {
		owner = ""
	}
	key := messageConsumerKey{scope: scope, kind: kind, ref: ref, project: project, owner: owner}
	if len(eventTypes) == 0 {
		idx[key] = struct{}{}
	}
	for _, eventType := range eventTypes {
		if eventType == "permission_request" {
			eventType = "session.permission.requested"
		}
		key.eventType = eventType
		idx[key] = struct{}{}
	}
}

func (d *messageStore) refreshConsumerIndex(ctx context.Context) error {
	if d == nil || d.pg == nil {
		return nil
	}
	d.consumerRefreshMu.Lock()
	defer d.consumerRefreshMu.Unlock()
	rows, err := d.pg.Query(ctx, `SELECT rs.source_kind,rs.source_ref,r.scope,r.project_id,r.owner_id,rs.event_types,
 coalesce(es.origin_kind,''),coalesce(es.origin_ref,'')
 FROM aib_route_sources rs JOIN aib_message_routes r ON r.id=rs.route_id
 LEFT JOIN aib_event_sources es ON rs.source_kind='event_source' AND es.id=rs.source_ref AND es.deleted_at IS NULL
 WHERE r.enabled AND (rs.source_kind<>'event_source' OR es.id IS NOT NULL) AND EXISTS (
 SELECT 1 FROM aib_route_targets rt WHERE rt.route_id=r.id AND rt.enabled AND NOT rt.paused_auth
 )
 UNION ALL
 SELECT 'event_source',es.id,es.scope,es.project_id,es.owner_id,'{}',es.origin_kind,es.origin_ref
 FROM aib_event_subscriptions sub JOIN aib_event_sources es ON es.id=sub.source_id
 WHERE sub.enabled AND NOT sub.paused_auth AND es.deleted_at IS NULL`)
	if err != nil {
		return err
	}
	defer rows.Close()
	idx := messageConsumerIndex{}
	for rows.Next() {
		var kind, ref, scope, project, owner, origin, originRef string
		var eventTypes []string
		if err := rows.Scan(&kind, &ref, &scope, &project, &owner, &eventTypes, &origin, &originRef); err != nil {
			return err
		}
		idx.add(scope, kind, ref, project, owner, eventTypes)
		if kind == "event_source" && originRef != "" {
			idx.add(scope, origin, originRef, project, owner, eventTypes)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	d.consumers.Store(&idx)
	return nil
}

func (d *messageStore) refreshConsumerIndexAfterWrite(ctx context.Context) {
	if err := d.refreshConsumerIndex(ctx); err != nil {
		d.indexDirty.Store(true)
		log.Print("could not refresh the message consumer index; will retry")
	}
}

func (d *messageStore) hasActiveConsumer(kind, ref, project, owner, eventType string) bool {
	return d.hasScopedConsumer(defaultMessageScope(project), kind, ref, project, owner, eventType)
}

func (d *messageStore) hasScopedConsumer(scope, kind, ref, project, owner, eventType string) bool {
	if d == nil {
		return false
	}
	idx := d.consumers.Load()
	if idx == nil {
		return false
	}
	if scope != "personal" {
		owner = ""
	}
	key := messageConsumerKey{scope, kind, ref, project, owner, eventType}
	if idx.has(key) {
		return true
	}
	switch kind {
	case "session":
		key.kind, key.ref = "project_sessions", project
	case "machine", "device":
		key.ref = "all"
	default:
		return false
	}
	return idx.has(key)
}

func (idx messageConsumerIndex) has(key messageConsumerKey) bool {
	if _, ok := idx[key]; ok {
		return true
	}
	key.eventType = ""
	_, ok := idx[key]
	return ok
}

type RoutePolicy struct {
	CooldownSeconds      int    `json:"cooldownSeconds,omitempty"`
	ConsumeMode          string `json:"consumeMode,omitempty"`          // any (default) | all
	DelayExternalSeconds int    `json:"delayExternalSeconds,omitempty"` // 0..600
	OnTimeout            string `json:"onTimeout,omitempty"`            // keep_waiting
	MaxConcurrency       int    `json:"maxConcurrency,omitempty"`       // legacy input, zero only
}

type RouteSourceBinding struct {
	ID          string            `json:"id"`
	RouteID     string            `json:"routeId"`
	SourceKind  string            `json:"sourceKind"` // event_source | session | project_sessions | table | script
	SourceRef   string            `json:"sourceRef"`
	SourceName  string            `json:"sourceName,omitempty"`
	EmitterMode string            `json:"emitterMode,omitempty"` // stream | change | schedule | batch | lifecycle | inbound
	EventTypes  []string          `json:"eventTypes,omitempty"`
	Severities  []string          `json:"severities,omitempty"`
	Filter      EventFilterConfig `json:"filter"`
	CreatedAt   time.Time         `json:"createdAt"`
}

type RouteTargetBinding struct {
	ID         string `json:"id"`
	RouteID    string `json:"routeId"`
	TargetKind string `json:"targetKind"` // in_app | channel | session | script | table
	TargetID   string `json:"targetId"`
	TargetName string `json:"targetName,omitempty"`
	Enabled    bool   `json:"enabled"`
	Status     string `json:"status"` // active | paused_auth
	eventTargetConfig
	CreatedAt     time.Time `json:"createdAt"`
	UpdatedAt     time.Time `json:"updatedAt"`
	authorizedBy  string
	allowedScopes []string
}

type MessageRoute struct {
	ManagedByAgentID   string               `json:"managedByAgentId,omitempty"`
	ManagedModeVersion int64                `json:"managedModeVersion,omitempty"`
	ID                 string               `json:"id"`
	Scope              string               `json:"scope"`
	ProjectID          string               `json:"projectId,omitempty"`
	OwnerID            string               `json:"ownerId"`
	Name               string               `json:"name"`
	Description        string               `json:"description"`
	DeliveryClass      string               `json:"deliveryClass"` // notification | interaction | bulk | conversation
	Enabled            bool                 `json:"enabled"`
	Policy             RoutePolicy          `json:"policy"`
	Version            int64                `json:"version"`
	Sources            []RouteSourceBinding `json:"sources"`
	Targets            []RouteTargetBinding `json:"targets"`
	CreatedAt          time.Time            `json:"createdAt"`
	UpdatedAt          time.Time            `json:"updatedAt"`
}

type routeSourceInput struct {
	SourceKind  string            `json:"sourceKind"`
	SourceRef   string            `json:"sourceRef"`
	EmitterMode string            `json:"emitterMode,omitempty"`
	EventTypes  []string          `json:"eventTypes,omitempty"`
	Severities  []string          `json:"severities,omitempty"`
	Filter      EventFilterConfig `json:"filter,omitempty"`
}

type routeTargetInput struct {
	ID              string                     `json:"id,omitempty"`
	TargetKind      string                     `json:"targetKind"`
	TargetID        string                     `json:"targetId"`
	Enabled         *bool                      `json:"enabled,omitempty"`
	TableMode       *string                    `json:"tableMode,omitempty"`
	UpsertKeyColumn *string                    `json:"upsertKeyColumn,omitempty"`
	RawPayloadCol   *string                    `json:"rawPayloadColId,omitempty"`
	ColumnMappings  *[]EventTableColumnMapping `json:"columnMappings,omitempty"`
	MessageTemplate *string                    `json:"messageTemplate,omitempty"`
	To              *string                    `json:"to,omitempty"`
	TargetConfig    *eventTargetSettings       `json:"targetConfig,omitempty"`
}

type messageRouteInput struct {
	ExpectedVersion *int64              `json:"expectedVersion"`
	Scope           string              `json:"scope"`
	ProjectID       string              `json:"projectId"`
	Name            *string             `json:"name"`
	Description     *string             `json:"description"`
	DeliveryClass   *string             `json:"deliveryClass"`
	Enabled         *bool               `json:"enabled"`
	Policy          *RoutePolicy        `json:"policy"`
	Sources         *[]routeSourceInput `json:"sources"`
	Targets         *[]routeTargetInput `json:"targets"`
}

func validDeliveryClass(v string) bool {
	switch v {
	case "notification", "interaction", "bulk", "conversation":
		return true
	default:
		return false
	}
}

func validRouteSourceKind(v string) bool {
	switch v {
	case "event_source", "session", "project_sessions", "table", "script", "resident_agent", "system_health", "project_health", "machine", "device":
		return true
	default:
		return false
	}
}

func validEmitterMode(v string) bool {
	switch v {
	case "", "stream", "change", "schedule", "batch", "lifecycle", "inbound":
		return true
	default:
		return false
	}
}

func validRouteTargetKind(v string) bool {
	switch v {
	case "in_app", "channel", "session", "script", "table", "resident_agent":
		return true
	default:
		return false
	}
}

func normalizeRoutePolicy(p RoutePolicy) (RoutePolicy, error) {
	if p.ConsumeMode == "" {
		p.ConsumeMode = "any"
	}
	if p.ConsumeMode != "any" {
		return p, invalid("Route policy consumeMode must be any.")
	}
	if p.DelayExternalSeconds < 0 || p.DelayExternalSeconds > 600 {
		return p, invalid("Route policy delayExternalSeconds must be between 0 and 600.")
	}
	if p.OnTimeout == "" {
		p.OnTimeout = "keep_waiting"
	}
	if p.OnTimeout != "keep_waiting" {
		return p, invalid("Route policy onTimeout must be keep_waiting.")
	}
	if p.CooldownSeconds < 0 || p.CooldownSeconds > 86400 {
		return p, invalid("Route policy cooldownSeconds must be between 0 and 86400.")
	}
	if p.MaxConcurrency != 0 {
		return p, invalid("Configure maxConcurrency on the batch run. Route policy maxConcurrency must be 0.")
	}
	return p, nil
}

func (s *Server) loadRoute(ctx context.Context, db tableDB, id string) (MessageRoute, error) {
	var r MessageRoute
	err := db.QueryRow(ctx, `SELECT id,scope,project_id,owner_id,name,description,delivery_class,enabled,policy,version,created_at,updated_at,managed_by_agent_id,managed_mode_version
 FROM aib_message_routes WHERE id=$1`, id).Scan(
		&r.ID, &r.Scope, &r.ProjectID, &r.OwnerID, &r.Name, &r.Description, &r.DeliveryClass, &r.Enabled, &r.Policy, &r.Version, &r.CreatedAt, &r.UpdatedAt, &r.ManagedByAgentID, &r.ManagedModeVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return r, missing()
	}
	if err != nil {
		return r, err
	}
	r.Sources, err = s.loadRouteSources(ctx, db, r.ID)
	if err != nil {
		return r, err
	}
	r.Targets, err = s.loadRouteTargets(ctx, db, r.ID)
	if err != nil {
		return r, err
	}
	return r, nil
}

func (s *Server) loadRouteSources(ctx context.Context, db tableDB, routeID string) ([]RouteSourceBinding, error) {
	rows, err := db.Query(ctx, `SELECT id,route_id,source_kind,source_ref,emitter_mode,event_types,severities,filter,created_at
 FROM aib_route_sources WHERE route_id=$1 ORDER BY created_at ASC,id ASC`, routeID)
	if err != nil {
		return nil, err
	}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (RouteSourceBinding, error) {
		var b RouteSourceBinding
		err := row.Scan(&b.ID, &b.RouteID, &b.SourceKind, &b.SourceRef, &b.EmitterMode, &b.EventTypes, &b.Severities, &b.Filter, &b.CreatedAt)
		return b, err
	})
	if list == nil {
		list = []RouteSourceBinding{}
	}
	return list, err
}

func (s *Server) loadRouteTargets(ctx context.Context, db tableDB, routeID string) ([]RouteTargetBinding, error) {
	rows, err := db.Query(ctx, `SELECT id,route_id,target_kind,target_id,target_config,authorized_by,enabled,paused_auth,allowed_scopes,created_at,updated_at
 FROM aib_route_targets WHERE route_id=$1 ORDER BY created_at ASC,id ASC`, routeID)
	if err != nil {
		return nil, err
	}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (RouteTargetBinding, error) {
		var b RouteTargetBinding
		var paused bool
		var settings eventTargetSettings
		err := row.Scan(&b.ID, &b.RouteID, &b.TargetKind, &b.TargetID, &settings, &b.authorizedBy, &b.Enabled, &paused, &b.allowedScopes, &b.CreatedAt, &b.UpdatedAt)
		b.eventTargetConfig = settings.wire()
		b.Status = "active"
		if paused {
			b.Status = "paused_auth"
		}
		return b, err
	})
	if list == nil {
		list = []RouteTargetBinding{}
	}
	return list, err
}

func (s *Server) loadRouteTarget(ctx context.Context, db tableDB, id string) (RouteTargetBinding, MessageRoute, error) {
	var b RouteTargetBinding
	var paused bool
	var settings eventTargetSettings
	err := db.QueryRow(ctx, `SELECT id,route_id,target_kind,target_id,target_config,authorized_by,enabled,paused_auth,allowed_scopes,created_at,updated_at
 FROM aib_route_targets WHERE id=$1`, id).Scan(&b.ID, &b.RouteID, &b.TargetKind, &b.TargetID, &settings, &b.authorizedBy, &b.Enabled, &paused, &b.allowedScopes, &b.CreatedAt, &b.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return b, MessageRoute{}, missing()
	}
	if err != nil {
		return b, MessageRoute{}, err
	}
	b.eventTargetConfig = settings.wire()
	b.Status = "active"
	if paused {
		b.Status = "paused_auth"
	}
	var r MessageRoute
	err = db.QueryRow(ctx, `SELECT id,scope,project_id,owner_id,name,description,delivery_class,enabled,policy,version,created_at,updated_at,managed_by_agent_id,managed_mode_version
 FROM aib_message_routes WHERE id=$1`, b.RouteID).Scan(
		&r.ID, &r.Scope, &r.ProjectID, &r.OwnerID, &r.Name, &r.Description, &r.DeliveryClass, &r.Enabled, &r.Policy, &r.Version, &r.CreatedAt, &r.UpdatedAt, &r.ManagedByAgentID, &r.ManagedModeVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return b, r, missing()
	}
	return b, r, err
}

func (s *Server) decorateRouteNames(ctx context.Context, r *MessageRoute) {
	db := s.messages.pg
	s.store.mu.Lock()
	st := &s.store.state
	for i := range r.Sources {
		b := &r.Sources[i]
		switch b.SourceKind {
		case "session":
			if rec := st.Sessions[b.SourceRef]; rec != nil {
				b.SourceName = rec.Session.Title
			}
		case "resident_agent":
			if a := st.ResidentAgents[b.SourceRef]; a != nil {
				b.SourceName = a.Name
			}
		case "system_health":
			b.SourceName = "Platform health"
		case "project_health":
			if p := st.Projects[b.SourceRef]; p != nil {
				b.SourceName = p.Project.Name + " · Health"
			}
		case "machine":
			if m := st.Machines[b.SourceRef]; m != nil {
				b.SourceName = m.Machine.Name
			} else if b.SourceRef == "all" {
				b.SourceName = "All machines"
			}
		case "device":
			s.resources.mu.Lock()
			b.SourceName = s.resources.state.Records[b.SourceRef].Name
			s.resources.mu.Unlock()
			if b.SourceRef == "all" {
				b.SourceName = "All devices"
			}
		case "project_sessions":
			if b.SourceRef == "" {
				b.SourceName = "个人全部会话"
			} else if p := st.Projects[b.SourceRef]; p != nil {
				b.SourceName = p.Project.Name + " · 全部会话"
			}
		}
	}
	for i := range r.Targets {
		t := &r.Targets[i]
		switch t.TargetKind {
		case "in_app":
			if t.TargetID == "project_editors" {
				t.TargetName = "项目成员站内待处理"
			} else if u := st.Users[t.TargetID]; u != nil {
				if strings.TrimSpace(u.User.Name) != "" {
					t.TargetName = u.User.Name + " · 站内待处理"
				} else {
					t.TargetName = u.User.Email + " · 站内待处理"
				}
			} else {
				t.TargetName = "站内待处理"
			}
		case "resident_agent":
			if a := st.ResidentAgents[t.TargetID]; a != nil {
				t.TargetName = a.Name
			}
		case "session":
			if rec := st.Sessions[t.TargetID]; rec != nil {
				t.TargetName = rec.Session.Title
			}
		}
	}
	s.store.mu.Unlock()

	for i := range r.Sources {
		b := &r.Sources[i]
		if b.SourceName != "" {
			continue
		}
		switch b.SourceKind {
		case "event_source":
			if src, err := loadEventSource(ctx, db, b.SourceRef); err == nil {
				b.SourceName = src.Name
			}
		case "script":
			if sc, err := loadScript(ctx, db, b.SourceRef, false); err == nil {
				b.SourceName = sc.Name
			}
		case "table":
			var name string
			if err := db.QueryRow(ctx, "SELECT name FROM aib_data_tables WHERE id=$1", b.SourceRef).Scan(&name); err == nil {
				b.SourceName = name
			}
		}
	}
	for i := range r.Targets {
		t := &r.Targets[i]
		if t.TargetName != "" {
			continue
		}
		switch t.TargetKind {
		case "channel":
			if ch, err := loadMessageChannel(ctx, db, t.TargetID, false); err == nil {
				t.TargetName = ch.Name
			}
		case "script":
			if sc, err := loadScript(ctx, db, t.TargetID, false); err == nil {
				t.TargetName = sc.Name
			}
		case "table":
			var name string
			if err := db.QueryRow(ctx, "SELECT name FROM aib_data_tables WHERE id=$1", t.TargetID).Scan(&name); err == nil {
				t.TargetName = name
			}
		}
	}
}

func (s *Server) validateRouteSource(ctx context.Context, st *state, db tableDB, a moduleIdentity, route MessageRoute, in routeSourceInput) (RouteSourceBinding, error) {
	if !validRouteSourceKind(in.SourceKind) || !validEmitterMode(in.EmitterMode) {
		return RouteSourceBinding{}, invalid("Unsupported route sourceKind or emitterMode.")
	}
	mode := in.EmitterMode
	if mode == "" {
		switch in.SourceKind {
		case "session", "project_sessions":
			mode = "lifecycle"
		default:
			mode = "stream"
		}
	}
	ref := strings.TrimSpace(in.SourceRef)
	switch in.SourceKind {
	case "event_source":
		if !safeID(ref) {
			return RouteSourceBinding{}, invalid("event_source binding requires a valid sourceRef.")
		}
		src, err := loadEventSource(ctx, db, ref)
		if err != nil {
			return RouteSourceBinding{}, err
		}
		if src.Scope != route.Scope || src.ProjectID != route.ProjectID || a.messageRole(st, src.Scope, src.OwnerID, src.ProjectID) == "" ||
			src.originKind == "session" && !canBindSessionSource(st, a.userID, route.ProjectID, src.originRef) {
			return RouteSourceBinding{}, messageForbidden()
		}
	case "session":
		if !safeID(ref) {
			return RouteSourceBinding{}, invalid("session binding requires a valid session id.")
		}
		if !canBindSessionSource(st, a.userID, route.ProjectID, ref) || sessionMessageScope(st.Sessions[ref]) != route.Scope {
			return RouteSourceBinding{}, messageForbidden()
		}
	case "resident_agent":
		resident := st.ResidentAgents[ref]
		if resident == nil || resident.Scope != route.Scope || resident.ProjectID != route.ProjectID || residentAccess(st, resident, a.userID, false) != nil {
			return RouteSourceBinding{}, messageForbidden()
		}
	case "system_health":
		if ref == "" {
			ref = "platform"
		}
		if route.Scope != "system" || ref != "platform" {
			return RouteSourceBinding{}, invalid("system_health requires system scope and platform sourceRef.")
		}
	case "project_health":
		if ref == "" {
			ref = route.ProjectID
		}
		if route.Scope != "project" || ref != route.ProjectID {
			return RouteSourceBinding{}, invalid("project_health requires the route's project.")
		}
	case "machine":
		m := st.Machines[ref]
		if route.Scope == "project" || ref != "all" && (m == nil || route.Scope == "personal" && m.Machine.OwnerID != a.userID) {
			return RouteSourceBinding{}, messageForbidden()
		}
	case "device":
		s.resources.mu.Lock()
		d := s.resources.state.Records[ref]
		s.resources.mu.Unlock()
		if route.Scope != "personal" || ref != "all" && (d.Kind != "device_resource" || d.OwnerID != a.userID) {
			return RouteSourceBinding{}, messageForbidden()
		}
	case "project_sessions":
		if route.Scope == "system" {
			return RouteSourceBinding{}, invalid("Use a system session or resident agent source.")
		}
		if ref == "" {
			ref = route.ProjectID
		}
		if ref != route.ProjectID {
			return RouteSourceBinding{}, messageForbidden()
		}
	case "table":
		if !safeID(ref) {
			return RouteSourceBinding{}, invalid("table binding requires a valid table id.")
		}
		var projectID, ownerID, scope string
		if err := db.QueryRow(ctx, "SELECT project_id,owner_id,scope FROM aib_data_tables WHERE id=$1", ref).Scan(&projectID, &ownerID, &scope); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return RouteSourceBinding{}, missing()
			}
			return RouteSourceBinding{}, err
		}
		if route.Scope != scope || projectID != route.ProjectID || a.messageRole(st, scope, ownerID, projectID) == "" {
			return RouteSourceBinding{}, messageForbidden()
		}
	case "script":
		if !safeID(ref) {
			return RouteSourceBinding{}, invalid("script binding requires a valid script id.")
		}
		sc, err := loadScript(ctx, db, ref, false)
		if err != nil {
			return RouteSourceBinding{}, err
		}
		if route.Scope != sc.Scope || sc.ProjectID != route.ProjectID || a.messageRole(st, sc.Scope, sc.OwnerID, sc.ProjectID) == "" {
			return RouteSourceBinding{}, messageForbidden()
		}
	}
	severities := []string{}
	for _, severity := range in.Severities {
		if severity == "" || !validEventSeverity(severity) {
			return RouteSourceBinding{}, invalid("Severity filters accept warning, error and critical.")
		}
		if !slices.Contains(severities, severity) {
			severities = append(severities, severity)
		}
	}
	var types []string
	for _, t := range in.EventTypes {
		t = strings.TrimSpace(t)
		if t != "" && bounded(t, 120) && !slices.Contains(types, t) {
			types = append(types, t)
		}
	}
	if types == nil {
		types = []string{}
	}
	id, err := newID("rsrc_")
	if err != nil {
		return RouteSourceBinding{}, err
	}
	return RouteSourceBinding{
		ID:          id,
		RouteID:     route.ID,
		SourceKind:  in.SourceKind,
		SourceRef:   ref,
		EmitterMode: mode,
		EventTypes:  types,
		Severities:  severities,
		Filter:      in.Filter,
		CreatedAt:   s.now(),
	}, nil
}

func canBindSessionSource(st *state, user, project, id string) bool {
	rec := st.Sessions[id]
	return rec != nil && rec.Session.ProjectID == project &&
		(rec.Session.OwnerID == user || manageable(projectRole(st, user, project)))
}

func (s *Server) validateRouteTarget(ctx context.Context, st *state, db tableDB, a moduleIdentity, route MessageRoute, in routeTargetInput) (RouteTargetBinding, error) {
	if !validRouteTargetKind(in.TargetKind) {
		return RouteTargetBinding{}, invalid("Unsupported route targetKind.")
	}
	targetID := strings.TrimSpace(in.TargetID)
	if in.TargetKind == "in_app" {
		if targetID == "" {
			targetID = a.userID
		}
		if targetID != "project_editors" && st.Users[targetID] == nil {
			return RouteTargetBinding{}, invalid("Invalid in_app target user.")
		}
		if targetID == "project_editors" && route.ProjectID == "" {
			return RouteTargetBinding{}, invalid("project_editors target requires a project-scoped route.")
		}
		if targetID != a.userID && targetID != "project_editors" {
			if route.ProjectID == "" || projectRole(st, targetID, route.ProjectID) == "" {
				return RouteTargetBinding{}, messageForbidden()
			}
		}
	} else {
		if !safeID(targetID) {
			return RouteTargetBinding{}, invalid("Route target requires a valid targetId.")
		}
		if err := authorizeSubscriptionModule(a, in.TargetKind); err != nil {
			return RouteTargetBinding{}, err
		}
		syntheticSrc := EventSource{Scope: route.Scope, ProjectID: route.ProjectID, OwnerID: route.OwnerID}
		syntheticSub := EventSubscription{
			TargetKind:   in.TargetKind,
			TargetID:     targetID,
			authorizedBy: a.userID,
		}
		if _, err := s.subscriptionTarget(ctx, st, db, syntheticSrc, syntheticSub); err != nil {
			return RouteTargetBinding{}, err
		}
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	var cfg eventTargetConfig
	if in.TargetConfig != nil {
		cfg = in.TargetConfig.wire()
	}
	assignScriptField(&cfg.WriteMode, in.TableMode)
	assignScriptField(&cfg.UniqueCol, in.UpsertKeyColumn)
	assignScriptField(&cfg.RawPayloadCol, in.RawPayloadCol)
	assignScriptField(&cfg.Mappings, in.ColumnMappings)
	assignScriptField(&cfg.Template, in.MessageTemplate)
	assignScriptField(&cfg.To, in.To)
	id, err := newID("rtgt_")
	if err != nil {
		return RouteTargetBinding{}, err
	}
	now := s.now()
	return RouteTargetBinding{
		ID:                id,
		RouteID:           route.ID,
		TargetKind:        in.TargetKind,
		TargetID:          targetID,
		Enabled:           enabled,
		Status:            "active",
		eventTargetConfig: cfg,
		authorizedBy:      a.userID,
		allowedScopes:     a.allowedScopes(),
		CreatedAt:         now,
		UpdatedAt:         now,
	}, nil
}

func (s *Server) dispatchRouteAPI(r *http.Request, a moduleIdentity, pattern string, raw []byte) (int, any, error) {
	ctx, id := r.Context(), r.PathValue("id")
	db := s.messages.pg
	switch pattern {
	case "GET /api/v1/messages/routes":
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
		rows, err := db.Query(ctx, `SELECT id,scope,project_id,owner_id,name,description,delivery_class,enabled,policy,version,created_at,updated_at,managed_by_agent_id,managed_mode_version
 FROM aib_message_routes WHERE project_id=$1 AND scope=$3 AND ($3<>'personal' OR owner_id=$2) ORDER BY created_at DESC,id`, project, a.userID, scope)
		if err != nil {
			return 0, nil, err
		}
		routes, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (MessageRoute, error) {
			var rt MessageRoute
			err := row.Scan(&rt.ID, &rt.Scope, &rt.ProjectID, &rt.OwnerID, &rt.Name, &rt.Description, &rt.DeliveryClass, &rt.Enabled, &rt.Policy, &rt.Version, &rt.CreatedAt, &rt.UpdatedAt, &rt.ManagedByAgentID, &rt.ManagedModeVersion)
			return rt, err
		})
		if err != nil {
			return 0, nil, err
		}
		if routes == nil {
			routes = []MessageRoute{}
		}
		for i := range routes {
			routes[i].Sources, err = s.loadRouteSources(ctx, db, routes[i].ID)
			if err != nil {
				return 0, nil, err
			}
			routes[i].Targets, err = s.loadRouteTargets(ctx, db, routes[i].ID)
			if err != nil {
				return 0, nil, err
			}
			s.decorateRouteNames(ctx, &routes[i])
		}
		return 200, map[string]any{"routes": routes}, nil

	case "POST /api/v1/messages/routes":
		var in messageRouteInput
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
		routeID, err := newID("route_")
		if err != nil {
			return 0, nil, err
		}
		now := s.now()
		rt := MessageRoute{
			ID:            routeID,
			Scope:         scope,
			ProjectID:     in.ProjectID,
			OwnerID:       a.userID,
			DeliveryClass: "notification",
			Enabled:       true,
			Version:       1,
			CreatedAt:     now,
			UpdatedAt:     now,
		}
		if in.Name != nil {
			rt.Name = strings.TrimSpace(*in.Name)
		}
		if !label(rt.Name, 120) {
			return 0, nil, invalid("Route name must be 1..120 characters.")
		}
		if in.Description != nil {
			rt.Description = strings.TrimSpace(*in.Description)
			if !bounded(rt.Description, 400) {
				return 0, nil, invalid("Route description exceeds limit.")
			}
		}
		if in.DeliveryClass != nil && strings.TrimSpace(*in.DeliveryClass) != "" {
			rt.DeliveryClass = strings.TrimSpace(*in.DeliveryClass)
		}
		if !validDeliveryClass(rt.DeliveryClass) {
			return 0, nil, invalid("Unsupported deliveryClass.")
		}
		if in.Enabled != nil {
			rt.Enabled = *in.Enabled
		}
		if in.Policy != nil {
			rt.Policy = *in.Policy
		}
		rt.Policy, err = normalizeRoutePolicy(rt.Policy)
		if err != nil {
			return 0, nil, err
		}
		s.store.mu.Lock()
		snapshot, err := cloneState(s.store.state)
		s.store.mu.Unlock()
		if err != nil {
			return 0, nil, err
		}
		st := &snapshot
		if in.Sources != nil {
			for _, srcIn := range *in.Sources {
				b, vErr := s.validateRouteSource(ctx, st, db, a, rt, srcIn)
				if vErr != nil {
					return 0, nil, vErr
				}
				rt.Sources = append(rt.Sources, b)
			}
		}
		if in.Targets != nil {
			for _, tgtIn := range *in.Targets {
				t, vErr := s.validateRouteTarget(ctx, st, db, a, rt, tgtIn)
				if vErr != nil {
					return 0, nil, vErr
				}
				rt.Targets = append(rt.Targets, t)
			}
		}
		if rt.Sources == nil {
			rt.Sources = []RouteSourceBinding{}
		}
		if rt.Targets == nil {
			rt.Targets = []RouteTargetBinding{}
		}
		err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
			if err := lockRouteMessageAssets(ctx, tx, rt.Sources, rt.Targets); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO aib_message_routes
 (id,scope,project_id,owner_id,name,description,delivery_class,enabled,policy,version,created_at,updated_at)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$11)`,
				rt.ID, rt.Scope, rt.ProjectID, rt.OwnerID, rt.Name, rt.Description, rt.DeliveryClass, rt.Enabled, rt.Policy, rt.Version, now); err != nil {
				return err
			}
			for _, b := range rt.Sources {
				if _, err := tx.Exec(ctx, `INSERT INTO aib_route_sources
 (id,route_id,source_kind,source_ref,emitter_mode,event_types,severities,filter,created_at)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
					b.ID, rt.ID, b.SourceKind, b.SourceRef, b.EmitterMode, b.EventTypes, b.Severities, b.Filter, b.CreatedAt); err != nil {
					return err
				}
			}
			for _, t := range rt.Targets {
				if _, err := tx.Exec(ctx, `INSERT INTO aib_route_targets
 (id,route_id,target_kind,target_id,target_config,authorized_by,enabled,paused_auth,allowed_scopes,created_at,updated_at)
 VALUES($1,$2,$3,$4,$5,$6,$7,false,$8,$9,$9)`,
					t.ID, rt.ID, t.TargetKind, t.TargetID, t.eventTargetConfig.stored(), t.authorizedBy, t.Enabled, t.allowedScopes, t.CreatedAt); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return 0, nil, err
		}
		s.messages.refreshConsumerIndexAfterWrite(ctx)
		s.decorateRouteNames(ctx, &rt)
		return 201, map[string]any{"route": rt}, nil

	case "GET /api/v1/messages/routes/{id}":
		rt, err := s.loadRoute(ctx, db, id)
		if err != nil {
			return 0, nil, err
		}
		if err := s.authorizeMessageScope(a, rt.Scope, rt.ProjectID); err != nil {
			return 0, nil, err
		}
		role := s.messageRole(a, rt.Scope, rt.OwnerID, rt.ProjectID)
		if role == "" {
			return 0, nil, missing()
		}
		s.decorateRouteNames(ctx, &rt)
		canEdit := rt.ManagedByAgentID == "" && a.canWrite() && (manageable(role) || editable(role) && rt.OwnerID == a.userID)
		return 200, map[string]any{"route": rt, "permissions": map[string]bool{"canEdit": canEdit}}, nil

	case "POST /api/v1/messages/routes/{id}", "PATCH /api/v1/messages/routes/{id}":
		rt, err := s.loadRoute(ctx, db, id)
		if err != nil {
			return 0, nil, err
		}
		if err := s.authorizeMessageScope(a, rt.Scope, rt.ProjectID); err != nil {
			return 0, nil, err
		}
		role := s.messageRole(a, rt.Scope, rt.OwnerID, rt.ProjectID)
		if role == "" {
			return 0, nil, missing()
		}
		if rt.ManagedByAgentID != "" {
			return 0, nil, problem(409, "MANAGED_ROUTE_READ_ONLY", "This route is managed by an autonomous duty mode; edit the duty configuration instead.")
		}
		if !(manageable(role) || editable(role) && rt.OwnerID == a.userID) {
			return 0, nil, messageForbidden()
		}
		var in messageRouteInput
		if err := decodeBody(raw, &in); err != nil {
			return 0, nil, err
		}
		if in.ExpectedVersion != nil && *in.ExpectedVersion != rt.Version {
			return 0, nil, conflict("The route version changed. Reload it before updating.")
		}
		if in.Name != nil {
			rt.Name = strings.TrimSpace(*in.Name)
		}
		if !label(rt.Name, 120) {
			return 0, nil, invalid("Route name must be 1..120 characters.")
		}
		if in.Description != nil {
			rt.Description = strings.TrimSpace(*in.Description)
			if !bounded(rt.Description, 400) {
				return 0, nil, invalid("Route description exceeds limit.")
			}
		}
		if in.DeliveryClass != nil && strings.TrimSpace(*in.DeliveryClass) != "" {
			rt.DeliveryClass = strings.TrimSpace(*in.DeliveryClass)
			if !validDeliveryClass(rt.DeliveryClass) {
				return 0, nil, invalid("Unsupported deliveryClass.")
			}
		}
		if in.Enabled != nil {
			rt.Enabled = *in.Enabled
		}
		if in.Policy != nil {
			rt.Policy, err = normalizeRoutePolicy(*in.Policy)
			if err != nil {
				return 0, nil, err
			}
		}
		var nextSources []RouteSourceBinding
		var nextTargets []RouteTargetBinding
		if in.Sources != nil || in.Targets != nil {
			s.store.mu.Lock()
			snapshot, err := cloneState(s.store.state)
			s.store.mu.Unlock()
			if err != nil {
				return 0, nil, err
			}
			st := &snapshot
			if in.Sources != nil {
				nextSources = []RouteSourceBinding{}
				for _, srcIn := range *in.Sources {
					b, vErr := s.validateRouteSource(ctx, st, db, a, rt, srcIn)
					if vErr != nil {
						return 0, nil, vErr
					}
					nextSources = append(nextSources, b)
				}
			}
			if in.Targets != nil {
				nextTargets = []RouteTargetBinding{}
				for _, input := range *in.Targets {
					target, err := s.validateRouteTarget(ctx, st, db, a, rt, input)
					if err != nil {
						return 0, nil, err
					}
					nextTargets = append(nextTargets, target)
				}
			}
		}
		if in.Targets != nil {
			if err := reuseRouteTargets(rt.Targets, nextTargets, *in.Targets); err != nil {
				return 0, nil, err
			}
		}
		rt.Version++
		rt.UpdatedAt = s.now()
		err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
			if err := lockRouteMessageAssets(ctx, tx, nextSources, nextTargets); err != nil {
				return err
			}
			tag, err := tx.Exec(ctx, `UPDATE aib_message_routes SET name=$2,description=$3,delivery_class=$4,enabled=$5,policy=$6,
 version=$7,updated_at=$8 WHERE id=$1 AND version=$7::bigint-1`,
				rt.ID, rt.Name, rt.Description, rt.DeliveryClass, rt.Enabled, rt.Policy, rt.Version, rt.UpdatedAt)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return conflict("The route version changed. Reload it before updating.")
			}
			if in.Sources != nil {
				if _, err := tx.Exec(ctx, "DELETE FROM aib_route_sources WHERE route_id=$1", rt.ID); err != nil {
					return err
				}
				for _, b := range nextSources {
					if _, err := tx.Exec(ctx, `INSERT INTO aib_route_sources
 (id,route_id,source_kind,source_ref,emitter_mode,event_types,severities,filter,created_at)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
						b.ID, rt.ID, b.SourceKind, b.SourceRef, b.EmitterMode, b.EventTypes, b.Severities, b.Filter, b.CreatedAt); err != nil {
						return err
					}
				}
				rt.Sources = nextSources
			}
			if in.Targets != nil {
				ids := make([]string, 0, len(nextTargets))
				for _, target := range nextTargets {
					ids = append(ids, target.ID)
					if _, err := tx.Exec(ctx, `INSERT INTO aib_route_targets
 (id,route_id,target_kind,target_id,target_config,authorized_by,enabled,paused_auth,allowed_scopes,created_at,updated_at)
 VALUES($1,$2,$3,$4,$5,$6,$7,false,$8,$9,$10) ON CONFLICT(id) DO UPDATE SET
 target_config=EXCLUDED.target_config,authorized_by=EXCLUDED.authorized_by,enabled=EXCLUDED.enabled,
 paused_auth=false,allowed_scopes=EXCLUDED.allowed_scopes,updated_at=EXCLUDED.updated_at`,
						target.ID, rt.ID, target.TargetKind, target.TargetID, target.eventTargetConfig.stored(),
						target.authorizedBy, target.Enabled, target.allowedScopes, target.CreatedAt, target.UpdatedAt); err != nil {
						return err
					}
				}
				if _, err := tx.Exec(ctx, `WITH removed AS (
 DELETE FROM aib_route_targets WHERE route_id=$1 AND NOT(id=ANY($2)) RETURNING id
 ) UPDATE aib_event_deliveries SET status='failed',last_error='Route target removed.',updated_at=$3
 WHERE route_target_id IN (SELECT id FROM removed) AND status='pending'`, rt.ID, ids, rt.UpdatedAt); err != nil {
					return err
				}
				rt.Targets = nextTargets
			} else if in.Sources != nil || in.DeliveryClass != nil || in.Enabled != nil && *in.Enabled {
				// A route editor cannot widen or reactivate a previous approver grant
				// under another account's authority through a source-only edit.
				if _, err := tx.Exec(ctx, `UPDATE aib_route_targets SET authorized_by=$2,updated_at=$3
 WHERE route_id=$1 AND target_kind='in_app'`, rt.ID, a.userID, rt.UpdatedAt); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return 0, nil, err
		}
		s.messages.refreshConsumerIndexAfterWrite(ctx)
		s.decorateRouteNames(ctx, &rt)
		return 200, map[string]any{"route": rt}, nil

	case "POST /api/v1/messages/routes/{id}/delete", "DELETE /api/v1/messages/routes/{id}":
		rt, err := s.loadRoute(ctx, db, id)
		if err != nil {
			return 0, nil, err
		}
		if err := s.authorizeMessageScope(a, rt.Scope, rt.ProjectID); err != nil {
			return 0, nil, err
		}
		role := s.messageRole(a, rt.Scope, rt.OwnerID, rt.ProjectID)
		if role == "" {
			return 0, nil, missing()
		}
		if rt.ManagedByAgentID != "" {
			return 0, nil, problem(409, "MANAGED_ROUTE_READ_ONLY", "This route is managed by an autonomous duty mode; edit the duty configuration instead.")
		}
		if !(manageable(role) || editable(role) && rt.OwnerID == a.userID) {
			return 0, nil, messageForbidden()
		}
		if _, err := db.Exec(ctx, "DELETE FROM aib_message_routes WHERE id=$1", rt.ID); err != nil {
			return 0, nil, err
		}
		s.messages.refreshConsumerIndexAfterWrite(ctx)
		return 200, map[string]bool{"ok": true}, nil

	case "GET /api/v1/messages/topology":
		return s.getMessageTopology(ctx, a, r.URL.Query().Get("scope"), r.URL.Query().Get("projectId"))
	}
	return 0, nil, missing()
}

type TopologyLegacyEdge struct {
	SubscriptionID string `json:"subscriptionId"`
	SourceID       string `json:"sourceId"`
	SourceName     string `json:"sourceName"`
	TargetKind     string `json:"targetKind"`
	TargetID       string `json:"targetId"`
	TargetName     string `json:"targetName"`
	Enabled        bool   `json:"enabled"`
	Status         string `json:"status"`
}

func (s *Server) getMessageTopology(ctx context.Context, a moduleIdentity, scopeParam, projectID string) (int, any, error) {
	db := s.messages.pg
	scope, err := messageScope(scopeParam, projectID)
	if err != nil {
		return 0, nil, err
	}
	if err := s.authorizeMessageScope(a, scope, projectID); err != nil {
		return 0, nil, err
	}
	if s.messageRole(a, scope, a.userID, projectID) == "" {
		return 0, nil, messageForbidden()
	}
	rows, err := db.Query(ctx, `SELECT id,scope,project_id,owner_id,name,description,delivery_class,enabled,policy,version,created_at,updated_at
 FROM aib_message_routes WHERE project_id=$1 AND scope=$3 AND ($3<>'personal' OR owner_id=$2) ORDER BY created_at DESC,id`, projectID, a.userID, scope)
	if err != nil {
		return 0, nil, err
	}
	routes, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (MessageRoute, error) {
		var rt MessageRoute
		err := row.Scan(&rt.ID, &rt.Scope, &rt.ProjectID, &rt.OwnerID, &rt.Name, &rt.Description, &rt.DeliveryClass, &rt.Enabled, &rt.Policy, &rt.Version, &rt.CreatedAt, &rt.UpdatedAt)
		return rt, err
	})
	if err != nil {
		return 0, nil, err
	}
	if routes == nil {
		routes = []MessageRoute{}
	}
	for i := range routes {
		routes[i].Sources, err = s.loadRouteSources(ctx, db, routes[i].ID)
		if err != nil {
			return 0, nil, err
		}
		routes[i].Targets, err = s.loadRouteTargets(ctx, db, routes[i].ID)
		if err != nil {
			return 0, nil, err
		}
		s.decorateRouteNames(ctx, &routes[i])
	}

	// Project legacy direct subscriptions as first-class direct edges in topology.
	subRows, err := db.Query(ctx, `SELECT b.id,b.source_id,s.name,b.target_kind,b.target_id,b.enabled,b.paused_auth
 FROM aib_event_subscriptions b
 JOIN aib_event_sources s ON s.id = b.source_id
 WHERE s.deleted_at IS NULL AND s.project_id=$1 AND s.scope=$3 AND ($3<>'personal' OR s.owner_id=$2)
 ORDER BY b.created_at DESC,b.id`, projectID, a.userID, scope)
	if err != nil {
		return 0, nil, err
	}
	legacyEdges, err := pgx.CollectRows(subRows, func(row pgx.CollectableRow) (TopologyLegacyEdge, error) {
		var e TopologyLegacyEdge
		var paused bool
		err := row.Scan(&e.SubscriptionID, &e.SourceID, &e.SourceName, &e.TargetKind, &e.TargetID, &e.Enabled, &paused)
		e.Status = "active"
		if paused {
			e.Status = "paused_auth"
		}
		return e, err
	})
	if err != nil {
		return 0, nil, err
	}
	if legacyEdges == nil {
		legacyEdges = []TopologyLegacyEdge{}
	}
	s.store.mu.Lock()
	st := &s.store.state
	for i := range legacyEdges {
		if legacyEdges[i].TargetKind == "session" {
			if rec := st.Sessions[legacyEdges[i].TargetID]; rec != nil {
				legacyEdges[i].TargetName = rec.Session.Title
			}
		}
	}
	s.store.mu.Unlock()
	for i := range legacyEdges {
		if legacyEdges[i].TargetName != "" {
			continue
		}
		switch legacyEdges[i].TargetKind {
		case "channel":
			if ch, err := loadMessageChannel(ctx, db, legacyEdges[i].TargetID, false); err == nil {
				legacyEdges[i].TargetName = ch.Name
			}
		case "script":
			if sc, err := loadScript(ctx, db, legacyEdges[i].TargetID, false); err == nil {
				legacyEdges[i].TargetName = sc.Name
			}
		case "table":
			var name string
			if err := db.QueryRow(ctx, "SELECT name FROM aib_data_tables WHERE id=$1", legacyEdges[i].TargetID).Scan(&name); err == nil {
				legacyEdges[i].TargetName = name
			}
		}
	}

	return 200, map[string]any{
		"routes":      routes,
		"legacyEdges": legacyEdges,
	}, nil
}

// enqueueRouteDeliveriesTx expands enabled M:N routes matching an emitted EventSource event.
func enqueueRouteDeliveriesTx(ctx context.Context, tx pgx.Tx, batch *pgx.Batch, src EventSource, e PlatformEvent, in eventEmitInput, now time.Time) error {
	kind, ref := in.subjectKind, in.subjectID
	if in.routeSourceKind != "" {
		kind, ref = in.routeSourceKind, in.routeSourceRef
	}
	rows, err := tx.Query(ctx, `SELECT r.id,r.delivery_class,coalesce(rs.event_types,'{}'),coalesce(rs.severities,'{}'),coalesce(rs.filter,'{}'),
 rt.id,rt.target_kind,rt.target_id,rt.allowed_scopes,r.policy
 FROM aib_message_routes r
 JOIN aib_route_targets rt ON rt.route_id = r.id
 LEFT JOIN aib_route_sources rs ON rs.route_id=r.id AND (
   (rs.source_kind='event_source' AND rs.source_ref=$1)
   OR ($2<>'' AND rs.source_kind=$2 AND rs.source_ref=$3)
   OR ($2='session' AND rs.source_kind='project_sessions' AND rs.source_ref=$4)
   OR ($7<>'' AND rs.source_kind='script' AND rs.source_ref=$7)
   OR ($9<>'' AND rs.source_kind='resident_agent' AND rs.source_ref=$9)
   OR ($2 IN ('machine','device') AND rs.source_kind=$2 AND rs.source_ref='all')
   OR ($10<>'' AND rs.source_kind='project_health' AND rs.source_ref=$10))
 WHERE (rs.id IS NOT NULL OR r.id=$5 OR (rt.id=$11 AND r.delivery_class='conversation' AND rt.target_kind='resident_agent')) AND r.scope=$8 AND r.project_id=$4 AND (r.scope<>'personal' OR r.owner_id=$6)
   AND r.enabled AND rt.enabled AND NOT rt.paused_auth ORDER BY r.id,rt.id`, src.ID, kind, ref, src.ProjectID, in.routeID, src.OwnerID, in.routeScriptRef, src.Scope, in.routeResidentRef, in.routeHealthRef, in.threadRouteTargetID)
	if err != nil {
		return err
	}
	type candidate struct {
		routeID       string
		deliveryClass string
		eventTypes    []string
		severities    []string
		filter        EventFilterConfig
		targetRowID   string
		targetKind    string
		targetID      string
		allowedScopes []string
		policy        RoutePolicy
	}
	candidates, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (candidate, error) {
		var c candidate
		err := row.Scan(&c.routeID, &c.deliveryClass, &c.eventTypes, &c.severities, &c.filter, &c.targetRowID, &c.targetKind, &c.targetID, &c.allowedScopes, &c.policy)
		return c, err
	})

	if err != nil {
		return err
	}
	seenTargets := map[string]bool{}
	cooldowns := map[string]bool{}
	for _, c := range candidates {
		if c.targetKind == "in_app" || in.threadCaseID != "" && (c.targetRowID == in.threadRouteTargetID || c.targetKind == "session" && c.targetID == in.threadSessionID) {
			continue
		}
		linked := c.targetRowID == in.threadRouteTargetID && c.deliveryClass == "conversation" && c.targetKind == "resident_agent"
		if !linked && c.routeID != in.routeID && len(c.eventTypes) > 0 && !slices.Contains(c.eventTypes, e.EventType) &&
			!(e.EventType == "session.permission.requested" && slices.Contains(c.eventTypes, "permission_request")) {
			continue
		}
		if !linked && c.routeID != in.routeID && (len(c.severities) > 0 && !slices.Contains(c.severities, e.Severity) || !matchesEvent(c.filter, e)) {
			continue
		}
		if seenTargets[c.targetRowID] {
			continue
		}
		seenTargets[c.targetRowID] = true
		if in.threadRouteMatched != nil && c.targetKind == "session" && c.targetID == in.threadSessionID {
			*in.threadRouteMatched = true
		}
		if c.policy.CooldownSeconds > 0 {
			blocked, checked := cooldowns[c.routeID]
			if !checked {
				// Serialize the check and enqueue for concurrent events from this source and route.
				if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", c.routeID+":"+src.ID); err != nil {
					return err
				}
				if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM aib_event_deliveries d JOIN aib_events e ON e.id=d.event_id
 WHERE d.route_id=$1 AND d.source_id=$2 AND d.created_at>$3 AND e.event_type=$4 AND e.subject_kind=$5 AND e.subject_id=$6 AND e.severity=$7)`,
					c.routeID, src.ID, now.Add(-time.Duration(c.policy.CooldownSeconds)*time.Second), e.EventType, e.SubjectKind, e.SubjectID, e.Severity).Scan(&blocked); err != nil {
					return err
				}
				cooldowns[c.routeID] = blocked
			}
			if blocked {
				continue
			}
		}
		lane := "realtime"
		if c.deliveryClass == "bulk" && in.interactionID == "" {
			lane = "bulk"
		}
		delivery, err := newID("dlv_")
		if err != nil {
			return err
		}
		due := now
		if in.interactionID != "" && c.targetKind == "channel" {
			due = now.Add(time.Duration(c.policy.DelayExternalSeconds) * time.Second)
		}
		appID := ""
		targetKind, targetID := c.targetKind, c.targetID
		if linked {
			targetKind, targetID = "session", in.threadSessionID
			appID = in.feishuAppID
		} else if in.feishuStreamAuthenticated && (c.deliveryClass == "conversation" && c.targetKind == "resident_agent" ||
			c.targetKind == "session" && c.targetID == in.threadSessionID) {
			appID = in.feishuAppID
		}
		batch.Queue(`INSERT INTO aib_event_deliveries
 (id,event_id,subscription_id,route_id,route_target_id,source_id,target_kind,target_id,lane,status,next_retry_at,created_at,updated_at,allowed_scopes,interaction_id,ingress_app_id,ingress_ws_verified)
 VALUES($1,$2,NULL,$3,$4,$5,$6,$7,$8,'pending',$9,$10,$10,$11,$12,$13,$14)
 ON CONFLICT (event_id, route_target_id) WHERE route_target_id <> '' DO NOTHING`,
			delivery, e.ID, c.routeID, c.targetRowID, src.ID, targetKind, targetID, lane, due, now, c.allowedScopes, in.interactionID, appID, appID != "" && in.feishuStreamAuthenticated)
	}
	return nil
}

// resolveRouteTargetAsSubscription adapts a RouteTargetBinding into the shared delivery contract.
func (b RouteTargetBinding) asSubscription(route MessageRoute, sourceID string) EventSubscription {
	return EventSubscription{
		ID:                b.ID,
		SourceID:          sourceID,
		Name:              route.Name,
		TargetKind:        b.TargetKind,
		TargetID:          b.TargetID,
		Enabled:           b.Enabled && route.Enabled,
		Status:            b.Status,
		eventTargetConfig: b.eventTargetConfig,
		scope:             route.Scope,
		project:           route.ProjectID,
		authorizedBy:      b.authorizedBy,
		allowedScopes:     b.allowedScopes,
	}
}

func jsonRawOrEmpty(v any) json.RawMessage {
	if v == nil {
		return json.RawMessage("{}")
	}
	raw, err := json.Marshal(v)
	if err != nil || len(raw) == 0 {
		return json.RawMessage("{}")
	}
	return raw
}

func reuseRouteTargets(old, next []RouteTargetBinding, input []routeTargetInput) error {
	used := map[string]bool{}
	for i, binding := range input {
		if binding.ID == "" {
			continue
		}
		j := slices.IndexFunc(old, func(previous RouteTargetBinding) bool {
			return previous.ID == binding.ID && previous.TargetKind == next[i].TargetKind && previous.TargetID == next[i].TargetID
		})
		if j < 0 || used[binding.ID] {
			return invalid("A target id must identify a distinct existing binding for the same target.")
		}
		next[i].ID, next[i].CreatedAt = old[j].ID, old[j].CreatedAt
		used[binding.ID] = true
	}
	for i, binding := range input {
		if binding.ID != "" {
			continue
		}
		best := -1
		for j, previous := range old {
			if used[previous.ID] || previous.TargetKind != next[i].TargetKind || previous.TargetID != next[i].TargetID {
				continue
			}
			if best < 0 {
				best = j
			}
			if previous.To == next[i].To {
				best = j
				break
			}
		}
		if best >= 0 {
			next[i].ID, next[i].CreatedAt = old[best].ID, old[best].CreatedAt
			used[old[best].ID] = true
		}
	}
	return nil
}

func lockRouteMessageAssets(ctx context.Context, tx pgx.Tx, sources []RouteSourceBinding, targets []RouteTargetBinding) error {
	// Match channel deletion's lock order because it may own an ingress source.
	for _, target := range targets {
		if target.TargetKind == "channel" {
			var id string
			if err := tx.QueryRow(ctx, "SELECT id FROM aib_channels WHERE id=$1 AND deleted_at IS NULL FOR SHARE", target.TargetID).Scan(&id); err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return missing()
				}
				return err
			}
		}
	}
	for _, source := range sources {
		if source.SourceKind == "event_source" {
			var id string
			if err := tx.QueryRow(ctx, "SELECT id FROM aib_event_sources WHERE id=$1 AND deleted_at IS NULL FOR SHARE", source.SourceRef).Scan(&id); err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return missing()
				}
				return err
			}
		}
	}
	return nil
}
