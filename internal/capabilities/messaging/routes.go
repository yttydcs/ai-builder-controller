package messaging

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"slices"
	"time"

	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

// The published index is immutable. Personal routes always include the owner
// in their lookup key, and an empty event type represents an unfiltered source.
type messageConsumerKey struct {
	scope, kind, ref, project, owner, eventType string
}

type MessageConsumerIndex map[messageConsumerKey]struct{}

func (idx MessageConsumerIndex) Add(scope, kind, ref, project, owner string, eventTypes []string) {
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

func (d *Store) refreshConsumerIndex(ctx context.Context) error {
	if d == nil || d.Pool == nil {
		return nil
	}
	d.consumerRefreshMu.Lock()
	defer d.consumerRefreshMu.Unlock()
	rows, err := d.Pool.Query(ctx, `SELECT rs.source_kind,rs.source_ref,r.scope,r.project_id,r.owner_id,rs.event_types,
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
	idx := MessageConsumerIndex{}
	for rows.Next() {
		var kind, ref, scope, project, owner, origin, originRef string
		var eventTypes []string
		if err := rows.Scan(&kind, &ref, &scope, &project, &owner, &eventTypes, &origin, &originRef); err != nil {
			return err
		}
		idx.Add(scope, kind, ref, project, owner, eventTypes)
		if kind == "event_source" && originRef != "" {
			idx.Add(scope, origin, originRef, project, owner, eventTypes)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	d.Consumers.Store(&idx)
	return nil
}

func (d *Store) RefreshConsumerIndexAfterWrite(ctx context.Context) {
	if err := d.refreshConsumerIndex(ctx); err != nil {
		d.IndexDirty.Store(true)
		log.Print("could not refresh the message consumer index; will retry")
	}
}

func (d *Store) HasActiveConsumer(kind, ref, project, owner, eventType string) bool {
	return d.HasScopedConsumer(defaultScope(project), kind, ref, project, owner, eventType)
}

func (d *Store) HasScopedConsumer(scope, kind, ref, project, owner, eventType string) bool {
	if d == nil {
		return false
	}
	idx := d.Consumers.Load()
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

func (idx MessageConsumerIndex) has(key messageConsumerKey) bool {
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
	TargetConfig
	CreatedAt     time.Time `json:"createdAt"`
	UpdatedAt     time.Time `json:"updatedAt"`
	AuthorizedBy  string
	AllowedScopes []string
}

type MessageRoute struct {
	ConfigVersion int64                `json:"configVersion,omitempty"`
	ID            string               `json:"id"`
	Scope         string               `json:"scope"`
	ProjectID     string               `json:"projectId,omitempty"`
	OwnerID       string               `json:"ownerId"`
	Name          string               `json:"name"`
	Description   string               `json:"description"`
	DeliveryClass string               `json:"deliveryClass"` // notification | interaction | bulk | conversation
	Enabled       bool                 `json:"enabled"`
	Policy        RoutePolicy          `json:"policy"`
	Version       int64                `json:"version"`
	Sources       []RouteSourceBinding `json:"sources"`
	Targets       []RouteTargetBinding `json:"targets"`
	CreatedAt     time.Time            `json:"createdAt"`
	UpdatedAt     time.Time            `json:"updatedAt"`
}

type RouteSourceInput struct {
	SourceKind  string            `json:"sourceKind"`
	SourceRef   string            `json:"sourceRef"`
	EmitterMode string            `json:"emitterMode,omitempty"`
	EventTypes  []string          `json:"eventTypes,omitempty"`
	Severities  []string          `json:"severities,omitempty"`
	Filter      EventFilterConfig `json:"filter,omitempty"`
}

type RouteTargetInput struct {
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
	TargetConfig    *TargetSettings            `json:"targetConfig,omitempty"`
}

type MessageRouteInput struct {
	ExpectedVersion *int64              `json:"expectedVersion"`
	Scope           string              `json:"scope"`
	ProjectID       string              `json:"projectId"`
	Name            *string             `json:"name"`
	Description     *string             `json:"description"`
	DeliveryClass   *string             `json:"deliveryClass"`
	Enabled         *bool               `json:"enabled"`
	Policy          *RoutePolicy        `json:"policy"`
	Sources         *[]RouteSourceInput `json:"sources"`
	Targets         *[]RouteTargetInput `json:"targets"`
}

func ValidDeliveryClass(v string) bool {
	switch v {
	case "notification", "interaction", "bulk", "conversation":
		return true
	default:
		return false
	}
}

func ValidRouteSourceKind(v string) bool {
	switch v {
	case "event_source", "session", "project_sessions", "table", "script", "resident_agent", "system_health", "project_health", "machine", "device":
		return true
	default:
		return false
	}
}

func ValidEmitterMode(v string) bool {
	switch v {
	case "", "stream", "change", "schedule", "batch", "lifecycle", "inbound":
		return true
	default:
		return false
	}
}

func ValidRouteTargetKind(v string) bool {
	switch v {
	case "in_app", "channel", "session", "script", "table", "resident_agent":
		return true
	default:
		return false
	}
}

func NormalizeRoutePolicy(p RoutePolicy) (RoutePolicy, error) {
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
	return p, nil
}

func (s *Store) LoadRoute(ctx context.Context, db pgutil.DB, id string) (MessageRoute, error) {
	var r MessageRoute
	err := db.QueryRow(ctx, `SELECT id,scope,project_id,owner_id,name,description,delivery_class,enabled,policy,version,created_at,updated_at,config_version
 FROM aib_message_routes WHERE id=$1`, id).Scan(
		&r.ID, &r.Scope, &r.ProjectID, &r.OwnerID, &r.Name, &r.Description, &r.DeliveryClass, &r.Enabled, &r.Policy, &r.Version, &r.CreatedAt, &r.UpdatedAt, &r.ConfigVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return r, missing()
	}
	if err != nil {
		return r, err
	}
	r.Sources, err = s.LoadRouteSources(ctx, db, r.ID)
	if err != nil {
		return r, err
	}
	r.Targets, err = s.LoadRouteTargets(ctx, db, r.ID)
	if err != nil {
		return r, err
	}
	return r, nil
}

func (s *Store) LoadRouteSources(ctx context.Context, db pgutil.DB, routeID string) ([]RouteSourceBinding, error) {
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

func (s *Store) LoadRouteTargets(ctx context.Context, db pgutil.DB, routeID string) ([]RouteTargetBinding, error) {
	rows, err := db.Query(ctx, `SELECT id,route_id,target_kind,target_id,target_config,authorized_by,enabled,paused_auth,allowed_scopes,created_at,updated_at
 FROM aib_route_targets WHERE route_id=$1 ORDER BY created_at ASC,id ASC`, routeID)
	if err != nil {
		return nil, err
	}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (RouteTargetBinding, error) {
		var b RouteTargetBinding
		var paused bool
		var settings TargetSettings
		err := row.Scan(&b.ID, &b.RouteID, &b.TargetKind, &b.TargetID, &settings, &b.AuthorizedBy, &b.Enabled, &paused, &b.AllowedScopes, &b.CreatedAt, &b.UpdatedAt)
		b.TargetConfig = settings.Wire()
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

func (s *Store) LoadRouteTarget(ctx context.Context, db pgutil.DB, id string) (RouteTargetBinding, MessageRoute, error) {
	var b RouteTargetBinding
	var paused bool
	var settings TargetSettings
	err := db.QueryRow(ctx, `SELECT id,route_id,target_kind,target_id,target_config,authorized_by,enabled,paused_auth,allowed_scopes,created_at,updated_at
 FROM aib_route_targets WHERE id=$1`, id).Scan(&b.ID, &b.RouteID, &b.TargetKind, &b.TargetID, &settings, &b.AuthorizedBy, &b.Enabled, &paused, &b.AllowedScopes, &b.CreatedAt, &b.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return b, MessageRoute{}, missing()
	}
	if err != nil {
		return b, MessageRoute{}, err
	}
	b.TargetConfig = settings.Wire()
	b.Status = "active"
	if paused {
		b.Status = "paused_auth"
	}
	var r MessageRoute
	err = db.QueryRow(ctx, `SELECT id,scope,project_id,owner_id,name,description,delivery_class,enabled,policy,version,created_at,updated_at,config_version
 FROM aib_message_routes WHERE id=$1`, b.RouteID).Scan(
		&r.ID, &r.Scope, &r.ProjectID, &r.OwnerID, &r.Name, &r.Description, &r.DeliveryClass, &r.Enabled, &r.Policy, &r.Version, &r.CreatedAt, &r.UpdatedAt, &r.ConfigVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return b, r, missing()
	}
	return b, r, err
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

// enqueueRouteDeliveriesTx expands enabled M:N routes matching an emitted EventSource event.
func enqueueRouteDeliveriesTx(ctx context.Context, tx pgx.Tx, batch *pgx.Batch, src EventSource, e PlatformEvent, in EventInput, now time.Time) error {
	kind, ref := in.SubjectKind, in.SubjectID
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
   AND r.enabled AND rt.enabled AND NOT rt.paused_auth ORDER BY r.id,rt.id`, src.ID, kind, ref, src.ProjectID, in.routeID, src.OwnerID, in.routeScriptRef, src.Scope, in.RouteResidentRef, in.RouteHealthRef, in.threadRouteTargetID)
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
		if c.targetKind == "protocol" && (e.SubjectKind == "case" || e.CircuitBroken) {
			continue
		}
		if c.targetKind == "in_app" || in.threadCaseID != "" && (c.targetRowID == in.threadRouteTargetID || c.targetKind == "session" && c.targetID == in.threadSessionID) {
			continue
		}
		linked := c.targetRowID == in.threadRouteTargetID && c.deliveryClass == "conversation" && c.targetKind == "resident_agent"
		if !linked && c.routeID != in.routeID && len(c.eventTypes) > 0 && !slices.Contains(c.eventTypes, e.EventType) &&
			!(e.EventType == "session.permission.requested" && slices.Contains(c.eventTypes, "permission_request")) {
			continue
		}
		if !linked && c.routeID != in.routeID && (len(c.severities) > 0 && !slices.Contains(c.severities, e.Severity) || !MatchesEvent(c.filter, e)) {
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
		if c.deliveryClass == "bulk" && in.InteractionID == "" {
			lane = "bulk"
		}
		delivery, err := newID("dlv_")
		if err != nil {
			return err
		}
		due := now
		if in.InteractionID != "" && c.targetKind == "channel" {
			due = now.Add(time.Duration(c.policy.DelayExternalSeconds) * time.Second)
		}
		appID := ""
		targetKind, targetID := c.targetKind, c.targetID
		if linked {
			targetKind, targetID = "session", in.threadSessionID
			appID = in.FeishuAppID
		} else if in.FeishuStreamAuthenticated && (c.deliveryClass == "conversation" && c.targetKind == "resident_agent" ||
			c.targetKind == "session" && c.targetID == in.threadSessionID) {
			appID = in.FeishuAppID
		}
		batch.Queue(`INSERT INTO aib_event_deliveries
 (id,event_id,subscription_id,route_id,route_target_id,source_id,target_kind,target_id,lane,status,next_retry_at,created_at,updated_at,allowed_scopes,interaction_id,ingress_app_id,ingress_ws_verified)
 VALUES($1,$2,NULL,$3,$4,$5,$6,$7,$8,'pending',$9,$10,$10,$11,$12,$13,$14)
 ON CONFLICT (event_id, route_target_id) WHERE route_target_id <> '' DO NOTHING`,
			delivery, e.ID, c.routeID, c.targetRowID, src.ID, targetKind, targetID, lane, due, now, c.allowedScopes, in.InteractionID, appID, appID != "" && in.FeishuStreamAuthenticated)
	}
	return nil
}

// resolveRouteTargetAsSubscription adapts a RouteTargetBinding into the shared delivery contract.
func (b RouteTargetBinding) AsSubscription(route MessageRoute, sourceID string) EventSubscription {
	return EventSubscription{
		ID:            b.ID,
		SourceID:      sourceID,
		Name:          route.Name,
		TargetKind:    b.TargetKind,
		TargetID:      b.TargetID,
		Enabled:       b.Enabled && route.Enabled,
		Status:        b.Status,
		TargetConfig:  b.TargetConfig,
		Scope:         route.Scope,
		Project:       route.ProjectID,
		AuthorizedBy:  b.AuthorizedBy,
		AllowedScopes: b.AllowedScopes,
	}
}

func JsonRawOrEmpty(v any) json.RawMessage {
	if v == nil {
		return json.RawMessage("{}")
	}
	raw, err := json.Marshal(v)
	if err != nil || len(raw) == 0 {
		return json.RawMessage("{}")
	}
	return raw
}

func ReuseRouteTargets(old, next []RouteTargetBinding, input []RouteTargetInput) error {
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

func LockRouteMessageAssets(ctx context.Context, tx pgx.Tx, sources []RouteSourceBinding, targets []RouteTargetBinding) error {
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
