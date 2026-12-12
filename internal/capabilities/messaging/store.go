package messaging

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed schema.sql
var messageDDL string

type Store struct {
	now           func() time.Time
	control       Control
	Pool          *pgxpool.Pool
	HTTP          *http.Client
	allowPrivate  bool
	wake          chan struct{}
	bulkWake      chan struct{}
	batchWake     chan struct{}
	outboxWake    chan struct{}
	connectorWake chan struct{}
	OutboxDirty   atomic.Bool
	IndexDirty    atomic.Bool
	OutboxMu      sync.Mutex

	healthMu          sync.Mutex
	HealthEvents      []HealthEvent
	Consumers         atomic.Pointer[MessageConsumerIndex]
	consumerRefreshMu sync.Mutex
	Cancel            context.CancelFunc
	wg                sync.WaitGroup
}

func Open(pool *pgxpool.Pool, allowPrivate bool, now func() time.Time, control Control) (*Store, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(716405125)"); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, messageDDL, pgx.QueryExecModeSimpleProtocol)
		return err
	}); err != nil {
		return nil, errors.New("could not migrate the message datastore")
	}
	ms := &Store{now: now, control: control,
		Pool:          pool,
		allowPrivate:  allowPrivate,
		HTTP:          MessageHTTPClient(allowPrivate),
		wake:          make(chan struct{}, 1),
		bulkWake:      make(chan struct{}, 1),
		batchWake:     make(chan struct{}, 1),
		outboxWake:    make(chan struct{}, 1),
		connectorWake: make(chan struct{}, 1),
	}
	if err := ms.refreshConsumerIndex(ctx); err != nil {
		return nil, errors.New("could not load the message consumer index")
	}
	return ms, nil
}

func (d *Store) Signal() {
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

func (d *Store) SignalBulk() {
	select {
	case d.bulkWake <- struct{}{}:
	default:
	}
}

func (d *Store) SignalBatch() {
	select {
	case d.batchWake <- struct{}{}:
	default:
	}
}

func (d *Store) SignalConnectors() {
	select {
	case d.connectorWake <- struct{}{}:
	default:
	}
}

func (d *Store) SignalOutbox() {
	select {
	case d.outboxWake <- struct{}{}:
	default:
	}
}

func (d *Store) Close() {
	if d != nil && d.Cancel != nil {
		d.Cancel()
		d.wg.Wait()
		d.HTTP.CloseIdleConnections()
	}
}

type EventSource struct {
	OriginKind, OriginRef string     `json:"-"`
	ID                    string     `json:"id"`
	Scope                 string     `json:"scope"`
	ProjectID             string     `json:"projectId,omitempty"`
	OwnerID               string     `json:"ownerId"`
	Name                  string     `json:"name"`
	Description           string     `json:"description"`
	Kind                  string     `json:"kind"`
	ChannelID             string     `json:"channelId,omitempty"`
	ChannelName           string     `json:"channelName,omitempty"`
	ChannelProvider       string     `json:"channelProvider,omitempty"`
	SubscriptionCount     int64      `json:"subscriptionCount"`
	EventCount            int64      `json:"eventCount"`
	LastEventAt           *time.Time `json:"lastEventAt,omitempty"`
	CreatedAt             time.Time  `json:"createdAt"`
	UpdatedAt             time.Time  `json:"updatedAt"`
}

const SourceSelect = `SELECT s.id,s.scope,s.project_id,s.owner_id,s.name,s.description,s.kind,s.channel_id,
 coalesce(c.name,''),coalesce(c.provider,''),
 (SELECT count(*) FROM aib_event_subscriptions b WHERE b.source_id=s.id),
 (SELECT count(*) FROM aib_events e WHERE e.source_id=s.id AND e.scope=s.scope),
 (SELECT max(created_at) FROM aib_events e WHERE e.source_id=s.id AND e.scope=s.scope),s.created_at,s.updated_at
 FROM aib_event_sources s LEFT JOIN aib_channels c ON c.id=s.channel_id AND c.scope=s.scope`

func ScanEventSource(row pgx.Row) (s EventSource, err error) {
	err = row.Scan(&s.ID, &s.Scope, &s.ProjectID, &s.OwnerID, &s.Name, &s.Description, &s.Kind, &s.ChannelID,
		&s.ChannelName, &s.ChannelProvider, &s.SubscriptionCount, &s.EventCount, &s.LastEventAt, &s.CreatedAt, &s.UpdatedAt)
	return
}

func LoadSource(ctx context.Context, db pgutil.DB, id string) (s EventSource, err error) {
	// Counts belong to source DTO queries. Emission and authorization only need metadata.
	err = db.QueryRow(ctx, `SELECT id,scope,project_id,owner_id,name,description,kind,channel_id,created_at,updated_at,origin_kind,origin_ref
 FROM aib_event_sources WHERE id=$1 AND deleted_at IS NULL`, id).Scan(&s.ID, &s.Scope, &s.ProjectID, &s.OwnerID, &s.Name, &s.Description, &s.Kind, &s.ChannelID, &s.CreatedAt, &s.UpdatedAt, &s.OriginKind, &s.OriginRef)
	if errors.Is(err, pgx.ErrNoRows) {
		err = missing()
	}
	return
}

func InsertEventSource(ctx context.Context, db pgutil.DB, s EventSource) error {
	_, err := db.Exec(ctx, `INSERT INTO aib_event_sources
 (id,scope,project_id,owner_id,name,description,kind,channel_id,created_at,updated_at)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$9)`, s.ID, s.Scope, s.ProjectID, s.OwnerID, s.Name, s.Description, s.Kind, s.ChannelID, s.CreatedAt)
	return err
}

type Attachment struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	MediaType string `json:"mediaType"`
	Size      int64  `json:"size"`
}

type PlatformEvent struct {
	Severity      string          `json:"severity"`
	ID            string          `json:"id"`
	SourceID      string          `json:"sourceId"`
	SourceName    string          `json:"sourceName,omitempty"`
	ProjectID     string          `json:"projectId,omitempty"`
	Scope         string          `json:"scope"`
	EventType     string          `json:"eventType,omitempty"`
	Summary       string          `json:"summary"`
	Sender        string          `json:"sender,omitempty"`
	Payload       json.RawMessage `json:"payload"`
	Attachments   []Attachment    `json:"attachments,omitempty"`
	HopCount      int             `json:"hopCount"`
	RootEventID   string          `json:"rootEventId,omitempty"`
	CircuitBroken bool            `json:"circuitBroken"`
	AllowedScopes []string        `json:"-"`
	SchemaVersion int             `json:"schemaVersion"`
	SubjectKind   string          `json:"subjectKind,omitempty"`
	SubjectID     string          `json:"subjectId,omitempty"`
	CausationID   string          `json:"causationId,omitempty"`
	CreatedAt     time.Time       `json:"createdAt"`
}

const EventFields = "id,source_id,project_id,scope,event_type,summary,sender,payload,attachments,hop_count,root_event_id,circuit_broken,created_at,allowed_scopes,schema_version,subject_kind,subject_id,causation_id,severity"

func ScanPlatformEvent(row pgx.Row) (e PlatformEvent, err error) {
	err = row.Scan(&e.ID, &e.SourceID, &e.ProjectID, &e.Scope, &e.EventType, &e.Summary, &e.Sender, &e.Payload, &e.Attachments, &e.HopCount, &e.RootEventID, &e.CircuitBroken, &e.CreatedAt, &e.AllowedScopes, &e.SchemaVersion, &e.SubjectKind, &e.SubjectID, &e.CausationID, &e.Severity)
	return
}

func LoadEvent(ctx context.Context, db pgutil.DB, id string) (PlatformEvent, error) {
	e, err := ScanPlatformEvent(db.QueryRow(ctx, "SELECT "+EventFields+" FROM aib_events WHERE id=$1", id))
	if errors.Is(err, pgx.ErrNoRows) {
		err = missing()
	}
	return e, err
}

type EventInput struct {
	threadRouteMatched                                          *bool
	threadSessionID, threadRouteTargetID, threadCaseID          string
	Severity                                                    string `json:"severity,omitempty"`
	RouteResidentRef, RouteHealthRef                            string
	Summary                                                     string          `json:"summary"`
	Sender                                                      string          `json:"sender"`
	EventType                                                   string          `json:"eventType"`
	Payload                                                     json.RawMessage `json:"payload"`
	DedupKey                                                    string          `json:"dedupKey"`
	SubjectKind, SubjectID, InteractionID, routeID, CausationID string
	routeSourceKind, routeSourceRef, routeScriptRef             string
	ConversationKeys                                            []string
	FeishuStreamAuthenticated                                   bool
	FeishuCode, feishuChatType                                  string
	FeishuAppID                                                 string
	threadKey                                                   string
	Attachments                                                 []Attachment
	AllowedScopes                                               []string
}

type EventFilterConfig struct {
	Keyword     string            `json:"keyword,omitempty"`
	FieldPath   string            `json:"fieldPath,omitempty"`
	EqualsValue string            `json:"equalsValue,omitempty"`
	Equals      map[string]string `json:"equals,omitempty"`
}

type EventTableColumnMapping struct {
	ColumnID          string          `json:"columnId"`
	JSONPath          string          `json:"jsonPath"`
	RelationKeyColumn string          `json:"relationKeyColumn,omitempty"`
	DefaultValue      json.RawMessage `json:"defaultValue,omitempty"`
}

type TargetConfig struct {
	Protocol      *ProtocolConfig           `json:"targetConfig,omitempty"`
	Mode          string                    `json:"mode,omitempty"`
	WriteMode     string                    `json:"tableMode,omitempty"`
	UniqueCol     string                    `json:"upsertKeyColumn,omitempty"`
	RawPayloadCol string                    `json:"rawPayloadColId,omitempty"`
	Mappings      []EventTableColumnMapping `json:"columnMappings,omitempty"`
	Template      string                    `json:"messageTemplate,omitempty"`
	To            string                    `json:"to,omitempty"`
}

type TargetSettings struct {
	*ProtocolConfig
	Mode          string               `json:"mode,omitempty"`
	WriteMode     string               `json:"writeMode,omitempty"`
	UniqueCol     string               `json:"uniqueColId,omitempty"`
	RawPayloadCol string               `json:"rawPayloadColId,omitempty"`
	Template      string               `json:"template,omitempty"`
	To            string               `json:"to,omitempty"`
	Mappings      []eventStoredMapping `json:"mappings,omitempty"`
}

type eventStoredMapping struct {
	ColumnID          string          `json:"colId"`
	Path              string          `json:"path"`
	ResolveRelationBy string          `json:"resolveRelationByColId,omitempty"`
	DefaultValue      json.RawMessage `json:"defaultValue,omitempty"`
}

func (c TargetSettings) Wire() TargetConfig {
	w := TargetConfig{Protocol: c.ProtocolConfig, Mode: c.Mode, WriteMode: c.WriteMode, UniqueCol: c.UniqueCol, RawPayloadCol: c.RawPayloadCol, Template: c.Template, To: c.To}
	for _, m := range c.Mappings {
		w.Mappings = append(w.Mappings, EventTableColumnMapping{m.ColumnID, m.Path, m.ResolveRelationBy, m.DefaultValue})
	}
	return w
}

func (w TargetConfig) Stored() TargetSettings {
	c := TargetSettings{Mode: w.Mode, WriteMode: w.WriteMode, UniqueCol: w.UniqueCol, RawPayloadCol: w.RawPayloadCol, Template: w.Template, To: w.To}
	for _, m := range w.Mappings {
		c.Mappings = append(c.Mappings, eventStoredMapping{m.ColumnID, m.JSONPath, m.RelationKeyColumn, m.DefaultValue})
	}
	return c
}

type EventSubscription struct {
	ID         string            `json:"id"`
	SourceID   string            `json:"sourceId"`
	Name       string            `json:"name,omitempty"`
	TargetKind string            `json:"targetKind"`
	TargetID   string            `json:"targetId"`
	TargetName string            `json:"targetName,omitempty"`
	Enabled    bool              `json:"enabled"`
	Status     string            `json:"status"`
	Filter     EventFilterConfig `json:"filter"`
	TargetConfig
	CreatedAt                    time.Time `json:"createdAt"`
	UpdatedAt                    time.Time `json:"updatedAt"`
	Scope, Project, AuthorizedBy string    `json:"-"`
	AllowedScopes                []string  `json:"-"`
}

const subscriptionFields = "id,source_id,name,target_kind,target_id,enabled,paused_auth,filter,target_config,created_at,updated_at,scope,project_id,authorized_by,allowed_scopes"

func scanSubscription(row pgx.Row) (sub EventSubscription, err error) {
	var paused bool
	var settings TargetSettings
	err = row.Scan(&sub.ID, &sub.SourceID, &sub.Name, &sub.TargetKind, &sub.TargetID, &sub.Enabled, &paused, &sub.Filter, &settings, &sub.CreatedAt, &sub.UpdatedAt, &sub.Scope, &sub.Project, &sub.AuthorizedBy, &sub.AllowedScopes)
	sub.TargetConfig = settings.Wire()
	sub.Status = "active"
	if paused {
		sub.Status = "paused_auth"
	}
	return
}

func LoadSubscription(ctx context.Context, db pgutil.DB, id string) (EventSubscription, error) {
	sub, err := scanSubscription(db.QueryRow(ctx, "SELECT "+subscriptionFields+" FROM aib_event_subscriptions WHERE id=$1", id))
	if errors.Is(err, pgx.ErrNoRows) {
		err = missing()
	}
	return sub, err
}

func InsertSubscription(ctx context.Context, db pgutil.DB, sub EventSubscription) error {
	_, err := db.Exec(ctx, `INSERT INTO aib_event_subscriptions
 (id,source_id,scope,project_id,name,authorized_by,enabled,filter,target_kind,target_id,target_config,created_at,updated_at,allowed_scopes)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$12,$13)`, sub.ID, sub.SourceID, sub.Scope, sub.Project, sub.Name, sub.AuthorizedBy, sub.Enabled, sub.Filter, sub.TargetKind, sub.TargetID, sub.TargetConfig.Stored(), sub.CreatedAt, sub.AllowedScopes)
	return err
}

type EventDelivery struct {
	ID                string     `json:"id"`
	EventID           string     `json:"eventId"`
	SubscriptionID    string     `json:"subscriptionId,omitempty"`
	RouteID           string     `json:"routeId,omitempty"`
	RouteTargetID     string     `json:"routeTargetId,omitempty"`
	InteractionID     string     `json:"interactionId,omitempty"`
	Lane              string     `json:"lane,omitempty"`
	SourceID          string     `json:"sourceId"`
	TargetKind        string     `json:"targetKind"`
	TargetID          string     `json:"targetId"`
	TargetName        string     `json:"targetName,omitempty"`
	Status            string     `json:"status"`
	Attempts          int        `json:"attempts"`
	ResultRef         string     `json:"resultRef,omitempty"`
	Error             string     `json:"error,omitempty"`
	CreatedAt         time.Time  `json:"createdAt"`
	UpdatedAt         time.Time  `json:"updatedAt"`
	FinishedAt        *time.Time `json:"finishedAt,omitempty"`
	AllowedScopes     []string   `json:"-"`
	IngressAppID      string     `json:"-"`
	IngressWSVerified bool       `json:"-"`
	OriginalSessionID string     `json:"-"`
}

const DeliveryFields = "id,event_id,coalesce(subscription_id,''),route_id,route_target_id,interaction_id,lane,source_id,target_kind,target_id,status,attempts,result_ref,last_error,created_at,updated_at,allowed_scopes,ingress_app_id,ingress_ws_verified"

func ScanDelivery(row pgx.Row) (d EventDelivery, err error) {
	err = row.Scan(&d.ID, &d.EventID, &d.SubscriptionID, &d.RouteID, &d.RouteTargetID, &d.InteractionID, &d.Lane, &d.SourceID, &d.TargetKind, &d.TargetID, &d.Status, &d.Attempts, &d.ResultRef, &d.Error, &d.CreatedAt, &d.UpdatedAt, &d.AllowedScopes, &d.IngressAppID, &d.IngressWSVerified)
	return
}

func (d EventDelivery) Wire() EventDelivery {
	switch d.Status {
	case "delivering":
		d.Status = "running"
	case "succeeded", "failed", "paused_auth", "skipped":
		d.FinishedAt = &d.UpdatedAt
	}
	return d
}

func EventFieldsMap(e PlatformEvent) map[string]any {
	var payload any
	decoder := json.NewDecoder(bytes.NewReader(e.Payload))
	decoder.UseNumber()
	_ = decoder.Decode(&payload)
	ids := make([]string, 0, len(e.Attachments))
	for _, a := range e.Attachments {
		ids = append(ids, a.ID)
	}
	return map[string]any{"id": e.ID, "eventId": e.ID, "sourceId": e.SourceID, "sourceName": e.SourceName, "summary": e.Summary, "sender": e.Sender,
		"eventType": e.EventType, "payload": payload, "attachments": ids, "createdAt": e.CreatedAt.Format(time.RFC3339Nano), "hopCount": e.HopCount, "rootEventId": e.RootEventID}
}

func EventPath(fields map[string]any, path string) (any, bool) {
	if path == "$" || path == "" {
		return fields["payload"], true
	}
	path = strings.TrimPrefix(path, "$.")
	keys := strings.Split(path, ".")
	var value any = fields
	if _, ok := fields[keys[0]]; !ok {
		value = fields["payload"]
	}
	for _, key := range keys {
		switch x := value.(type) {
		case map[string]any:
			v, ok := x[key]
			if !ok {
				return nil, false
			}
			value = v
		case []any:
			n, err := strconv.Atoi(key)
			if err != nil || n < 0 || n >= len(x) {
				return nil, false
			}
			value = x[n]
		default:
			return nil, false
		}
	}
	return value, true
}

func MatchesEvent(filter EventFilterConfig, e PlatformEvent) bool {
	keyword := strings.ToLower(strings.TrimSpace(filter.Keyword))
	if keyword != "" && !strings.Contains(strings.ToLower(e.Summary+" "+e.Sender+" "+string(e.Payload)), keyword) {
		return false
	}
	fields := EventFieldsMap(e)
	equals := func(p, key string) bool {
		v, ok := EventPath(fields, p)
		if !ok {
			return false
		}
		if s, ok := v.(string); ok {
			return s == key
		}
		raw, _ := json.Marshal(v)
		return string(raw) == key
	}
	if filter.FieldPath != "" && !equals(filter.FieldPath, filter.EqualsValue) {
		return false
	}
	for p, v := range filter.Equals {
		if !equals(p, v) {
			return false
		}
	}
	return true
}

func (s *Store) EmitEventTx(ctx context.Context, tx pgx.Tx, src EventSource, in EventInput, hop int, root string, now time.Time) (PlatformEvent, bool, error) {
	var sourceID string
	if err := tx.QueryRow(ctx, "SELECT id FROM aib_event_sources WHERE id=$1 AND deleted_at IS NULL FOR SHARE", src.ID).Scan(&sourceID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			err = missing()
		}
		return PlatformEvent{}, false, err
	}
	id, err := newID("evt_")
	if err != nil {
		return PlatformEvent{}, false, err
	}
	if in.DedupKey == "" {
		in.DedupKey = strings.TrimPrefix(id, "evt_")
	}
	if len(in.Payload) == 0 {
		in.Payload = json.RawMessage("{}")
	}
	if in.Attachments == nil {
		in.Attachments = []Attachment{}
	}
	if root == "" {
		root = id
		if in.EventType == "agent.route" && in.SubjectKind == "session" {
			var payload map[string]json.RawMessage
			if err := json.Unmarshal(in.Payload, &payload); err != nil {
				return PlatformEvent{}, false, err
			}
			payload["rootEventId"], _ = json.Marshal(root)
			in.Payload, err = json.Marshal(payload)
			if err != nil {
				return PlatformEvent{}, false, err
			}
		}
	}
	e := PlatformEvent{ID: id, SourceID: src.ID, SourceName: src.Name, ProjectID: src.ProjectID, Scope: src.Scope, EventType: in.EventType, Severity: in.Severity,
		Summary: in.Summary, Sender: in.Sender, Payload: in.Payload, Attachments: in.Attachments, HopCount: hop, RootEventID: root, CircuitBroken: hop >= maxAutomationHops, SchemaVersion: 1, SubjectKind: in.SubjectKind, SubjectID: in.SubjectID, CausationID: in.CausationID, CreatedAt: now, AllowedScopes: in.AllowedScopes}
	tag, err := tx.Exec(ctx, `INSERT INTO aib_events (id,source_id,scope,project_id,dedup_key,hop_count,root_event_id,sender,event_type,summary,payload,attachments,circuit_broken,created_at,allowed_scopes,subject_kind,subject_id,causation_id,severity)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19) ON CONFLICT(source_id,dedup_key) DO NOTHING`,
		e.ID, src.ID, e.Scope, e.ProjectID, in.DedupKey, e.HopCount, e.RootEventID, e.Sender, e.EventType, e.Summary, e.Payload, e.Attachments, e.CircuitBroken, now, e.AllowedScopes, e.SubjectKind, e.SubjectID, e.CausationID, e.Severity)
	if err != nil {
		return e, false, err
	}
	if tag.RowsAffected() == 0 {
		old, err := ScanPlatformEvent(tx.QueryRow(ctx, "SELECT "+EventFields+` FROM aib_events WHERE source_id=$1 AND dedup_key=$2
   AND summary=$3 AND sender=$4 AND event_type=$5 AND payload=$6::jsonb AND attachments=$7::jsonb AND severity=$8`,
			src.ID, in.DedupKey, e.Summary, e.Sender, e.EventType, e.Payload, e.Attachments, e.Severity))
		if errors.Is(err, pgx.ErrNoRows) {
			err = problem(409, "DEDUP_CONFLICT", "The deduplication key already identifies a different event.")
		}
		old.SourceName = src.Name
		return old, true, err
	}
	if e.CircuitBroken {
		return e, false, nil
	}
	return e, false, s.enqueueEventDeliveries(ctx, tx, src, e, in)
}

func (s *Store) enqueueEventDeliveries(ctx context.Context, tx pgx.Tx, src EventSource, e PlatformEvent, in EventInput) error {
	rows, err := tx.Query(ctx, "SELECT "+subscriptionFields+" FROM aib_event_subscriptions WHERE source_id=$1 AND enabled", src.ID)
	if err != nil {
		return err
	}
	subs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (EventSubscription, error) { return scanSubscription(r) })
	if err != nil {
		return err
	}
	enqueueAt := s.now().UTC()
	batch := &pgx.Batch{}
	for _, sub := range subs {
		if !MatchesEvent(sub.Filter, e) {
			continue
		}
		delivery, err := newID("dlv_")
		if err != nil {
			return err
		}
		batch.Queue(`INSERT INTO aib_event_deliveries(id,event_id,subscription_id,source_id,target_kind,target_id,lane,status,next_retry_at,created_at,updated_at)
  VALUES($1,$2,$3,$4,$5,$6,'realtime','pending',$7,$7,$7)`, delivery, e.ID, sub.ID, src.ID, sub.TargetKind, sub.TargetID, enqueueAt)
	}
	if err := enqueueRouteDeliveriesTx(ctx, tx, batch, src, e, in, enqueueAt); err != nil {
		return err
	}
	return tx.SendBatch(ctx, batch).Close()
}

func (s *Store) PersistMessageEvent(ctx context.Context, src EventSource, in EventInput, hop int, root string) (e PlatformEvent, dedup bool, err error) {
	err = pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		e, dedup, err = s.EmitEventTx(ctx, tx, src, in, hop, root, s.now())
		return err
	})
	if err == nil {
		s.Signal()
		s.SignalBulk()
	}
	return
}

func ValidEventSeverity(s string) bool {
	return s == "" || s == "warning" || s == "error" || s == "critical"
}
