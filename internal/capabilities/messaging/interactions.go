package messaging

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"strings"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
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
	ID              string                      `json:"id"`
	Scope           string                      `json:"scope"`
	ProjectID       string                      `json:"projectId,omitempty"`
	OwnerID         string                      `json:"ownerId"`
	SubjectKind     string                      `json:"subjectKind"`
	SubjectID       string                      `json:"subjectId"`
	SubjectName     string                      `json:"subjectName,omitempty"`
	RequestRef      string                      `json:"requestRef"`
	Title           string                      `json:"title"`
	Summary         string                      `json:"summary"`
	Details         map[string]any              `json:"details,omitempty"`
	Options         []contract.PermissionOption `json:"options"`
	Status          string                      `json:"status"` // open | resolved | expired | canceled | superseded
	Resolution      *InteractionResolution      `json:"resolution,omitempty"`
	Version         int64                       `json:"version"`
	CanRespond      bool                        `json:"canRespond"`
	ExpiresAt       *time.Time                  `json:"expiresAt,omitempty"`
	CreatedAt       time.Time                   `json:"createdAt"`
	InteractionKind string                      `json:"-"`
	EventType       string                      `json:"-"`
	UpdatedAt       time.Time                   `json:"updatedAt"`
}

func PermissionOptionExternalAllowed(requestID, optionID, kind string) bool {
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

func (s *Store) RunSessionOutbox(ctx context.Context) {
	d := s
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	// Recover the durable backlog even if the process restarted before signaling.
	d.OutboxDirty.Store(true)
	for {
		if ctx.Err() != nil {
			return
		}
		if d.IndexDirty.Swap(false) {
			d.RefreshConsumerIndexAfterWrite(ctx)
		}
		if d.OutboxDirty.Swap(false) {
			if err := s.FlushOutbox(ctx); err != nil && ctx.Err() == nil {
				d.OutboxDirty.Store(true)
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

func (item MessageInteraction) AllowsFreeText() bool {
	return item.InteractionKind == "agent" && (item.EventType == "agent.question" || item.EventType == "") && len(item.Options) == 0
}

func (s *Store) InteractionPlatformEvent(ctx context.Context, item MessageInteraction) (PlatformEvent, error) {
	event, err := ScanPlatformEvent(s.Pool.QueryRow(ctx, "SELECT "+EventFields+` FROM aib_events
 WHERE subject_kind='session' AND subject_id=$1 AND payload ? 'interactionId' AND payload->>'interactionId'=$2
 AND event_type IN ('session.permission.requested','agent.question','agent.report','agent.notice')
 AND source_id IN (SELECT id FROM aib_event_sources WHERE kind='system' AND origin_kind='session' AND origin_ref=$1)
 ORDER BY created_at,id LIMIT 1`, item.SubjectID, item.ID))
	if errors.Is(err, pgx.ErrNoRows) {
		return PlatformEvent{}, nil
	}
	return event, err
}

func ScanMessageInteraction(row pgx.Row) (MessageInteraction, error) {
	var item MessageInteraction
	var detailsRaw, optionsRaw, resRaw []byte
	err := row.Scan(
		&item.ID, &item.Scope, &item.ProjectID, &item.OwnerID, &item.SubjectKind, &item.SubjectID,
		&item.RequestRef, &item.Title, &item.Summary, &detailsRaw, &optionsRaw,
		&item.Status, &resRaw, &item.Version, &item.ExpiresAt, &item.CreatedAt, &item.UpdatedAt, &item.InteractionKind, &item.EventType,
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
		item.Options = []contract.PermissionOption{}
	}
	if len(resRaw) > 0 && string(resRaw) != "{}" {
		var res InteractionResolution
		if json.Unmarshal(resRaw, &res) == nil && (res.OptionID != "" || res.ActorUserID != "" || res.Via != "") {
			item.Resolution = &res
		}
	}
	return item, nil
}

const InteractionFields = `id,scope,project_id,owner_id,subject_kind,subject_id,request_ref,title,summary,details,options,status,resolution,version,expires_at,created_at,updated_at,interaction_kind,event_type`

func LoadMessageInteraction(ctx context.Context, db pgutil.DB, id string) (MessageInteraction, error) {
	item, err := ScanMessageInteraction(db.QueryRow(ctx, "SELECT "+InteractionFields+" FROM aib_interactions WHERE id=$1", id))
	if errors.Is(err, pgx.ErrNoRows) {
		err = missing()
	}
	return item, err
}

func UpdateMessageInteraction(ctx context.Context, db pgutil.DB, id, status string, res InteractionResolution) error {
	_, err := db.Exec(ctx, `WITH changed AS (
 UPDATE aib_interactions SET status=$2,resolution=$3,version=version+1,updated_at=$4
 WHERE id=$1 AND status='open' RETURNING id
 ) UPDATE aib_channel_sends SET card_retry_at=$4 WHERE op IN ('send','reply') AND provider_message_id<>'' AND provider_app_id<>''
 AND interaction_id IN (SELECT id FROM changed)`, id, status, res, res.ResolvedAt)
	return err
}

func (s *Store) RecordInteractionResponse(ctx context.Context, db pgutil.DB, interactionID, idemKey, actorUserID, via, optionID, outcome, detail string) error {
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

func InteractionResponseChoice(optionID, answerText string) string {
	if answerText != "" {
		return "answer:" + digest([]byte(answerText))
	}
	return optionID
}

func (s *Store) AllowsRoutedResponse(ctx context.Context, userID, sessionID, project string, authorizers []string, item MessageInteraction) (bool, error) {
	eventType := item.EventType
	var emitted PlatformEvent
	if item.InteractionKind != "agent" {
		eventType = "session.permission.requested"
	}
	rows, err := s.Pool.Query(ctx, `SELECT rs.filter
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
		userID, sessionID, project, authorizers, eventType)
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
		emitted, err = s.InteractionPlatformEvent(ctx, item)
		if err != nil {
			return false, err
		}
	}
	if emitted.ID != "" {
		for _, filter := range filters {
			if MatchesEvent(filter, emitted) {
				return true, nil
			}
		}
	}
	return false, nil
}
