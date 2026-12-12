package messaging

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/jackc/pgx/v5"
	"strings"
	"time"
)

type OutboxItem struct {
	Severity       string                      `json:"severity,omitempty"`
	RouteKey       string                      `json:"routeKey,omitempty"`
	AnswerText     string                      `json:"answerText,omitempty"`
	InteractionID  string                      `json:"interactionId,omitempty"`
	IdempotencyKey string                      `json:"idempotencyKey,omitempty"`
	Key            string                      `json:"key"`
	Kind           string                      `json:"kind"`
	RequestID      string                      `json:"requestId"`
	Title          string                      `json:"title,omitempty"`
	Details        map[string]any              `json:"details,omitempty"`
	Options        []contract.PermissionOption `json:"options,omitempty"`
	OptionID       string                      `json:"optionId,omitempty"`
	ActorUserID    string                      `json:"actorUserId,omitempty"`
	Via            string                      `json:"via,omitempty"`
	CommandID      string                      `json:"commandId,omitempty"`
	CreatedAt      time.Time                   `json:"createdAt"`
	AllowedScopes  []string                    `json:"allowedScopes"`
	RootEventID    string                      `json:"rootEventId,omitempty"`
	CausationID    string                      `json:"causationId,omitempty"`
	HopCount       int                         `json:"hopCount,omitempty"`
}

type OutboxSnapshot struct {
	SessionID  string
	ProjectID  string
	OwnerID    string
	Title      string
	Scope      string
	ResidentID string
	Items      []OutboxItem
}

func (s *Store) FlushOutbox(ctx context.Context) error {
	s.OutboxMu.Lock()
	defer s.OutboxMu.Unlock()
	if err := s.control.FlushResidentChanges(ctx); err != nil {
		return err
	}
	s.FlushHealthEvents(ctx)
	if err := s.control.FlushInboxes(ctx); err != nil {
		return err
	}
	snapshots := s.control.OutboxSnapshot()
	if len(snapshots) == 0 {
		return nil
	}

	db := s.Pool
	processedKeys := map[string]map[string]bool{}
	var syncErr error
	for _, snap := range snapshots {
		scope := snap.Scope
		for _, item := range snap.Items {
			if err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
				return s.ProjectOutboxItem(ctx, tx, snap, scope, item)
			}); err != nil {
				syncErr = errors.Join(syncErr, err)
				break
			}
			if processedKeys[snap.SessionID] == nil {
				processedKeys[snap.SessionID] = map[string]bool{}
			}
			processedKeys[snap.SessionID][item.Key] = true
		}
	}

	if len(processedKeys) == 0 {
		return syncErr
	}
	s.Signal()
	s.SignalBulk()

	return errors.Join(s.control.AcknowledgeOutbox(processedKeys), syncErr)
}

func (s *Store) ProjectOutboxItem(ctx context.Context, db pgx.Tx, snap OutboxSnapshot, scope string, item OutboxItem) error {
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
		if snap.Title != "" && !strings.Contains(summary, snap.Title) {
			summary = snap.Title + " · " + item.Title
		}
		var interactionID string
		err = db.QueryRow(ctx, `INSERT INTO aib_interactions
 (id,scope,project_id,owner_id,subject_kind,subject_id,request_ref,title,summary,details,options,status,resolution,version,created_at,updated_at)
 VALUES($1,$2,$3,$4,'session',$5,$6,$7,$8,$9,$10,'open','{}',1,$11,$11)
 ON CONFLICT (subject_kind,subject_id,request_ref) DO UPDATE
 SET title=EXCLUDED.title,summary=EXCLUDED.summary,details=EXCLUDED.details,options=EXCLUDED.options,updated_at=GREATEST(aib_interactions.updated_at,EXCLUDED.updated_at)
 RETURNING id`,
			id, scope, snap.ProjectID, snap.OwnerID, snap.SessionID, item.RequestID, item.Title, summary, JsonRawOrEmpty(item.Details), item.Options, now).Scan(&interactionID)
		if err != nil {
			return err
		}
		// Zero-Cost When Unobserved Gate: only emit external route deliveries if at least one active route observes this session!
		if s.HasScopedConsumer(scope, "session", snap.SessionID, snap.ProjectID, snap.OwnerID, "session.permission.requested") {
			_, err := s.EmitSessionMessage(ctx, db, snap, scope, interactionID, "session.permission.requested", item, summary)
			return err
		}
		return nil

	case "session.turn.completed", "session.failed":
		observed := s.HasScopedConsumer(scope, "session", snap.SessionID, snap.ProjectID, snap.OwnerID, item.Kind) ||
			snap.ResidentID != "" && s.HasScopedConsumer(scope, "resident_agent", snap.ResidentID, snap.ProjectID, snap.OwnerID, item.Kind)
		if observed {
			if _, err := s.EmitSessionMessage(ctx, db, snap, scope, "", item.Kind, item, item.Title); err != nil {
				return err
			}
		}
		if !observed && scope == "project" && item.Kind == "session.failed" {
			return s.EmitHealthTx(ctx, db, HealthEvent{Scope: scope, Project: snap.ProjectID, Owner: snap.OwnerID, Kind: "project_health", Ref: snap.ProjectID, EventType: item.Kind, Severity: item.Severity, SubjectKind: "session", SubjectID: snap.SessionID, Dedup: item.Key, Root: item.RootEventID, Hop: item.HopCount, Scopes: item.AllowedScopes, Details: map[string]any{"residentAgentId": snap.ResidentID, "details": item.Details}})
		}
		return nil
	case "session_cancel":
		_, err := db.Exec(ctx, `WITH changed AS (
 UPDATE aib_interactions SET status='canceled', resolution=$3, version=version+1, updated_at=$2
 WHERE subject_kind='session' AND subject_id=$1 AND status='open' AND created_at<=$2 RETURNING id
 ) UPDATE aib_channel_sends SET card_retry_at=$2 WHERE op IN ('send','reply') AND provider_message_id<>'' AND provider_app_id<>''
 AND interaction_id IN (SELECT id FROM changed)`, snap.SessionID, now, InteractionResolution{Via: "system", ResolvedAt: now})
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
			snap.SessionID, item.RequestID).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if err = UpdateMessageInteraction(ctx, db, id, targetStatus, res); err != nil {
			return err
		}
		if item.InteractionID == id && item.IdempotencyKey != "" {
			return s.RecordInteractionResponse(ctx, db, id, item.IdempotencyKey, item.ActorUserID, item.Via, InteractionResponseChoice(item.OptionID, item.AnswerText), "won", item.CommandID)
		}
		return nil
	}
	return nil
}

func (s *Store) EmitSessionMessage(ctx context.Context, tx pgx.Tx, snap OutboxSnapshot, scope, interactionID, eventType string, item OutboxItem, summary string) (PlatformEvent, error) {
	src, err := EnsureAssetMessageSource(ctx, tx, scope, snap.ProjectID, snap.OwnerID, "session", snap.SessionID, snap.Title, "lifecycle", s.now())
	if err != nil {
		return PlatformEvent{}, err
	}
	payload := map[string]any{"sessionId": snap.SessionID, "sessionTitle": snap.Title, "title": item.Title, "details": item.Details}
	if snap.ResidentID != "" {
		payload["residentAgentId"] = snap.ResidentID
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
		healthRef = snap.ProjectID
	}
	event, _, err := s.EmitEventTx(ctx, tx, src, EventInput{
		Summary: summary, Sender: snap.Title, EventType: eventType, Severity: item.Severity, Payload: raw, DedupKey: item.Key, RouteResidentRef: snap.ResidentID, RouteHealthRef: healthRef,
		SubjectKind: "session", SubjectID: snap.SessionID, InteractionID: interactionID,
		AllowedScopes: item.AllowedScopes, CausationID: item.CausationID,
	}, item.HopCount, item.RootEventID, item.CreatedAt)
	return event, err
}
