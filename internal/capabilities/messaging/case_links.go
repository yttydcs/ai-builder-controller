package messaging

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
)

func CompleteCaseDelivery(ctx context.Context, tx pgx.Tx, d EventDelivery, e PlatformEvent, channel, original, id string, at time.Time, newOccurrence bool) error {
	if newOccurrence && channel != "" && d.IngressWSVerified && d.IngressAppID != "" {
		var payload struct {
			Meta struct {
				MessageID string `json:"messageId"`
				RootID    string `json:"rootId"`
				ThreadID  string `json:"threadId"`
			} `json:"ai_builder"`
		}
		if err := json.Unmarshal(e.Payload, &payload); err != nil {
			return err
		}
		for _, key := range []string{payload.Meta.MessageID, payload.Meta.RootID, payload.Meta.ThreadID} {
			if key == "" {
				continue
			}
			if _, err := tx.Exec(ctx, `INSERT INTO aib_conversation_links(channel_id,thread_key,session_id,app_id,created_at,route_target_id,case_id)
VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(channel_id,thread_key) DO UPDATE SET case_id=excluded.case_id
WHERE aib_conversation_links.case_id='' AND aib_conversation_links.app_id=excluded.app_id AND aib_conversation_links.session_id=excluded.session_id`,
				channel, key, original, d.IngressAppID, at, d.RouteTargetID, id); err != nil {
				return err
			}
		}
	}
	return FinishDeliveryTx(ctx, tx, d, id, at)
}

func PublishCaseEvent(ctx context.Context, tx pgx.Tx, owner, title string, e PlatformEvent) error {
	if _, err := tx.Exec(ctx, `INSERT INTO aib_event_sources(id,scope,project_id,owner_id,name,kind,origin_kind,origin_ref,created_at,updated_at)
VALUES($1,$2,$3,$4,$5,'system',$8,$6,$7,$7) ON CONFLICT(id) DO NOTHING`, e.SourceID, e.Scope, e.ProjectID, owner, title, e.SubjectID, e.CreatedAt, e.SubjectKind); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO aib_events(id,source_id,scope,project_id,dedup_key,event_type,summary,sender,payload,subject_kind,subject_id,created_at,causation_id,severity,root_event_id,hop_count,circuit_broken)
VALUES($1,$2,$3,$4,$1,$5,$6,$7,$8,$14,$9,$10,$11,$12,$13,$15,$16)`, e.ID, e.SourceID, e.Scope, e.ProjectID, e.EventType, e.Summary, e.Sender, e.Payload, e.SubjectID, e.CreatedAt, e.CausationID, e.Severity, e.RootEventID, e.SubjectKind, e.HopCount, e.CircuitBroken)
	return err
}

func (s *Store) PublishCaseNotification(ctx context.Context, tx pgx.Tx, owner, title string, e PlatformEvent, interaction string) error {
	if err := PublishCaseEvent(ctx, tx, owner, title, e); err != nil {
		return err
	}
	if e.CircuitBroken || e.HopCount >= maxAutomationHops {
		return nil
	}
	src := EventSource{ID: e.SourceID, Scope: e.Scope, ProjectID: e.ProjectID, OwnerID: owner, Name: title, OriginKind: e.SubjectKind, OriginRef: e.SubjectID}
	return s.enqueueEventDeliveries(ctx, tx, src, e, EventInput{SubjectKind: e.SubjectKind, InteractionID: interaction, SubjectID: e.SubjectID})
}

func nonnilStrings(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}

func (s *Store) LinkResidentConversation(ctx context.Context, channel, app, session, routeTarget string, e PlatformEvent) error {
	var payload struct {
		Meta struct {
			MessageID string `json:"messageId"`
			RootID    string `json:"rootId"`
			ThreadID  string `json:"threadId"`
		} `json:"ai_builder"`
	}
	if err := json.Unmarshal(e.Payload, &payload); err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		for _, key := range []string{payload.Meta.MessageID, payload.Meta.RootID, payload.Meta.ThreadID} {
			if key == "" {
				continue
			}
			if _, err := tx.Exec(ctx, `INSERT INTO aib_conversation_links(channel_id,thread_key,session_id,app_id,created_at,route_target_id)
 VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(channel_id,thread_key) DO NOTHING`, channel, key, session, app, s.now(), routeTarget); err != nil {
				return err
			}
		}
		return nil
	})
}

func RetireResident(ctx context.Context, tx pgx.Tx, agent string, now time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE aib_route_targets SET paused_auth=true,updated_at=$2
 WHERE target_kind='resident_agent' AND target_id=$1`, agent, now)
	return err
}
func RolloverConversation(ctx context.Context, tx pgx.Tx, previous, current string) error {
	_, err := tx.Exec(ctx, "UPDATE aib_conversation_links SET session_id=$2 WHERE session_id=$1", previous, current)
	return err
}
