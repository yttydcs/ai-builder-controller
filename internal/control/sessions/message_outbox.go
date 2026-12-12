package sessions

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/jackc/pgx/v5"
)

func queueMessageChange(ctx context.Context, tx pgx.Tx, s Session, key, kind string, details map[string]any, now time.Time) error {
	scope := s.ResidentScope
	if scope == "" {
		scope = "personal"
		if s.ProjectID != "" {
			scope = "project"
		}
	}
	if details == nil {
		details = map[string]any{}
	}
	details["key"] = key
	details["kind"] = kind
	details["createdAt"] = now
	if s.AutomationScopes != nil {
		details["allowedScopes"] = *s.AutomationScopes
	}
	_, err := tx.Exec(ctx, `INSERT INTO aib_cp_session_message_outbox(session_id,row_key,project_id,owner_id,title,scope,resident_id,payload)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT(session_id,row_key) DO NOTHING`, s.ID, key, s.ProjectID, s.OwnerID, s.Title, scope, s.ResidentID, details)
	return err
}

func projectMessageEvent(ctx context.Context, tx pgx.Tx, s Session, e contract.IncomingEvent, priorStatus string, now time.Time) error {
	switch e.Type {
	case "permission_request":
		if s.Status != "waiting_permission" {
			return nil
		}
		var options []contract.PermissionOption
		for _, raw := range e.Data["options"].([]any) {
			value, ok := raw.(map[string]any)
			if !ok {
				return invalid("Permission options must be objects.")
			}
			id, _ := value["id"].(string)
			name, _ := value["name"].(string)
			kind, _ := value["kind"].(string)
			if !contract.EntityID(id).Valid() || name == "" {
				return invalid("Permission options require a valid ID and name.")
			}
			external := (kind == "allow_once" || kind == "reject_once") &&
				!strings.Contains(strings.ToLower(id), "always") && !strings.HasPrefix(e.Data["requestId"].(string), "devperm_")
			options = append(options, contract.PermissionOption{ID: id, Name: name, Kind: kind, ExternalAllowed: external})
		}
		return queueMessageChange(ctx, tx, s, e.EventID, "permission_open", map[string]any{"requestId": e.Data["requestId"], "title": e.Data["title"],
			"options": options, "details": e.Data["details"]}, now)
	case "permission_resolved":
		return queueMessageChange(ctx, tx, s, e.EventID, "permission_resolved", map[string]any{"requestId": e.Data["requestId"], "optionId": e.Data["optionId"], "via": "system"}, now)
	case "status":
		status, _ := e.Data["status"].(string)
		if terminal(status) && !terminal(priorStatus) {
			if err := queueMessageChange(ctx, tx, s, e.EventID, "session_cancel", nil, now); err != nil {
				return err
			}
			if status == "error" {
				return queueMessageChange(ctx, tx, s, e.EventID+"_failed", "session.failed", map[string]any{"title": "Session failed", "severity": "error"}, now)
			}
		}
		if status == "idle" && priorStatus == "running" {
			return queueMessageChange(ctx, tx, s, e.EventID, "session.turn.completed", map[string]any{"title": "Session turn completed"}, now)
		}
	}
	return nil
}

type MessageOutboxRow struct {
	Ord                                                     int64
	SessionID, ProjectID, OwnerID, Title, Scope, ResidentID string
	Payload                                                 json.RawMessage
}

func (r *Repository) ProjectMessageOutbox(ctx context.Context, tx pgx.Tx, limit int, project func(MessageOutboxRow) error) (int, error) {
	rows, err := tx.Query(ctx, `SELECT ord,session_id,project_id,owner_id,title,scope,resident_id,payload FROM aib_cp_session_message_outbox
		ORDER BY ord LIMIT $1 FOR UPDATE SKIP LOCKED`, limit)
	if err != nil {
		return 0, err
	}
	values, err := pgx.CollectRows(rows, pgx.RowToStructByPos[MessageOutboxRow])
	if err != nil {
		return 0, err
	}
	ords := make([]int64, 0, len(values))
	for _, v := range values {
		if err := project(v); err != nil {
			return 0, err
		}
		ords = append(ords, v.Ord)
	}
	if len(ords) == 0 {
		return 0, nil
	}
	result, err := tx.Exec(ctx, `DELETE FROM aib_cp_session_message_outbox WHERE ord=ANY($1)`, ords)
	return int(result.RowsAffected()), err
}
