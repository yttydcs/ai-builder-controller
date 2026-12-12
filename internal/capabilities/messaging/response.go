package messaging

import (
	"context"
	"errors"
	"fmt"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/jackc/pgx/v5"
	"strings"
	"time"
)

type ResponseIdentity struct {
	UserID, AppID, OpenID string
	PAT                   bool
	ExpiresAt             *time.Time
}
type ResponseSubmission struct {
	Interaction                                  MessageInteraction
	UserID, OptionID, Text, AnswerText, Key, Via string
	At                                           time.Time
}
type SubmissionResult struct {
	CommandID              string
	Unavailable, Contended bool
}
type ResponseSession struct {
	Allowed bool
	Pending []OutboxItem
	Submit  func(ResponseSubmission) (SubmissionResult, error)
}

func (s *Store) Interactions(ctx context.Context, a Actor, r Request, decorate func(context.Context, []MessageInteraction) ([]MessageInteraction, error)) (int, any, error) {
	pattern, raw := r.Pattern, r.Body
	db := s.Pool

	switch pattern {
	case "GET /api/v1/messages/interactions":
		if err := s.FlushOutbox(ctx); err != nil {
			return 0, nil, err
		}
		statusFilter := strings.TrimSpace(r.Query.Get("status"))
		if statusFilter == "" {
			statusFilter = "open"
		}
		if statusFilter != "open" && statusFilter != "all" && statusFilter != "resolved" {
			return 0, nil, invalid("status must be open, resolved, or all.")
		}
		projectFilter := strings.TrimSpace(r.Query.Get("projectId"))
		limit := messageLimit(r.Query.Get("limit"))

		scope := r.Query.Get("scope")
		if scope != "" && !(scope == "project" && projectFilter == "") {
			if _, err := MessageScope(scope, projectFilter); err != nil {
				return 0, nil, err
			}
		}
		if scope == "system" {
			if err := a.CheckScope(scope, projectFilter); err != nil {
				return 0, nil, err
			}
		}
		if projectFilter != "" && a.Role("project", "", projectFilter) == "" {
			return 0, nil, Forbidden()
		}
		allowed := a.Visible(scope, projectFilter)
		includePersonal, includeSystem, visibleProjects := projectFilter == "" && allowed.Personal, projectFilter == "" && allowed.System, allowed.Projects
		const visible = `((scope='personal' AND project_id='' AND owner_id=$1 AND $3) OR (scope='project' AND project_id=ANY($2)) OR ($4 AND scope='system' AND project_id=''))`
		var openCount int64
		err := db.QueryRow(ctx, "SELECT count(*) FROM aib_interactions WHERE "+visible+" AND status='open'",
			a.UserID, visibleProjects, includePersonal, includeSystem).Scan(&openCount)
		if err != nil {
			return 0, nil, err
		}
		rows, err := db.Query(ctx, "SELECT "+InteractionFields+" FROM aib_interactions WHERE "+visible+`
 AND ($5='all' OR status=$5) ORDER BY CASE WHEN status='open' THEN 0 ELSE 1 END,updated_at DESC,id DESC LIMIT $6`,
			a.UserID, visibleProjects, includePersonal, includeSystem, statusFilter, limit)
		if err != nil {
			return 0, nil, err
		}
		rawItems, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (MessageInteraction, error) {
			return ScanMessageInteraction(row)
		})
		if err != nil {
			return 0, nil, err
		}

		items, err := decorate(ctx, rawItems)
		if err != nil {
			return 0, nil, err
		}

		return 200, map[string]any{"interactions": items, "openCount": openCount}, nil

	case "POST /api/v1/messages/interactions/{id}/respond":
		if a.Session != nil || a.PAT || a.Run != nil {
			return 0, nil, Forbidden()
		}
		interactionID := r.ID
		var in struct {
			AnswerText     string `json:"answerText"`
			OptionID       string `json:"optionId"`
			IdempotencyKey string `json:"idempotencyKey"`
			Via            string `json:"via"`
		}
		if err := s.control.Decode(raw, &in); err != nil {
			return 0, nil, err
		}
		idemKey := strings.TrimSpace(in.IdempotencyKey)
		if idemKey == "" {
			idemKey = strings.TrimSpace(r.Key)
		}
		via := strings.TrimSpace(in.Via)
		if via == "" {
			via = "web"
		}
		if via != "web" && via != "feishu" && via != "email" && via != "dingtalk" {
			return 0, nil, invalid("Unsupported response via channel.")
		}

		return s.Respond(ctx, ResponseIdentity{UserID: a.UserID}, interactionID, in.OptionID, strings.TrimSpace(in.AnswerText), idemKey, via)
	}
	return 0, nil, missing()
}

func (s *Store) Respond(ctx context.Context, a ResponseIdentity, id, optionID, answerText, idemKey, via string) (int, any, error) {
	if !safeID(id) || optionID != "" && !safeID(optionID) || !bounded(answerText, 8000) || !bounded(idemKey, 256) {
		return 0, nil, invalid("Provide a valid interaction, optionId and idempotency key.")
	}
	if err := s.FlushOutbox(ctx); err != nil {
		return 0, nil, err
	}
	db := s.Pool
	return s.control.WithResponse(ctx, a, id, func(item MessageInteraction, session ResponseSession) (int, any, error) {
		var err error
		if !session.Allowed {
			if err := s.RecordInteractionResponse(ctx, db, id, "", a.UserID, via, optionID, "forbidden", "Session response denied."); err != nil {
				return 0, nil, err
			}
			return 0, nil, problem(403, "SESSION_OWNER_REQUIRED", "Only the session owner or an authorized route approver can respond to this request.")
		}
		var selected *contract.PermissionOption
		for i := range item.Options {
			if item.Options[i].ID == optionID {
				selected = &item.Options[i]
				break
			}
		}
		if item.AllowsFreeText() {
			if answerText == "" || optionID != "" {
				return 0, nil, invalid("This question requires answerText without optionId.")
			}
			if via != "web" {
				return 0, nil, problem(403, "WEB_CONFIRMATION_REQUIRED", "Answer this question in the Web Dashboard.")
			}
		} else if selected == nil || answerText != "" {
			return 0, nil, invalid("Select an option for this interaction without answerText.")
		}
		if selected != nil && (via != "web" || a.PAT) && (!selected.ExternalAllowed || !PermissionOptionExternalAllowed(item.RequestRef, optionID, selected.Kind)) {
			if err := s.RecordInteractionResponse(ctx, db, id, "", a.UserID, via, optionID, "forbidden", "Web confirmation required."); err != nil {
				return 0, nil, err
			}
			return 0, nil, problem(403, "WEB_CONFIRMATION_REQUIRED", "This high-risk option must be confirmed in the Web Dashboard.")
		}
		responseChoice := InteractionResponseChoice(optionID, answerText)
		if idemKey != "" {
			idemKey = digest([]byte(id + "\x00" + a.UserID + "\x00" + via + "\x00" + idemKey))
			var prevOption, outcome, detail string
			err := db.QueryRow(ctx, `SELECT option_id,outcome,detail FROM aib_interaction_responses
 WHERE idempotency_key=$1 AND interaction_id=$2 AND actor_user_id=$3 AND via_kind=$4 AND outcome IN ('won','lost_race','expired')`, idemKey, id, a.UserID, via).Scan(&prevOption, &outcome, &detail)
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
		for _, pending := range session.Pending {
			if pending.Kind == "permission_resolved" && pending.RequestID == item.RequestRef {
				if err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
					return s.ProjectOutboxItem(ctx, tx, OutboxSnapshot{SessionID: item.SubjectID}, item.Scope, pending)
				}); err != nil {
					return 0, nil, err
				}
				item, err = LoadMessageInteraction(ctx, db, id)
				if err != nil {
					return 0, nil, err
				}
				if idemKey != "" && pending.IdempotencyKey == idemKey {
					if InteractionResponseChoice(pending.OptionID, pending.AnswerText) != responseChoice {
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
		if a.ExpiresAt != nil && !now.Before(*a.ExpiresAt) {
			detail := "This confirmation link has expired."
			err := s.RecordInteractionResponse(ctx, db, id, idemKey, a.UserID, via, responseChoice, "expired", detail)
			return 409, map[string]any{"interaction": item, "outcome": "expired", "detail": detail}, err
		}
		if item.InteractionKind == "decision" && item.Status != "open" {
			return 0, nil, problem(409, "DECISION_ALREADY_RECORDED", "The decision was already recorded.")
		}
		if item.Status != "open" || item.ExpiresAt != nil && !now.Before(*item.ExpiresAt) {
			outcome, detail := "lost_race", "This request has already been decided."
			if item.Status == "expired" || item.Status == "open" {
				outcome, detail = "expired", "This request has expired."
			}
			err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
				if item.Status == "open" {
					if err := UpdateMessageInteraction(ctx, tx, id, "expired", InteractionResolution{Via: "system", ResolvedAt: now}); err != nil {
						return err
					}
					item, err = LoadMessageInteraction(ctx, tx, id)
					if err != nil {
						return err
					}
				}
				return s.RecordInteractionResponse(ctx, tx, id, idemKey, a.UserID, via, responseChoice, outcome, detail)
			})
			return 409, map[string]any{"interaction": item, "outcome": outcome, "detail": detail}, err
		}
		var answer string
		if item.InteractionKind == "agent" {
			answer = answerText
			if selected != nil {
				answer = fmt.Sprintf("%s: %s", item.Title, selected.Name)
			}
		}
		submit, err := session.Submit(ResponseSubmission{Interaction: item, UserID: a.UserID, OptionID: optionID, Text: answer, AnswerText: answerText, Key: idemKey, Via: via, At: now})
		if err != nil {
			return 0, nil, err
		}
		commandID := submit.CommandID
		if submit.Unavailable {
			const detail = "The session is no longer available."
			err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
				if err := UpdateMessageInteraction(ctx, tx, id, "expired", InteractionResolution{Via: "system", ResolvedAt: now}); err != nil {
					return err
				}
				item, err = LoadMessageInteraction(ctx, tx, id)
				if err != nil {
					return err
				}
				return s.RecordInteractionResponse(ctx, tx, id, idemKey, a.UserID, via, responseChoice, "expired", detail)
			})
			return 409, map[string]any{"interaction": item, "outcome": "expired", "detail": detail}, err
		}
		if submit.Contended {
			const detail = "This request is no longer awaiting a response."
			err := s.RecordInteractionResponse(ctx, db, id, idemKey, a.UserID, via, optionID, "lost_race", detail)
			return 409, map[string]any{"interaction": item, "outcome": "lost_race", "detail": detail}, err
		}

		if item.InteractionKind == "decision" {
			item, err = LoadMessageInteraction(ctx, db, id)
			return 200, map[string]any{"interaction": item, "outcome": "won", "commandId": commandID}, err
		}
		res := InteractionResolution{OptionID: optionID, AnswerText: answerText, ActorUserID: a.UserID, Via: via, CommandID: commandID, ResolvedAt: now}
		err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
			if err := UpdateMessageInteraction(ctx, tx, id, "resolved", res); err != nil {
				return err
			}
			return s.RecordInteractionResponse(ctx, tx, id, idemKey, a.UserID, via, responseChoice, "won", commandID)
		})
		if err != nil {
			return 0, nil, err
		}
		item, err = LoadMessageInteraction(ctx, db, id)
		return 200, map[string]any{"interaction": item, "outcome": "won", "commandId": commandID}, err
	})
}
