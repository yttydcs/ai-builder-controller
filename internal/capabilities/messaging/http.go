package messaging

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func DBError(err error) error {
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

func Forbidden() error {
	return problem(403, "MESSAGE_FORBIDDEN", "Your current message access does not permit this action.")
}

func MessageScope(scope, project string) (string, error) {
	if scope == "" {
		scope = defaultScope(project)
	}
	if (scope == "personal" || scope == "system") && project == "" || scope == "project" && safeID(project) {
		return scope, nil
	}
	return "", invalid("Use system or personal scope without a projectId, or project scope with a projectId.")
}

type MessageSourceInput struct {
	Scope       string  `json:"scope"`
	ProjectID   string  `json:"projectId"`
	Name        *string `json:"name"`
	Description *string `json:"description"`
}

func ApplySourceInput(src *EventSource, in MessageSourceInput) error {
	assignField(&src.Name, in.Name)
	assignField(&src.Description, in.Description)
	src.Name = strings.TrimSpace(src.Name)
	if !label(src.Name, 200) || src.Name == "" || strings.ContainsRune(src.Description, 0) {
		return invalid("Provide a valid event source name and description.")
	}
	return nil
}

func (s *Store) eventRoot(ctx context.Context, db pgutil.DB, id string) (root string, err error) {
	if id == "" {
		return "", nil
	}
	err = db.QueryRow(ctx, "SELECT root_event_id FROM aib_events WHERE id=$1", id).Scan(&root)
	if errors.Is(err, pgx.ErrNoRows) {
		return id, nil
	}
	return
}

func (s *Store) ScriptRunRoot(ctx context.Context, db pgutil.DB, root, trigger string) (string, error) {
	if root != "" {
		return root, nil
	}
	return s.eventRoot(ctx, db, trigger)
}

func MessageLimit(r *http.Request) int { return messageLimit(r.URL.Query().Get("limit")) }

func messageLimit(value string) int {
	n, _ := strconv.Atoi(value)
	if n <= 0 {
		return 50
	}
	return min(n, 200)
}

func ListEventDeliveries(ctx context.Context, db pgutil.DB, sources []string, event, src, sub string, limit int) ([]EventDelivery, error) {
	rows, err := db.Query(ctx, "SELECT "+DeliveryFields+` FROM aib_event_deliveries WHERE source_id=ANY($1)
 AND ($2='' OR event_id=$2) AND ($3='' OR source_id=$3) AND ($4='' OR subscription_id=$4)
 ORDER BY created_at DESC,id LIMIT $5`, sources, event, src, sub, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (EventDelivery, error) { d, err := ScanDelivery(r); return d.Wire(), err })
}

func (s *Store) ListSubscriptions(ctx context.Context, id string) ([]EventSubscription, error) {
	rows, err := s.Pool.Query(ctx, "SELECT "+subscriptionFields+" FROM aib_event_subscriptions WHERE source_id=$1 ORDER BY created_at,id", id)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (EventSubscription, error) { return scanSubscription(r) })
}
