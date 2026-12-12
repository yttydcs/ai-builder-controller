package messaging

import (
	"context"
	"github.com/jackc/pgx/v5"
)

type EventReference struct {
	ID, Summary, SourceID, SourceName, Scope, ProjectID, OwnerID string
}

func (s *Store) EventReferences(ctx context.Context, ids []string, active bool) ([]EventReference, error) {
	rows, err := s.Pool.Query(ctx, `SELECT e.id,e.summary,s.id,s.name,s.scope,s.project_id,s.owner_id
 FROM aib_events e JOIN aib_event_sources s ON s.id=e.source_id AND s.scope=e.scope AND s.project_id=e.project_id
 WHERE e.id=ANY($1) AND (NOT $2 OR s.deleted_at IS NULL)`, ids, active)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (item EventReference, err error) {
		err = row.Scan(&item.ID, &item.Summary, &item.SourceID, &item.SourceName, &item.Scope, &item.ProjectID, &item.OwnerID)
		item.Summary, _ = truncateUTF8Bytes(item.Summary, 2048)
		return
	})
}

type InboxBinding struct {
	ID, RouteID, SourceID, Scope, ProjectID, AuthorizedBy, TargetKind, TargetID string
}

func (s *Store) InboxBindings(ctx context.Context, routes, subscriptions []string) ([]InboxBinding, error) {
	rows, err := s.Pool.Query(ctx, `SELECT t.id,r.id,'',r.scope,r.project_id,t.authorized_by,t.target_kind,t.target_id
   FROM aib_route_targets t JOIN aib_message_routes r ON r.id=t.route_id
   WHERE t.id=ANY($1) AND r.enabled AND t.enabled AND NOT t.paused_auth
   UNION ALL
   SELECT id,'',source_id,scope,project_id,authorized_by,target_kind,target_id
   FROM aib_event_subscriptions WHERE id=ANY($2) AND enabled AND NOT paused_auth`, routes, subscriptions)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (b InboxBinding, err error) {
		err = row.Scan(&b.ID, &b.RouteID, &b.SourceID, &b.Scope, &b.ProjectID, &b.AuthorizedBy, &b.TargetKind, &b.TargetID)
		return
	})
}
