package messaging

import (
	"context"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
)

func EnsureAssetMessageSource(ctx context.Context, tx pgx.Tx, scope, project, owner, kind, ref, name, mode string, now time.Time) (EventSource, error) {
	id, err := newID("evsrc_")
	if err != nil {
		return EventSource{}, err
	}
	src := EventSource{Scope: scope, ProjectID: project, OwnerID: owner, Kind: "system", CreatedAt: now, UpdatedAt: now}
	err = tx.QueryRow(ctx, `INSERT INTO aib_event_sources
 (id,scope,project_id,owner_id,name,kind,origin_kind,origin_ref,emitter_mode,created_at,updated_at)
 VALUES($1,$2,$3,$4,$5,'system',$6,$7,$8,$9,$9)
 ON CONFLICT(scope,project_id,(CASE WHEN scope='personal' THEN owner_id ELSE '' END),origin_kind,origin_ref)
 WHERE kind='system' AND origin_kind IN ('session','table','run','resident_agent','system_health','project_health','machine','device','script') AND deleted_at IS NULL
 DO UPDATE SET name=EXCLUDED.name RETURNING id,name`, id, scope, project, owner, name, kind, ref, mode, now).Scan(&src.ID, &src.Name)
	return src, err
}

type agentMessageOptionInput struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Kind            string `json:"kind"`
	ExternalAllowed *bool  `json:"externalAllowed"`
}

var RouteKeyPattern = regexp.MustCompile(`^[A-Za-z0-9_.:/-]{1,120}$`)

type AgentMessageInput struct {
	RouteKey  string                    `json:"routeKey"`
	Severity  string                    `json:"severity"`
	EventType string                    `json:"eventType"`
	Title     string                    `json:"title"`
	Summary   string                    `json:"summary"`
	Details   map[string]any            `json:"details"`
	Options   []agentMessageOptionInput `json:"options"`
}

func (d *Store) ObservesSession(scope, id, owner, project, resident, eventType string) bool {
	return d.HasScopedConsumer(scope, "session", id, project, owner, eventType) ||
		resident != "" && d.HasScopedConsumer(scope, "resident_agent", resident, project, owner, eventType)
}
