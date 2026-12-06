package agentplatform

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

func retireMessageAssets(ctx context.Context, tx pgx.Tx, sourceID, channelID string, now time.Time) error {
	if sourceID != "" {
		// Preserve event and delivery lineage while hiding the source from all
		// source APIs and preventing any further emission through this ID.
		tag, err := tx.Exec(ctx, "UPDATE aib_event_sources SET deleted_at=$2 WHERE id=$1 AND deleted_at IS NULL", sourceID, now)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return missing()
		}
		if _, err := tx.Exec(ctx, "UPDATE aib_event_subscriptions SET enabled=false WHERE source_id=$1", sourceID); err != nil {
			return err
		}
	}
	_, err := tx.Exec(ctx, `WITH removed_sources AS (
 DELETE FROM aib_route_sources WHERE $1<>'' AND source_kind='event_source' AND source_ref=$1 RETURNING route_id
 ), removed_targets AS (
 DELETE FROM aib_route_targets WHERE $2<>'' AND target_kind='channel' AND target_id=$2 RETURNING id,route_id
 ), paused_subscriptions AS (
 UPDATE aib_event_subscriptions SET enabled=false,paused_auth=true,updated_at=$3
 WHERE $2<>'' AND target_kind='channel' AND target_id=$2
 ), changed_routes AS (
 UPDATE aib_message_routes SET version=version+1,updated_at=$3
 WHERE id IN (SELECT route_id FROM removed_sources UNION SELECT route_id FROM removed_targets)
 )
 UPDATE aib_event_deliveries SET status='failed',last_error='Message source or channel removed.',updated_at=$3
 WHERE status='pending' AND (($1<>'' AND source_id=$1)
    OR ($2<>'' AND target_kind='channel' AND target_id=$2)
    OR route_target_id IN (SELECT id FROM removed_targets))`, sourceID, channelID, now)
	return err
}
