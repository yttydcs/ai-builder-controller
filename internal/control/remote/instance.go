package remote

import (
	"context"
	"time"

	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

func (b *Broker) RetireInstance(ctx context.Context, machine, instance string, now time.Time) error {
	b.mu.Lock()
	var target *connection
	if current := b.relays[machine]; current != nil && current.relay.InstanceID == instance {
		target = current
		delete(b.relays, machine)
	}
	b.mu.Unlock()
	if target != nil {
		target.close()
	}
	return b.repo.RetireInstance(ctx, machine, instance, now)
}

func (r *Repository) RetireInstance(ctx context.Context, machine, instance string, now time.Time) error {
	return pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE aib_cp_remote_sessions SET status='lost',epoch=epoch+1,version=version+1,
            updated_at=$3,expires_at=$4,record=jsonb_set(record,'{session}',record->'session' ||
                '{"errorCode":"INSTANCE_CHANGED","error":"The remote relay instance changed."}'::jsonb)
            WHERE machine_id=$1 AND instance_id=$2 AND status IN ('connecting','active') AND deleted_at IS NULL`,
			machine, instance, now, now.Add(retention)); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE aib_cp_remote_operations SET
            status=CASE WHEN kind IN ('scale','restart') THEN 'unknown' ELSE 'expired' END,
            epoch=epoch+1,version=version+1,updated_at=$3,expires_at=$4,
            record=jsonb_set(record,'{operation}',record->'operation' ||
                '{"errorCode":"UNKNOWN_OUTCOME","error":"Remote operation outcome is unknown."}'::jsonb)
            WHERE machine_id=$1 AND instance_id=$2 AND status='pending'`, machine, instance, now, now.Add(retention))
		return err
	})
}
