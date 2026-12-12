package sessions

import (
	"context"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/jackc/pgx/v5"
)

func recordPreparedMessage(ctx context.Context, tx pgx.Tx, s *Session, in PreparedMessage, now time.Time) (AppendResult, error) {
	if err := grantDevices(ctx, tx, *s, in.Devices); err != nil {
		return AppendResult{}, err
	}
	if approve, ok := in.Payload["autoApprove"].(bool); ok {
		s.AutoApprove = approve
	}
	ev := contract.IncomingEvent{EventID: newID("event_"), Type: "user_message", Text: in.Text, Data: in.EventData}
	batch, err := prepareEvents(Ingest{Events: []contract.IncomingEvent{ev}})
	if err != nil {
		return AppendResult{}, err
	}
	return appendTx(ctx, tx, s, batch, nil, now)
}

func grantDevices(ctx context.Context, tx pgx.Tx, s Session, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := tx.Exec(ctx, `INSERT INTO aib_cp_session_device_grants(session_id,device_id,owner_id,execution_epoch)
		SELECT $1,r.id,$2,$3 FROM aib_res_records r
		WHERE r.id=ANY($4) AND r.record->>'kind'='device_resource' AND r.record->>'ownerId'=$2
		ON CONFLICT(session_id,device_id) DO UPDATE SET execution_epoch=excluded.execution_epoch,owner_id=excluded.owner_id`,
		s.ID, s.OwnerID, s.ExecutionEpoch, ids)
	return err
}

func clearDeviceGrants(ctx context.Context, tx pgx.Tx, id string) error {
	_, err := tx.Exec(ctx, `DELETE FROM aib_cp_session_device_grants WHERE session_id=$1`, id)
	return err
}
