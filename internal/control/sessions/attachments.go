package sessions

import (
	"context"
	"errors"

	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

type Attachment struct {
	AssetID     string `json:"assetId"`
	Name        string `json:"name"`
	MediaType   string `json:"mediaType"`
	Size        int64  `json:"size"`
	Previewable bool   `json:"previewable"`
}

func (r *Repository) AttachmentVisible(ctx context.Context, id, asset string, through int64) (bool, error) {
	var found bool
	err := pgutil.Executor(ctx, r.pool).QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_session_events
 WHERE session_id=$1 AND sequence<=$3 AND (event_json#>'{data,attachments}') @> jsonb_build_array(jsonb_build_object('assetId',$2::text)))`, id, asset, through).Scan(&found)
	return found, err
}

func (r *Repository) AttachmentMachine(ctx context.Context, command, asset string) (string, error) {
	var machine string
	err := r.pool.QueryRow(ctx, `SELECT machine_id FROM aib_cp_commands WHERE id=$1 AND kind IN ('message','steer')
 AND result IS NULL AND NOT retired AND record#>'{command,payload,attachments}' @> jsonb_build_array(jsonb_build_object('assetId',$2::text))`, command, asset).Scan(&machine)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", missing()
	}
	return machine, err
}
