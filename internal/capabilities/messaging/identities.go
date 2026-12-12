package messaging

import (
	"context"
	"errors"
	"time"

	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

type MessageIdentityBinding struct {
	ID          string    `json:"id"`
	Provider    string    `json:"provider"`
	AppID       string    `json:"appId"`
	ExternalID  string    `json:"externalId"`
	DisplayName string    `json:"displayName"`
	UserID      string    `json:"userId"`
	VerifiedVia string    `json:"verifiedVia"`
	VerifiedAt  time.Time `json:"verifiedAt"`
	CreatedAt   time.Time `json:"createdAt"`
}

const IdentityBindingFields = "id,provider,app_id,external_id,display_name,user_id,verified_via,verified_at,created_at"

func ScanIdentityBinding(row pgx.Row) (b MessageIdentityBinding, err error) {
	err = row.Scan(&b.ID, &b.Provider, &b.AppID, &b.ExternalID, &b.DisplayName, &b.UserID, &b.VerifiedVia, &b.VerifiedAt, &b.CreatedAt)
	return
}

func LookupMessageBinding(ctx context.Context, db pgutil.DB, provider, app, external string) (string, string, error) {
	var user, via string
	err := db.QueryRow(ctx, `SELECT user_id,verified_via FROM aib_identity_bindings
 WHERE provider=$1 AND app_id=$2 AND external_id=$3 AND revoked_at IS NULL
 AND verified_via IN ('bot_code','oauth','manual') AND (provider<>'feishu' OR verified_via<>'bot_code' OR feishu_ws_verified)`, provider, app, external).Scan(&user, &via)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", nil
	}
	return user, via, err
}
