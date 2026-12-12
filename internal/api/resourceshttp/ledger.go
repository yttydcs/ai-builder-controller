package resourceshttp

import (
	"context"
	"time"

	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/capabilities/resources"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const resourceReplayNamespace = "resources"

func resourceReplayKey(key, user string) api.ReplayKey {
	return api.ReplayKey{Namespace: resourceReplayNamespace, Actor: user, Key: key}
}

type Ledger struct{ Pool *pgxpool.Pool }

func (l Ledger) Lookup(ctx context.Context, key, user, hash string, now time.Time) (*resources.Receipt, error) {
	return api.LookupReplay[resources.Receipt](ctx, l.Pool, resourceReplayKey(key, user), hash, now)
}

func (l Ledger) Commit(ctx context.Context, tx pgx.Tx, key string, receipt resources.Receipt, now time.Time, capacityError error) error {
	count, err := api.ActiveReplayCount(ctx, tx, resourceReplayNamespace, now)
	if err != nil {
		return err
	}
	if count >= resources.MaximumReplays {
		return capacityError
	}
	return api.RecordReplay(ctx, tx, resourceReplayKey(key, receipt.OwnerID), receipt.Hash, receipt, api.ReplayRetention{Expires: &receipt.Expires}, now)
}
