package resources

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

type ReplayLedger interface {
	Lookup(context.Context, string, string, string, time.Time) (*Receipt, error)
	Commit(context.Context, pgx.Tx, string, Receipt, time.Time, error) error
}

func (s *Store) LookupReplay(ctx context.Context, key, user, hash string, now time.Time) (*Receipt, error) {
	return s.ledger.Lookup(ctx, key, user, hash, now)
}
func (s *Store) SaveReplay(next State, key string, receipt Receipt, now time.Time, capacityError error) error {
	return s.SaveTransaction(next, func(ctx context.Context, tx pgx.Tx) error {
		return s.ledger.Commit(ctx, tx, key, receipt, now, capacityError)
	})
}
