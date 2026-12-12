package pgutil

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type transactionKey struct{}

type transactionScope struct {
	pool      *pgxpool.Pool
	tx        pgx.Tx
	committed []func()
}

// WithTransaction joins repository writes to one application transaction.
// Commit notifications are dispatched only after PostgreSQL commits.
func WithTransaction(ctx context.Context, pool *pgxpool.Pool, fn func(context.Context, pgx.Tx) error) error {
	if tx := CurrentTransaction(ctx, pool); tx != nil {
		return fn(ctx, tx)
	}
	var scope transactionScope
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		scope.pool, scope.tx = pool, tx
		return fn(context.WithValue(ctx, transactionKey{}, &scope), tx)
	})
	if err == nil {
		for _, notify := range scope.committed {
			notify()
		}
	}
	return err
}

func CurrentTransaction(ctx context.Context, pool *pgxpool.Pool) pgx.Tx {
	if scope, ok := ctx.Value(transactionKey{}).(*transactionScope); ok && scope.pool == pool {
		return scope.tx
	}
	return nil
}

func Transact(ctx context.Context, pool *pgxpool.Pool, fn func(pgx.Tx) error) error {
	if tx := CurrentTransaction(ctx, pool); tx != nil {
		return fn(tx)
	}
	return pgx.BeginFunc(ctx, pool, fn)
}

func Executor(ctx context.Context, pool *pgxpool.Pool) DB {
	if tx := CurrentTransaction(ctx, pool); tx != nil {
		return tx
	}
	return pool
}

func AfterCommit(ctx context.Context, notify func()) {
	if scope, ok := ctx.Value(transactionKey{}).(*transactionScope); ok {
		scope.committed = append(scope.committed, notify)
		return
	}
	notify()
}

func LockTransactionKey(ctx context.Context, tx pgx.Tx, domain, key string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(current_schema() || ':' || $1 || ':' || $2,0))`, domain, key)
	return err
}
