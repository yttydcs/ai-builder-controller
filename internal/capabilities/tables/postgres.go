package tables

import (
	"context"
	_ "embed"
	"fmt"

	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed schema.sql
var ddl string

func OpenPostgres(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	pool, err := pgutil.OpenPool(ctx, dsn, 48, 2)
	if err != nil {
		return nil, err
	}
	if err := ApplySchema(ctx, pool); err != nil {
		pool.Close()
		return nil, fmt.Errorf("initialize table PostgreSQL: %w", err)
	}
	return pool, nil
}

func ApplySchema(ctx context.Context, pool *pgxpool.Pool) error {
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		var schema string
		if err := tx.QueryRow(ctx, "SELECT current_schema()").Scan(&schema); err != nil {
			return err
		}
		class, object := pgutil.AdvisoryLockKeys("tables:" + schema)
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1,$2)", class, object); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, ddl, pgx.QueryExecModeSimpleProtocol)
		return err
	})
}
