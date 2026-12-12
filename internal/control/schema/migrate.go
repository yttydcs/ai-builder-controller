// Package schema owns the PostgreSQL schema used by the row-level control plane.
package schema

import (
	"context"
	_ "embed"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed 001_base.sql
var base string

//go:embed 002_rows.sql
var rows string

//go:embed 003_fleet.sql
var fleet string

//go:embed 004_sessions.sql
var sessions string

//go:embed 005_catalog_observations.sql
var catalogObservations string

//go:embed 006_device_approvals.sql
var deviceApprovals string

//go:embed 007_session_message_outbox.sql
var sessionMessageOutbox string

//go:embed 008_account_failover.sql
var accountFailover string

//go:embed 009_cluster_session_queue.sql
var clusterSessionQueue string

//go:embed 010_session_device_grants.sql
var sessionDeviceGrants string

//go:embed 011_bootstrap_site_admin.sql
var bootstrapSiteAdmin string

//go:embed case_001_execution.sql
var caseExecution string

var migrations = [...]string{base, rows, fleet, sessions, catalogObservations, deviceApprovals, sessionMessageOutbox, accountFailover, clusterSessionQueue, sessionDeviceGrants, bootstrapSiteAdmin}

// Migrate runs before the new control plane starts, with the previous writer stopped.
func Migrate(ctx context.Context, pool *pgxpool.Pool, extensions ...func(context.Context, pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(current_schema() || ':aib_cp_schema', 0))`); err != nil {
			return fmt.Errorf("lock control schema: %w", err)
		}
		if _, err := tx.Exec(ctx, `CREATE TABLE IF NOT EXISTS aib_cp_schema_migrations (
            version INTEGER PRIMARY KEY CHECK (version > 0),
            applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )`); err != nil {
			return fmt.Errorf("create control migration ledger: %w", err)
		}
		var version int
		if err := tx.QueryRow(ctx, `SELECT coalesce(max(version), 0) FROM aib_cp_schema_migrations`).Scan(&version); err != nil {
			return err
		}
		if version > len(migrations) {
			return fmt.Errorf("control schema version %d is newer than supported version %d", version, len(migrations))
		}
		for _, sql := range migrations[version:] {
			version++
			if _, err := tx.Exec(ctx, sql); err != nil {
				return fmt.Errorf("apply control migration %d: %w", version, err)
			}
			if _, err := tx.Exec(ctx, `INSERT INTO aib_cp_schema_migrations(version) VALUES ($1)`, version); err != nil {
				return fmt.Errorf("record control migration %d: %w", version, err)
			}
		}
		// Case cutover has its own ledger so the destructive retirement runs once.
		if _, err := tx.Exec(ctx, `CREATE TABLE IF NOT EXISTS aib_cp_case_migrations(version integer PRIMARY KEY,applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO aib_cp_case_migrations(version) VALUES(1) ON CONFLICT DO NOTHING`)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 1 {
			if _, err = tx.Exec(ctx, caseExecution); err != nil {
				return fmt.Errorf("apply Case execution migration: %w", err)
			}
		}
		for _, migrate := range extensions {
			if err := migrate(ctx, tx); err != nil {
				return err
			}
		}
		return nil
	})
}
