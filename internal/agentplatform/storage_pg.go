package agentplatform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func (s *storageStore) loadOrMigratePG(pool *pgxpool.Pool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	var raw []byte
	err := pool.QueryRow(ctx, `SELECT registry FROM aib_storage_registry WHERE id = 1`).Scan(&raw)
	if err == nil {
		if err := json.Unmarshal(raw, &s.registry); err != nil {
			return fmt.Errorf("decode storage registry from PostgreSQL: %w", err)
		}
		if s.registry.Devices == nil || s.registry.Policies == nil || s.registry.Implementations == nil || s.registry.Volumes == nil || s.registry.Mirrors == nil {
			return errors.New("storage registry in PostgreSQL is missing required collections")
		}
		for id, dev := range s.registry.Devices {
			if _, err := s.deviceConfig(id, dev); err != nil {
				return err
			}
		}
		return nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("load storage registry from PostgreSQL: %w", err)
	}

	// Bootstrap from legacy registry.json if present.
	regPath := filepath.Join(s.directory, "registry.json")
	var migratedAt *time.Time
	fileRaw, readErr := os.ReadFile(regPath)
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return readErr
	}
	if readErr == nil {
		if err := json.Unmarshal(fileRaw, &s.registry); err != nil {
			return errors.New("storage registry contains invalid JSON")
		}
		if s.registry.Devices == nil || s.registry.Policies == nil || s.registry.Implementations == nil || s.registry.Volumes == nil || s.registry.Mirrors == nil {
			return errors.New("storage registry is missing required collections")
		}
		for id, dev := range s.registry.Devices {
			if _, err := s.deviceConfig(id, dev); err != nil {
				return err
			}
		}
		if err := writePrePGMigrationBackup(regPath, fileRaw); err != nil {
			return fmt.Errorf("backup registry.json before PostgreSQL migration: %w", err)
		}
		now := time.Now().UTC()
		migratedAt = &now
	}

	encoded, err := json.Marshal(s.registry)
	if err != nil {
		return err
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO aib_storage_registry (id, registry, migrated_from_file_at, updated_at)
		 VALUES (1, $1, $2, NOW())
		 ON CONFLICT (id) DO UPDATE SET
		   registry = EXCLUDED.registry,
		   migrated_from_file_at = COALESCE(aib_storage_registry.migrated_from_file_at, EXCLUDED.migrated_from_file_at),
		   updated_at = NOW()`,
		sanitizeJSONB(encoded), migratedAt,
	); err != nil {
		return fmt.Errorf("bootstrap storage registry in PostgreSQL: %w", err)
	}
	if migratedAt != nil {
		slog.Info("migrated storage registry from file to PostgreSQL",
			"devices", len(s.registry.Devices),
			"volumes", len(s.registry.Volumes),
			"mirrors", len(s.registry.Mirrors),
		)
	}
	return nil
}

func (s *storageStore) saveRegistryPG(next storageRegistry) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	raw, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if _, err := s.pg.Exec(ctx,
		`INSERT INTO aib_storage_registry (id, registry, updated_at)
		 VALUES (1, $1, NOW())
		 ON CONFLICT (id) DO UPDATE SET
		   registry = EXCLUDED.registry,
		   updated_at = NOW()`,
		sanitizeJSONB(raw),
	); err != nil {
		return fmt.Errorf("persist storage registry to PostgreSQL: %w", err)
	}
	s.registry = next
	return nil
}
