package agentplatform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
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
		return s.migrateLegacyVirtualTreesPG(ctx, pool)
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
	return s.migrateLegacyVirtualTreesPG(ctx, pool)
}

func (s *storageStore) migrateLegacyVirtualTreesPG(ctx context.Context, pool *pgxpool.Pool) error {
	vdirsDir := filepath.Join(s.directory, "vdirs")
	entries, err := os.ReadDir(vdirsDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read legacy vdirs directory: %w", err)
	}
	migrated := 0
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(entry.Name(), ".json")
		if id == "" {
			continue
		}
		var exists bool
		if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_storage_vdirs WHERE id = $1)`, id).Scan(&exists); err != nil {
			return fmt.Errorf("check virtual tree %s in PostgreSQL: %w", id, err)
		}
		if exists {
			continue
		}
		fullPath := filepath.Join(vdirsDir, entry.Name())
		raw, err := os.ReadFile(fullPath)
		if err != nil {
			return fmt.Errorf("read legacy virtual tree %s: %w", id, err)
		}
		var parsed virtualTree
		if err := json.Unmarshal(raw, &parsed); err != nil || !parsed.Nodes[virtualRoot].Info.IsDir {
			return fmt.Errorf("invalid legacy virtual storage tree metadata %s", id)
		}
		if err := writePrePGMigrationBackup(fullPath, raw); err != nil {
			return fmt.Errorf("backup virtual tree %s before PostgreSQL migration: %w", id, err)
		}
		now := time.Now().UTC()
		if _, err := pool.Exec(ctx,
			`INSERT INTO aib_storage_vdirs (id, tree, migrated_from_file_at, updated_at)
			 VALUES ($1, $2, $3, NOW())
			 ON CONFLICT (id) DO NOTHING`,
			id, sanitizeJSONB(raw), now,
		); err != nil {
			return fmt.Errorf("migrate virtual tree %s to PostgreSQL: %w", id, err)
		}
		migrated++
	}
	if migrated > 0 {
		slog.Info("migrated storage virtual directory trees from file to PostgreSQL", "trees", migrated)
	}
	return nil
}

func (s *storageStore) loadVirtualTreePG(id string) ([]byte, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var raw []byte
	err := s.pg.QueryRow(ctx, `SELECT tree FROM aib_storage_vdirs WHERE id = $1`, id).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return raw, true, nil
}

func (s *storageStore) saveVirtualTreePG(id string, raw []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_, err := s.pg.Exec(ctx,
		`INSERT INTO aib_storage_vdirs (id, tree, updated_at)
		 VALUES ($1, $2, NOW())
		 ON CONFLICT (id) DO UPDATE SET tree = EXCLUDED.tree, updated_at = NOW()`,
		id, sanitizeJSONB(raw),
	)
	return err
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
