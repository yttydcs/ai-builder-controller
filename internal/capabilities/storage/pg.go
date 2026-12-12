package storage

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/ai-builder/controller/internal/pgutil"
	"time"

	"github.com/jackc/pgx/v5"
)

//go:embed schema.sql
var schemaDDL string

func (s *Store) loadPG() error {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if _, err := s.pg.Exec(ctx, schemaDDL); err != nil {
		return fmt.Errorf("apply storage PostgreSQL schema: %w", err)
	}

	var raw []byte
	err := s.pg.QueryRow(ctx, `SELECT registry FROM aib_storage_registry WHERE id = 1`).Scan(&raw)
	if err == nil {
		if err := json.Unmarshal(raw, &s.Registry); err != nil {
			return fmt.Errorf("decode storage registry from PostgreSQL: %w", err)
		}
		if s.Registry.Devices == nil || s.Registry.Policies == nil || s.Registry.Implementations == nil || s.Registry.Volumes == nil || s.Registry.Mirrors == nil {
			return errors.New("storage registry in PostgreSQL is missing required collections")
		}
		for id, dev := range s.Registry.Devices {
			if _, err := s.DeviceConfig(id, dev); err != nil {
				return err
			}
		}
		return nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("load storage registry from PostgreSQL: %w", err)
	}

	return s.SaveRegistry(s.Registry)
}

func (s *Store) loadVirtualTreePG(id string) ([]byte, bool, error) {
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

func (s *Store) saveVirtualTreePG(id string, raw []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_, err := s.pg.Exec(ctx,
		`INSERT INTO aib_storage_vdirs (id, tree, updated_at)
		 VALUES ($1, $2, NOW())
		 ON CONFLICT (id) DO UPDATE SET tree = EXCLUDED.tree, updated_at = NOW()`,
		id, pgutil.SanitizeJSONB(raw),
	)
	return err
}

func (s *Store) SaveRegistry(next storageRegistry) error {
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
		pgutil.SanitizeJSONB(raw),
	); err != nil {
		return fmt.Errorf("persist storage registry to PostgreSQL: %w", err)
	}
	s.Registry = next
	return nil
}

func (s *Store) ReadRegistryJSON(ctx context.Context, raw *[]byte) error {
	return s.pg.QueryRow(ctx, "SELECT registry FROM aib_storage_registry WHERE id=1").Scan(raw)
}
