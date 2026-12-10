package agentplatform

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type pgMemoryShadow struct {
	version   int
	libraries map[string][32]byte
	items     map[string][32]byte
	tokens    map[string][32]byte
	replays   map[string][32]byte
}

func newPGMemoryShadow() *pgMemoryShadow {
	return &pgMemoryShadow{
		libraries: map[string][32]byte{},
		items:     map[string][32]byte{},
		tokens:    map[string][32]byte{},
		replays:   map[string][32]byte{},
	}
}

func (sh *pgMemoryShadow) clone() *pgMemoryShadow {
	if sh == nil {
		return newPGMemoryShadow()
	}
	return &pgMemoryShadow{
		version:   sh.version,
		libraries: maps.Clone(sh.libraries),
		items:     maps.Clone(sh.items),
		tokens:    maps.Clone(sh.tokens),
		replays:   maps.Clone(sh.replays),
	}
}

func (s *memoryStore) loadOrMigratePG(pool *pgxpool.Pool, loadLegacyFile func() (memoryState, []byte, bool, error)) error {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	var version int
	err := pool.QueryRow(ctx, `SELECT version FROM aib_mem_meta WHERE id = 1`).Scan(&version)
	if err == nil {
		st := memoryState{
			Version:   version,
			Libraries: map[string]MemoryLibrary{},
			Items:     map[string]memoryItemRecord{},
			Tokens:    map[string]memoryTokenRecord{},
			Replays:   map[string]memoryReplay{},
		}
		sh := newPGMemoryShadow()
		sh.version = version
		if err := loadEntityMap(ctx, pool, "aib_mem_libraries", "id", st.Libraries, sh.libraries); err != nil {
			return err
		}
		if err := loadEntityMap(ctx, pool, "aib_mem_items", "id", st.Items, sh.items); err != nil {
			return err
		}
		if err := loadEntityMap(ctx, pool, "aib_mem_tokens", "id", st.Tokens, sh.tokens); err != nil {
			return err
		}
		if err := loadEntityMap(ctx, pool, "aib_mem_replays", "replay_key", st.Replays, sh.replays); err != nil {
			return err
		}
		for id, record := range st.Tokens {
			normalizeLegacyMemoryToken(&record.Token)
			st.Tokens[id] = record
		}
		s.state = st
		s.pgShadow = sh
		return s.validate()
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("check memory metadata in PostgreSQL: %w", err)
	}

	// Bootstrap from legacy file directory if present.
	legacy, rawManifest, hasFile, err := loadLegacyFile()
	if err != nil {
		return err
	}
	var migratedAt *time.Time
	blobsToImport := map[string][]byte{}
	if hasFile {
		manifestPath := filepath.Join(s.directory, "manifest.json")
		if err := writePrePGMigrationBackup(manifestPath, rawManifest); err != nil {
			return fmt.Errorf("backup memory manifest.json before PostgreSQL migration: %w", err)
		}
		collectBlob := func(id string) error {
			if id == "" {
				return nil
			}
			if _, ok := blobsToImport[id]; ok {
				return nil
			}
			rawBlob, err := os.ReadFile(s.blobPath(id))
			if err != nil {
				return fmt.Errorf("read legacy memory blob %s: %w", id, err)
			}
			blobsToImport[id] = rawBlob
			return nil
		}
		for _, item := range legacy.Items {
			if err := collectBlob(item.BlobID); err != nil {
				return err
			}
			for _, rev := range item.History {
				if err := collectBlob(rev.BlobID); err != nil {
					return err
				}
			}
		}
		now := time.Now().UTC()
		migratedAt = &now
	}

	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	var blobBatch pgx.Batch
	for id, rawBlob := range blobsToImport {
		blobBatch.Queue(
			`INSERT INTO aib_mem_blobs (id, ciphertext, updated_at) VALUES ($1, $2, NOW())
			 ON CONFLICT (id) DO UPDATE SET ciphertext = EXCLUDED.ciphertext, updated_at = NOW()`,
			id, rawBlob,
		)
		if blobBatch.Len() >= 100 {
			if err := flushPGBatch(ctx, tx, &blobBatch, "import memory blobs"); err != nil {
				return err
			}
		}
	}
	if err := flushPGBatch(ctx, tx, &blobBatch, "import memory blobs"); err != nil {
		return err
	}

	nextShadow := newPGMemoryShadow()
	if err := syncMemoryInTx(ctx, tx, legacy, nextShadow, migratedAt, true); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit memory migration to PostgreSQL: %w", err)
	}

	s.state = legacy
	s.pgShadow = nextShadow
	if hasFile {
		slog.Info("migrated shared memory store from file to PostgreSQL",
			"libraries", len(legacy.Libraries),
			"items", len(legacy.Items),
			"tokens", len(legacy.Tokens),
			"blobs", len(blobsToImport),
		)
	}
	return nil
}

func syncMemoryInTx(ctx context.Context, tx pgx.Tx, next memoryState, sh *pgMemoryShadow, migratedAt *time.Time, forceMeta bool) error {
	if forceMeta || next.Version != sh.version {
		if _, err := tx.Exec(ctx,
			`INSERT INTO aib_mem_meta (id, version, migrated_from_file_at, updated_at)
			 VALUES (1, $1, $2, NOW())
			 ON CONFLICT (id) DO UPDATE SET
			   version = EXCLUDED.version,
			   migrated_from_file_at = COALESCE(aib_mem_meta.migrated_from_file_at, EXCLUDED.migrated_from_file_at),
			   updated_at = NOW()`,
			next.Version, migratedAt,
		); err != nil {
			return fmt.Errorf("upsert aib_mem_meta: %w", err)
		}
		sh.version = next.Version
	}
	if err := syncEntityMap(ctx, tx, "aib_mem_libraries", "id", next.Libraries, sh.libraries); err != nil {
		return err
	}
	if err := syncEntityMap(ctx, tx, "aib_mem_items", "id", next.Items, sh.items); err != nil {
		return err
	}
	if err := syncEntityMap(ctx, tx, "aib_mem_tokens", "id", next.Tokens, sh.tokens); err != nil {
		return err
	}
	if err := syncEntityMap(ctx, tx, "aib_mem_replays", "replay_key", next.Replays, sh.replays); err != nil {
		return err
	}
	return nil
}

func (s *memoryStore) savePG(next memoryState, content map[string]string) (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	tx, err := s.pg.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)

	nextShadow := s.pgShadow.clone()
	if err := syncMemoryInTx(ctx, tx, next, nextShadow, nil, false); err != nil {
		return false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}

	previous := s.state
	s.state = next
	s.pgShadow = nextShadow
	if content != nil {
		s.content = content
	}
	s.reindex(previous, next)
	s.rebuildTokenIndex()
	return true, nil
}

func (s *memoryStore) writeBlobPG(id string, sealed []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_, err := s.pg.Exec(ctx,
		`INSERT INTO aib_mem_blobs (id, ciphertext, updated_at) VALUES ($1, $2, NOW())
		 ON CONFLICT (id) DO UPDATE SET ciphertext = EXCLUDED.ciphertext, updated_at = NOW()`,
		id, sealed,
	)
	return err
}

func (s *memoryStore) readBlobPG(id string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var raw []byte
	err := s.pg.QueryRow(ctx, `SELECT ciphertext FROM aib_mem_blobs WHERE id = $1`, id).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errors.New("memory content is missing or incomplete")
	}
	return raw, err
}

func (s *memoryStore) removeBlobPG(id string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := s.pg.Exec(ctx, `DELETE FROM aib_mem_blobs WHERE id = $1`, id); err != nil {
		slog.Warn("memory PG blob cleanup failed", "id", id, "error", err)
	}
}
