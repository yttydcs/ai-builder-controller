package knowledge

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"time"

	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

//go:embed schema.sql
var schemaDDL string

type pgMemoryShadow struct {
	version   int
	libraries map[string][32]byte
	items     map[string][32]byte
	tokens    map[string][32]byte
}

func newPGMemoryShadow() *pgMemoryShadow {
	return &pgMemoryShadow{
		libraries: map[string][32]byte{},
		items:     map[string][32]byte{},
		tokens:    map[string][32]byte{},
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
	}
}

func (s *memoryStore) loadPG() error {
	pool := s.pg
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	if _, err := pool.Exec(ctx, schemaDDL); err != nil {
		return fmt.Errorf("apply knowledge PostgreSQL schema: %w", err)
	}

	var version int
	err := pool.QueryRow(ctx, `SELECT version FROM aib_mem_meta WHERE id = 1`).Scan(&version)
	if err == nil {
		st := memoryState{
			Version:   version,
			Libraries: map[string]MemoryLibrary{},
			Items:     map[string]ItemRecord{},
			Tokens:    map[string]TokenRecord{},
		}
		sh := newPGMemoryShadow()
		sh.version = version
		if err := pgutil.LoadEntityMap(ctx, pool, "aib_mem_libraries", "id", st.Libraries, sh.libraries); err != nil {
			return err
		}
		if err := pgutil.LoadEntityMap(ctx, pool, "aib_mem_items", "id", st.Items, sh.items); err != nil {
			return err
		}
		if err := pgutil.LoadEntityMap(ctx, pool, "aib_mem_tokens", "id", st.Tokens, sh.tokens); err != nil {
			return err
		}
		s.state = st
		s.pgShadow = sh
		return s.validate()
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("check memory metadata in PostgreSQL: %w", err)
	}

	s.pgShadow = newPGMemoryShadow()
	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := syncMemoryInTx(ctx, tx, s.state, s.pgShadow, true); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func syncMemoryInTx(ctx context.Context, tx pgx.Tx, next memoryState, sh *pgMemoryShadow, forceMeta bool) error {
	if forceMeta || next.Version != sh.version {
		if _, err := tx.Exec(ctx,
			`INSERT INTO aib_mem_meta (id, version, updated_at)
			 VALUES (1, $1, NOW())
			 ON CONFLICT (id) DO UPDATE SET
			   version = EXCLUDED.version,
			   updated_at = NOW()`,
			next.Version,
		); err != nil {
			return fmt.Errorf("upsert aib_mem_meta: %w", err)
		}
		sh.version = next.Version
	}
	if err := pgutil.SyncEntityMap(ctx, tx, "aib_mem_libraries", "id", next.Libraries, sh.libraries); err != nil {
		return err
	}
	if err := pgutil.SyncEntityMap(ctx, tx, "aib_mem_items", "id", next.Items, sh.items); err != nil {
		return err
	}
	if err := pgutil.SyncEntityMap(ctx, tx, "aib_mem_tokens", "id", next.Tokens, sh.tokens); err != nil {
		return err
	}
	return nil
}

func (s *memoryStore) save(next memoryState, content map[string]string) error {
	return s.saveMutation(next, content, nil)
}

func (s *memoryStore) saveMutation(next memoryState, content map[string]string, receipt func(context.Context, pgx.Tx) error) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	tx, err := s.pg.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	nextShadow := s.pgShadow.clone()
	if err := syncMemoryInTx(ctx, tx, next, nextShadow, false); err != nil {
		return err
	}
	if receipt != nil {
		if err := receipt(ctx, tx); err != nil {
			return err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}

	previous := s.state
	s.state = next
	s.pgShadow = nextShadow
	if content != nil {
		s.content = content
	}
	s.reindex(previous, next)
	s.rebuildTokenIndex()
	return nil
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

func (s *memoryStore) readBlobsPG(ids []string) (map[string][]byte, error) {
	result := make(map[string][]byte, len(ids))
	if len(ids) == 0 {
		return result, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	const chunkSize = 1000
	for start := 0; start < len(ids); start += chunkSize {
		end := min(start+chunkSize, len(ids))
		rows, err := s.pg.Query(ctx, `SELECT id, ciphertext FROM aib_mem_blobs WHERE id = ANY($1)`, ids[start:end])
		if err != nil {
			return nil, fmt.Errorf("batch read memory blobs from PostgreSQL: %w", err)
		}
		for rows.Next() {
			var id string
			var raw []byte
			if err := rows.Scan(&id, &raw); err != nil {
				rows.Close()
				return nil, err
			}
			result[id] = raw
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
	}
	return result, nil
}

func (s *memoryStore) gcOrphanBlobsPG() error {
	referenced := make([]string, 0, len(s.state.Items))
	seen := map[string]struct{}{}
	addRef := func(id string) {
		if id == "" {
			return
		}
		if _, ok := seen[id]; ok {
			return
		}
		seen[id] = struct{}{}
		referenced = append(referenced, id)
	}
	for _, item := range s.state.Items {
		addRef(item.BlobID)
		for _, rev := range item.History {
			addRef(rev.BlobID)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var deleted int64
	if len(referenced) == 0 {
		tag, err := s.pg.Exec(ctx, `DELETE FROM aib_mem_blobs`)
		if err != nil {
			return fmt.Errorf("gc orphan memory blobs in PostgreSQL: %w", err)
		}
		deleted = tag.RowsAffected()
	} else {
		tag, err := s.pg.Exec(ctx, `DELETE FROM aib_mem_blobs WHERE NOT (id = ANY($1))`, referenced)
		if err != nil {
			return fmt.Errorf("gc orphan memory blobs in PostgreSQL: %w", err)
		}
		deleted = tag.RowsAffected()
	}
	if deleted > 0 {
		slog.Info("reclaimed orphan memory blobs from PostgreSQL", "deleted", deleted)
	}
	return nil
}

func (s *memoryStore) removeBlobPG(id string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := s.pg.Exec(ctx, `DELETE FROM aib_mem_blobs WHERE id = $1`, id); err != nil {
		slog.Warn("memory PG blob cleanup failed", "id", id, "error", err)
	}
}
