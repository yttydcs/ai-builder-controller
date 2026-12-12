package resources

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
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

type pgResourceShadow struct {
	metaHash        [32]byte
	records         map[string][32]byte
	accountPools    map[string][32]byte
	accountHealth   map[string][32]byte
	configVariables map[string][32]byte
	modelPins       map[string][32]byte
}

func newPGResourceShadow() *pgResourceShadow {
	return &pgResourceShadow{
		records:         map[string][32]byte{},
		accountPools:    map[string][32]byte{},
		accountHealth:   map[string][32]byte{},
		configVariables: map[string][32]byte{},
		modelPins:       map[string][32]byte{},
	}
}

func (sh *pgResourceShadow) clone() *pgResourceShadow {
	if sh == nil {
		return newPGResourceShadow()
	}
	return &pgResourceShadow{
		metaHash:        sh.metaHash,
		records:         maps.Clone(sh.records),
		accountPools:    maps.Clone(sh.accountPools),
		accountHealth:   maps.Clone(sh.accountHealth),
		configVariables: maps.Clone(sh.configVariables),
		modelPins:       maps.Clone(sh.modelPins),
	}
}

func resourceMetaHash(version int, seeded map[string][]string) ([]byte, [32]byte, error) {
	var seededRaw []byte
	var err error
	if len(seeded) > 0 {
		seededRaw, err = json.Marshal(seeded)
		if err != nil {
			return nil, [32]byte{}, err
		}
	}
	payload, err := json.Marshal(struct {
		Version int                 `json:"version"`
		Seeded  map[string][]string `json:"seeded,omitempty"`
	}{Version: version, Seeded: seeded})
	if err != nil {
		return nil, [32]byte{}, err
	}
	return seededRaw, sha256.Sum256(payload), nil
}

func (s *Store) loadPG() error {
	pool := s.pg
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	if _, err := pool.Exec(ctx, schemaDDL); err != nil {
		return fmt.Errorf("apply resources PostgreSQL schema: %w", err)
	}

	var version int
	var seededRaw []byte
	err := pool.QueryRow(ctx, `SELECT version, seeded_integrations FROM aib_res_meta WHERE id = 1`).Scan(&version, &seededRaw)
	if err == nil {
		st := State{
			Version:         version,
			Records:         map[string]Record{},
			AccountPools:    map[string]AccountPool{},
			AccountHealth:   map[string]AccountHealthState{},
			ConfigVariables: map[string]VariableSet{},
			ModelPins:       map[string]ModelPinPreferences{},
		}
		if len(seededRaw) > 0 {
			if err := json.Unmarshal(seededRaw, &st.SeededIntegrations); err != nil {
				return fmt.Errorf("decode seeded_integrations from PostgreSQL: %w", err)
			}
		}
		sh := newPGResourceShadow()
		_, mh, err := resourceMetaHash(st.Version, st.SeededIntegrations)
		if err != nil {
			return err
		}
		sh.metaHash = mh
		if err := pgutil.LoadEntityMap(ctx, pool, "aib_res_records", "id", st.Records, sh.records); err != nil {
			return err
		}
		if err := pgutil.LoadEntityMap(ctx, pool, "aib_res_account_pools", "id", st.AccountPools, sh.accountPools); err != nil {
			return err
		}
		if err := pgutil.LoadEntityMap(ctx, pool, "aib_res_account_health", "id", st.AccountHealth, sh.accountHealth); err != nil {
			return err
		}
		if err := pgutil.LoadEntityMap(ctx, pool, "aib_res_config_variables", "id", st.ConfigVariables, sh.configVariables); err != nil {
			return err
		}
		if err := pgutil.LoadEntityMap(ctx, pool, "aib_res_model_pins", "id", st.ModelPins, sh.modelPins); err != nil {
			return err
		}
		if len(st.ConfigVariables) == 0 {
			st.ConfigVariables = nil
		}
		if len(st.ModelPins) == 0 {
			st.ModelPins = nil
		}
		s.state = st
		s.pgShadow = sh
		return s.validate()
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("check resource metadata in PostgreSQL: %w", err)
	}

	s.pgShadow = newPGResourceShadow()
	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := syncResourcesInTx(ctx, tx, s.state, s.pgShadow, true); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func syncResourcesInTx(ctx context.Context, tx pgx.Tx, next State, sh *pgResourceShadow, forceMeta bool) error {
	seededRaw, mh, err := resourceMetaHash(next.Version, next.SeededIntegrations)
	if err != nil {
		return err
	}
	if forceMeta || mh != sh.metaHash {
		var seededParam any
		if len(seededRaw) > 0 {
			seededParam = pgutil.SanitizeJSONB(seededRaw)
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO aib_res_meta (id, version, seeded_integrations, updated_at)
			 VALUES (1, $1, $2, NOW())
			 ON CONFLICT (id) DO UPDATE SET
			   version = EXCLUDED.version,
			   seeded_integrations = EXCLUDED.seeded_integrations,
			   updated_at = NOW()`,
			next.Version, seededParam,
		); err != nil {
			return fmt.Errorf("upsert aib_res_meta: %w", err)
		}
		sh.metaHash = mh
	}
	if err := pgutil.SyncEntityMap(ctx, tx, "aib_res_records", "id", next.Records, sh.records); err != nil {
		return err
	}
	if err := pgutil.SyncEntityMap(ctx, tx, "aib_res_account_pools", "id", next.AccountPools, sh.accountPools); err != nil {
		return err
	}
	if err := pgutil.SyncEntityMap(ctx, tx, "aib_res_account_health", "id", next.AccountHealth, sh.accountHealth); err != nil {
		return err
	}
	if err := pgutil.SyncEntityMap(ctx, tx, "aib_res_config_variables", "id", next.ConfigVariables, sh.configVariables); err != nil {
		return err
	}
	if err := pgutil.SyncEntityMap(ctx, tx, "aib_res_model_pins", "id", next.ModelPins, sh.modelPins); err != nil {
		return err
	}
	return nil
}

func (s *Store) Save(next State) error {
	return s.SaveTransaction(next, nil)
}

func (s *Store) SaveTransaction(next State, writeReceipt func(context.Context, pgx.Tx) error) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return pgutil.WithTransaction(ctx, s.pg, func(ctx context.Context, tx pgx.Tx) error {
		if err := s.SaveInTransaction(ctx, tx, next); err != nil {
			return err
		}
		if writeReceipt != nil {
			return writeReceipt(ctx, tx)
		}
		return nil
	})
}

// SaveInTransaction publishes the inventory projection after the outer
// transaction commits. Its caller holds the inventory lock through commit.
func (s *Store) SaveInTransaction(ctx context.Context, tx pgx.Tx, next State) error {
	shadow := s.pgShadow.clone()
	if err := syncResourcesInTx(ctx, tx, next, shadow, false); err != nil {
		return err
	}
	pgutil.AfterCommit(ctx, func() {
		s.state = next
		s.pgShadow = shadow
	})
	return nil
}

func (s *Store) writeBlobPG(id string, sealed []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, err := s.pg.Exec(ctx,
		`INSERT INTO aib_res_blobs (id, ciphertext, updated_at) VALUES ($1, $2, NOW())
		 ON CONFLICT (id) DO UPDATE SET ciphertext = EXCLUDED.ciphertext, updated_at = NOW()`,
		id, sealed,
	)
	return err
}

func (s *Store) ReadCiphertext(id string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var raw []byte
	err := s.pg.QueryRow(ctx, `SELECT ciphertext FROM aib_res_blobs WHERE id = $1`, id).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errors.New("resource content is missing or incomplete")
	}
	return raw, err
}

func (s *Store) readBlobsPG(ids []string) (map[string][]byte, error) {
	result := make(map[string][]byte, len(ids))
	if len(ids) == 0 {
		return result, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	const chunkSize = 1000
	for start := 0; start < len(ids); start += chunkSize {
		end := min(start+chunkSize, len(ids))
		rows, err := s.pg.Query(ctx, `SELECT id, ciphertext FROM aib_res_blobs WHERE id = ANY($1)`, ids[start:end])
		if err != nil {
			return nil, fmt.Errorf("batch read resource blobs from PostgreSQL: %w", err)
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

func (s *Store) gcOrphanBlobsPG() error {
	referenced := make([]string, 0, len(s.state.Records)+len(s.state.ConfigVariables))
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
	for _, rec := range s.state.Records {
		addRef(rec.BlobID)
	}
	for _, set := range s.state.ConfigVariables {
		addRef(set.SecretBlobID)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var deleted int64
	if len(referenced) == 0 {
		tag, err := s.pg.Exec(ctx, `DELETE FROM aib_res_blobs`)
		if err != nil {
			return fmt.Errorf("gc orphan resource blobs in PostgreSQL: %w", err)
		}
		deleted = tag.RowsAffected()
	} else {
		tag, err := s.pg.Exec(ctx, `DELETE FROM aib_res_blobs WHERE NOT (id = ANY($1))`, referenced)
		if err != nil {
			return fmt.Errorf("gc orphan resource blobs in PostgreSQL: %w", err)
		}
		deleted = tag.RowsAffected()
	}
	if deleted > 0 {
		slog.Info("reclaimed orphan resource blobs from PostgreSQL", "deleted", deleted)
	}
	return nil
}

func (s *Store) removeBlobPG(id string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := s.pg.Exec(ctx, `DELETE FROM aib_res_blobs WHERE id = $1`, id); err != nil {
		slog.Warn("resource PG blob cleanup failed", "id", id, "error", err)
	}
}

func (s *Store) blobSizesPG() (map[string]int64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	rows, err := s.pg.Query(ctx, `SELECT id, octet_length(ciphertext) FROM aib_res_blobs`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	sizes := map[string]int64{}
	for rows.Next() {
		var id string
		var sz int64
		if err := rows.Scan(&id, &sz); err != nil {
			return nil, err
		}
		sizes[id] = sz
	}
	return sizes, rows.Err()
}
