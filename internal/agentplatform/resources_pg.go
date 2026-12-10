package agentplatform

import (
	"context"
	"crypto/sha256"
	"encoding/json"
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

type pgResourceShadow struct {
	metaHash        [32]byte
	records         map[string][32]byte
	accountPools    map[string][32]byte
	accountHealth   map[string][32]byte
	configVariables map[string][32]byte
	modelPins       map[string][32]byte
	replays         map[string][32]byte
}

func newPGResourceShadow() *pgResourceShadow {
	return &pgResourceShadow{
		records:         map[string][32]byte{},
		accountPools:    map[string][32]byte{},
		accountHealth:   map[string][32]byte{},
		configVariables: map[string][32]byte{},
		modelPins:       map[string][32]byte{},
		replays:         map[string][32]byte{},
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
		replays:         maps.Clone(sh.replays),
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

func (s *resourceStore) loadOrMigratePG(pool *pgxpool.Pool, loadLegacyFile func() (resourceState, []byte, bool, error)) error {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	var version int
	var seededRaw []byte
	err := pool.QueryRow(ctx, `SELECT version, seeded_integrations FROM aib_res_meta WHERE id = 1`).Scan(&version, &seededRaw)
	if err == nil {
		st := resourceState{
			Version:         version,
			Records:         map[string]personalResource{},
			AccountPools:    map[string]AccountPool{},
			AccountHealth:   map[string]AccountHealthState{},
			ConfigVariables: map[string]configurationVariableSet{},
			ModelPins:       map[string]modelPinPreferences{},
			Replays:         map[string]resourceReplay{},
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
		if err := loadEntityMap(ctx, pool, "aib_res_records", "id", st.Records, sh.records); err != nil {
			return err
		}
		if err := loadEntityMap(ctx, pool, "aib_res_account_pools", "id", st.AccountPools, sh.accountPools); err != nil {
			return err
		}
		if err := loadEntityMap(ctx, pool, "aib_res_account_health", "id", st.AccountHealth, sh.accountHealth); err != nil {
			return err
		}
		if err := loadEntityMap(ctx, pool, "aib_res_config_variables", "id", st.ConfigVariables, sh.configVariables); err != nil {
			return err
		}
		if err := loadEntityMap(ctx, pool, "aib_res_model_pins", "id", st.ModelPins, sh.modelPins); err != nil {
			return err
		}
		if err := loadEntityMap(ctx, pool, "aib_res_replays", "replay_key", st.Replays, sh.replays); err != nil {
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

	// Bootstrap from legacy directory if present.
	legacy, rawManifest, hasFile, err := loadLegacyFile()
	if err != nil {
		return err
	}
	var migratedAt *time.Time
	blobsToImport := map[string][]byte{}
	if hasFile {
		manifestPath := filepath.Join(s.directory, "manifest.json")
		if err := writePrePGMigrationBackup(manifestPath, rawManifest); err != nil {
			return fmt.Errorf("backup resource manifest.json before PostgreSQL migration: %w", err)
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
				return fmt.Errorf("read legacy resource blob %s: %w", id, err)
			}
			blobsToImport[id] = rawBlob
			return nil
		}
		for _, rec := range legacy.Records {
			if err := collectBlob(rec.BlobID); err != nil {
				return err
			}
		}
		for _, set := range legacy.ConfigVariables {
			if err := collectBlob(set.SecretBlobID); err != nil {
				return err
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
			`INSERT INTO aib_res_blobs (id, ciphertext, updated_at) VALUES ($1, $2, NOW())
			 ON CONFLICT (id) DO UPDATE SET ciphertext = EXCLUDED.ciphertext, updated_at = NOW()`,
			id, rawBlob,
		)
		if blobBatch.Len() >= 100 {
			if err := flushPGBatch(ctx, tx, &blobBatch, "import resource blobs"); err != nil {
				return err
			}
		}
	}
	if err := flushPGBatch(ctx, tx, &blobBatch, "import resource blobs"); err != nil {
		return err
	}

	nextShadow := newPGResourceShadow()
	if err := syncResourcesInTx(ctx, tx, legacy, nextShadow, migratedAt, true); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit resource migration to PostgreSQL: %w", err)
	}

	s.state = legacy
	s.pgShadow = nextShadow
	if hasFile {
		slog.Info("migrated personal resources from file to PostgreSQL",
			"records", len(legacy.Records),
			"accountPools", len(legacy.AccountPools),
			"configVariables", len(legacy.ConfigVariables),
			"blobs", len(blobsToImport),
		)
	}
	return nil
}

func syncResourcesInTx(ctx context.Context, tx pgx.Tx, next resourceState, sh *pgResourceShadow, migratedAt *time.Time, forceMeta bool) error {
	seededRaw, mh, err := resourceMetaHash(next.Version, next.SeededIntegrations)
	if err != nil {
		return err
	}
	if forceMeta || mh != sh.metaHash {
		var seededParam any
		if len(seededRaw) > 0 {
			seededParam = sanitizeJSONB(seededRaw)
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO aib_res_meta (id, version, seeded_integrations, migrated_from_file_at, updated_at)
			 VALUES (1, $1, $2, $3, NOW())
			 ON CONFLICT (id) DO UPDATE SET
			   version = EXCLUDED.version,
			   seeded_integrations = EXCLUDED.seeded_integrations,
			   migrated_from_file_at = COALESCE(aib_res_meta.migrated_from_file_at, EXCLUDED.migrated_from_file_at),
			   updated_at = NOW()`,
			next.Version, seededParam, migratedAt,
		); err != nil {
			return fmt.Errorf("upsert aib_res_meta: %w", err)
		}
		sh.metaHash = mh
	}
	if err := syncEntityMap(ctx, tx, "aib_res_records", "id", next.Records, sh.records); err != nil {
		return err
	}
	if err := syncEntityMap(ctx, tx, "aib_res_account_pools", "id", next.AccountPools, sh.accountPools); err != nil {
		return err
	}
	if err := syncEntityMap(ctx, tx, "aib_res_account_health", "id", next.AccountHealth, sh.accountHealth); err != nil {
		return err
	}
	if err := syncEntityMap(ctx, tx, "aib_res_config_variables", "id", next.ConfigVariables, sh.configVariables); err != nil {
		return err
	}
	if err := syncEntityMap(ctx, tx, "aib_res_model_pins", "id", next.ModelPins, sh.modelPins); err != nil {
		return err
	}
	if err := syncEntityMap(ctx, tx, "aib_res_replays", "replay_key", next.Replays, sh.replays); err != nil {
		return err
	}
	return nil
}

func (s *resourceStore) savePG(next resourceState) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	tx, err := s.pg.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	nextShadow := s.pgShadow.clone()
	if err := syncResourcesInTx(ctx, tx, next, nextShadow, nil, false); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	s.state = next
	s.pgShadow = nextShadow
	return nil
}

func (s *resourceStore) writeBlobPG(id string, sealed []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, err := s.pg.Exec(ctx,
		`INSERT INTO aib_res_blobs (id, ciphertext, updated_at) VALUES ($1, $2, NOW())
		 ON CONFLICT (id) DO UPDATE SET ciphertext = EXCLUDED.ciphertext, updated_at = NOW()`,
		id, sealed,
	)
	return err
}

func (s *resourceStore) readBlobPG(id string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var raw []byte
	err := s.pg.QueryRow(ctx, `SELECT ciphertext FROM aib_res_blobs WHERE id = $1`, id).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errors.New("resource content is missing or incomplete")
	}
	return raw, err
}

func (s *resourceStore) readBlobsPG(ids []string) (map[string][]byte, error) {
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

func (s *resourceStore) gcOrphanBlobsPG() error {
	if s.pg == nil {
		return nil
	}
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

func (s *resourceStore) removeBlobPG(id string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := s.pg.Exec(ctx, `DELETE FROM aib_res_blobs WHERE id = $1`, id); err != nil {
		slog.Warn("resource PG blob cleanup failed", "id", id, "error", err)
	}
}

func (s *resourceStore) blobSizesPG() (map[string]int64, error) {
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
