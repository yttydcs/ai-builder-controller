package agentplatform

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed control_plane_schema.sql
var controlPlaneDDL string

const (
	pgTextKeyEscapePrefix = pgutil.TextKeyEscapePrefix
	pgBatchFlushLimit     = pgutil.BatchFlushLimit
	pgReplayRetention     = 7 * 24 * time.Hour
)

func encodePGTextKey(key string) string { return pgutil.EncodeTextKey(key) }
func decodePGTextKey(enc string) string { return pgutil.DecodeTextKey(enc) }
func sanitizeJSONB(raw []byte) []byte   { return pgutil.SanitizeJSONB(raw) }
func pgAdvisoryLockKeys(s string) (int32, int32) {
	return pgutil.AdvisoryLockKeys(s)
}
func flushPGBatch(ctx context.Context, tx pgx.Tx, batch *pgx.Batch, label string) error {
	return pgutil.FlushBatch(ctx, tx, batch, label)
}

type pgSessionEventState struct {
	count   int
	lastSeq int64
}

type pgCommandShadow struct {
	ord  int64
	hash [32]byte
}

type pgReplayShadow struct {
	ownerID     string
	requestHash string
	status      int
	respHash    [32]byte
}

// pgStateShadow tracks the last committed digests in PostgreSQL so each
// control-plane transaction issues SQL only for entities that actually changed.
type pgStateShadow struct {
	metaHash [32]byte

	users             map[string][32]byte
	accountSessions   map[string][32]byte
	projects          map[string][32]byte
	locations         map[string][32]byte
	invitations       map[string][32]byte
	workspaces        map[string][32]byte
	machines          map[string][32]byte
	sessionMeta       map[string][32]byte
	sessionEvents     map[string]pgSessionEventState
	sessionShares     map[string][32]byte
	residentAgents    map[string][32]byte
	residentChanges   []residentMessageChange
	catalogRecords    map[string][32]byte
	accountBindings   map[string][32]byte
	accountSync       map[string][32]byte
	configurationSync map[string][32]byte
	machineSettings   map[string][32]byte
	operations        map[string][32]byte
	resourceSync      map[string][32]byte
	enrollments       map[string][32]byte
	commands          map[string]pgCommandShadow
	nextCommandOrd    int64
	replays           map[string]pgReplayShadow
}

var errControlPlaneLockLost = errors.New("lost PostgreSQL control-plane advisory lock")

type pgControlStore struct {
	pool       *pgxpool.Pool
	schema     string
	lockClass  int32
	lockObj    int32
	lockMu     sync.Mutex
	lockConn   *pgxpool.Conn
	lockLost   atomic.Bool
	fatalOnce  sync.Once
	fatalCh    chan error
	lockCancel context.CancelFunc
	lockWG     sync.WaitGroup
	shadow     *pgStateShadow
}

func (p *pgControlStore) markLockLost(err error) {
	p.lockLost.Store(true)
	p.fatalOnce.Do(func() {
		if p.fatalCh != nil {
			p.fatalCh <- err
		}
	})
}

func newPGStateShadow() *pgStateShadow {
	return &pgStateShadow{
		users:             map[string][32]byte{},
		accountSessions:   map[string][32]byte{},
		projects:          map[string][32]byte{},
		locations:         map[string][32]byte{},
		invitations:       map[string][32]byte{},
		workspaces:        map[string][32]byte{},
		machines:          map[string][32]byte{},
		sessionMeta:       map[string][32]byte{},
		sessionEvents:     map[string]pgSessionEventState{},
		sessionShares:     map[string][32]byte{},
		residentAgents:    map[string][32]byte{},
		catalogRecords:    map[string][32]byte{},
		accountBindings:   map[string][32]byte{},
		accountSync:       map[string][32]byte{},
		configurationSync: map[string][32]byte{},
		machineSettings:   map[string][32]byte{},
		operations:        map[string][32]byte{},
		resourceSync:      map[string][32]byte{},
		enrollments:       map[string][32]byte{},
		commands:          map[string]pgCommandShadow{},
		replays:           map[string]pgReplayShadow{},
	}
}

func (s *pgStateShadow) clone() *pgStateShadow {
	if s == nil {
		return newPGStateShadow()
	}
	return &pgStateShadow{
		metaHash:          s.metaHash,
		users:             maps.Clone(s.users),
		accountSessions:   maps.Clone(s.accountSessions),
		projects:          maps.Clone(s.projects),
		locations:         maps.Clone(s.locations),
		invitations:       maps.Clone(s.invitations),
		workspaces:        maps.Clone(s.workspaces),
		machines:          maps.Clone(s.machines),
		sessionMeta:       maps.Clone(s.sessionMeta),
		sessionEvents:     maps.Clone(s.sessionEvents),
		sessionShares:     maps.Clone(s.sessionShares),
		residentAgents:    maps.Clone(s.residentAgents),
		residentChanges:   append([]residentMessageChange(nil), s.residentChanges...),
		catalogRecords:    maps.Clone(s.catalogRecords),
		accountBindings:   maps.Clone(s.accountBindings),
		accountSync:       maps.Clone(s.accountSync),
		configurationSync: maps.Clone(s.configurationSync),
		machineSettings:   maps.Clone(s.machineSettings),
		operations:        maps.Clone(s.operations),
		resourceSync:      maps.Clone(s.resourceSync),
		enrollments:       maps.Clone(s.enrollments),
		commands:          maps.Clone(s.commands),
		nextCommandOrd:    s.nextCommandOrd,
		replays:           maps.Clone(s.replays),
	}
}

func openPGControlStore(ctx context.Context, dsn string) (*pgControlStore, error) {
	poolCfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse control-plane PostgreSQL DSN: %w", err)
	}
	// Reserve a dedicated 16-connection pool strictly for lightweight control-plane,
	// memory, resource, and storage metadata traffic so heavy table queries cannot
	// starve node heartbeats or session event appends.
	if !strings.Contains(strings.ToLower(dsn), "pool_max_conns") {
		poolCfg.MaxConns = 16
	}
	if poolCfg.MaxConns < 4 {
		poolCfg.MaxConns = 4
	}
	defaultTablePostgresJIT(poolCfg)
	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return nil, fmt.Errorf("connect control-plane PostgreSQL: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping control-plane PostgreSQL: %w", err)
	}
	// Acquire a session-pinned advisory lock per schema so two Controller replicas
	// cannot simultaneously hold in-memory shadow state and silently overwrite each other.
	lockConn, err := pool.Acquire(ctx)
	if err != nil {
		pool.Close()
		return nil, fmt.Errorf("acquire PostgreSQL advisory lock connection: %w", err)
	}
	var schema string
	if err := lockConn.QueryRow(ctx, `SELECT COALESCE(current_schema(), 'public')`).Scan(&schema); err != nil {
		lockConn.Release()
		pool.Close()
		return nil, fmt.Errorf("resolve PostgreSQL schema: %w", err)
	}
	lockClass, lockObj := pgAdvisoryLockKeys(schema)
	locked := false
	for attempt := 0; attempt < 4; attempt++ {
		if err := lockConn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1, $2)`, lockClass, lockObj).Scan(&locked); err != nil {
			lockConn.Release()
			pool.Close()
			return nil, fmt.Errorf("acquire PostgreSQL advisory lock: %w", err)
		}
		if locked {
			break
		}
		if attempt < 3 {
			select {
			case <-ctx.Done():
				lockConn.Release()
				pool.Close()
				return nil, ctx.Err()
			case <-time.After(400 * time.Millisecond):
			}
		}
	}
	if !locked {
		lockConn.Release()
		pool.Close()
		return nil, fmt.Errorf("control-plane PostgreSQL schema %q is already locked by another controller instance", schema)
	}
	if _, err := pool.Exec(ctx, controlPlaneDDL); err != nil {
		_, _ = lockConn.Exec(ctx, `SELECT pg_advisory_unlock($1, $2)`, lockClass, lockObj)
		lockConn.Release()
		pool.Close()
		return nil, fmt.Errorf("apply control-plane PostgreSQL schema: %w", err)
	}
	watchCtx, watchCancel := context.WithCancel(context.Background())
	store := &pgControlStore{
		pool:       pool,
		schema:     schema,
		lockClass:  lockClass,
		lockObj:    lockObj,
		lockConn:   lockConn,
		fatalCh:    make(chan error, 1),
		lockCancel: watchCancel,
		shadow:     newPGStateShadow(),
	}
	store.lockWG.Add(1)
	go store.watchAdvisoryLock(watchCtx)
	return store, nil
}

// verifyAdvisoryLockOnce keeps the pinned lockConn warm and verifies the session
// still holds the schema advisory lock. If the lock is no longer held or the
// pinned session drops (releasing all PostgreSQL session advisory locks), it
// fails fast instead of re-acquiring online with a potentially stale shadow:
// it latches lockLost to fence control-plane writes and signals fatalCh so the
// process exits cleanly for a fresh restart.
func (p *pgControlStore) verifyAdvisoryLockOnce(ctx context.Context) bool {
	p.lockMu.Lock()
	defer p.lockMu.Unlock()

	if p.lockLost.Load() || ctx.Err() != nil {
		return false
	}
	if p.lockConn == nil {
		p.markLockLost(fmt.Errorf("%w: schema=%s (lock connection missing)", errControlPlaneLockLost, p.schema))
		return false
	}
	var held bool
	checkCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	err := p.lockConn.QueryRow(
		checkCtx,
		`SELECT EXISTS(
		   SELECT 1 FROM pg_locks
		   WHERE pid = pg_backend_pid()
		     AND locktype = 'advisory'
		     AND classid = $1::oid
		     AND objid = $2::oid
		     AND objsubid = 2
		     AND granted
		 )`,
		uint32(p.lockClass), uint32(p.lockObj),
	).Scan(&held)
	cancel()
	if err == nil && held {
		return true
	}
	// Normal graceful shutdown cancelled ctx mid-check; do not report lock loss.
	if ctx.Err() != nil {
		return false
	}
	slog.Error("lost PostgreSQL control-plane advisory lock; fencing writes and triggering fail-fast shutdown", "schema", p.schema, "held", held, "error", err)
	p.lockConn.Release()
	p.lockConn = nil
	p.markLockLost(fmt.Errorf("%w: schema=%s (held=%v, err=%v)", errControlPlaneLockLost, p.schema, held, err))
	return false
}

func (p *pgControlStore) watchAdvisoryLock(ctx context.Context) {
	defer p.lockWG.Done()
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !p.verifyAdvisoryLockOnce(ctx) {
				return
			}
		}
	}
}

func (p *pgControlStore) close() {
	if p == nil {
		return
	}
	if p.lockCancel != nil {
		p.lockCancel()
		p.lockWG.Wait()
	}
	p.lockMu.Lock()
	if p.lockConn != nil {
		unlockCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_, _ = p.lockConn.Exec(unlockCtx, `SELECT pg_advisory_unlock($1, $2)`, p.lockClass, p.lockObj)
		cancel()
		p.lockConn.Release()
		p.lockConn = nil
	}
	p.lockMu.Unlock()
	if p.pool != nil {
		p.pool.Close()
	}
}

type cpMetaSnapshot struct {
	Version         int             `json:"version"`
	BootstrapUserID string          `json:"bootstrapUserId,omitempty"`
	CatalogSeq      uint64          `json:"catalogSeq,omitempty"`
	SystemSettings  *SystemSettings `json:"systemSettings,omitempty"`
	Remote          *remoteState    `json:"remote,omitempty"`
}

func metaSnapshotOf(st state) (cpMetaSnapshot, []byte, []byte, [32]byte, error) {
	snap := cpMetaSnapshot{
		Version:         st.Version,
		BootstrapUserID: st.BootstrapUserID,
		CatalogSeq:      st.CatalogSeq,
		SystemSettings:  st.SystemSettings,
		Remote:          st.Remote,
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		return snap, nil, nil, [32]byte{}, err
	}
	var sysRaw, remRaw []byte
	if st.SystemSettings != nil {
		sysRaw, err = json.Marshal(st.SystemSettings)
		if err != nil {
			return snap, nil, nil, [32]byte{}, err
		}
	}
	if st.Remote != nil {
		remRaw, err = json.Marshal(st.Remote)
		if err != nil {
			return snap, nil, nil, [32]byte{}, err
		}
	}
	return snap, sysRaw, remRaw, sha256.Sum256(raw), nil
}

// encodeSessionMeta serializes sessionRecord without its append-only Events
// slice and without EventHashes already stored in aib_cp_session_events.
func encodeSessionMeta(rec *sessionRecord) ([]byte, [32]byte, error) {
	cp := *rec
	cp.Events = nil
	if rec.eventsLazy {
		if len(rec.EventHashes) > 0 {
			cp.EventHashes = rec.EventHashes
		} else {
			cp.EventHashes = nil
		}
	} else if len(rec.EventHashes) > len(rec.Events) {
		eventIDs := make(map[string]struct{}, len(rec.Events))
		for _, ev := range rec.Events {
			eventIDs[ev.EventID] = struct{}{}
		}
		extra := make(map[string]string, len(rec.EventHashes)-len(rec.Events))
		for id, h := range rec.EventHashes {
			if _, ok := eventIDs[id]; !ok {
				extra[id] = h
			}
		}
		cp.EventHashes = extra
	} else {
		cp.EventHashes = nil
	}
	raw, err := json.Marshal(&cp)
	if err != nil {
		return nil, [32]byte{}, err
	}
	return raw, sha256.Sum256(raw), nil
}

func replayShadowOf(r replay) pgReplayShadow {
	return pgReplayShadow{
		ownerID:     r.OwnerID,
		requestHash: r.RequestHash,
		status:      r.Status,
		respHash:    sha256.Sum256(r.Response),
	}
}

func (p *pgControlStore) loadOrMigrate(ctx context.Context, statePath string, loadLegacyFile func() (state, []byte, bool, error)) (state, error) {
	var exists bool
	if err := p.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_meta WHERE id = 1)`).Scan(&exists); err != nil {
		return state{}, fmt.Errorf("check control-plane metadata: %w", err)
	}
	if exists {
		st, sh, err := p.loadState(ctx)
		if err != nil {
			return state{}, err
		}
		p.shadow = sh
		return st, nil
	}

	legacy, rawFile, hasFile, err := loadLegacyFile()
	if err != nil {
		return state{}, err
	}
	var migratedAt *time.Time
	if hasFile {
		now := time.Now().UTC()
		migratedAt = &now
		if err := writePrePGMigrationBackup(statePath, rawFile); err != nil {
			return state{}, fmt.Errorf("backup state.json before PostgreSQL migration: %w", err)
		}
	} else {
		legacy = emptyState()
	}

	if err := p.bootstrapState(ctx, legacy, migratedAt); err != nil {
		return state{}, fmt.Errorf("bootstrap control-plane in PostgreSQL: %w", err)
	}
	if hasFile {
		slog.Info("migrated controller control-plane state from file to PostgreSQL",
			"sessions", len(legacy.Sessions),
			"machines", len(legacy.Machines),
			"projects", len(legacy.Projects),
			"users", len(legacy.Users),
			"commands", len(legacy.Commands),
			"replays", len(legacy.Replays),
		)
	}
	return legacy, nil
}

func writePrePGMigrationBackup(statePath string, raw []byte) error {
	if statePath == "" || len(raw) == 0 {
		return nil
	}
	backupPath := statePath + ".pre-pg-migration.bak"
	if _, err := os.Stat(backupPath); err == nil {
		return nil
	}
	return writeAtomicPrivateFile(backupPath, raw)
}

func writeAtomicPrivateFile(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil
		}
		return err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		_ = os.Remove(path)
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		_ = os.Remove(path)
		return err
	}
	return file.Close()
}

func (p *pgControlStore) bootstrapState(ctx context.Context, st state, migratedAt *time.Time) error {
	p.shadow = newPGStateShadow()
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	nextShadow := newPGStateShadow()
	if err := p.syncAllInTx(ctx, tx, st, nextShadow, migratedAt, true); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	p.shadow = nextShadow
	return nil
}

func (p *pgControlStore) commitDiff(ctx context.Context, next state) error {
	if p.lockLost.Load() {
		return errControlPlaneLockLost
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin control-plane transaction: %w", err)
	}
	defer tx.Rollback(ctx)

	nextShadow := p.shadow.clone()
	if err := p.syncAllInTx(ctx, tx, next, nextShadow, nil, false); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit control-plane transaction: %w", err)
	}
	p.shadow = nextShadow
	return nil
}

func (p *pgControlStore) syncAllInTx(ctx context.Context, tx pgx.Tx, next state, sh *pgStateShadow, migratedAt *time.Time, forceMeta bool) error {
	snap, sysRaw, remRaw, metaHash, err := metaSnapshotOf(next)
	if err != nil {
		return err
	}
	if forceMeta || metaHash != sh.metaHash {
		var sysParam, remParam any
		if len(sysRaw) > 0 {
			sysParam = sanitizeJSONB(sysRaw)
		}
		if len(remRaw) > 0 {
			remParam = sanitizeJSONB(remRaw)
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO aib_cp_meta (id, version, bootstrap_user_id, catalog_seq, system_settings, remote_state, migrated_from_file_at, updated_at)
			 VALUES (1, $1, $2, $3, $4, $5, $6, NOW())
			 ON CONFLICT (id) DO UPDATE SET
			   version = EXCLUDED.version,
			   bootstrap_user_id = EXCLUDED.bootstrap_user_id,
			   catalog_seq = EXCLUDED.catalog_seq,
			   system_settings = EXCLUDED.system_settings,
			   remote_state = EXCLUDED.remote_state,
			   migrated_from_file_at = COALESCE(aib_cp_meta.migrated_from_file_at, EXCLUDED.migrated_from_file_at),
			   updated_at = NOW()`,
			snap.Version, snap.BootstrapUserID, int64(snap.CatalogSeq), sysParam, remParam, migratedAt,
		); err != nil {
			return fmt.Errorf("upsert aib_cp_meta: %w", err)
		}
		sh.metaHash = metaHash
	}

	if err := syncEntityMap(ctx, tx, "aib_cp_users", "id", next.Users, sh.users); err != nil {
		return err
	}
	if err := syncEntityMap(ctx, tx, "aib_cp_account_sessions", "token_hash", next.AccountSessions, sh.accountSessions); err != nil {
		return err
	}
	if err := syncEntityMap(ctx, tx, "aib_cp_projects", "id", next.Projects, sh.projects); err != nil {
		return err
	}
	if err := syncEntityMap(ctx, tx, "aib_cp_locations", "id", next.Locations, sh.locations); err != nil {
		return err
	}
	if err := syncEntityMap(ctx, tx, "aib_cp_invitations", "id", next.Invitations, sh.invitations); err != nil {
		return err
	}
	if err := syncEntityMap(ctx, tx, "aib_cp_workspaces", "id", next.Workspaces, sh.workspaces); err != nil {
		return err
	}
	if err := syncEntityMap(ctx, tx, "aib_cp_machines", "id", next.Machines, sh.machines); err != nil {
		return err
	}
	if err := syncSessionsInTx(ctx, tx, next.Sessions, sh); err != nil {
		return err
	}
	if err := syncEntityMap(ctx, tx, "aib_cp_session_shares", "id", next.SessionShares, sh.sessionShares); err != nil {
		return err
	}
	if err := syncEntityMap(ctx, tx, "aib_cp_resident_agents", "id", next.ResidentAgents, sh.residentAgents); err != nil {
		return err
	}
	if err := syncResidentMessageChangesInTx(ctx, tx, next.ResidentMessageChanges, sh); err != nil {
		return err
	}
	if err := syncEntityMap(ctx, tx, "aib_cp_catalog_records", "id", next.CatalogRecords, sh.catalogRecords); err != nil {
		return err
	}
	if err := syncEntityMap(ctx, tx, "aib_cp_account_bindings", "id", next.AccountBindings, sh.accountBindings); err != nil {
		return err
	}
	if err := syncEntityMap(ctx, tx, "aib_cp_account_sync", "id", next.AccountSync, sh.accountSync); err != nil {
		return err
	}
	if err := syncEntityMap(ctx, tx, "aib_cp_configuration_sync", "id", next.ConfigurationSync, sh.configurationSync); err != nil {
		return err
	}
	if err := syncEntityMap(ctx, tx, "aib_cp_machine_settings", "id", next.MachineSettings, sh.machineSettings); err != nil {
		return err
	}
	if err := syncEntityMap(ctx, tx, "aib_cp_operations", "id", next.Operations, sh.operations); err != nil {
		return err
	}
	if err := syncEntityMap(ctx, tx, "aib_cp_resource_sync", "id", next.ResourceSync, sh.resourceSync); err != nil {
		return err
	}
	if err := syncEntityMap(ctx, tx, "aib_cp_enrollments", "id", next.Enrollments, sh.enrollments); err != nil {
		return err
	}
	if err := syncCommandsInTx(ctx, tx, next.Commands, sh); err != nil {
		return err
	}
	if err := syncReplaysInTx(ctx, tx, next.Replays, sh); err != nil {
		return err
	}
	return nil
}

func syncEntityMap[T any](ctx context.Context, tx pgx.Tx, table, keyCol string, current map[string]T, shadow map[string][32]byte) error {
	return pgutil.SyncEntityMap(ctx, tx, table, keyCol, current, shadow)
}

func syncSessionsInTx(ctx context.Context, tx pgx.Tx, current map[string]*sessionRecord, sh *pgStateShadow) error {
	var metaBatch pgx.Batch
	for id := range sh.sessionMeta {
		if rec, ok := current[id]; !ok || rec == nil {
			// ON DELETE CASCADE automatically removes all rows in aib_cp_session_events.
			metaBatch.Queue(`DELETE FROM aib_cp_sessions WHERE id = $1`, id)
			delete(sh.sessionMeta, id)
			delete(sh.sessionEvents, id)
			if metaBatch.Len() >= pgBatchFlushLimit {
				if err := flushPGBatch(ctx, tx, &metaBatch, "delete sessions"); err != nil {
					return err
				}
			}
		}
	}
	if err := flushPGBatch(ctx, tx, &metaBatch, "delete sessions"); err != nil {
		return err
	}

	for id, rec := range current {
		if rec == nil {
			continue
		}
		metaRaw, metaHash, err := encodeSessionMeta(rec)
		if err != nil {
			return fmt.Errorf("marshal session %s meta: %w", id, err)
		}
		if prev, ok := sh.sessionMeta[id]; !ok || prev != metaHash {
			metaBatch.Queue(
				`INSERT INTO aib_cp_sessions (id, owner_id, project_id, machine_id, archived_at, status, meta, updated_at)
				 VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
				 ON CONFLICT (id) DO UPDATE SET
				   owner_id = EXCLUDED.owner_id,
				   project_id = EXCLUDED.project_id,
				   machine_id = EXCLUDED.machine_id,
				   archived_at = EXCLUDED.archived_at,
				   status = EXCLUDED.status,
				   meta = EXCLUDED.meta,
				   updated_at = NOW()`,
				id, rec.Session.OwnerID, rec.Session.ProjectID, rec.Session.MachineID, rec.Session.ArchivedAt, rec.Session.Status, sanitizeJSONB(metaRaw),
			)
			sh.sessionMeta[id] = metaHash
			if metaBatch.Len() >= pgBatchFlushLimit {
				if err := flushPGBatch(ctx, tx, &metaBatch, "upsert sessions"); err != nil {
					return err
				}
			}
		}
	}
	if err := flushPGBatch(ctx, tx, &metaBatch, "upsert sessions"); err != nil {
		return err
	}

	var eventBatch pgx.Batch
	for id, rec := range current {
		if rec == nil || rec.eventsLazy {
			continue
		}
		prevEv := sh.sessionEvents[id]
		evCount := len(rec.Events)
		var lastSeq int64
		if evCount > 0 {
			lastSeq = rec.Events[evCount-1].Sequence
		}
		if evCount == prevEv.count && lastSeq == prevEv.lastSeq {
			continue
		}

		startIdx := 0
		if evCount > prevEv.count && (prevEv.count == 0 || rec.Events[prevEv.count-1].Sequence == prevEv.lastSeq) {
			// Fast append-only path: insert only newly appended events.
			startIdx = prevEv.count
		} else {
			// Rare rewrite/truncation fallback: replace events for this session.
			eventBatch.Queue(`DELETE FROM aib_cp_session_events WHERE session_id = $1`, id)
		}

		for i := startIdx; i < evCount; i++ {
			ev := rec.Events[i]
			evRaw, err := json.Marshal(ev)
			if err != nil {
				return fmt.Errorf("marshal event %s/%d: %w", id, ev.Sequence, err)
			}
			hash := ""
			if rec.EventHashes != nil {
				hash = rec.EventHashes[ev.EventID]
			}
			eventBatch.Queue(
				`INSERT INTO aib_cp_session_events (session_id, sequence, event_id, payload_hash, event_json)
				 VALUES ($1, $2, $3, $4, $5)
				 ON CONFLICT (session_id, sequence) DO UPDATE SET
				   event_id = EXCLUDED.event_id,
				   payload_hash = EXCLUDED.payload_hash,
				   event_json = EXCLUDED.event_json`,
				id, ev.Sequence, ev.EventID, hash, sanitizeJSONB(evRaw),
			)
			if eventBatch.Len() >= pgBatchFlushLimit {
				if err := flushPGBatch(ctx, tx, &eventBatch, "insert session events"); err != nil {
					return err
				}
			}
		}
		sh.sessionEvents[id] = pgSessionEventState{count: evCount, lastSeq: lastSeq}
	}

	return flushPGBatch(ctx, tx, &eventBatch, "insert session events")
}

func syncResidentMessageChangesInTx(ctx context.Context, tx pgx.Tx, current []residentMessageChange, sh *pgStateShadow) error {
	if len(current) == len(sh.residentChanges) {
		same := true
		for i := range current {
			if current[i] != sh.residentChanges[i] {
				same = false
				break
			}
		}
		if same {
			return nil
		}
	}
	startIdx := 0
	if len(current) > len(sh.residentChanges) {
		prefixMatch := true
		for i := range sh.residentChanges {
			if current[i] != sh.residentChanges[i] {
				prefixMatch = false
				break
			}
		}
		if prefixMatch {
			startIdx = len(sh.residentChanges)
		}
	}
	var batch pgx.Batch
	if startIdx == 0 {
		batch.Queue(`DELETE FROM aib_cp_resident_message_changes`)
	}
	for i := startIdx; i < len(current); i++ {
		raw, err := json.Marshal(current[i])
		if err != nil {
			return err
		}
		batch.Queue(
			`INSERT INTO aib_cp_resident_message_changes (ord, record) VALUES ($1, $2)
			 ON CONFLICT (ord) DO UPDATE SET record = EXCLUDED.record`,
			int64(i), sanitizeJSONB(raw),
		)
		if batch.Len() >= pgBatchFlushLimit {
			if err := flushPGBatch(ctx, tx, &batch, "sync resident message changes"); err != nil {
				return err
			}
		}
	}
	if err := flushPGBatch(ctx, tx, &batch, "sync resident message changes"); err != nil {
		return err
	}
	sh.residentChanges = append([]residentMessageChange(nil), current...)
	return nil
}

func syncCommandsInTx(ctx context.Context, tx pgx.Tx, current []*commandRecord, sh *pgStateShadow) error {
	present := make(map[string]struct{}, len(current))
	for _, cmd := range current {
		if cmd == nil {
			continue
		}
		present[cmd.Command.ID] = struct{}{}
	}
	var batch pgx.Batch
	for id := range sh.commands {
		if _, ok := present[id]; !ok {
			batch.Queue(`DELETE FROM aib_cp_commands WHERE id = $1`, id)
			delete(sh.commands, id)
			if batch.Len() >= pgBatchFlushLimit {
				if err := flushPGBatch(ctx, tx, &batch, "sync commands"); err != nil {
					return err
				}
			}
		}
	}
	for _, cmd := range current {
		if cmd == nil {
			continue
		}
		raw, err := json.Marshal(cmd)
		if err != nil {
			return fmt.Errorf("marshal command %s: %w", cmd.Command.ID, err)
		}
		h := sha256.Sum256(raw)
		prev, existed := sh.commands[cmd.Command.ID]
		if existed && prev.hash == h {
			continue
		}
		ord := prev.ord
		if !existed {
			sh.nextCommandOrd++
			ord = sh.nextCommandOrd
		}
		batch.Queue(
			`INSERT INTO aib_cp_commands (id, ord, machine_id, session_id, retired, record, updated_at)
			 VALUES ($1, $2, $3, $4, $5, $6, NOW())
			 ON CONFLICT (id) DO UPDATE SET
			   ord = EXCLUDED.ord,
			   machine_id = EXCLUDED.machine_id,
			   session_id = EXCLUDED.session_id,
			   retired = EXCLUDED.retired,
			   record = EXCLUDED.record,
			   updated_at = NOW()`,
			cmd.Command.ID, ord, cmd.Command.MachineID, cmd.Command.SessionID, cmd.Retired, sanitizeJSONB(raw),
		)
		sh.commands[cmd.Command.ID] = pgCommandShadow{ord: ord, hash: h}
		if batch.Len() >= pgBatchFlushLimit {
			if err := flushPGBatch(ctx, tx, &batch, "sync commands"); err != nil {
				return err
			}
		}
	}
	return flushPGBatch(ctx, tx, &batch, "sync commands")
}

func syncReplaysInTx(ctx context.Context, tx pgx.Tx, current map[string]replay, sh *pgStateShadow) error {
	var batch pgx.Batch
	for key := range sh.replays {
		if _, ok := current[key]; !ok {
			batch.Queue(`DELETE FROM aib_cp_replays WHERE replay_key = $1`, encodePGTextKey(key))
			delete(sh.replays, key)
			if batch.Len() >= pgBatchFlushLimit {
				if err := flushPGBatch(ctx, tx, &batch, "sync replays"); err != nil {
					return err
				}
			}
		}
	}
	for key, rep := range current {
		sig := replayShadowOf(rep)
		if prev, ok := sh.replays[key]; ok && prev == sig {
			continue
		}
		batch.Queue(
			`INSERT INTO aib_cp_replays (replay_key, owner_id, request_hash, status, response, created_at)
			 VALUES ($1, $2, $3, $4, $5, NOW())
			 ON CONFLICT (replay_key) DO UPDATE SET
			   owner_id = EXCLUDED.owner_id,
			   request_hash = EXCLUDED.request_hash,
			   status = EXCLUDED.status,
			   response = EXCLUDED.response`,
			encodePGTextKey(key), rep.OwnerID, rep.RequestHash, rep.Status, rep.Response,
		)
		sh.replays[key] = sig
		if batch.Len() >= pgBatchFlushLimit {
			if err := flushPGBatch(ctx, tx, &batch, "sync replays"); err != nil {
				return err
			}
		}
	}
	return flushPGBatch(ctx, tx, &batch, "sync replays")
}

func loadEntityMap[T any](ctx context.Context, pool *pgxpool.Pool, table, keyCol string, dest map[string]T, shadow map[string][32]byte) error {
	return pgutil.LoadEntityMap(ctx, pool, table, keyCol, dest, shadow)
}

func (p *pgControlStore) loadSessionEvents(ctx context.Context, sessionID string) ([]Event, map[string]string, error) {
	rows, err := p.pool.Query(
		ctx,
		`SELECT payload_hash, event_json FROM aib_cp_session_events WHERE session_id = $1 ORDER BY sequence`,
		sessionID,
	)
	if err != nil {
		return nil, nil, fmt.Errorf("query session events %s: %w", sessionID, err)
	}
	defer rows.Close()
	events := make([]Event, 0)
	hashes := make(map[string]string)
	for rows.Next() {
		var payloadHash string
		var raw []byte
		if err := rows.Scan(&payloadHash, &raw); err != nil {
			return nil, nil, err
		}
		var ev Event
		if err := json.Unmarshal(raw, &ev); err != nil {
			return nil, nil, fmt.Errorf("decode event for session %s: %w", sessionID, err)
		}
		events = append(events, ev)
		if payloadHash != "" {
			hashes[ev.EventID] = payloadHash
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	return events, hashes, nil
}

// ensureSessionEventsLoaded hydrates an archived session's cold events from
// PostgreSQL on demand. Must be called with s.store.mu held.
func (s *Server) ensureSessionEventsLoaded(record *sessionRecord) error {
	if record == nil || !record.eventsLazy {
		return nil
	}
	if !s.store.isPG() {
		record.eventsLazy = false
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	events, hashes, err := s.store.pg.loadSessionEvents(ctx, record.Session.ID)
	if err != nil {
		return fmt.Errorf("load archived session events: %w", err)
	}
	applyLoadedSessionEvents(record, events, hashes)
	return nil
}

// Case callers hold the authorization fence and store.mu. Release store.mu
// during the cold read and use the current record after reacquiring it.
func (s *Server) ensureCaseSessionEventsLoaded(ctx context.Context, id string) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	for {
		record := s.store.state.Sessions[id]
		if record == nil || !record.eventsLazy {
			return nil
		}
		count := record.lazyEventCount
		pg := s.store.pg
		if pg == nil {
			return errors.New("cold case session events require PostgreSQL")
		}
		s.store.mu.Unlock()
		events, hashes, err := pg.loadSessionEvents(ctx, id)
		s.store.mu.Lock()
		if err != nil {
			return fmt.Errorf("load archived session events: %w", err)
		}
		record = s.store.state.Sessions[id]
		if record == nil || !record.eventsLazy {
			return nil
		}
		if record.lazyEventCount != count {
			continue
		}
		if len(events) != count {
			return fmt.Errorf("load archived session events: expected %d events, got %d", count, len(events))
		}
		applyLoadedSessionEvents(record, events, hashes)
		return nil
	}
}

func applyLoadedSessionEvents(record *sessionRecord, events []Event, hashes map[string]string) {
	record.Events = events
	if record.EventHashes == nil {
		record.EventHashes = make(map[string]string, len(hashes))
	}
	for id, h := range hashes {
		record.EventHashes[id] = h
	}
	record.eventsLazy = false
	record.lazyEventCount = len(events)
}

func (p *pgControlStore) loadState(ctx context.Context) (state, *pgStateShadow, error) {
	st := emptyState()
	sh := newPGStateShadow()

	var catalogSeq int64
	var sysRaw, remRaw []byte
	if err := p.pool.QueryRow(ctx,
		`SELECT version, bootstrap_user_id, catalog_seq, system_settings, remote_state FROM aib_cp_meta WHERE id = 1`,
	).Scan(&st.Version, &st.BootstrapUserID, &catalogSeq, &sysRaw, &remRaw); err != nil {
		return state{}, nil, fmt.Errorf("load aib_cp_meta: %w", err)
	}
	st.CatalogSeq = uint64(catalogSeq)
	if len(sysRaw) > 0 {
		var sys SystemSettings
		if err := json.Unmarshal(sysRaw, &sys); err != nil {
			return state{}, nil, fmt.Errorf("decode system_settings: %w", err)
		}
		st.SystemSettings = &sys
	}
	if len(remRaw) > 0 {
		var rem remoteState
		if err := json.Unmarshal(remRaw, &rem); err != nil {
			return state{}, nil, fmt.Errorf("decode remote_state: %w", err)
		}
		st.Remote = &rem
	}
	_, _, _, metaHash, err := metaSnapshotOf(st)
	if err != nil {
		return state{}, nil, err
	}
	sh.metaHash = metaHash

	st.Workspaces = map[string]*workspaceRecord{}
	st.ResidentAgents = map[string]*ResidentAgentRecord{}
	st.CatalogRecords = map[string]*catalogRecord{}
	st.AccountBindings = map[string]*MachineAccountBinding{}
	st.AccountSync = map[string]*accountSyncRecord{}
	st.ConfigurationSync = map[string]*configurationSyncRecord{}
	st.MachineSettings = map[string]*machineSettingsRecord{}
	st.ResourceSync = map[string]*resourceSyncRecord{}

	if err := loadEntityMap(ctx, p.pool, "aib_cp_users", "id", st.Users, sh.users); err != nil {
		return state{}, nil, err
	}
	if err := loadEntityMap(ctx, p.pool, "aib_cp_account_sessions", "token_hash", st.AccountSessions, sh.accountSessions); err != nil {
		return state{}, nil, err
	}
	if err := loadEntityMap(ctx, p.pool, "aib_cp_projects", "id", st.Projects, sh.projects); err != nil {
		return state{}, nil, err
	}
	if err := loadEntityMap(ctx, p.pool, "aib_cp_locations", "id", st.Locations, sh.locations); err != nil {
		return state{}, nil, err
	}
	if err := loadEntityMap(ctx, p.pool, "aib_cp_invitations", "id", st.Invitations, sh.invitations); err != nil {
		return state{}, nil, err
	}
	if err := loadEntityMap(ctx, p.pool, "aib_cp_workspaces", "id", st.Workspaces, sh.workspaces); err != nil {
		return state{}, nil, err
	}
	if err := loadEntityMap(ctx, p.pool, "aib_cp_machines", "id", st.Machines, sh.machines); err != nil {
		return state{}, nil, err
	}
	if err := loadEntityMap(ctx, p.pool, "aib_cp_session_shares", "id", st.SessionShares, sh.sessionShares); err != nil {
		return state{}, nil, err
	}
	if err := loadEntityMap(ctx, p.pool, "aib_cp_resident_agents", "id", st.ResidentAgents, sh.residentAgents); err != nil {
		return state{}, nil, err
	}
	if err := loadEntityMap(ctx, p.pool, "aib_cp_catalog_records", "id", st.CatalogRecords, sh.catalogRecords); err != nil {
		return state{}, nil, err
	}
	if err := loadEntityMap(ctx, p.pool, "aib_cp_account_bindings", "id", st.AccountBindings, sh.accountBindings); err != nil {
		return state{}, nil, err
	}
	if err := loadEntityMap(ctx, p.pool, "aib_cp_account_sync", "id", st.AccountSync, sh.accountSync); err != nil {
		return state{}, nil, err
	}
	if err := loadEntityMap(ctx, p.pool, "aib_cp_configuration_sync", "id", st.ConfigurationSync, sh.configurationSync); err != nil {
		return state{}, nil, err
	}
	if err := loadEntityMap(ctx, p.pool, "aib_cp_machine_settings", "id", st.MachineSettings, sh.machineSettings); err != nil {
		return state{}, nil, err
	}
	if err := loadEntityMap(ctx, p.pool, "aib_cp_operations", "id", st.Operations, sh.operations); err != nil {
		return state{}, nil, err
	}
	if err := loadEntityMap(ctx, p.pool, "aib_cp_resource_sync", "id", st.ResourceSync, sh.resourceSync); err != nil {
		return state{}, nil, err
	}
	if err := loadEntityMap(ctx, p.pool, "aib_cp_enrollments", "id", st.Enrollments, sh.enrollments); err != nil {
		return state{}, nil, err
	}

	// Load sessions + append-only events.
	sRows, err := p.pool.Query(ctx, `SELECT id, meta FROM aib_cp_sessions`)
	if err != nil {
		return state{}, nil, fmt.Errorf("query aib_cp_sessions: %w", err)
	}
	for sRows.Next() {
		var id string
		var raw []byte
		if err := sRows.Scan(&id, &raw); err != nil {
			sRows.Close()
			return state{}, nil, err
		}
		var rec sessionRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			sRows.Close()
			return state{}, nil, fmt.Errorf("decode session %s: %w", id, err)
		}
		rec.Events = []Event{}
		if rec.EventHashes == nil {
			rec.EventHashes = map[string]string{}
		}
		if rec.PendingPermissions == nil {
			rec.PendingPermissions = map[string][]string{}
		}
		st.Sessions[id] = &rec
	}
	if err := sRows.Err(); err != nil {
		sRows.Close()
		return state{}, nil, err
	}
	sRows.Close()

	// Cold/hot separation: eagerly load events only for active (non-archived) sessions.
	// Archived sessions stay cold in aib_cp_session_events and hydrate on demand.
	eRows, err := p.pool.Query(
		ctx,
		`SELECT e.session_id, e.payload_hash, e.event_json
		 FROM aib_cp_session_events e
		 JOIN aib_cp_sessions s ON s.id = e.session_id
		 WHERE s.archived_at IS NULL
		 ORDER BY e.session_id, e.sequence`,
	)
	if err != nil {
		return state{}, nil, fmt.Errorf("query active aib_cp_session_events: %w", err)
	}
	for eRows.Next() {
		var sid, payloadHash string
		var raw []byte
		if err := eRows.Scan(&sid, &payloadHash, &raw); err != nil {
			eRows.Close()
			return state{}, nil, err
		}
		rec := st.Sessions[sid]
		if rec == nil {
			continue
		}
		var ev Event
		if err := json.Unmarshal(raw, &ev); err != nil {
			eRows.Close()
			return state{}, nil, fmt.Errorf("decode event for session %s: %w", sid, err)
		}
		rec.Events = append(rec.Events, ev)
		if payloadHash != "" {
			rec.EventHashes[ev.EventID] = payloadHash
		}
	}
	if err := eRows.Err(); err != nil {
		eRows.Close()
		return state{}, nil, err
	}
	eRows.Close()

	// Aggregate metadata for archived sessions so listSessions stays O(1) without hydrating cold events.
	type archivedEventStats struct {
		count         int
		lastSeq       int64
		lastResultSeq int64
	}
	archivedStats := map[string]archivedEventStats{}
	aRows, err := p.pool.Query(
		ctx,
		`SELECT e.session_id,
		        COUNT(*)::int,
		        COALESCE(MAX(e.sequence), 0),
		        COALESCE(MAX(e.sequence) FILTER (
		          WHERE e.event_json->>'type' IN ('assistant_delta','assistant_message','tool_result','error')
		        ), 0)
		 FROM aib_cp_session_events e
		 JOIN aib_cp_sessions s ON s.id = e.session_id
		 WHERE s.archived_at IS NOT NULL
		 GROUP BY e.session_id`,
	)
	if err != nil {
		return state{}, nil, fmt.Errorf("query archived session event summary: %w", err)
	}
	for aRows.Next() {
		var sid string
		var stats archivedEventStats
		if err := aRows.Scan(&sid, &stats.count, &stats.lastSeq, &stats.lastResultSeq); err != nil {
			aRows.Close()
			return state{}, nil, err
		}
		archivedStats[sid] = stats
	}
	if err := aRows.Err(); err != nil {
		aRows.Close()
		return state{}, nil, err
	}
	aRows.Close()

	for id, rec := range st.Sessions {
		if rec.Session.ArchivedAt != nil {
			stats := archivedStats[id]
			if stats.count > 0 {
				rec.eventsLazy = true
				rec.lazyEventCount = stats.count
				rec.lazyLastResultSeq = stats.lastResultSeq
			}
			sh.sessionEvents[id] = pgSessionEventState{count: stats.count, lastSeq: stats.lastSeq}
		} else {
			var lastSeq int64
			if len(rec.Events) > 0 {
				lastSeq = rec.Events[len(rec.Events)-1].Sequence
			}
			sh.sessionEvents[id] = pgSessionEventState{count: len(rec.Events), lastSeq: lastSeq}
		}
		_, metaHash, err := encodeSessionMeta(rec)
		if err != nil {
			return state{}, nil, err
		}
		sh.sessionMeta[id] = metaHash
	}

	// Load resident message changes.
	rcRows, err := p.pool.Query(ctx, `SELECT record FROM aib_cp_resident_message_changes ORDER BY ord`)
	if err != nil {
		return state{}, nil, fmt.Errorf("query aib_cp_resident_message_changes: %w", err)
	}
	for rcRows.Next() {
		var raw []byte
		if err := rcRows.Scan(&raw); err != nil {
			rcRows.Close()
			return state{}, nil, err
		}
		var item residentMessageChange
		if err := json.Unmarshal(raw, &item); err != nil {
			rcRows.Close()
			return state{}, nil, err
		}
		st.ResidentMessageChanges = append(st.ResidentMessageChanges, item)
	}
	if err := rcRows.Err(); err != nil {
		rcRows.Close()
		return state{}, nil, err
	}
	rcRows.Close()
	sh.residentChanges = append([]residentMessageChange(nil), st.ResidentMessageChanges...)

	// Load commands ordered by ord.
	cRows, err := p.pool.Query(ctx, `SELECT id, ord, record FROM aib_cp_commands ORDER BY ord`)
	if err != nil {
		return state{}, nil, fmt.Errorf("query aib_cp_commands: %w", err)
	}
	var commandRepairs pgx.Batch
	for cRows.Next() {
		var id string
		var ord int64
		var raw []byte
		if err := cRows.Scan(&id, &ord, &raw); err != nil {
			cRows.Close()
			return state{}, nil, err
		}
		var cmd commandRecord
		if err := json.Unmarshal(raw, &cmd); err != nil {
			cRows.Close()
			return state{}, nil, fmt.Errorf("decode command %s: %w", id, err)
		}
		repaired := repairWorkspaceCommand(&cmd)
		st.Commands = append(st.Commands, &cmd)
		canon, err := json.Marshal(&cmd)
		if err != nil {
			cRows.Close()
			return state{}, nil, err
		}
		if repaired {
			commandRepairs.Queue(`UPDATE aib_cp_commands SET session_id = '', retired = TRUE, record = $2, updated_at = NOW() WHERE id = $1`,
				id, sanitizeJSONB(canon))
		}
		sh.commands[id] = pgCommandShadow{ord: ord, hash: sha256.Sum256(canon)}
		if ord > sh.nextCommandOrd {
			sh.nextCommandOrd = ord
		}
	}
	if err := cRows.Err(); err != nil {
		cRows.Close()
		return state{}, nil, err
	}
	cRows.Close()

	// Prune expired non-tombstone idempotency replays before loading into RAM
	// (410 tombstones are preserved permanently for deleted remote sessions).
	replayCutoff := time.Now().UTC().Add(-pgReplayRetention)
	if tag, err := p.pool.Exec(ctx, `DELETE FROM aib_cp_replays WHERE status <> 410 AND created_at < $1`, replayCutoff); err != nil {
		return state{}, nil, fmt.Errorf("prune expired aib_cp_replays: %w", err)
	} else if tag.RowsAffected() > 0 {
		slog.Info("pruned expired control-plane idempotency replays", "count", tag.RowsAffected())
	}

	// Load replays.
	rRows, err := p.pool.Query(ctx, `SELECT replay_key, owner_id, request_hash, status, response FROM aib_cp_replays`)
	if err != nil {
		return state{}, nil, fmt.Errorf("query aib_cp_replays: %w", err)
	}
	for rRows.Next() {
		var rawKey string
		var rep replay
		if err := rRows.Scan(&rawKey, &rep.OwnerID, &rep.RequestHash, &rep.Status, &rep.Response); err != nil {
			rRows.Close()
			return state{}, nil, err
		}
		key := decodePGTextKey(rawKey)
		st.Replays[key] = rep
		sh.replays[key] = replayShadowOf(rep)
	}
	if err := rRows.Err(); err != nil {
		rRows.Close()
		return state{}, nil, err
	}
	rRows.Close()

	// Normalize empty optional maps to preserve legacy JSON omitempty semantics.
	if len(st.Workspaces) == 0 {
		st.Workspaces = nil
	}
	if len(st.ResidentAgents) == 0 {
		st.ResidentAgents = nil
	}
	if len(st.CatalogRecords) == 0 {
		st.CatalogRecords = nil
	}
	if len(st.AccountBindings) == 0 {
		st.AccountBindings = nil
	}
	if len(st.AccountSync) == 0 {
		st.AccountSync = nil
	}
	if len(st.ConfigurationSync) == 0 {
		st.ConfigurationSync = nil
	}
	if len(st.MachineSettings) == 0 {
		st.MachineSettings = nil
	}
	if len(st.ResourceSync) == 0 {
		st.ResourceSync = nil
	}

	for _, inv := range st.Invitations {
		if inv != nil && !inv.Invitation.UnlimitedUses && inv.Invitation.MaxUses == 0 {
			inv.Invitation.MaxUses = 1
			if inv.Invitation.UsedAt != nil && inv.Invitation.UsedCount == 0 {
				inv.Invitation.UsedCount = 1
			}
		}
	}
	if err := validateState(st); err != nil {
		return state{}, nil, fmt.Errorf("validate PostgreSQL control-plane state: %w", err)
	}
	if commandRepairs.Len() != 0 {
		if err := p.pool.SendBatch(ctx, &commandRepairs).Close(); err != nil {
			return state{}, nil, fmt.Errorf("persist PostgreSQL command repairs: %w", err)
		}
	}
	return st, sh, nil
}
