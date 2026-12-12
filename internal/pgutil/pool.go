package pgutil

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func OpenPool(ctx context.Context, dsn string, defaultMax, minMax int32) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, errors.New("invalid PostgreSQL DSN")
	}
	if !strings.Contains(strings.ToLower(dsn), "pool_max_conns") {
		cfg.MaxConns = defaultMax
	}
	if cfg.MaxConns < minMax {
		return nil, fmt.Errorf("PostgreSQL pool requires at least %d connections", minMax)
	}
	DefaultDisableJIT(cfg)
	return pgxpool.NewWithConfig(ctx, cfg)
}

var ErrSchemaLockLost = errors.New("lost PostgreSQL control-plane advisory lock")

type SchemaLock struct {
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
}

func (p *SchemaLock) markLockLost(err error) {
	p.lockLost.Store(true)
	p.fatalOnce.Do(func() {
		p.fatalCh <- err
	})
}

func AcquireSchemaLock(ctx context.Context, pool *pgxpool.Pool) (*SchemaLock, error) {
	// Acquire a session-pinned advisory lock per schema so two Controller replicas
	// cannot simultaneously hold in-memory shadow state and silently overwrite each other.
	lockConn, err := pool.Acquire(ctx)
	if err != nil {
		return nil, fmt.Errorf("acquire PostgreSQL advisory lock connection: %w", err)
	}
	var schema string
	if err := lockConn.QueryRow(ctx, `SELECT current_schema()`).Scan(&schema); err != nil {
		lockConn.Release()
		return nil, fmt.Errorf("resolve PostgreSQL schema: %w", err)
	}
	lockClass, lockObj := AdvisoryLockKeys(schema)
	var locked bool
	if err := lockConn.QueryRow(ctx, "SELECT pg_try_advisory_lock($1, $2)", lockClass, lockObj).Scan(&locked); err != nil {
		lockConn.Release()
		return nil, fmt.Errorf("acquire PostgreSQL advisory lock: %w", err)
	}
	if !locked {
		lockConn.Release()
		return nil, fmt.Errorf("control-plane PostgreSQL schema %q is already locked by another controller instance", schema)
	}
	watchCtx, cancel := context.WithCancel(context.Background())
	lock := &SchemaLock{schema: schema, lockClass: lockClass, lockObj: lockObj,
		lockConn: lockConn, fatalCh: make(chan error, 1), lockCancel: cancel}
	lock.lockWG.Add(1)
	go lock.watchAdvisoryLock(watchCtx)
	return lock, nil
}

func (p *SchemaLock) Lost() bool          { return p.lockLost.Load() }
func (p *SchemaLock) Fatal() <-chan error { return p.fatalCh }

// Verify keeps the pinned lockConn warm and verifies the session
// still holds the schema advisory lock. If the lock is no longer held or the
// pinned session drops (releasing all PostgreSQL session advisory locks), it
// fails fast instead of re-acquiring online with a potentially stale shadow:
// it latches lockLost to fence control-plane writes and signals fatalCh so the
// process exits cleanly for a fresh restart.
func (p *SchemaLock) Verify(ctx context.Context) bool {
	p.lockMu.Lock()
	defer p.lockMu.Unlock()

	if p.lockLost.Load() || ctx.Err() != nil {
		return false
	}
	if p.lockConn == nil {
		p.markLockLost(fmt.Errorf("%w: schema=%s (lock connection missing)", ErrSchemaLockLost, p.schema))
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
	p.markLockLost(fmt.Errorf("%w: schema=%s (held=%v, err=%v)", ErrSchemaLockLost, p.schema, held, err))
	return false
}

func (p *SchemaLock) watchAdvisoryLock(ctx context.Context) {
	defer p.lockWG.Done()
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !p.Verify(ctx) {
				return
			}
		}
	}
}

func (p *SchemaLock) Close() {
	p.lockCancel()
	p.lockWG.Wait()
	p.lockMu.Lock()
	if p.lockConn != nil {
		unlockCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_, _ = p.lockConn.Exec(unlockCtx, `SELECT pg_advisory_unlock($1, $2)`, p.lockClass, p.lockObj)
		cancel()
		p.lockConn.Release()
		p.lockConn = nil
	}
	p.lockMu.Unlock()
}
