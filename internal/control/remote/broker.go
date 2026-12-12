package remote

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

// Broker tracks active leases. The transport owns its sockets and stops I/O
// when the lease's Done channel closes.
type Broker struct {
	repo   *Repository
	mu     sync.Mutex
	relays map[string]*connection
	closed bool
}

type connection struct {
	relay   Relay
	lease   *Lease
	streams map[string]map[*Lease]struct{}
}

type Lease struct {
	done chan struct{}
	once sync.Once
}

func newLease() *Lease                 { return &Lease{done: make(chan struct{})} }
func (l *Lease) Done() <-chan struct{} { return l.done }
func (l *Lease) close()                { l.once.Do(func() { close(l.done) }) }

func StartBroker(ctx context.Context, repo *Repository, now time.Time) (*Broker, error) {
	if err := repo.Recover(ctx, now); err != nil {
		return nil, err
	}
	return &Broker{repo: repo, relays: make(map[string]*connection)}, nil
}

// RegisterRelay uses the machine owner and instance established by Node authentication.
func (b *Broker) RegisterRelay(ctx context.Context, owner, machine, instance string, now time.Time) (Relay, *Lease, error) {
	b.mu.Lock()
	previous := b.relays[machine]
	b.mu.Unlock()
	var generation [16]byte
	rand.Read(generation[:])
	relay := Relay{machine, instance, hex.EncodeToString(generation[:])}
	if err := pgx.BeginFunc(ctx, b.repo.pool, func(tx pgx.Tx) error { return lockRelay(ctx, tx, owner, relay) }); err != nil {
		return Relay{}, nil, err
	}
	entry := &connection{relay: relay, lease: newLease(), streams: make(map[string]map[*Lease]struct{})}
	b.mu.Lock()
	if b.closed || b.relays[machine] != previous {
		b.mu.Unlock()
		return Relay{}, nil, unavailable()
	}
	old := previous
	b.relays[machine] = entry
	b.mu.Unlock()
	if old != nil {
		old.close()
		if err := b.repo.loseRelay(ctx, old.relay, now); err != nil {
			b.dropRelay(relay)
			return Relay{}, nil, err
		}
	}
	return relay, entry.lease, nil
}

func (c *connection) close() {
	c.lease.close()
	for _, stream := range c.streams {
		for lease := range stream {
			lease.close()
		}
	}
}

// dropRelay removes only the exact connection, including its stream registrations.
func (b *Broker) dropRelay(relay Relay) {
	b.mu.Lock()
	entry := b.relays[relay.MachineID]
	if entry == nil || entry.relay != relay {
		b.mu.Unlock()
		return
	}
	delete(b.relays, relay.MachineID)
	b.mu.Unlock()
	entry.close()
}

func (b *Broker) DisconnectRelay(ctx context.Context, relay Relay, now time.Time) error {
	b.dropRelay(relay)
	return b.repo.loseRelay(ctx, relay, now)
}

func (b *Broker) connected(relay Relay) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	entry := b.relays[relay.MachineID]
	return entry != nil && entry.relay == relay
}

func (b *Broker) OpenSession(ctx context.Context, id string, snapshot Snapshot, settingsVersion int64, details SessionDetails, now, expires time.Time) (Session, error) {
	relay := relayFor(snapshot)
	if !b.connected(relay) {
		return Session{}, unavailable()
	}
	session, err := b.repo.OpenSession(ctx, id, snapshot, settingsVersion, details, now, expires)
	if err != nil {
		return Session{}, err
	}
	if !b.connected(relay) {
		return Session{}, errors.Join(unavailable(), b.repo.loseRelay(ctx, relay, now))
	}
	return session, nil
}

func (b *Broker) OpenOperation(ctx context.Context, id string, snapshot Snapshot, settingsVersion int64, input OperationInput, now, expires time.Time) (Operation, error) {
	relay := relayFor(snapshot)
	if !b.connected(relay) {
		return Operation{}, unavailable()
	}
	operation, err := b.repo.OpenOperation(ctx, id, snapshot, settingsVersion, input, now, expires)
	if err != nil {
		return Operation{}, err
	}
	if !b.connected(relay) {
		return Operation{}, errors.Join(unavailable(), b.repo.loseRelay(ctx, relay, now))
	}
	return operation, nil
}

// Attach records the candidate before querying PG, so a concurrent close or
// relay replacement can invalidate it even while the query is still running.
func (b *Broker) Attach(ctx context.Context, relay Relay, owner, id string, epoch int64, now time.Time) (*Lease, error) {
	lease := newLease()
	b.mu.Lock()
	entry := b.relays[relay.MachineID]
	if entry == nil || entry.relay != relay {
		b.mu.Unlock()
		return nil, unavailable()
	}
	if entry.streams[id] == nil {
		entry.streams[id] = make(map[*Lease]struct{})
	}
	entry.streams[id][lease] = struct{}{}
	b.mu.Unlock()

	session, err := b.repo.Session(ctx, owner, id, now)
	if err == nil {
		switch {
		case session.Epoch != epoch:
			err = epochChanged()
		case !live(session.Status) || relayFor(session.Snapshot) != relay:
			err = unavailable()
		}
	}
	if err != nil {
		b.Detach(relay, id, lease)
		return nil, err
	}
	select {
	case <-lease.Done():
		return nil, unavailable()
	default:
		return lease, nil
	}
}

func (b *Broker) Detach(relay Relay, id string, lease *Lease) {
	b.mu.Lock()
	if entry := b.relays[relay.MachineID]; entry != nil && entry.relay == relay {
		delete(entry.streams[id], lease)
		if len(entry.streams[id]) == 0 {
			delete(entry.streams, id)
		}
	}
	b.mu.Unlock()
	lease.close()
}

func (b *Broker) AdvanceSession(ctx context.Context, u SessionUpdate, now time.Time) (Session, error) {
	if !b.connected(u.Relay) {
		return Session{}, unavailable()
	}
	s, err := b.repo.AdvanceSession(ctx, u, now)
	if err == nil && !live(s.Status) {
		b.closeStreams(u.Relay, u.ID)
	}
	return s, err
}

func (b *Broker) FinishOperation(ctx context.Context, u OperationUpdate, now time.Time) (Operation, error) {
	if !b.connected(u.Relay) {
		return Operation{}, unavailable()
	}
	return b.repo.FinishOperation(ctx, u, now)
}

func (b *Broker) closeStreams(relay Relay, id string) {
	b.mu.Lock()
	var streams map[*Lease]struct{}
	if entry := b.relays[relay.MachineID]; entry != nil && entry.relay == relay {
		streams = entry.streams[id]
		delete(entry.streams, id)
	}
	b.mu.Unlock()
	for lease := range streams {
		lease.close()
	}
}

func (b *Broker) Close() {
	b.mu.Lock()
	entries := b.relays
	b.relays = nil
	b.closed = true
	b.mu.Unlock()
	for _, entry := range entries {
		entry.close()
	}
}

func (r *Repository) loseRelay(ctx context.Context, relay Relay, now time.Time) error {
	return pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE aib_cp_remote_sessions SET status='lost',epoch=epoch+1,version=version+1,
            updated_at=$4,expires_at=$5,
            record=jsonb_set(record,'{session}',record->'session' || '{"errorCode":"RELAY_OFFLINE","error":"The remote relay disconnected."}'::jsonb)
            WHERE machine_id=$1 AND instance_id=$2 AND record#>>'{snapshot,relayGeneration}'=$3
            AND status IN ('connecting','active') AND deleted_at IS NULL`, relay.MachineID, relay.InstanceID, relay.Generation, now, now.Add(retention)); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE aib_cp_remote_operations SET
            status=CASE WHEN kind IN ('scale','restart') THEN 'unknown' ELSE 'expired' END,
            record=jsonb_set(record,'{operation}',record->'operation' || '{"errorCode":"UNKNOWN_OUTCOME","error":"Remote operation outcome is unknown."}'::jsonb),
            epoch=epoch+1,version=version+1,updated_at=$4,expires_at=$5
            WHERE machine_id=$1 AND instance_id=$2 AND record#>>'{snapshot,relayGeneration}'=$3 AND status='pending'`,
			relay.MachineID, relay.InstanceID, relay.Generation, now, now.Add(retention))
		return err
	})
}
