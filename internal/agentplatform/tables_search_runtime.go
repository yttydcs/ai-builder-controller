package agentplatform

import (
	"context"
	"sync"
	"time"
)

const tableSearchTimeout = 12 * time.Second

// Identical requests share one logical search (including its count, if any).
// The shared context outlives individual waiters, but not the last one.
type tableSearchFlights struct {
	mu    sync.Mutex
	calls map[string]*tableSearchCall
}

type tableSearchPair struct {
	page, count tableSearchResult
}

type tableSearchCall struct {
	done    chan struct{}
	cancel  context.CancelFunc
	waiters int
	result  tableSearchPair
	err     error
}

func (f *tableSearchFlights) do(ctx context.Context, key string, run func(context.Context) (tableSearchPair, error)) (tableSearchPair, error) {
	if err := ctx.Err(); err != nil {
		return tableSearchPair{}, err
	}
	f.mu.Lock()
	call := f.calls[key]
	if call == nil {
		flightCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		call = &tableSearchCall{done: make(chan struct{}), cancel: cancel}
		if f.calls == nil {
			f.calls = make(map[string]*tableSearchCall)
		}
		f.calls[key] = call
		go func() {
			defer cancel()
			call.result, call.err = run(flightCtx)
			f.mu.Lock()
			if f.calls[key] == call {
				delete(f.calls, key)
			}
			close(call.done)
			f.mu.Unlock()
		}()
	}
	call.waiters++
	f.mu.Unlock()

	select {
	case <-call.done:
		return call.result, call.err
	case <-ctx.Done():
		f.mu.Lock()
		call.waiters--
		if call.waiters == 0 && f.calls[key] == call {
			delete(f.calls, key) // newcomers must not join a canceled request
			call.cancel()
		}
		f.mu.Unlock()
		return tableSearchPair{}, ctx.Err()
	}
}

const tableQueryCacheTTL = 5 * time.Second
const tableCountCacheLimit = 2048
const tableAnchorCacheLimit = 512
const tableTitleCacheLimit = 128
const tableTitleCacheMaxIDs = 2048

type tableCacheEntry[V any] struct {
	value   V
	expires time.Time
}

// Only small, immutable results are retained. Fixed entry limits bound
// memory even for one-off filters and revisions; TTL bounds live ES drift.
type boundedTableCache[K comparable, V any] struct {
	mu      sync.Mutex
	entries map[K]tableCacheEntry[V]
}

func (c *boundedTableCache[K, V]) get(key K) (V, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[key]
	if ok && time.Now().Before(entry.expires) {
		return entry.value, true
	}
	if ok {
		delete(c.entries, key)
	}
	var zero V
	return zero, false
}

func (c *boundedTableCache[K, V]) put(key K, value V, limit int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[K]tableCacheEntry[V])
	}
	if _, exists := c.entries[key]; !exists && len(c.entries) >= limit {
		for evicted := range c.entries {
			delete(c.entries, evicted)
			break
		}
	}
	c.entries[key] = tableCacheEntry[V]{value, time.Now().Add(tableQueryCacheTTL)}
}

type tableCountKey struct {
	tableID, filterHash string
	visibleRevision     int64
}

type tableTitleKey struct {
	tableID, wordHash string
	revision          int64
}

type tableAnchorKey struct {
	tableCountKey
	sortHash string
	offset   int64
}

type tableAnchor struct {
	total        int64
	exact, empty bool
	after        []any
}
