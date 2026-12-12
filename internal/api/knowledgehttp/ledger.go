package knowledgehttp

import (
	"context"
	"math"
	"time"

	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/capabilities/knowledge"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const memoryReplayNamespace = "knowledge"

func knowledgeReplayKey(user, key string) api.ReplayKey {
	return api.ReplayKey{Namespace: memoryReplayNamespace, Actor: user, Key: key}
}

func reserveKnowledgeReplay(ctx context.Context, tx pgx.Tx, user string, priority bool, size int, now time.Time) error {
	if priority {
		if err := api.TrimReplays(ctx, tx, memoryReplayNamespace, api.ReplayBudget{
			Priority: true, Count: knowledge.MemoryMaxControlReplayCap - 1, Bytes: math.MaxInt64,
		}, now); err != nil {
			return err
		}
	} else if err := api.TrimReplays(ctx, tx, memoryReplayNamespace, api.ReplayBudget{
		Actor: user, Count: knowledge.MemoryMaxReplaysPerUser - 1, Bytes: int64(max(0, knowledge.MemoryMaxReplayBytesPerUser-size)),
	}, now); err != nil {
		return err
	}
	controls, err := api.PriorityReplayCount(ctx, tx, memoryReplayNamespace, now)
	if err != nil {
		return err
	}
	limit, bytes := knowledge.MemoryMaxReplays, knowledge.MemoryMaxGlobalReplayBytes-size
	if priority {
		limit, bytes = knowledge.MemoryMaxControlReplays, knowledge.MemoryMaxGlobalReplayBytes
	}
	if controls >= limit {
		return problem(507, "MEMORY_QUOTA", "Shared memory retry history is full; wait for expired receipts.")
	}
	return api.TrimReplays(ctx, tx, memoryReplayNamespace, api.ReplayBudget{
		Count: limit - 1 - controls, Bytes: int64(max(0, bytes)),
	}, now)
}

type Ledger struct{ Pool *pgxpool.Pool }

func (l Ledger) Lookup(ctx context.Context, user, key, hash string, now time.Time) (*knowledge.Receipt, error) {
	return api.LookupReplay[knowledge.Receipt](ctx, l.Pool, knowledgeReplayKey(user, key), hash, now)
}

func (l Ledger) Commit(ctx context.Context, tx pgx.Tx, key string, r *knowledge.Receipt, purge []map[string]string) error {
	for _, fields := range purge {
		if err := api.DeleteMatchingReplays(ctx, tx, memoryReplayNamespace, fields); err != nil {
			return err
		}
	}
	if r == nil {
		return nil
	}
	retention := knowledge.MemoryReplayRetention
	if r.Action == knowledge.MemoryActionTokenCreate {
		retention = knowledge.MemoryTokenReplayRetention
	}
	now := r.Expires.Add(-retention)
	size := len(r.SealedBody) + len(r.Hash)
	priority := knowledge.ControlAction(r.Action)
	if err := reserveKnowledgeReplay(ctx, tx, r.OwnerID, priority, size, now); err != nil {
		return err
	}
	return api.RecordReplay(ctx, tx, knowledgeReplayKey(r.OwnerID, key), r.Hash, r, api.ReplayRetention{Expires: &r.Expires, PayloadBytes: size, Priority: priority}, now)
}
