# Data Tables Scale & Durability Benchmark Notes

This document records the measured dataset scale, durability settings, and architectural paths exercised for the AI Builder Controller Data Tables engine.

## Measured Dataset & Environment

| Dimension | Measured Value |
| --- | --- |
| Total rows | **30,000,200** |
| Cross-table relation edges | **37,562,291** |
| Table topology | **4 tables**: 1 directory table (200 rows) + 3 large tables (10,000,000 rows each) |
| Primary store | **PostgreSQL 16** with `synchronous_commit=on` |
| Search index | **Elasticsearch 7.17** with `refresh_interval=1s` |
| Host footprint | Single Linux host, NVMe/SSD storage volume (~88 GB combined on-disk footprint) |

> **Scope note:** These figures document a real measured dataset size and durability configuration validated end-to-end against PostgreSQL and Elasticsearch, not a synthetic throughput leaderboard. Latency and ingestion rates depend on host I/O, available RAM for PostgreSQL shared buffers and OS page cache, and Elasticsearch heap sizing.

## Architecture Under Test

The Data Tables engine separates durable relational storage from asynchronous search indexing so large datasets remain consistent under concurrent writes and UI edits:

1. **PostgreSQL as the source of truth** ([`tables_schema.sql`](../../internal/agentplatform/tables_schema.sql), [`tables_store.go`](../../internal/agentplatform/tables_store.go))
   - Rows, column definitions, revision counters, and normalized cross-table relation edges are committed transactionally in PostgreSQL with `synchronous_commit=on`.
   - Every write commits its corresponding outbox record in the same database transaction.
2. **Transactional outbox to Elasticsearch** ([`tables_outbox.go`](../../internal/agentplatform/tables_outbox.go), [`tables_search_runtime.go`](../../internal/agentplatform/tables_search_runtime.go))
   - A background outbox worker drains committed table mutations into Elasticsearch (`refresh_interval=1s`) with per-table routing.
   - Indexer receipts track progress so queries can enforce minimum-revision visibility without stalling transactional writes.
3. **Gzip-compressed, idempotent bulk append** ([`tables_rows.go`](../../internal/agentplatform/tables_rows.go))
   - Bulk row ingestion accepts gzip-encoded JSON payloads (up to 64 MiB compressed and 64 MiB decoded per request) paired with `Idempotency-Key` replay protection.
   - Replaying the same key with identical decoded bytes within the retention window returns the original receipt; differing bytes return `409 IDEMPOTENCY_CONFLICT`.
4. **Keyset pagination & split page/count queries** ([`tables_query.go`](../../internal/agentplatform/tables_query.go), [`tables_perf_test.go`](../../internal/agentplatform/tables_perf_test.go))
   - Supported sorted and filtered query paths use cursor-based keyset pagination rather than deep offsets.
   - Filtered search requests use per-table shard routing and request caching, splitting page fetch and exact count queries where appropriate.
5. **In-place WebSocket scalar patches** ([`tables_patch.go`](../../internal/agentplatform/tables_patch.go), [`tables_collab.go`](../../internal/agentplatform/tables_collab.go))
   - Eligible single-row scalar edits fan out delta patches directly over WebSocket so connected Dashboard views update loaded rows in place without triggering a full table re-query.
   - Structural or query-affecting changes explicitly signal clients to reconcile their view.

## Automated Verification Suite

The repository includes automated PostgreSQL + Elasticsearch integration and query-path tests covering outbox flushing, split page/count search, keyset pagination, idempotent gzip bulk append, and WebSocket scalar patch delivery:

```sh
# Requires reachable PostgreSQL 16 and Elasticsearch 7.17 services
go test -v ./internal/agentplatform -run 'TestTable'
```

See [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) for the service container configuration used in CI.
