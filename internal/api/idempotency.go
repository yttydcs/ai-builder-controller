package api

import (
	"context"
	_ "embed"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

//go:embed idempotency.sql
var idempotencyDDL string

type ReplayDB interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}

func InitIdempotency(ctx context.Context, db ReplayDB) error {
	_, err := db.Exec(ctx, idempotencyDDL, pgx.QueryExecModeSimpleProtocol)
	return err
}

type ReplayKey struct {
	Namespace string
	Scope     string
	Actor     string
	Key       string
}

// LookupReplay runs after live authorization. Callers whose mutation can run
// concurrently use the same entity lock and transaction for lookup and write.
func LookupReplay[T any](ctx context.Context, db ReplayDB, key ReplayKey, hash string, now time.Time) (*T, error) {
	var previousHash string
	var response T
	err := db.QueryRow(ctx, `SELECT request_hash,response FROM aib_http_idempotency
		WHERE namespace=$1 AND scope=$2 AND actor_id=$3 AND request_key=$4
		  AND (expires_at IS NULL OR expires_at>$5)`,
		key.Namespace, key.Scope, key.Actor, key.Key, now).Scan(&previousHash, &response)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if previousHash != hash {
		return nil, problem(409, "IDEMPOTENCY_CONFLICT", "This Idempotency-Key was already used for another request.")
	}
	return &response, nil
}

type ReplayRetention struct {
	Expires      *time.Time
	PayloadBytes int
	Priority     bool
}

func RecordReplay(ctx context.Context, tx pgx.Tx, key ReplayKey, hash string, response any, retention ReplayRetention, now time.Time) error {
	tag, err := tx.Exec(ctx, `WITH expired AS (
		SELECT namespace,scope,actor_id,request_key FROM aib_http_idempotency
		WHERE namespace=$1 AND expires_at<=$7 ORDER BY expires_at LIMIT 32 FOR UPDATE SKIP LOCKED
	), pruned AS (
		DELETE FROM aib_http_idempotency r USING expired e
		WHERE (r.namespace,r.scope,r.actor_id,r.request_key)=(e.namespace,e.scope,e.actor_id,e.request_key)
		  AND (r.scope,r.actor_id,r.request_key)<>($2,$3,$4)
	)
	INSERT INTO aib_http_idempotency(namespace,scope,actor_id,request_key,request_hash,response,expires_at,payload_bytes,priority)
	VALUES($1,$2,$3,$4,$5,$6,$8,$9,$10)
	ON CONFLICT(namespace,scope,actor_id,request_key) DO UPDATE SET
		request_hash=excluded.request_hash, response=excluded.response, expires_at=excluded.expires_at,
		payload_bytes=excluded.payload_bytes, priority=excluded.priority
	WHERE aib_http_idempotency.expires_at<=$7`,
		key.Namespace, key.Scope, key.Actor, key.Key, hash, response, now, retention.Expires, retention.PayloadBytes, retention.Priority)
	if err == nil && tag.RowsAffected() != 1 {
		err = problem(409, "IDEMPOTENCY_CONFLICT", "This Idempotency-Key was already used for another request.")
	}
	return err
}

func DeleteReplayScope(ctx context.Context, tx pgx.Tx, namespace, scope string) error {
	_, err := tx.Exec(ctx, `DELETE FROM aib_http_idempotency WHERE namespace=$1 AND scope=$2`, namespace, scope)
	return err
}

func ActiveReplayCount(ctx context.Context, db ReplayDB, namespace string, now time.Time) (int, error) {
	var count int
	err := db.QueryRow(ctx, `SELECT count(*) FROM aib_http_idempotency
		WHERE namespace=$1 AND (expires_at IS NULL OR expires_at>$2)`, namespace, now).Scan(&count)
	return count, err
}

type ReplayBudget struct {
	Actor    string
	Priority bool
	Count    int
	Bytes    int64
}

func TrimReplays(ctx context.Context, tx pgx.Tx, namespace string, budget ReplayBudget, now time.Time) error {
	_, err := tx.Exec(ctx, `WITH ranked AS (
		SELECT scope,actor_id,request_key,
			row_number() OVER newest AS ordinal,
			sum(payload_bytes) OVER newest AS total_bytes
		FROM aib_http_idempotency
		WHERE namespace=$1 AND ($2='' OR actor_id=$2) AND priority=$3
			AND expires_at>$4
		WINDOW newest AS (ORDER BY expires_at DESC,request_key DESC)
	)
	DELETE FROM aib_http_idempotency r USING ranked
	WHERE r.namespace=$1 AND (r.scope,r.actor_id,r.request_key)=(ranked.scope,ranked.actor_id,ranked.request_key)
		AND (ranked.ordinal>$5 OR ranked.total_bytes>$6)`,
		namespace, budget.Actor, budget.Priority, now, budget.Count, budget.Bytes)
	return err
}

func PriorityReplayCount(ctx context.Context, tx pgx.Tx, namespace string, now time.Time) (int, error) {
	var count int
	err := tx.QueryRow(ctx, `SELECT count(*) FROM aib_http_idempotency
		WHERE namespace=$1 AND priority AND expires_at>$2`, namespace, now).Scan(&count)
	return count, err
}

func DeleteMatchingReplays(ctx context.Context, tx pgx.Tx, namespace string, fields map[string]string) error {
	_, err := tx.Exec(ctx, `DELETE FROM aib_http_idempotency WHERE namespace=$1 AND response @> $2::jsonb`, namespace, fields)
	return err
}

func TombstoneReplay(ctx context.Context, tx pgx.Tx, key ReplayKey, response any) error {
	_, err := tx.Exec(ctx, `UPDATE aib_http_idempotency SET response=$5,expires_at=NULL
		WHERE namespace=$1 AND scope=$2 AND actor_id=$3 AND request_key=$4`,
		key.Namespace, key.Scope, key.Actor, key.Key, response)
	return err
}

func DeleteReplay(ctx context.Context, tx pgx.Tx, key ReplayKey) error {
	_, err := tx.Exec(ctx, `DELETE FROM aib_http_idempotency
		WHERE namespace=$1 AND scope=$2 AND actor_id=$3 AND request_key=$4`,
		key.Namespace, key.Scope, key.Actor, key.Key)
	return err
}

func TransferActorReplays(ctx context.Context, tx pgx.Tx, namespace, from, to string) error {
	_, err := tx.Exec(ctx, `UPDATE aib_http_idempotency SET actor_id=$3 WHERE namespace=$1 AND actor_id=$2`, namespace, from, to)
	return err
}

// EntityReplayLedger records the entity ID rather than freezing its changing
// representation. Each replay still reads the entity after authorization.
type EntityReplayLedger string

type entityReceipt struct {
	ID string `json:"id"`
}

func (l EntityReplayLedger) Lookup(ctx context.Context, tx pgx.Tx, scope, actor, key, hash string, now time.Time) (*string, error) {
	result, err := LookupReplay[entityReceipt](ctx, tx, ReplayKey{Namespace: string(l), Scope: scope, Actor: actor, Key: key}, hash, now)
	if result == nil || err != nil {
		return nil, err
	}
	return &result.ID, nil
}

func (l EntityReplayLedger) Record(ctx context.Context, tx pgx.Tx, scope, actor, key, hash, id string, now time.Time) error {
	return RecordReplay(ctx, tx, ReplayKey{Namespace: string(l), Scope: scope, Actor: actor, Key: key}, hash, entityReceipt{ID: id}, ReplayRetention{}, now)
}
