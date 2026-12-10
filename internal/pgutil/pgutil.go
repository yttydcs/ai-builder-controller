// Package pgutil provides shared PostgreSQL persistence helpers used across
// control-plane, memory, resources, storage, and table stores without importing
// any domain packages.
package pgutil

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	TextKeyEscapePrefix = "aib_nul_esc_v1:"
	BatchFlushLimit     = 500
)

var (
	jsonNULEscape         = []byte(`\u0000`)
	jsonReplacementEscape = []byte(`\ufffd`)
)

// EncodeTextKey losslessly escapes Go map keys containing NUL bytes (0x00)
// — such as composite keys `machineID + "\x00" + harness` — so PostgreSQL
// UTF-8 TEXT columns accept them while normal keys stay verbatim.
func EncodeTextKey(key string) string {
	if !strings.ContainsRune(key, 0) && !strings.HasPrefix(key, TextKeyEscapePrefix) {
		return key
	}
	var b strings.Builder
	b.Grow(len(TextKeyEscapePrefix) + len(key) + 4)
	b.WriteString(TextKeyEscapePrefix)
	for i := 0; i < len(key); i++ {
		switch key[i] {
		case '%':
			b.WriteString("%25")
		case 0:
			b.WriteString("%00")
		default:
			b.WriteByte(key[i])
		}
	}
	return b.String()
}

// DecodeTextKey reverses EncodeTextKey.
func DecodeTextKey(encoded string) string {
	if !strings.HasPrefix(encoded, TextKeyEscapePrefix) {
		return encoded
	}
	rest := encoded[len(TextKeyEscapePrefix):]
	var b strings.Builder
	b.Grow(len(rest))
	for i := 0; i < len(rest); i++ {
		if rest[i] == '%' && i+2 < len(rest) {
			if rest[i+1] == '0' && rest[i+2] == '0' {
				b.WriteByte(0)
				i += 2
				continue
			}
			if rest[i+1] == '2' && rest[i+2] == '5' {
				b.WriteByte('%')
				i += 2
				continue
			}
		}
		b.WriteByte(rest[i])
	}
	return b.String()
}

// SanitizeJSONB replaces actual JSON \u0000 escapes with \ufffd so PostgreSQL
// JSONB columns never reject payloads containing NUL bytes, while preserving
// literal "\\u0000" text untouched.
func SanitizeJSONB(raw []byte) []byte {
	if !bytes.Contains(raw, jsonNULEscape) {
		return raw
	}
	out := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); {
		if i+6 <= len(raw) && bytes.Equal(raw[i:i+6], jsonNULEscape) {
			backslashes := 0
			for j := i - 1; j >= 0 && raw[j] == '\\'; j-- {
				backslashes++
			}
			if backslashes%2 == 0 {
				out = append(out, jsonReplacementEscape...)
				i += 6
				continue
			}
		}
		out = append(out, raw[i])
		i++
	}
	return out
}

// FlushBatch executes and resets a pgx.Batch inside tx.
func FlushBatch(ctx context.Context, tx pgx.Tx, batch *pgx.Batch, label string) error {
	if batch.Len() == 0 {
		return nil
	}
	br := tx.SendBatch(ctx, batch)
	for i := 0; i < batch.Len(); i++ {
		if _, err := br.Exec(); err != nil {
			_ = br.Close()
			return fmt.Errorf("%s batch: %w", label, err)
		}
	}
	if err := br.Close(); err != nil {
		return fmt.Errorf("close %s batch: %w", label, err)
	}
	*batch = pgx.Batch{}
	return nil
}

// AdvisoryLockKeys derives a deterministic pair of non-negative 31-bit keys for
// PostgreSQL two-argument advisory locks so signed int4 and pg_locks oid values
// match identically.
func AdvisoryLockKeys(schema string) (int32, int32) {
	h := fnv.New64a()
	_, _ = h.Write([]byte("ai-builder-controller-lock-v1:"))
	_, _ = h.Write([]byte(schema))
	sum := h.Sum64()
	return int32((sum >> 32) & 0x7fffffff), int32(sum & 0x7fffffff)
}

// DefaultDisableJIT sets jit=off on the parsed connection config unless the DSN
// already specifies jit explicitly (directly or via PGOPTIONS/options).
func DefaultDisableJIT(cfg *pgxpool.Config) {
	params := cfg.ConnConfig.RuntimeParams
	for k, v := range params {
		if strings.EqualFold(k, "jit") {
			return
		}
		if k == "options" {
			for _, arg := range strings.Fields(strings.ReplaceAll(v, "\\", "")) {
				arg = strings.TrimPrefix(strings.TrimPrefix(arg, "-c"), "--")
				name, _, ok := strings.Cut(arg, "=")
				if ok && strings.EqualFold(name, "jit") {
					return
				}
			}
		}
	}
	if params == nil {
		params = make(map[string]string)
		cfg.ConnConfig.RuntimeParams = params
	}
	params["jit"] = "off"
}

// SyncEntityMap diffs current against shadow hashes and applies batched
// deletes/upserts into a (keyCol, record, updated_at) JSONB entity table.
func SyncEntityMap[T any](ctx context.Context, tx pgx.Tx, table, keyCol string, current map[string]T, shadow map[string][32]byte) error {
	deleteSQL := fmt.Sprintf("DELETE FROM %s WHERE %s = $1", table, keyCol)
	upsertSQL := fmt.Sprintf("INSERT INTO %s (%s, record, updated_at) VALUES ($1, $2, NOW()) ON CONFLICT (%s) DO UPDATE SET record = EXCLUDED.record, updated_at = NOW()", table, keyCol, keyCol)
	var batch pgx.Batch

	for id := range shadow {
		if _, ok := current[id]; !ok {
			batch.Queue(deleteSQL, EncodeTextKey(id))
			delete(shadow, id)
			if batch.Len() >= BatchFlushLimit {
				if err := FlushBatch(ctx, tx, &batch, "sync "+table); err != nil {
					return err
				}
			}
		}
	}
	for id, val := range current {
		raw, err := json.Marshal(val)
		if err != nil {
			return fmt.Errorf("marshal %s (%s): %w", table, id, err)
		}
		if bytes.Equal(raw, []byte("null")) {
			if _, ok := shadow[id]; ok {
				batch.Queue(deleteSQL, EncodeTextKey(id))
				delete(shadow, id)
				if batch.Len() >= BatchFlushLimit {
					if err := FlushBatch(ctx, tx, &batch, "sync "+table); err != nil {
						return err
					}
				}
			}
			continue
		}
		h := sha256.Sum256(raw)
		if prev, ok := shadow[id]; ok && prev == h {
			continue
		}
		batch.Queue(upsertSQL, EncodeTextKey(id), SanitizeJSONB(raw))
		shadow[id] = h
		if batch.Len() >= BatchFlushLimit {
			if err := FlushBatch(ctx, tx, &batch, "sync "+table); err != nil {
				return err
			}
		}
	}
	return FlushBatch(ctx, tx, &batch, "sync "+table)
}

// LoadEntityMap loads all rows from a (keyCol, record) JSONB entity table into
// dest and populates shadow with canonical SHA-256 hashes.
func LoadEntityMap[T any](ctx context.Context, pool *pgxpool.Pool, table, keyCol string, dest map[string]T, shadow map[string][32]byte) error {
	rows, err := pool.Query(ctx, fmt.Sprintf("SELECT %s, record FROM %s", keyCol, table))
	if err != nil {
		return fmt.Errorf("query %s: %w", table, err)
	}
	defer rows.Close()
	for rows.Next() {
		var rawID string
		var raw []byte
		if err := rows.Scan(&rawID, &raw); err != nil {
			return fmt.Errorf("scan %s: %w", table, err)
		}
		id := DecodeTextKey(rawID)
		var val T
		if err := json.Unmarshal(raw, &val); err != nil {
			return fmt.Errorf("decode %s (%s): %w", table, id, err)
		}
		dest[id] = val
		canon, err := json.Marshal(val)
		if err != nil {
			return err
		}
		shadow[id] = sha256.Sum256(canon)
	}
	return rows.Err()
}
