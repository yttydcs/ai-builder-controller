package api

import (
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Mutation struct {
	Pool   *pgxpool.Pool
	Cipher cipher.AEAD
}

type Response struct {
	Status int             `json:"status"`
	Body   json.RawMessage `json:"body,omitempty"`
}

type responseReceipt struct {
	Ciphertext []byte `json:"ciphertext"`
}

type Reauthorize func(context.Context, pgx.Tx) error

// Execute locks the logical replay key and records its encrypted response in
// the same PostgreSQL transaction as the mutation.
func (m Mutation) Execute(ctx context.Context, r *http.Request, actor string, raw []byte, now time.Time, reauthorize Reauthorize,
	apply func(context.Context) (int, any, error)) (Response, error) {
	requestKey := r.Header.Get("Idempotency-Key")
	if len(r.Header.Values("Idempotency-Key")) != 1 || !ValidUUIDKey(requestKey) {
		return Response{}, invalid("Idempotency-Key must be a stable UUID; reuse it when retrying this request.")
	}
	key := ReplayKey{Namespace: "control.http", Actor: actor, Key: requestKey}
	aad := []byte(actor + "\n" + requestKey)
	hash := sha256.New()
	hash.Write([]byte(r.Method + " " + r.URL.EscapedPath() + "?" + r.URL.RawQuery + "\n"))
	hash.Write(raw)
	digest := hex.EncodeToString(hash.Sum(nil))
	var out Response
	err := pgutil.WithTransaction(ctx, m.Pool, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(current_schema() || ':http-replay:' || $1,0))`, string(aad)); err != nil {
			return err
		}
		if err := reauthorize(ctx, tx); err != nil {
			return err
		}
		previous, err := LookupReplay[responseReceipt](ctx, tx, key, digest, now)
		if err != nil {
			return err
		}
		if previous != nil {
			nonce := m.Cipher.NonceSize()
			if len(previous.Ciphertext) < nonce+m.Cipher.Overhead() {
				return errors.New("invalid HTTP replay receipt")
			}
			encoded, err := m.Cipher.Open(nil, previous.Ciphertext[:nonce], previous.Ciphertext[nonce:], aad)
			if err != nil {
				return err
			}
			return json.Unmarshal(encoded, &out)
		}
		status, body, err := apply(ctx)
		if err != nil {
			return err
		}
		encoded, err := json.Marshal(body)
		if err != nil {
			return err
		}
		out = Response{Status: status, Body: encoded}
		encoded, err = json.Marshal(out)
		if err != nil {
			return err
		}
		nonce := make([]byte, m.Cipher.NonceSize())
		rand.Read(nonce)
		receipt := responseReceipt{Ciphertext: m.Cipher.Seal(nonce, nonce, encoded, aad)}
		expires := now.Add(24 * time.Hour)
		return RecordReplay(ctx, tx, key, digest, receipt, ReplayRetention{Expires: &expires, PayloadBytes: len(encoded)}, now)
	})
	if err != nil {
		return Response{}, err
	}
	return out, nil
}
