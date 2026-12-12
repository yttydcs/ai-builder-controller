package crypto

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"testing"
	"time"

	"github.com/ai-builder/controller/internal/testkit"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestPostgresEnvelopeRotationAndCiphertextRewrap(t *testing.T) {
	pool, err := pgxpool.New(t.Context(), testkit.Postgres(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	_, err = pool.Exec(t.Context(), `CREATE TABLE aib_cp_crypto_keys (
		key_id text PRIMARY KEY,version integer NOT NULL,salt text NOT NULL,
		wrapped_dek text NOT NULL,created_at timestamptz NOT NULL,rotated_at timestamptz NOT NULL)`)
	if err != nil {
		t.Fatal(err)
	}
	const domain = "ai-builder-idempotency-v1:"
	const first = "old-fixture-admin-token-for-rotation"
	const second = "new-fixture-admin-token-for-rotation"
	open := func(current, previous string) cipher.AEAD {
		t.Helper()
		r, err := OpenMasterKeyring(t.Context(), pool, current, previous, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		a, err := r.DomainAEAD(domain)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	message, scope := []byte("fixture ciphertext"), []byte("fixture receipt")
	seal := func(a cipher.AEAD) []byte {
		t.Helper()
		nonce := make([]byte, a.NonceSize())
		rand.Read(nonce)
		return a.Seal(nonce, nonce, message, scope)
	}
	check := func(a cipher.AEAD, raw []byte) {
		t.Helper()
		n := a.NonceSize()
		out, err := a.Open(nil, raw[:n], raw[n:], scope)
		if err != nil || !bytes.Equal(out, message) {
			t.Fatalf("ciphertext failed after rotation: %v", err)
		}
	}
	initial := open(first, "")
	envelope := seal(initial)
	compatible, err := LegacyDomainAEAD(domain, first)
	if err != nil {
		t.Fatal(err)
	}
	before := seal(compatible)
	check(initial, before)
	rotated := open(second, first)
	check(rotated, envelope)
	rewrapped, changed, err := RewrapLegacyCiphertext(rotated, before, scope)
	if err != nil || !changed {
		t.Fatalf("rewrap: changed=%t, error=%v", changed, err)
	}
	restarted := open(second, "")
	check(restarted, envelope)
	check(restarted, rewrapped)
	if _, err := OpenMasterKeyring(t.Context(), pool, first, "", time.Now()); err == nil {
		t.Fatal("retired admin token opened the keyring")
	}
}
