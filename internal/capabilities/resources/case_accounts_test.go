package resources

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ai-builder/controller/internal/testkit"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func casePool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	ctx := t.Context()
	pool, err := pgxpool.New(ctx, testkit.Postgres(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	files, err := filepath.Glob("../../control/schema/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range files {
		sql, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = pool.Exec(ctx, string(sql)); err != nil {
			t.Fatal(name, err)
		}
	}
	return pool
}

func TestCaseAccountPreferencePG(t *testing.T) {
	ctx := t.Context()
	pool := casePool(t)
	block, err := aes.NewCipher(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	codec, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	s := &Store{cipher: codec, pg: pool}
	if _, err = pool.Exec(ctx, schemaDDL); err != nil {
		t.Fatal(err)
	}
	_, err = pool.Exec(ctx, `INSERT INTO aib_res_account_pools(id,record) VALUES('pool','{"id":"pool","ownerId":"u","provider":"codex","accountIds":["bad","good"]}');
 INSERT INTO aib_res_account_health(id,record) VALUES('bad','{"status":"disabled"}')`)
	if err != nil {
		t.Fatal(err)
	}
	payload := &AccountPayloadEnvelope{Version: 1, Vendor: "codex", AuthKind: "api_key", Format: "codex_api_key_v1", Token: "fixture"}
	content, err := json.Marshal(InventoryContent{AccountPayload: payload})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"bad", "good"} {
		a := &SubscriptionAccount{Provider: "codex"}
		if err = SetAccountPayloadMetadata(a, payload); err != nil {
			t.Fatal(err)
		}
		rec := Record{ID: id, OwnerID: "u", Subscription: a, Hash: digest(content), Size: int64(len(content)), BlobID: "blob_" + id}
		if err = s.WriteBlob(rec.BlobID, content); err != nil {
			t.Fatal(err)
		}
		if _, err = pool.Exec(ctx, `INSERT INTO aib_res_records(id,record) VALUES($1,$2)`, id, rec); err != nil {
			t.Fatal(err)
		}
	}
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		prefs := []Preference{{HarnessID: "missing", AccountPoolID: "pool"}, {HarnessID: "installed", ModelID: "model", AccountPoolID: "pool"}}
		sel, err := s.SelectTx(ctx, tx, "u", "", "m", prefs, func(_ context.Context, _ pgx.Tx, p Preference) (string, error) {
			if p.HarnessID == "installed" {
				return "codex", nil
			}
			return "", nil
		}, time.Now())
		if err == nil && (sel.AccountID != "good" || sel.Preference != prefs[1]) {
			t.Error("wrong account selection")
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	_, err = pool.Exec(ctx, `INSERT INTO aib_cp_projects(id,owner_id,created_at,record) VALUES('p','member',now(),'{"accountPoolIds":{"codex":"pool"}}');
 DELETE FROM aib_res_account_health;
 INSERT INTO aib_cp_account_bindings(id,machine_id,harness_id,account_id,pool_id,record) VALUES('b','m','installed','good','pool','{}')`)
	if err != nil {
		t.Fatal(err)
	}
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		sel, e := s.SelectTx(ctx, tx, "member", "p", "m", []Preference{{HarnessID: "installed", AccountPoolID: "pool"}}, func(context.Context, pgx.Tx, Preference) (string, error) { return "codex", nil }, time.Now())
		if e == nil && sel.AccountID != "good" {
			t.Error("replaced healthy local binding")
		}
		return e
	})
	if err != nil {
		t.Fatal(err)
	}
}
