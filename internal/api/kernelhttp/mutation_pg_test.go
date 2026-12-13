package kernelhttp

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/kernel"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type access struct{ revoked bool }

func (a *access) AuthorizeTx(context.Context, pgx.Tx, kernel.Actor, kernel.ScopeRef, string) error {
	if a.revoked {
		return denied()
	}
	return nil
}

func (*access) AuthorizeEventTx(context.Context, pgx.Tx, kernel.Case, kernel.AppendEvent) error {
	return nil
}

type assets struct{ kernel.AssetPort }

func (assets) ScriptTx(context.Context, pgx.Tx, kernel.Actor, kernel.ScopeRef, kernel.Ref, []string) (kernel.ScriptInfo, error) {
	return kernel.ScriptInfo{Purpose: "read_only"}, nil
}

func TestPGMutation(t *testing.T) {
	dsn := os.Getenv("AIB_TEST_POSTGRES_DSN")
	if dsn == "" {
		if os.Getenv("AIB_TEST_REQUIRE_SERVICES") == "1" {
			t.Fatal("PostgreSQL required")
		}
		t.Skip("PostgreSQL not configured")
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ctx := t.Context()
	admin, e := pgx.Connect(ctx, dsn)
	must(e)
	defer admin.Close(ctx)
	schema := "kernel_http_" + strings.ToLower(rand.Text())
	_, e = admin.Exec(ctx, "create schema "+schema)
	must(e)
	defer func() { _, err := admin.Exec(ctx, "drop schema "+schema+" cascade"); must(err) }()
	cfg, e := pgxpool.ParseConfig(dsn)
	must(e)
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, e := pgxpool.NewWithConfig(ctx, cfg)
	must(e)
	defer pool.Close()
	must(pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if e := kernel.MigrateTx(ctx, tx); e != nil {
			return e
		}
		return api.InitIdempotency(ctx, tx)
	}))
	acl := &access{}
	store := &kernel.Store{Pool: pool, Access: acl, Assets: assets{}}
	key := make([]byte, 32)
	rand.Read(key)
	block, e := aes.NewCipher(key)
	must(e)
	aead, e := cipher.NewGCM(block)
	must(e)
	mux := http.NewServeMux()
	Register(api.Registrar{Mux: mux}, Handler{store, api.Mutation{Pool: pool, Cipher: aead}, func(*http.Request) (kernel.Actor, error) { return kernel.Actor{UserID: "owner"}, nil }})
	call := func(method, path, body string, key, want int) string {
		t.Helper()
		r := httptest.NewRequest(method, "/api/v1"+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if key > 0 {
			r.Header.Set("Idempotency-Key", fmt.Sprintf("%032x", key))
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s expected %d, got %d %s", path, want, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	draft := `{"scope":{"scope":"personal"},"baseVersion":0,"changes":{"protocols":[{"schemaVersion":1,"id":"sample/v1","entry":"sample","nodes":{"sample":{"kind":"exec","script":{"id":"ping","version":1},"runOn":"fleet","timeoutSeconds":60,"next":{"ok":"$succeeded","error":"$failed"}}},"maxLoops":0,"wakeBudgetPerHour":1,"judgePaths":[],"observe":{"seconds":0,"onRegression":"fail"},"autonomy":"L0"}]}}`
	call("POST", "/automation/validate", draft, 0, 200)
	var d kernel.Draft
	must(json.Unmarshal([]byte(call("POST", "/automation/apply", draft, 1, 202)), &d))
	call("POST", "/automation/drafts/"+d.DraftID+"/decision", fmt.Sprintf(`{"optionId":"approve","expectedVersion":0,"candidateHash":"%s"}`, d.CandidateHash), 2, 200)
	input := `{"scope":{"scope":"personal"},"protocolId":"sample/v1","title":"sample","objective":"read"}`
	first := call("POST", "/cases", input, 3, 201)
	if replay := call("POST", "/cases", input, 3, 201); first != replay {
		t.Fatal("receipt mismatch")
	}
	call("POST", "/cases", strings.Replace(input, "read", "other", 1), 3, 409)
	var card kernel.CaseCard
	must(json.Unmarshal([]byte(first), &card))
	detail := call("GET", "/cases/"+card.ID, "", 0, 200)
	if strings.Contains(detail, "protocolSnapshot") {
		t.Fatal("snapshot exposed")
	}
	call("GET", "/cases/"+card.ID+"/events", "", 0, 200)
	call("POST", "/cases/"+card.ID+"/retry", `{"reason":"bad state"}`, 4, 409)
	acl.revoked = true
	call("POST", "/cases", input, 3, 403)
	var cases, receipts int
	must(pool.QueryRow(ctx, "select (select count(*) from aib_cases),(select count(*) from aib_http_idempotency)").Scan(&cases, &receipts))
	if cases != 1 || receipts != 3 {
		t.Fatal(cases, receipts)
	}
}
