package agentplatform

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestPGTextKeyRoundTrip(t *testing.T) {
	cases := []string{
		"",
		"user_123",
		"machine_abc\x00antigravity",
		"machine_abc\x00codex\x00extra",
		"aib_nul_esc_v1:already-prefixed",
		"aib_nul_esc_v1:mix\x00%00%25",
		"plain%00%25no-nul",
		"has\x00and%25percent%00",
	}
	for _, tc := range cases {
		enc := encodePGTextKey(tc)
		if strings.ContainsRune(enc, 0) {
			t.Fatalf("encodePGTextKey(%q) still contains NUL: %q", tc, enc)
		}
		if !strings.ContainsRune(tc, 0) && !strings.HasPrefix(tc, pgTextKeyEscapePrefix) && enc != tc {
			t.Fatalf("expected verbatim encoding for normal key %q, got %q", tc, enc)
		}
		dec := decodePGTextKey(enc)
		if dec != tc {
			t.Fatalf("round-trip mismatch for %q: encoded=%q decoded=%q", tc, enc, dec)
		}
	}
}

func TestSanitizeJSONB(t *testing.T) {
	// Fast path: no \u0000 sequence at all.
	clean := []byte(`{"text":"hello world"}`)
	if got := sanitizeJSONB(clean); !bytes.Equal(got, clean) {
		t.Fatalf("expected clean JSON untouched, got %s", got)
	}

	// Real NUL byte serialized by json.Marshal becomes \ufffd, while literal "\u0000" stays intact.
	in := map[string]string{
		"nul":          "before\x00after\x00",
		"literal":      `keep \u0000 verbatim`,
		"slashPlusNul": `keep \` + "\x00end",
	}
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	sanitized := sanitizeJSONB(raw)
	var out map[string]string
	if err := json.Unmarshal(sanitized, &out); err != nil {
		t.Fatalf("sanitized JSON is invalid: %v (%s)", err, sanitized)
	}
	if out["nul"] != "before\ufffdafter\ufffd" {
		t.Fatalf("unexpected nul replacement: %q", out["nul"])
	}
	if out["literal"] != `keep \u0000 verbatim` {
		t.Fatalf("literal \\u0000 was corrupted: %q", out["literal"])
	}
	if out["slashPlusNul"] != `keep \`+"\ufffdend" {
		t.Fatalf("unexpected slash+nul replacement: %q", out["slashPlusNul"])
	}
}

func TestEnvelopeCryptoRotationAndLegacyFallback(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	tokenV1 := "admin-token-v1-secret-material-0001"
	tokenV2 := "admin-token-v2-secret-material-0002"

	// 1. Initialize envelope keyring with tokenV1 and seal a secret.
	st1, err := openStoreWithConfig(Config{StateFile: statePath, AdminToken: tokenV1})
	if err != nil {
		t.Fatalf("open v1 store: %v", err)
	}
	sealedEnvelope, err := st1.seal([]byte("envelope-secret-payload"))
	if err != nil {
		t.Fatalf("seal envelope: %v", err)
	}

	// Simulate pre-upgrade legacy ciphertext created directly via sha256(domain + tokenV1).
	legacyAEAD, err := legacyDomainAEAD("ai-builder-idempotency-v1:", tokenV1)
	if err != nil {
		t.Fatalf("legacy AEAD: %v", err)
	}
	nonce := make([]byte, legacyAEAD.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	sealedLegacy := legacyAEAD.Seal(nonce, nonce, []byte("legacy-secret-payload"), nil)

	// Verify both envelope and legacy ciphertexts open under v1.
	gotEnv, err := st1.unseal(sealedEnvelope)
	if err != nil || string(gotEnv) != "envelope-secret-payload" {
		t.Fatalf("v1 unseal envelope failed: %q err=%v", gotEnv, err)
	}
	gotLegacy, err := st1.unseal(sealedLegacy)
	if err != nil || string(gotLegacy) != "legacy-secret-payload" {
		t.Fatalf("v1 unseal legacy failed: %q err=%v", gotLegacy, err)
	}
	if err := st1.close(); err != nil {
		t.Fatal(err)
	}

	// 2. Rotate admin token from v1 -> v2 using PreviousAdminToken.
	st2, err := openStoreWithConfig(Config{
		StateFile:          statePath,
		AdminToken:         tokenV2,
		PreviousAdminToken: tokenV1,
	})
	if err != nil {
		t.Fatalf("open v2 rotated store: %v", err)
	}
	gotEnv, err = st2.unseal(sealedEnvelope)
	if err != nil || string(gotEnv) != "envelope-secret-payload" {
		t.Fatalf("v2 unseal envelope failed: %q err=%v", gotEnv, err)
	}
	gotLegacy, err = st2.unseal(sealedLegacy)
	if err != nil || string(gotLegacy) != "legacy-secret-payload" {
		t.Fatalf("v2 unseal legacy failed: %q err=%v", gotLegacy, err)
	}
	if err := st2.close(); err != nil {
		t.Fatal(err)
	}

	// 3. Drop PreviousAdminToken completely; Master DEK is now wrapped by tokenV2.
	st3, err := openStoreWithConfig(Config{
		StateFile:  statePath,
		AdminToken: tokenV2,
	})
	if err != nil {
		t.Fatalf("open v2-only store: %v", err)
	}
	defer st3.close()
	gotEnv, err = st3.unseal(sealedEnvelope)
	if err != nil || string(gotEnv) != "envelope-secret-payload" {
		t.Fatalf("v2-only unseal envelope failed: %q err=%v", gotEnv, err)
	}

	// Verify wrong token fails cleanly.
	if err := st3.close(); err != nil {
		t.Fatal(err)
	}
	if _, err := openStoreWithConfig(Config{StateFile: statePath, AdminToken: "wrong-token"}); err == nil {
		t.Fatal("expected wrong admin token to fail unwrapping master key")
	}
}

func pgControlTestDSN(t *testing.T) string {
	t.Helper()
	configPath := os.Getenv("AIB_TABLE_TEST_CONFIG")
	if configPath == "" {
		local := os.Getenv("LOCALAPPDATA")
		if local == "" {
			t.Skip("LOCALAPPDATA is unavailable for PostgreSQL control-plane test")
		}
		configPath = filepath.Join(local, "AIBuilder", "local", "data-plane-env.json")
	}
	raw, err := os.ReadFile(configPath)
	if errors.Is(err, os.ErrNotExist) && os.Getenv("AIB_TABLE_TEST_CONFIG") == "" {
		t.Skip("Private PostgreSQL test fixture is unavailable")
	}
	if err != nil {
		t.Fatalf("read PostgreSQL test config: %v", err)
	}
	var values struct {
		DSN string `json:"postgresDsn"`
	}
	if err := json.Unmarshal(raw, &values); err != nil || values.DSN == "" {
		t.Skip("PostgreSQL DSN not configured in test fixture")
	}

	// Create a dedicated ephemeral schema so tests are 100% isolated.
	schemaID, err := newID("aib_cp_test_")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	adminPool, err := pgxpool.New(ctx, values.DSN)
	if err != nil {
		t.Fatalf("connect PostgreSQL for schema setup: %v", err)
	}
	if _, err := adminPool.Exec(ctx, fmt.Sprintf(`CREATE SCHEMA "%s"`, schemaID)); err != nil {
		adminPool.Close()
		if os.Getenv("AIB_TABLE_TEST_CONFIG") == "" {
			t.Skipf("private local PostgreSQL fixture unreachable: %v", err)
		}
		t.Fatalf("create isolated test schema: %v", err)
	}
	t.Cleanup(func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cleanCancel()
		_, _ = adminPool.Exec(cleanCtx, fmt.Sprintf(`DROP SCHEMA IF EXISTS "%s" CASCADE`, schemaID))
		adminPool.Close()
	})

	parsed, err := url.Parse(values.DSN)
	if err != nil {
		t.Fatalf("parse PostgreSQL DSN: %v", err)
	}
	q := parsed.Query()
	q.Set("search_path", schemaID)
	parsed.RawQuery = q.Encode()
	return parsed.String()
}

func TestControlPlanePGMigrationAndIncrementalSync(t *testing.T) {
	pgDSN := pgControlTestDSN(t)
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	tokenV1 := ownerToken
	tokenV2 := "pg-cp-admin-token-v2-000000000002"
	now := time.Now().UTC()

	var activeServer *Server
	t.Cleanup(func() {
		if activeServer != nil {
			_ = activeServer.Close()
		}
	})
	newFixtureWithCfg := func(cfg Config) *fixture {
		t.Helper()
		f := &fixture{t: t, clock: now, path: cfg.StateFile}
		cfg.Now = f.now
		cfg.AllowedOrigins = []string{"http://localhost:5173"}
		cfg.AllowInsecureHTTP = true
		cfg.OfficialSkillsCheckInterval = 0
		srv, err := NewServer(cfg)
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		f.server = srv
		activeServer = srv
		return f
	}

	// Phase A: Start in legacy file mode and populate real control-plane entities.
	f1 := newFixtureWithCfg(Config{StateFile: statePath, AdminToken: tokenV1})
	machineID, nodeToken, _ := f1.machine("linux", 4)
	owner := newAccount(f1, "pg-owner@example.test", "bootstrap", "")
	projectID := owner.project("PG Migrated Project")
	locStatus, locBody := owner.request("POST", "/api/v1/projects/"+projectID+"/locations", map[string]any{
		"machineId": machineID,
		"cwd":       "/work",
	})
	expect(t, locStatus, 201, locBody)

	openSess := func(f *fixture, acc *accountClient, title string) string {
		t.Helper()
		status, body := acc.request("POST", "/api/v1/sessions", map[string]any{
			"machineId": machineID,
			"harnessId": "codex",
			"cwd":       "/work",
			"title":     title,
		})
		expect(t, status, 201, body)
		id := body["id"].(string)
		f.event(machineID, nodeToken, id, "evt-init-"+id, "status", map[string]any{"status": "idle"})
		return id
	}

	sKeep := openSess(f1, owner, "Keep Active Session")
	sArchive := openSess(f1, owner, "Delete After Migration")
	f1.event(machineID, nodeToken, sKeep, "evt-msg-1", "assistant_message", map[string]any{
		"text":    "hello from file mode\x00with nul",
		"literal": `keep \u0000 intact`,
	})
	// Seed a composite NUL-delimited CatalogRecords key (matching real production state.json).
	catKey := catalogKey(machineID, "codex")
	f1.server.store.mu.Lock()
	nextCat, err := cloneState(f1.server.store.state)
	if err != nil {
		f1.server.store.mu.Unlock()
		t.Fatalf("clone state for catalog seed: %v", err)
	}
	if nextCat.CatalogRecords == nil {
		nextCat.CatalogRecords = map[string]*catalogRecord{}
	}
	nextCat.CatalogRecords[catKey] = &catalogRecord{Revision: 1}
	if err := f1.server.store.commit(nextCat, false); err != nil {
		f1.server.store.mu.Unlock()
		t.Fatalf("seed catalog record: %v", err)
	}
	f1.server.store.mu.Unlock()
	status, body := owner.request("POST", "/api/v1/sessions/"+sArchive+"/archive", map[string]any{})
	expect(t, status, 200, body)
	owner.createShare(sKeep, map[string]any{
		"scope":          "public",
		"permission":     "read",
		"contentMode":    "live",
		"permanent":      true,
		"unlimitedViews": true,
	})
	// Also populate Knowledge Base (memoryStore) and Personal Resources (resourceStore) in file mode.
	memStatus, memBody := owner.request("POST", "/api/v1/memory/items", map[string]any{
		"scope":   "global",
		"title":   "PG Unified Memory Note",
		"summary": "Migrated from local memory blobs to PostgreSQL",
		"content": "# Hello PG Memory\n\nEncrypted markdown body persisted in aib_mem_blobs.",
	})
	expect(t, memStatus, 201, memBody)
	memID := memBody["item"].(map[string]any)["id"].(string)

	credStatus, credBody := owner.request("POST", "/api/v1/credentials", map[string]any{
		"name":   "PG Migrated Credential",
		"type":   "password",
		"secret": "example-migrated-secret-value",
	})
	expect(t, credStatus, 201, credBody)
	credID := credBody["credential"].(map[string]any)["id"].(string)

	if err := f1.server.Close(); err != nil {
		t.Fatalf("close file-mode server: %v", err)
	}
	activeServer = nil

	// Phase B: Boot with PostgreSQL DSN pointing at the same state.json -> automatic migration.
	f2 := newFixtureWithCfg(Config{
		StateFile:   statePath,
		AdminToken:  tokenV1,
		PostgresDSN: pgDSN,
	})
	if !f2.server.store.isPG() {
		t.Fatal("expected control-plane store to run in PostgreSQL mode")
	}
	if _, err := os.Stat(statePath + ".pre-pg-migration.bak"); err != nil {
		t.Fatalf("expected pre-PG migration backup file: %v", err)
	}

	// Verify normalized PG tables: events live in aib_cp_session_events, NOT embedded in aib_cp_sessions.meta.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var eventCount int
	if err := f2.server.store.pg.pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM aib_cp_session_events WHERE session_id = $1`, sKeep,
	).Scan(&eventCount); err != nil {
		t.Fatalf("count PG session events: %v", err)
	}
	if eventCount != 2 {
		t.Fatalf("expected 2 migrated events for %s, got %d", sKeep, eventCount)
	}
	var metaRaw []byte
	if err := f2.server.store.pg.pool.QueryRow(ctx,
		`SELECT meta FROM aib_cp_sessions WHERE id = $1`, sKeep,
	).Scan(&metaRaw); err != nil {
		t.Fatalf("read PG session meta: %v", err)
	}
	if strings.Contains(string(metaRaw), "hello from file mode") {
		t.Fatal("session event payload should not be embedded inside aib_cp_sessions.meta")
	}

	// Phase C: Live incremental writes on PG (append events, heartbeat, delete archived session, rollback on error).
	f2.event(machineID, nodeToken, sKeep, "evt-msg-2", "assistant_message", map[string]any{"text": "hello from postgres"})
	f2.event(machineID, nodeToken, sKeep, "evt-msg-3", "assistant_message", map[string]any{"text": "append-only batch"})
	f2.advance(10 * time.Second)
	hbStatus, hbBody := f2.request("POST", "/api/v1/machines/"+machineID+"/heartbeat", nodeToken, "", map[string]any{
		"os":         "linux",
		"arch":       "amd64",
		"version":    "1.0.0",
		"instanceId": f2.server.store.state.Machines[machineID].Machine.InstanceID,
		"capacity":   4,
		"roots":      []string{"/work"},
		"harnesses":  f2.server.store.state.Machines[machineID].Machine.Harnesses,
	})
	expect(t, hbStatus, 200, hbBody)

	// Re-bind owner client to f2 with same session cookie (advance seq past migrated replays).
	f2.seq = 100
	owner2 := &accountClient{f: f2, userID: owner.userID, cookie: owner.cookie, csrf: owner.csrf}

	// Deleting active session must return 409 and NOT touch PG.
	status, body = owner2.withKey("DELETE", "/api/v1/sessions/"+sKeep, map[string]any{}, f2.key())
	expect(t, status, 409, body)

	// Deleting archived session must succeed and cascade-delete from aib_cp_sessions & aib_cp_session_events.
	status, body = owner2.withKey("DELETE", "/api/v1/sessions/"+sArchive, map[string]any{}, f2.key())
	expect(t, status, 200, body)

	var remainingDeleted int
	if err := f2.server.store.pg.pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM aib_cp_session_events WHERE session_id = $1`, sArchive,
	).Scan(&remainingDeleted); err != nil {
		t.Fatal(err)
	}
	if remainingDeleted != 0 {
		t.Fatalf("expected cascade delete of session events, found %d", remainingDeleted)
	}
	if err := f2.server.Close(); err != nil {
		t.Fatalf("close PG server: %v", err)
	}
	activeServer = nil

	// Phase D: Remove local legacy state/memory/resource/storage files completely, rotate AdminToken,
	// and restart purely from PostgreSQL!
	if err := os.Remove(statePath); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(statePath+".memories", "manifest.json"))
	_ = os.RemoveAll(filepath.Join(statePath+".memories", "blobs"))
	_ = os.Remove(filepath.Join(statePath+".resources", "manifest.json"))
	_ = os.RemoveAll(filepath.Join(statePath+".resources", "blobs"))
	_ = os.Remove(filepath.Join(statePath+".storage", "registry.json"))

	f3 := newFixtureWithCfg(Config{
		StateFile:          statePath,
		AdminToken:         tokenV2,
		PreviousAdminToken: tokenV1,
		PostgresDSN:        pgDSN,
	})

	// Verify state loaded cleanly from PostgreSQL without state.json.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/sessions/"+sKeep+"/events", nil)
	req.AddCookie(owner.cookie)
	rec := httptest.NewRecorder()
	f3.server.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("expected 200 reading events after PG restart, got %d: %s", rec.Code, rec.Body.String())
	}
	var eventsResp struct {
		Events []Event `json:"events"`
	}
	if err := json.NewDecoder(bytes.NewReader(rec.Body.Bytes())).Decode(&eventsResp); err != nil {
		t.Fatal(err)
	}
	if len(eventsResp.Events) != 4 {
		t.Fatalf("expected 4 events after PG restart, got %d", len(eventsResp.Events))
	}
	if got := eventsResp.Events[1].Data["text"]; got != "hello from file mode\ufffdwith nul" {
		t.Fatalf("expected NUL-sanitized event text after PG restart, got %q", got)
	}
	if got := eventsResp.Events[1].Data["literal"]; got != `keep \u0000 intact` {
		t.Fatalf("expected literal \\u0000 preserved after PG restart, got %q", got)
	}
	if rec := f3.server.store.state.CatalogRecords[catKey]; rec == nil || rec.Revision != 1 {
		t.Fatalf("expected NUL-keyed catalog record %q to survive PG migration and restart, got %+v", catKey, rec)
	}
	if f3.server.store.state.Sessions[sArchive] != nil {
		t.Fatal("deleted archived session reappeared after PG restart")
	}

	// Verify Knowledge Base item & decrypted Markdown body survived purely from PG after AdminToken rotation.
	owner3 := &accountClient{f: f3, userID: owner.userID, cookie: owner.cookie, csrf: owner.csrf}
	mStatus, mBody := owner3.request("GET", "/api/v1/memory/items/"+memID, nil)
	expect(t, mStatus, 200, mBody)
	if !strings.Contains(mBody["item"].(map[string]any)["content"].(string), "aib_mem_blobs") {
		t.Fatalf("unexpected memory content after PG restart: %+v", mBody)
	}

	// Verify Personal Resource credential survived purely from PG after AdminToken rotation.
	cStatus, cBody := owner3.request("GET", "/api/v1/credentials", nil)
	expect(t, cStatus, 200, cBody)
	entries, _ := cBody["credentials"].([]any)
	foundCred := false
	for _, item := range entries {
		if m, ok := item.(map[string]any); ok && m["id"] == credID {
			foundCred = true
			break
		}
	}
	if !foundCred {
		t.Fatalf("migrated credential %s missing after PG restart: %+v", credID, cBody)
	}
	if f3.server.storage.pg == nil {
		t.Fatal("expected storageStore to remain PostgreSQL-backed after restart")
	}
}
