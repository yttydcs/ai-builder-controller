package agentplatform

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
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

func TestLegacyCiphertextAutoRewrapSurvivesTokenRotation(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	tokenV1 := ownerToken
	tokenV2 := "legacy-rewrap-admin-token-v2-0002"
	now := time.Now().UTC()

	// 1. Boot a server with tokenV1 and create real encrypted memory + credential records.
	srv1, err := NewServer(Config{
		StateFile:                   statePath,
		AdminToken:                  tokenV1,
		AllowedOrigins:              []string{"http://localhost:5173"},
		AllowInsecureHTTP:           true,
		OfficialSkillsCheckInterval: 0,
		Now:                         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewServer v1: %v", err)
	}
	t.Cleanup(func() {
		if srv1 != nil {
			_ = srv1.Close()
		}
	})
	f1 := &fixture{t: t, clock: now, path: statePath, server: srv1}
	owner := newAccount(f1, "rewrap-owner@example.test", "bootstrap", "")
	memStatus, memBody := owner.request("POST", "/api/v1/memory/items", map[string]any{
		"scope":   "global",
		"title":   "Pre-Envelope Memory",
		"summary": "Encrypted with legacy SHA-256 key before upgrade",
		"content": "# Legacy Body\n\nMust survive AdminToken rotation after PreviousAdminToken is dropped.",
	})
	expect(t, memStatus, 201, memBody)
	memID := memBody["item"].(map[string]any)["id"].(string)
	memBlobID := srv1.memories.state.Items[memID].BlobID

	credStatus, credBody := owner.request("POST", "/api/v1/credentials", map[string]any{
		"name":   "Pre-Envelope Credential",
		"type":   "password",
		"secret": "legacy-secret-must-survive",
	})
	expect(t, credStatus, 201, credBody)
	credID := credBody["credential"].(map[string]any)["id"].(string)
	resBlobID := srv1.resources.state.Records[credID].BlobID
	if err := srv1.Close(); err != nil {
		t.Fatal(err)
	}
	srv1 = nil

	// 2. Overwrite both on-disk blobs with pre-envelope legacy SHA-256(domain + tokenV1) ciphertexts
	// to simulate untouched pre-upgrade data.
	resealLegacyBlob := func(domainPrefix, blobPath, blobID string, plain []byte) {
		t.Helper()
		aead, err := legacyDomainAEAD(domainPrefix, tokenV1)
		if err != nil {
			t.Fatal(err)
		}
		nonce := make([]byte, aead.NonceSize())
		if _, err := rand.Read(nonce); err != nil {
			t.Fatal(err)
		}
		sealed := aead.Seal(nonce, nonce, plain, []byte(blobID))
		if err := os.WriteFile(blobPath, sealed, 0600); err != nil {
			t.Fatal(err)
		}
	}
	resealLegacyBlob(
		"ai-builder-memories-v1:",
		filepath.Join(statePath+".memories", "blobs", memBlobID+".bin"),
		memBlobID,
		[]byte("# Legacy Body\n\nMust survive AdminToken rotation after PreviousAdminToken is dropped."),
	)
	resealLegacyBlob(
		"ai-builder-personal-resources-v1:",
		filepath.Join(statePath+".resources", "blobs", resBlobID+".bin"),
		resBlobID,
		[]byte(`{"secret":"legacy-secret-must-survive"}`),
	)

	// 3. Rotate AdminToken v1 -> v2 with PreviousAdminToken=tokenV1 (one restart).
	// Startup auto-rewrap must upgrade both untouched legacy blobs to Master DEK.
	srv2, err := NewServer(Config{
		StateFile:                   statePath,
		AdminToken:                  tokenV2,
		PreviousAdminToken:          tokenV1,
		AllowedOrigins:              []string{"http://localhost:5173"},
		AllowInsecureHTTP:           true,
		OfficialSkillsCheckInterval: 0,
		Now:                         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewServer v2 rotated: %v", err)
	}
	if err := srv2.Close(); err != nil {
		t.Fatal(err)
	}

	// 4. Drop PreviousAdminToken completely and restart with ONLY tokenV2.
	// Untouched legacy memory & resource blobs must still decrypt cleanly!
	srv3, err := NewServer(Config{
		StateFile:                   statePath,
		AdminToken:                  tokenV2,
		AllowedOrigins:              []string{"http://localhost:5173"},
		AllowInsecureHTTP:           true,
		OfficialSkillsCheckInterval: 0,
		Now:                         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewServer v2-only after dropping PreviousAdminToken: %v", err)
	}
	defer srv3.Close()
	f3 := &fixture{t: t, clock: now, path: statePath, server: srv3}
	owner3 := &accountClient{f: f3, userID: owner.userID, cookie: owner.cookie, csrf: owner.csrf}

	mStatus, mBody := owner3.request("GET", "/api/v1/memory/items/"+memID, nil)
	expect(t, mStatus, 200, mBody)
	if !strings.Contains(mBody["item"].(map[string]any)["content"].(string), "Must survive AdminToken rotation") {
		t.Fatalf("unexpected memory content after dropping PreviousAdminToken: %+v", mBody)
	}
	gotCred, err := srv3.resources.readBlob(srv3.resources.state.Records[credID])
	if err != nil || !strings.Contains(string(gotCred), "legacy-secret-must-survive") {
		t.Fatalf("untouched legacy resource blob failed after dropping PreviousAdminToken: got=%q err=%v", gotCred, err)
	}
}

func TestSignedSelfUpdateCapabilityGating(t *testing.T) {
	f := setup(t)
	legacyMachine, _, _ := f.machine("linux", 2)
	capableMachine, _, _ := f.machine("linux", 2)

	f.server.store.mu.Lock()
	st := &f.server.store.state
	st.Machines[legacyMachine].Machine.SelfUpdate = true
	st.Machines[legacyMachine].Machine.SelfUpdateMode = "binary"
	st.Machines[legacyMachine].Machine.SignedSelfUpdate = false

	st.Machines[capableMachine].Machine.SelfUpdate = true
	st.Machines[capableMachine].Machine.SelfUpdateMode = "binary"
	st.Machines[capableMachine].Machine.SignedSelfUpdate = true

	st.SystemSettings = &SystemSettings{
		Version: 1,
		NodeUpdate: NodeUpdateSettings{
			Channel:     "dev",
			RequireIdle: true,
		},
	}
	sigHex := strings.Repeat("ab", 64)
	relDir := filepath.Join(f.server.nodeReleaseRoot(), "v2.0.0")
	if err := os.MkdirAll(relDir, 0700); err != nil {
		f.server.store.mu.Unlock()
		t.Fatal(err)
	}
	binBytes := []byte("signed-node-binary-fixture")
	if err := os.WriteFile(filepath.Join(relDir, "linux-amd64"), binBytes, 0600); err != nil {
		f.server.store.mu.Unlock()
		t.Fatal(err)
	}
	manifestBytes, err := json.Marshal(nodeRelease{
		Version: "v2.0.0",
		Channel: "stable",
		Source:  "manual",
		Artifacts: map[string]nodeArtifact{
			"linux/amd64": {
				Filename:  "linux-amd64",
				Size:      int64(len(binBytes)),
				SHA256:    digest(binBytes),
				Signature: sigHex,
			},
		},
	})
	if err != nil {
		f.server.store.mu.Unlock()
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(relDir, "manifest.json"), manifestBytes, 0600); err != nil {
		f.server.store.mu.Unlock()
		t.Fatal(err)
	}
	legacyCmd, err := f.server.queueNodeUpdate(st, st.Machines[legacyMachine], nodeUpdateRequest{Version: "v2.0.0"})
	if err != nil {
		f.server.store.mu.Unlock()
		t.Fatalf("queueNodeUpdate legacy: %v", err)
	}
	capableCmd, err := f.server.queueNodeUpdate(st, st.Machines[capableMachine], nodeUpdateRequest{Version: "v2.0.0"})
	f.server.store.mu.Unlock()
	if err != nil {
		t.Fatalf("queueNodeUpdate capable: %v", err)
	}
	if _, hasSig := legacyCmd.Payload["signature"]; hasSig {
		t.Fatalf("legacy node without signedSelfUpdate must NOT receive signature key: %+v", legacyCmd.Payload)
	}
	if got := capableCmd.Payload["signature"]; got != sigHex {
		t.Fatalf("capable node with signedSelfUpdate must receive signature=%q, got %+v", sigHex, got)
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

func TestControlPlanePGRepairsLegacyGitDiffCommand(t *testing.T) {
	f := setup(t)
	machine, _, _ := f.machine("linux", 1)
	session, _ := f.open(machine, "/work")
	next, err := cloneState(f.server.store.state)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{StateFile: filepath.Join(t.TempDir(), "state.json"), AdminToken: ownerToken, PostgresDSN: pgControlTestDSN(t)}
	st, err := openStoreWithConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if st != nil {
			if err := st.close(); err != nil {
				t.Error(err)
			}
		}
	}()
	if err := st.commit(next, false); err != nil {
		t.Fatal(err)
	}
	bad := &commandRecord{Command: Command{
		ID: "command_legacy_diff", MachineID: machine, SessionID: session, Type: "git_diff", CreatedAt: f.now(),
		Payload: map[string]any{"cwd": "/work"},
	}, InstanceID: "instance-1"}
	next.Commands = append(next.Commands, bad)
	if err := st.commit(next, false); err == nil || err.Error() != "invalid workspace probe command" {
		t.Fatalf("commit malformed git_diff: %v", err)
	}
	raw, err := json.Marshal(bad)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	const ord = 42
	// The insert only succeeds if the rejected commit left no row behind.
	if _, err := st.pg.pool.Exec(ctx, `INSERT INTO aib_cp_commands (id, ord, machine_id, session_id, record) VALUES ($1, $2, $3, $4, $5)`,
		bad.Command.ID, ord, machine, session, raw); err != nil {
		t.Fatal(err)
	}
	if err := st.close(); err != nil {
		t.Fatal(err)
	}
	st, err = openStoreWithConfig(cfg)
	if err != nil {
		t.Fatalf("open PostgreSQL state with legacy command: %v", err)
	}
	if err := validateState(st.state); err != nil {
		t.Fatal(err)
	}
	got := st.state.Commands[len(st.state.Commands)-1]
	if got.Command.ID != bad.Command.ID || got.Command.SessionID != "" || !got.Retired {
		t.Fatalf("unexpected loaded command: %+v", got)
	}
	var rowMachine, rowSession string
	var rowOrd int64
	var retired bool
	if err := st.pg.pool.QueryRow(ctx, `SELECT ord, machine_id, session_id, retired, record FROM aib_cp_commands WHERE id = $1`, bad.Command.ID).
		Scan(&rowOrd, &rowMachine, &rowSession, &retired, &raw); err != nil {
		t.Fatal(err)
	}
	var row commandRecord
	if err := json.Unmarshal(raw, &row); err != nil {
		t.Fatal(err)
	}
	if rowOrd != ord || rowMachine != machine || rowSession != "" || !retired {
		t.Fatalf("unexpected persisted columns: ord=%d machine=%q session=%q retired=%t", rowOrd, rowMachine, rowSession, retired)
	}
	canon, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	rowCanon, err := json.Marshal(&row)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rowCanon, canon) {
		t.Fatalf("persisted command %s differs from loaded command %s", rowCanon, canon)
	}
	if shadow := st.pg.shadow.commands[bad.Command.ID]; shadow != (pgCommandShadow{ord: ord, hash: sha256.Sum256(canon)}) {
		t.Fatalf("unexpected command shadow: %+v", shadow)
	}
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

	// Seed a legacy virtual storage directory tree (vdirs/*.json) to verify PG migration.
	vdirTree := &virtualTree{Nodes: map[string]virtualNode{
		virtualRoot: {Info: RawEntryInfo{Name: "/", IsDir: true}, Children: map[string]string{"docs": "dir_docs"}},
		"dir_docs":  {Info: RawEntryInfo{Name: "docs", IsDir: true}},
	}}
	if err := f1.server.storage.saveVirtualTree("impl_vdir_test", vdirTree); err != nil {
		t.Fatalf("seed legacy virtual tree: %v", err)
	}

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
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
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
	// Verify PG advisory lock prevents a second concurrent Controller from opening the same schema.
	dupStatePath := filepath.Join(t.TempDir(), "dup-state.json")
	if _, err := openStoreWithConfig(Config{StateFile: dupStatePath, AdminToken: tokenV1, PostgresDSN: pgDSN}); err == nil {
		t.Fatal("expected second Controller against the same PG schema to fail advisory lock")
	}
	// Create a cold archived session with 3 events (init status + user + assistant) to verify lazy-loading on Phase D restart.
	sCold := openSess(f2, owner2, "Cold Archived Session")
	f2.event(machineID, nodeToken, sCold, "cold-evt-1", "user_message", map[string]any{"text": "cold question"})
	f2.event(machineID, nodeToken, sCold, "cold-evt-2", "assistant_message", map[string]any{"text": "cold answer"})
	status, body = owner2.withKey("POST", "/api/v1/sessions/"+sCold+"/archive", map[string]any{}, f2.key())
	expect(t, status, 200, body)
	// Verify runtime Evict-on-Archive immediately frees events in RAM in PG mode.
	f2.server.store.mu.Lock()
	evictedCold := f2.server.store.state.Sessions[sCold]
	isEvicted := evictedCold != nil && evictedCold.eventsLazy && len(evictedCold.Events) == 0 && evictedCold.lazyEventCount == 3 && evictedCold.lazyLastResultSeq == 3
	f2.server.store.mu.Unlock()
	if !isEvicted {
		t.Fatalf("expected runtime Evict-on-Archive to mark sCold lazy with 0 in-RAM events, got %+v", evictedCold)
	}

	// Inject an expired non-tombstone replay (must be pruned on restart) and an expired 410 tombstone (must survive).
	sealedReplay, err := f2.server.store.seal([]byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	expired200Key := owner.userID + ":" + f2.key()
	expired410Key := owner.userID + ":" + f2.key()
	if _, err := f2.server.store.pg.pool.Exec(ctx,
		`INSERT INTO aib_cp_replays (replay_key, owner_id, request_hash, status, response, created_at)
		 VALUES ($1, $3, $4, 200, $6, NOW() - INTERVAL '10 days'),
		        ($2, $3, $5, 410, $6, NOW() - INTERVAL '10 days')`,
		expired200Key, expired410Key, owner.userID, digest([]byte("expired-200")), digest([]byte("expired-410")), sealedReplay,
	); err != nil {
		t.Fatal(err)
	}

	// Inject orphan blobs in PG so startup GC during Phase D must reclaim them.
	if _, err := f2.server.store.pg.pool.Exec(ctx, `INSERT INTO aib_mem_blobs (id, ciphertext) VALUES ('orphan_mem_blob', $1)`, []byte("junk")); err != nil {
		t.Fatal(err)
	}
	if _, err := f2.server.store.pg.pool.Exec(ctx, `INSERT INTO aib_res_blobs (id, ciphertext) VALUES ('orphan_res_blob', $1)`, []byte("junk")); err != nil {
		t.Fatal(err)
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
	_ = os.RemoveAll(filepath.Join(statePath+".storage", "vdirs"))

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
	// Verify virtual directory tree survived purely in PG (aib_storage_vdirs) after local vdirs/ removal.
	loadedTree, err := f3.server.storage.virtualTree("impl_vdir_test")
	if err != nil {
		t.Fatalf("load virtual tree from PG: %v", err)
	}
	if loadedTree.Nodes[virtualRoot].Children["docs"] != "dir_docs" {
		t.Fatalf("migrated virtual directory tree missing expected child: %+v", loadedTree.Nodes)
	}
	// Verify PG startup GC reclaimed injected orphan blobs.
	var orphanMem, orphanRes int
	if err := f3.server.store.pg.pool.QueryRow(ctx, `SELECT COUNT(*) FROM aib_mem_blobs WHERE id = 'orphan_mem_blob'`).Scan(&orphanMem); err != nil {
		t.Fatal(err)
	}
	if err := f3.server.store.pg.pool.QueryRow(ctx, `SELECT COUNT(*) FROM aib_res_blobs WHERE id = 'orphan_res_blob'`).Scan(&orphanRes); err != nil {
		t.Fatal(err)
	}
	if orphanMem != 0 || orphanRes != 0 {
		t.Fatalf("expected startup PG GC to reclaim orphan blobs, got mem=%d res=%d", orphanMem, orphanRes)
	}
	// Verify startup pruned the 10-day-old 200 replay while preserving the 410 tombstone.
	if _, ok := f3.server.store.state.Replays[expired200Key]; ok {
		t.Fatal("expected expired non-410 replay to be pruned on PG startup")
	}
	if _, ok := f3.server.store.state.Replays[expired410Key]; !ok {
		t.Fatal("expected 410 tombstone replay to be preserved across PG startup")
	}

	// Verify cold/hot separation: archived sCold stayed lazy at startup (0 events in RAM)
	// while listSessions reports accurate LastResultSequence without hydrating it.
	coldRec := f3.server.store.state.Sessions[sCold]
	if coldRec == nil || !coldRec.eventsLazy || len(coldRec.Events) != 0 || coldRec.lazyEventCount != 3 || coldRec.lazyLastResultSeq != 3 {
		t.Fatalf("expected sCold to load lazily with count=3/lastResultSeq=3, got %+v", coldRec)
	}
	listStatus, listBody := owner3.request("GET", "/api/v1/sessions", nil)
	expect(t, listStatus, 200, listBody)
	if !f3.server.store.state.Sessions[sCold].eventsLazy {
		t.Fatal("GET /api/v1/sessions should NOT hydrate lazy archived session events")
	}
	// An unrelated PG commit must NOT delete sCold's rows in aib_cp_session_events.
	if err := f3.server.store.pg.commitDiff(ctx, f3.server.store.state); err != nil {
		t.Fatalf("commitDiff with lazy archived session failed: %v", err)
	}
	// Reading events on sCold must transparently hydrate all 3 events from PostgreSQL.
	coldReq := httptest.NewRequest(http.MethodGet, "/api/v1/sessions/"+sCold+"/events", nil)
	coldReq.AddCookie(owner.cookie)
	coldRR := httptest.NewRecorder()
	f3.server.ServeHTTP(coldRR, coldReq)
	if coldRR.Code != 200 {
		t.Fatalf("expected 200 hydrating lazy archived events, got %d: %s", coldRR.Code, coldRR.Body.String())
	}
	var coldEventsResp struct {
		Events []Event `json:"events"`
	}
	if err := json.NewDecoder(bytes.NewReader(coldRR.Body.Bytes())).Decode(&coldEventsResp); err != nil {
		t.Fatal(err)
	}
	if len(coldEventsResp.Events) != 3 || coldEventsResp.Events[2].Sequence != 3 {
		t.Fatalf("expected 3 hydrated events for sCold, got %+v", coldEventsResp.Events)
	}
	if f3.server.store.state.Sessions[sCold].eventsLazy {
		t.Fatal("expected sCold.eventsLazy to clear after on-demand hydration")
	}

	// Verify advisory lock watchdog confirms lock is actively held on lockConn.
	if !f3.server.store.pg.verifyAdvisoryLockOnce(ctx) {
		t.Fatal("expected verifyAdvisoryLockOnce to confirm advisory lock is held")
	}
	// Simulate silent lockConn drop while another session steals the advisory lock ->
	// watchdog must detect loss, fail fast via Fatal(), flip /healthz to 503, and fence commitDiff.
	f3.server.store.pg.lockMu.Lock()
	if f3.server.store.pg.lockConn != nil {
		_, _ = f3.server.store.pg.lockConn.Exec(ctx, `SELECT pg_advisory_unlock($1, $2)`, f3.server.store.pg.lockClass, f3.server.store.pg.lockObj)
		f3.server.store.pg.lockConn.Release()
		f3.server.store.pg.lockConn = nil
	}
	f3.server.store.pg.lockMu.Unlock()
	stealer, err := f3.server.store.pg.pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var stolen bool
	if err := stealer.QueryRow(ctx, `SELECT pg_try_advisory_lock($1, $2)`, f3.server.store.pg.lockClass, f3.server.store.pg.lockObj).Scan(&stolen); err != nil || !stolen {
		stealer.Release()
		t.Fatalf("expected stealer to acquire advisory lock, stolen=%v err=%v", stolen, err)
	}
	if f3.server.store.pg.verifyAdvisoryLockOnce(ctx) {
		stealer.Release()
		t.Fatal("expected verifyAdvisoryLockOnce to fail when advisory lock is lost")
	}
	select {
	case fatalErr := <-f3.server.Fatal():
		if !errors.Is(fatalErr, errControlPlaneLockLost) {
			stealer.Release()
			t.Fatalf("expected Fatal() error errControlPlaneLockLost, got %v", fatalErr)
		}
	case <-time.After(2 * time.Second):
		stealer.Release()
		t.Fatal("expected Fatal() channel to receive lock-lost error immediately")
	}
	healthReq := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	healthRR := httptest.NewRecorder()
	f3.server.ServeHTTP(healthRR, healthReq)
	if healthRR.Code != http.StatusServiceUnavailable {
		stealer.Release()
		t.Fatalf("expected /healthz to return 503 after lock loss, got %d: %s", healthRR.Code, healthRR.Body.String())
	}
	if err := f3.server.store.pg.commitDiff(ctx, f3.server.store.state); !errors.Is(err, errControlPlaneLockLost) {
		stealer.Release()
		t.Fatalf("expected commitDiff to be fenced with errControlPlaneLockLost, got %v", err)
	}
	_, _ = stealer.Exec(ctx, `SELECT pg_advisory_unlock($1, $2)`, f3.server.store.pg.lockClass, f3.server.store.pg.lockObj)
	stealer.Release()
}
