package agentplatform

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestMemoryRound2SecurityAndProtocol covers every round-2 Codex review finding
// (F1..F13 except Dashboard F4, which is verified in memory-workspace.test.tsx).
func TestMemoryRound2SecurityAndProtocol(t *testing.T) {
	t.Run("F1_authFence_serializes_membership_removal_and_memory_commit", func(t *testing.T) {
		f := setup(t)
		owner := newAccount(f, "fence-owner@example.test", "bootstrap", "")
		proj := owner.project("Fence Project")
		editor := newAccount(f, "fence-editor@example.test", "register", owner.invite(proj, "editor", "fence-editor@example.test"))

		// Hold a memoryGuarded read-lock section and launch concurrent member removal;
		// the removal must wait for the in-flight guarded section rather than
		// committing mid-flight, and once removal finishes, a stale snapshot must refresh.
		entered := make(chan struct{})
		release := make(chan struct{})
		snap, err := f.server.memoryAccessSnapshot(editor.userID, true, nil)
		if err != nil {
			t.Fatalf("snapshot: %v", err)
		}
		guardedDone := make(chan error, 1)
		go func() {
			_, err := memoryGuarded(f.server, snap, func(a *memoryAccess) (struct{}, error) {
				close(entered)
				<-release
				return struct{}{}, nil
			})
			guardedDone <- err
		}()
		<-entered

		removed := make(chan int, 1)
		go func() {
			status, _ := owner.request("POST", "/api/v1/projects/"+proj+"/members/"+editor.userID+"/remove", map[string]any{})
			removed <- status
		}()
		select {
		case code := <-removed:
			t.Fatalf("member removal finished (%d) while authFence.RLock was held by an in-flight memory section", code)
		case <-time.After(60 * time.Millisecond):
		}
		close(release)
		if err := <-guardedDone; err != nil {
			t.Fatalf("guarded section failed: %v", err)
		}
		if code := <-removed; code != 200 {
			t.Fatalf("expected member removal 200, got %d", code)
		}
		// Using the pre-removal snapshot now must detect authGeneration bump, refresh
		// roles under store.mu, and reject creating in the removed project.
		_, err = memoryGuarded(f.server, snap, func(a *memoryAccess) (struct{}, error) {
			return struct{}{}, a.canCreate("project", proj)
		})
		if err == nil {
			t.Fatalf("expected refreshed snapshot to deny removed editor %s", editor.userID)
		}
	})

	t.Run("F2_and_F13_directory_sync_failures_protect_blobs", func(t *testing.T) {
		f := setup(t)
		owner := newAccount(f, "sync-owner@example.test", "bootstrap", "")
		created := memoryCreated(t, owner, memoryItemBody("global", "", "Sync Test", "sync test", "v1 body", nil))
		itemID := created["id"].(string)

		f.server.memories.mu.Lock()
		v1Blob := f.server.memories.state.Items[itemID].BlobID
		blobsDir := filepath.Join(f.server.memories.directory, "blobs")
		manifestDir := f.server.memories.directory
		f.server.memories.mu.Unlock()

		// F13: blob directory sync failure must clean up the orphaned blob file immediately.
		f.server.memories.mu.Lock()
		beforeEntries, _ := os.ReadDir(blobsDir)
		f.server.memories.syncDir = func(p string) error {
			if p == blobsDir {
				return errors.New("injected blob dir sync error")
			}
			return nil
		}
		f.server.memories.mu.Unlock()

		status, body := owner.request("POST", "/api/v1/memory/items", memoryItemBody("global", "", "Should Fail", "fail", "orphan candidate", nil))
		if status != 500 {
			t.Fatalf("expected 500 on blob dir sync failure, got %d %v", status, body)
		}
		afterEntries, _ := os.ReadDir(blobsDir)
		if len(afterEntries) != len(beforeEntries) {
			t.Fatalf("blob dir sync failure leaked orphaned blob: before=%d after=%d", len(beforeEntries), len(afterEntries))
		}

		// F2: manifest directory sync failure after rename must succeed WITHOUT deleting retired blobs.
		f.server.memories.mu.Lock()
		f.server.memories.syncDir = func(p string) error {
			if p == manifestDir {
				return errors.New("injected manifest dir sync error")
			}
			return nil
		}
		f.server.memories.mu.Unlock()

		status, body = owner.request("POST", "/api/v1/memory/items/"+itemID+"/delete", map[string]any{
			"expectedVersion": 1, "permanent": true,
		})
		if status != 200 {
			t.Fatalf("permanent delete should still succeed after rename: %d %v", status, body)
		}
		if _, err := os.Stat(f.server.memories.blobPath(v1Blob)); err != nil {
			t.Fatalf("retired blob %s must remain on disk when manifest dir sync failed: %v", v1Blob, err)
		}

		// Restore healthy syncDir for subsequent checks.
		f.server.memories.mu.Lock()
		f.server.memories.syncDir = defaultMemorySyncDir
		f.server.memories.mu.Unlock()
	})

	t.Run("F3_control_actions_succeed_even_under_byte_and_control_replay_pressure", func(t *testing.T) {
		f := setup(t)
		owner := newAccount(f, "pressure-owner@example.test", "bootstrap", "")
		tok, _ := owner.memoryToken(map[string]any{
			"name": "Revoke Under Pressure", "mode": "write", "allScopes": true, "includeGlobal": true,
		})
		tokID := tok["id"].(string)

		// Fill replay map to the control cap with synthetic control receipts plus large ordinary blobs.
		f.server.memories.mu.Lock()
		now := f.server.now()
		bigSealed := bytes.Repeat([]byte("X"), 64*1024)
		for i := 0; i < 400; i++ {
			k := "cookie:other:" + strings.Repeat("a", 16) + string(rune('A'+i%26)) + string(rune('a'+(i/26)%26)) + string(rune('0'+(i/676)%10))
			f.server.memories.state.Replays[k] = memoryReplay{
				OwnerID: "user_other", ActorKey: "cookie:other", Action: memoryActionItemUpdate,
				Hash: strings.Repeat("a", 64), Status: 200, SealedBody: bigSealed,
				Expires: now.Add(time.Duration(i+1) * time.Minute),
			}
		}
		for i := 0; i < memoryMaxControlReplayCap+10; i++ {
			k := "cookie:ctrl:key_" + string(rune('0'+(i/1000)%10)) + string(rune('0'+(i/100)%10)) + string(rune('0'+(i/10)%10)) + string(rune('0'+i%10))
			f.server.memories.state.Replays[k] = memoryReplay{
				OwnerID: "user_ctrl", ActorKey: "cookie:ctrl", Action: memoryActionTokenRevoke,
				Hash: strings.Repeat("b", 64), Status: 200, SealedBody: bytes.Repeat([]byte("Y"), 64),
				Expires: now.Add(time.Duration(i+1) * time.Second),
			}
		}
		f.server.memories.mu.Unlock()

		status, body := owner.request("POST", "/api/v1/memory/tokens/"+tokID+"/revoke", map[string]any{})
		if status != 200 {
			t.Fatalf("control token revoke must never be blocked by replay pressure, got %d %v", status, body)
		}
	})

	t.Run("F5_and_F6_worst_case_64KiB_html_escaped_content_reads_cleanly_over_MCP", func(t *testing.T) {
		f := setup(t)
		owner := newAccount(f, "escape-owner@example.test", "bootstrap", "")
		_, secret := owner.memoryToken(map[string]any{"name": "BigReader", "mode": "write", "allScopes": true, "includeGlobal": true})
		worstBody := strings.Repeat("<", 65536) // 6x JSON HTML escaping -> 393,216 bytes
		created := memoryCreated(t, owner, memoryItemBody("global", "", "Worst Escape", "64KiB of <", worstBody, nil))
		itemID := created["id"].(string)

		status, raw, _ := memoryCallRaw(f, secret, "POST", "/api/v1/mcp/memory", map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": "memory_read", "arguments": map[string]any{"ids": []string{itemID}}},
		})
		if status != 200 {
			t.Fatalf("mcp status %d: %s", status, string(raw))
		}
		var rpc struct {
			Result struct {
				IsError           bool `json:"isError"`
				StructuredContent struct {
					Items     []MemoryItemDetail `json:"items"`
					Truncated bool               `json:"truncated"`
				} `json:"structuredContent"`
			} `json:"result"`
		}
		if err := json.Unmarshal(raw, &rpc); err != nil {
			t.Fatalf("decode mcp: %v", err)
		}
		if rpc.Result.IsError || rpc.Result.StructuredContent.Truncated || len(rpc.Result.StructuredContent.Items) != 1 || rpc.Result.StructuredContent.Items[0].Content != worstBody {
			t.Fatalf("expected full worst-case 64KiB read, got isError=%v truncated=%v items=%d", rpc.Result.IsError, rpc.Result.StructuredContent.Truncated, len(rpc.Result.StructuredContent.Items))
		}
	})

	t.Run("F7_and_F11_exact_TF_and_ligature_snippet_alignment", func(t *testing.T) {
		tokens1, pos1 := memoryTokenizeDocument("needle")
		if len(tokens1) != 1 || tokens1[0] != "needle" || pos1 != 1 {
			t.Fatalf("expected single occurrence TF=1 pos=1, got tokens=%v pos=%d", tokens1, pos1)
		}
		tokens2, pos2 := memoryTokenizeDocument("needle needle")
		if len(tokens2) != 2 || pos2 != 2 {
			t.Fatalf("expected double occurrence TF=2 pos=2, got tokens=%v pos=%d", tokens2, pos2)
		}
		camel, cpos := memoryTokenizeDocument("ResourceSync")
		if len(camel) != 3 || cpos != 1 {
			t.Fatalf("expected ResourceSync -> [resourcesync resource sync] pos=1, got %v pos=%d", camel, cpos)
		}

		// F11: ligature near the end of a long document must center the snippet on the match, not index 0.
		longDoc := strings.Repeat("alpha beta gamma delta ", 60) + "important ﬁle marker at tail"
		snippet := memorySnippet(longDoc, "file")
		if !strings.Contains(snippet, "ﬁle marker at tail") {
			t.Fatalf("expected ligature snippet to align at tail match, got %q", snippet)
		}
	})

	t.Run("F8_F9_F10_mcp_meta_null_float_id_and_strict_schema", func(t *testing.T) {
		f := setup(t)
		owner := newAccount(f, "mcp-owner@example.test", "bootstrap", "")
		_, secret := owner.memoryToken(map[string]any{"name": "StrictMCP", "mode": "write", "allScopes": true, "includeGlobal": true})

		// F8: _meta (including arbitrary JSON values such as null inside _meta) must be accepted on initialize, ping, tools/list, tools/call.
		for _, payload := range []map[string]any{
			{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "codex", "version": "1.0"}, "_meta": map[string]any{"progressToken": "p0", "optional": nil}}},
			{"jsonrpc": "2.0", "id": 2, "method": "ping", "params": map[string]any{"_meta": map[string]any{"progressToken": "p1", "optional": nil}}},
			{"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": map[string]any{"_meta": map[string]any{"progressToken": "p2"}}},
			{"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": map[string]any{"name": "memory_index", "arguments": map[string]any{}, "_meta": map[string]any{"progressToken": "p3", "optional": nil}}},
		} {
			status, raw, _ := memoryCallRaw(f, secret, "POST", "/api/v1/mcp/memory", payload)
			var parsed map[string]any
			_ = json.Unmarshal(raw, &parsed)
			if status != 200 || parsed["error"] != nil {
				t.Fatalf("valid _meta request %v failed: %d %s", payload["method"], status, string(raw))
			}
		}

		// F9: params:null and float id must return -32600.
		for _, raw := range []string{
			`{"jsonrpc":"2.0","id":1,"method":"ping","params":null}`,
			`{"jsonrpc":"2.0","id":1.5,"method":"ping"}`,
		} {
			req := httptest.NewRequest("POST", "/api/v1/mcp/memory", strings.NewReader(raw))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+secret)
			rec := httptest.NewRecorder()
			f.server.ServeHTTP(rec, req)
			var parsed struct{ Error *mcpError }
			_ = json.Unmarshal(rec.Body.Bytes(), &parsed)
			if parsed.Error == nil || parsed.Error.Code != -32600 {
				t.Fatalf("expected -32600 for %s, got %s", raw, rec.Body.String())
			}
		}

		// F10 & R4: null tool fields, null string-array elements, create with expectedVersion:0, >12 tags, malformed initialize -> -32602.
		for _, raw := range []string{
			`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"memory_index","arguments":{"limit":null}}}`,
			`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"memory_index","arguments":{"includeGlobal":null}}}`,
			`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"memory_save","arguments":{"scope":"global","title":"t","summary":"s","content":"c","expectedVersion":0}}}`,
			`{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"memory_save","arguments":{"scope":"global","title":"t","summary":"s","content":"c","tags":["t1","t2","t3","t4","t5","t6","t7","t8","t9","t10","t11","t12","t13"]}}}`,
			`{"jsonrpc":"2.0","id":14,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":true,"clientInfo":{"name":"a","version":"1"}}}`,
			`{"jsonrpc":"2.0","id":15,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":123}}`,
			`{"jsonrpc":"2.0","id":16,"method":"tools/call","params":{"name":"memory_read","arguments":{"ids":[null]}}}`,
			`{"jsonrpc":"2.0","id":17,"method":"tools/call","params":{"name":"memory_read","arguments":{"ids":["mem_0123456789abcdef0123456789abcdef",null]}}}`,
			`{"jsonrpc":"2.0","id":18,"method":"tools/call","params":{"name":"memory_search","arguments":{"query":"test","tags":[null]}}}`,
			`{"jsonrpc":"2.0","id":19,"method":"tools/call","params":{"name":"memory_save","arguments":{"scope":"global","title":"t","summary":"s","content":"c","tags":[null]}}}`,
		} {
			req := httptest.NewRequest("POST", "/api/v1/mcp/memory", strings.NewReader(raw))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+secret)
			rec := httptest.NewRecorder()
			f.server.ServeHTTP(rec, req)
			var parsed struct{ Error *mcpError }
			_ = json.Unmarshal(rec.Body.Bytes(), &parsed)
			if parsed.Error == nil || parsed.Error.Code != -32602 {
				t.Fatalf("expected -32602 for %s, got %s", raw, rec.Body.String())
			}
		}
	})

	t.Run("F12_v1_manifest_migrates_safely_to_v2_with_backup_and_drops_legacy_replays", func(t *testing.T) {
		dir := t.TempDir()
		stateFile := filepath.Join(dir, "state.json")
		memDir := filepath.Join(dir, "memories")
		cfg := Config{
			StateFile:         stateFile,
			MemoryDirectory:   memDir,
			ResourceDirectory: filepath.Join(dir, "resources"),
			AdminToken:        strings.Repeat("k", 40),
			AllowedOrigins:    []string{"http://127.0.0.1:24002"},
			PublicOrigin:      "http://127.0.0.1:24002",
		}
		// Seed a real item and token using openMemoryStore, then rewrite manifest.json as v1 with a legacy plaintext body replay.
		st, err := openMemoryStore(cfg)
		if err != nil {
			t.Fatalf("open initial: %v", err)
		}
		blobID, err := st.writeBlob([]byte("migrated body"))
		if err != nil {
			t.Fatalf("write blob: %v", err)
		}
		now := time.Now().UTC()
		itemID := "mem_v1migrated01"
		tokID := "memtok_v1migrated01"
		v1Manifest := map[string]any{
			"version": 1,
			"items": map[string]any{
				itemID: memoryItemRecord{
					ID: itemID, Scope: "global", OwnerID: "user_1", Status: "active",
					Title: "V1 Item", Summary: "from v1", Tags: []string{"v1"}, Size: len("migrated body"),
					Version: 1, BlobID: blobID, Hash: digest([]byte("migrated body")),
					CreatedBy: "user_1", UpdatedBy: "user_1", CreatedAt: now, UpdatedAt: now,
				},
			},
			"tokens": map[string]any{
				tokID: memoryTokenRecord{
					OwnerID: "user_1", Hash: digest([]byte("amem_secret_v1_0123456789")),
					Token: MemoryToken{
						ID: tokID, Name: "V1 Token", Prefix: "amem_secret_", Mode: "write",
						AllScopes: true, IncludeGlobal: true, ProjectIDs: []string{}, CreatedAt: now,
					},
				},
			},
			"replays": map[string]any{
				"user_1:legacy-key": map[string]any{
					"ownerId": "user_1", "hash": strings.Repeat("c", 64), "status": 201,
					"body": []byte(`{"secret":"amem_legacy_plaintext"}`), "expires": now.Add(time.Hour),
				},
			},
		}
		v1Raw, _ := json.Marshal(v1Manifest)
		if err := os.WriteFile(filepath.Join(memDir, "manifest.json"), v1Raw, 0600); err != nil {
			t.Fatalf("write v1 manifest: %v", err)
		}
		_ = st.close()

		reopened, err := openMemoryStore(cfg)
		if err != nil {
			t.Fatalf("v1 -> v2 migration failed: %v", err)
		}
		if reopened.state.Version != 2 {
			_ = reopened.close()
			t.Fatalf("expected migrated version 2, got %d", reopened.state.Version)
		}
		if reopened.content[itemID] != "migrated body" {
			_ = reopened.close()
			t.Fatalf("migrated item body lost: %q", reopened.content[itemID])
		}
		if _, ok := reopened.state.Tokens[tokID]; !ok {
			_ = reopened.close()
			t.Fatalf("migrated token lost")
		}
		if len(reopened.state.Replays) != 0 {
			_ = reopened.close()
			t.Fatalf("expected legacy plaintext replays to be dropped on migration, got %d", len(reopened.state.Replays))
		}
		backupCipher := reopened.cipher
		_ = reopened.close()

		// R1: migration backup must be encrypted, stripped of legacy replays, and leak no plaintext/base64 secrets across any file.
		plainBackups, _ := filepath.Glob(filepath.Join(memDir, "manifest.v1-*.bak"))
		if len(plainBackups) != 0 {
			t.Fatalf("found unencrypted v1 backup files: %v", plainBackups)
		}
		matches, _ := filepath.Glob(filepath.Join(memDir, "manifest.v1-*.bak.enc"))
		if len(matches) != 1 {
			t.Fatalf("expected single encrypted v1 backup file, got %v", matches)
		}
		secretPlain := "amem_legacy_plaintext"
		secretB64 := base64.StdEncoding.EncodeToString([]byte(`{"secret":"amem_legacy_plaintext"}`))
		entries, err := os.ReadDir(memDir)
		if err != nil {
			t.Fatalf("readdir %s: %v", memDir, err)
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			data, err := os.ReadFile(filepath.Join(memDir, entry.Name()))
			if err != nil {
				t.Fatalf("read %s: %v", entry.Name(), err)
			}
			if bytes.Contains(data, []byte(secretPlain)) || bytes.Contains(data, []byte(secretB64)) || bytes.Contains(data, []byte("migrated body")) {
				t.Fatalf("file %s leaked sensitive legacy replay/body data", entry.Name())
			}
			if strings.HasSuffix(entry.Name(), ".bak.enc") && bytes.Contains(data, []byte("V1 Item")) {
				t.Fatalf("encrypted backup %s leaked plaintext manifest metadata", entry.Name())
			}
		}
		// Verify encrypted backup decrypts cleanly with AAD=basename and contains items/tokens with empty replays.
		encBytes, err := os.ReadFile(matches[0])
		if err != nil {
			t.Fatalf("read encrypted backup: %v", err)
		}
		nonceLen := backupCipher.NonceSize()
		decBytes, err := backupCipher.Open(nil, encBytes[:nonceLen], encBytes[nonceLen:], []byte(filepath.Base(matches[0])))
		if err != nil {
			t.Fatalf("decrypt v1 backup failed: %v", err)
		}
		if bytes.Contains(decBytes, []byte(secretPlain)) {
			t.Fatalf("decrypted v1 backup still retained sensitive legacy replay secret")
		}
		var decBackup struct {
			Version int                          `json:"version"`
			Items   map[string]memoryItemRecord  `json:"items"`
			Tokens  map[string]memoryTokenRecord `json:"tokens"`
			Replays map[string]memoryReplay      `json:"replays"`
		}
		if err := json.Unmarshal(decBytes, &decBackup); err != nil {
			t.Fatalf("unmarshal decrypted backup: %v", err)
		}
		if decBackup.Version != 1 || len(decBackup.Items) != 1 || len(decBackup.Tokens) != 1 || len(decBackup.Replays) != 0 {
			t.Fatalf("unexpected decrypted backup contents: v=%d items=%d tokens=%d replays=%d", decBackup.Version, len(decBackup.Items), len(decBackup.Tokens), len(decBackup.Replays))
		}
	})

	t.Run("R2_startup_prune_succeeds_for_manifest_in_control_plane_reserve", func(t *testing.T) {
		dir := t.TempDir()
		cfg := Config{
			StateFile:         filepath.Join(dir, "state.json"),
			MemoryDirectory:   filepath.Join(dir, "memories"),
			ResourceDirectory: filepath.Join(dir, "resources"),
			AdminToken:        strings.Repeat("k", 40),
			AllowedOrigins:    []string{"http://127.0.0.1:24002"},
			PublicOrigin:      "http://127.0.0.1:24002",
		}
		st, err := openMemoryStore(cfg)
		if err != nil {
			t.Fatalf("open initial: %v", err)
		}
		blobID, err := st.writeBlob([]byte("reserve item body"))
		if err != nil {
			t.Fatalf("write blob: %v", err)
		}
		now := time.Now().UTC()
		itemID := "mem_reserveitem01"
		st.state.Items[itemID] = memoryItemRecord{
			ID: itemID, Scope: "global", OwnerID: "user_1", Status: "active",
			Title: "Reserve Item", Summary: "survives startup in control reserve", Tags: []string{"ops"},
			Size: len("reserve item body"), Version: 1, BlobID: blobID, Hash: digest([]byte("reserve item body")),
			CreatedBy: "user_1", UpdatedBy: "user_1", CreatedAt: now, UpdatedAt: now,
		}
		// Fill manifest into the 28..32 MiB control-plane reserve with valid non-expired sealed replays plus one expired replay.
		payload := bytes.Repeat([]byte("R"), 96*1024)
		for i := 0; i < 230; i++ {
			key := fmt.Sprintf("cookie:user_1:live_%04d", i)
			sealed, err := st.sealReplay(key, payload)
			if err != nil {
				t.Fatalf("seal replay %d: %v", i, err)
			}
			st.state.Replays[key] = memoryReplay{
				OwnerID: "user_1", ActorKey: "cookie:user_1", Action: memoryActionItemUpdate,
				Hash: strings.Repeat("a", 64), Status: 200, SealedBody: sealed,
				Expires: now.Add(time.Hour),
			}
		}
		expKey := "cookie:user_1:expired_0001"
		expSealed, err := st.sealReplay(expKey, []byte(`{"ok":true}`))
		if err != nil {
			t.Fatalf("seal expired replay: %v", err)
		}
		st.state.Replays[expKey] = memoryReplay{
			OwnerID: "user_1", ActorKey: "cookie:user_1", Action: memoryActionItemUpdate,
			Hash: strings.Repeat("b", 64), Status: 200, SealedBody: expSealed,
			Expires: now.Add(-time.Minute),
		}
		raw, err := json.Marshal(st.state)
		if err != nil {
			t.Fatalf("marshal reserve state: %v", err)
		}
		if len(raw) <= memoryOrdinaryManifestMax || len(raw) > maxMemoryManifest {
			t.Fatalf("test setup expected manifest in (28MiB, 32MiB], got %d bytes", len(raw))
		}
		if err := os.WriteFile(filepath.Join(cfg.MemoryDirectory, "manifest.json"), raw, 0600); err != nil {
			t.Fatalf("write reserve manifest: %v", err)
		}
		_ = st.close()

		// Reopening must succeed (using the 32MiB hard ceiling for startup prune), prune the expired replay, and preserve the item.
		reopened, err := openMemoryStore(cfg)
		if err != nil {
			t.Fatalf("startup failed for valid manifest in control reserve: %v", err)
		}
		defer reopened.close()
		if _, exists := reopened.state.Replays[expKey]; exists {
			t.Fatalf("expired replay should have been pruned on startup")
		}
		if reopened.content[itemID] != "reserve item body" {
			t.Fatalf("reserve item content lost on startup: %q", reopened.content[itemID])
		}
	})

	t.Run("R3_restart_gc_skips_unreferenced_blobs_until_manifest_dir_sync_succeeds", func(t *testing.T) {
		dir := t.TempDir()
		cfg := Config{
			StateFile:         filepath.Join(dir, "state.json"),
			MemoryDirectory:   filepath.Join(dir, "memories"),
			ResourceDirectory: filepath.Join(dir, "resources"),
			AdminToken:        strings.Repeat("k", 40),
			AllowedOrigins:    []string{"http://127.0.0.1:24002"},
			PublicOrigin:      "http://127.0.0.1:24002",
		}
		st, err := openMemoryStore(cfg)
		if err != nil {
			t.Fatalf("open initial: %v", err)
		}
		// Write a blob that becomes retired when manifest.json no longer references it (simulating post-rename dir sync failure).
		retiredBlob, err := st.writeBlob([]byte("retired body before restart"))
		if err != nil {
			t.Fatalf("write retired blob: %v", err)
		}
		// Also include an expired replay to test the startup save() path when manifest dir sync fails.
		expKey := "cookie:user_1:expired_r3"
		expSealed, err := st.sealReplay(expKey, []byte(`{"ok":true}`))
		if err != nil {
			t.Fatalf("seal replay: %v", err)
		}
		st.state.Replays[expKey] = memoryReplay{
			OwnerID: "user_1", ActorKey: "cookie:user_1", Action: memoryActionItemUpdate,
			Hash: strings.Repeat("d", 64), Status: 200, SealedBody: expSealed,
			Expires: time.Now().UTC().Add(-time.Minute),
		}
		if _, err := st.save(st.state, st.content, true); err != nil {
			t.Fatalf("save state: %v", err)
		}
		retiredPath := st.blobPath(retiredBlob)
		_ = st.close()

		failManifestDirSync := func(p string) error {
			if p == cfg.MemoryDirectory {
				return errors.New("injected startup manifest dir sync failure")
			}
			return nil
		}
		// Reopen 1 (with pruned=true and failing manifest dir sync): retired blob MUST remain on disk.
		r1, err := openMemoryStoreWithSync(cfg, failManifestDirSync)
		if err != nil {
			t.Fatalf("reopen 1 failed: %v", err)
		}
		if _, err := os.Stat(retiredPath); err != nil {
			_ = r1.close()
			t.Fatalf("retired blob deleted on startup despite failing save dir sync: %v", err)
		}
		_ = r1.close()

		// Reopen 2 (with pruned=false and failing manifest dir sync): explicit durability barrier fails, retired blob MUST STILL remain on disk.
		r2, err := openMemoryStoreWithSync(cfg, failManifestDirSync)
		if err != nil {
			t.Fatalf("reopen 2 failed: %v", err)
		}
		if _, err := os.Stat(retiredPath); err != nil {
			_ = r2.close()
			t.Fatalf("retired blob deleted on startup despite failing pre-GC manifest dir sync: %v", err)
		}
		_ = r2.close()

		// Reopen 3 (healthy manifest dir sync): durability barrier succeeds and retired blob IS now safely reclaimed.
		r3, err := openMemoryStoreWithSync(cfg, func(string) error { return nil })
		if err != nil {
			t.Fatalf("reopen 3 failed: %v", err)
		}
		defer r3.close()
		if _, err := os.Stat(retiredPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("retired blob should be GC'd once startup manifest dir sync succeeds, stat err=%v", err)
		}
	})
}
