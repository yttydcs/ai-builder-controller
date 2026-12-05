package agentplatform

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func memoryManifestRaw(t *testing.T, f *fixture) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(f.server.memories.directory, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// assertManifestSealed proves the manifest never stores plaintext (or an
// unencrypted base64 encoding) of memory bodies, token secrets or request bodies.
func assertManifestSealed(t *testing.T, raw []byte, forbidden ...string) {
	t.Helper()
	var decoded any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("manifest is not JSON: %v", err)
	}
	check := func(candidate []byte) {
		for _, needle := range forbidden {
			if bytes.Contains(candidate, []byte(needle)) {
				t.Fatalf("manifest leaked %q in %d bytes of data", needle, len(candidate))
			}
		}
	}
	var walk func(node any)
	walk = func(node any) {
		switch typed := node.(type) {
		case string:
			check([]byte(typed))
			if plain, err := base64.StdEncoding.DecodeString(typed); err == nil {
				check(plain)
			}
		case []any:
			for _, item := range typed {
				walk(item)
			}
		case map[string]any:
			for _, item := range typed {
				walk(item)
			}
		}
	}
	walk(decoded)
}

func memoryTokenCallKey(t *testing.T, f *fixture, secret, method, path string, body any, key string) (int, []byte) {
	t.Helper()
	var raw []byte
	if body != nil {
		var err error
		raw, err = json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
	}
	request := httptest.NewRequest(method, "http://controller"+path, bytes.NewReader(raw))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+secret)
	if key != "" {
		request.Header.Set("Idempotency-Key", key)
	}
	recorder := httptest.NewRecorder()
	f.server.ServeHTTP(recorder, request)
	return recorder.Code, recorder.Body.Bytes()
}

func memoryAccountRaw(t *testing.T, client *accountClient, method, path string, body any) (int, []byte, http.Header) {
	t.Helper()
	var raw []byte
	if body != nil {
		var err error
		raw, err = json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
	}
	request := httptest.NewRequest(method, "http://controller"+path, bytes.NewReader(raw))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-AIBuilder-Request", "1")
	request.AddCookie(client.cookie)
	request.Header.Set("X-CSRF-Token", client.csrf)
	request.Header.Set("Origin", "http://localhost:5173")
	request.Header.Set("Idempotency-Key", client.f.key())
	recorder := httptest.NewRecorder()
	client.f.server.ServeHTTP(recorder, request)
	return recorder.Code, recorder.Body.Bytes(), recorder.Result().Header
}

func TestMemoryReplayReceiptsAreSealedAndPurged(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "sealed-owner@example.test", "bootstrap", "")
	const body = "绝密正文 SECRET-BODY-9977 生产密码"
	createBody := memoryItemBody("global", "", "密封标题", "密封摘要", body, nil)
	itemKey := f.key()
	status, value := owner.withKey("POST", "/api/v1/memory/items", createBody, itemKey)
	expect(t, status, 201, value)
	id := value["item"].(map[string]any)["id"].(string)

	tokenBody := map[string]any{"name": "Sealed Token", "mode": "write", "allScopes": true, "includeGlobal": true}
	tokenKey := f.key()
	status, value = owner.withKey("POST", "/api/v1/memory/tokens", tokenBody, tokenKey)
	expect(t, status, 201, value)
	tokenID := value["token"].(map[string]any)["id"].(string)
	secret := value["secret"].(string)

	assertManifestSealed(t, memoryManifestRaw(t, f), body, "SECRET-BODY-9977", secret)

	// Revoking the token must purge the creation receipt, so the same key can never
	// hand out the plaintext secret again.
	status, value = owner.request("POST", "/api/v1/memory/tokens/"+tokenID+"/revoke", map[string]any{})
	expect(t, status, 200, value)
	status, value = owner.withKey("POST", "/api/v1/memory/tokens", tokenBody, tokenKey)
	if status == 201 {
		// The receipt was purged, so a retry behaves like a fresh request: it must
		// mint a new token and must never return the revoked token's secret.
		if value["secret"] == secret {
			t.Fatal("revoked token creation replay returned the old plaintext secret")
		}
		if value["token"].(map[string]any)["id"] == tokenID {
			t.Fatal("revoked token creation replay recreated the revoked token id")
		}
	} else if code := errorCode(value); code != "TOKEN_REVOKED" && code != "NOT_FOUND" {
		t.Fatalf("revoked token replay code=%s value=%v", code, value)
	}
	f.server.memories.mu.Lock()
	for _, replay := range f.server.memories.state.Replays {
		if replay.Action == memoryActionTokenCreate && replay.TokenID == tokenID {
			f.server.memories.mu.Unlock()
			t.Fatal("revocation kept the token creation receipt")
		}
		if replay.ActorKey == "token:"+tokenID {
			f.server.memories.mu.Unlock()
			t.Fatal("revocation kept receipts issued through the revoked credential")
		}
	}
	f.server.memories.mu.Unlock()
	assertManifestSealed(t, memoryManifestRaw(t, f), secret)

	// The item receipt still replays while the item exists.
	status, value = owner.withKey("POST", "/api/v1/memory/items", createBody, itemKey)
	expect(t, status, 201, value)
	if value["item"].(map[string]any)["id"] != id {
		t.Fatal("replay of an existing item did not return the original item")
	}

	status, value = owner.request("POST", "/api/v1/memory/items/"+id+"/delete", map[string]any{"expectedVersion": 1, "permanent": true})
	expect(t, status, 200, value)
	f.server.memories.mu.Lock()
	for _, replay := range f.server.memories.state.Replays {
		if replay.ItemID == id {
			f.server.memories.mu.Unlock()
			t.Fatal("permanent delete kept a replay receipt for the deleted item")
		}
	}
	f.server.memories.mu.Unlock()
	// Replaying the old create request must never resurrect the deleted item.
	status, value = owner.withKey("POST", "/api/v1/memory/items", createBody, itemKey)
	if status == 201 {
		// The receipt was purged, so a retry is a brand new request: it may create a
		// fresh item from the caller's own payload, but never the deleted one.
		if value["item"].(map[string]any)["id"] == id {
			t.Fatalf("permanent delete was bypassed by an old replay: %v", value)
		}
	} else if code := errorCode(value); code != "NOT_FOUND" {
		t.Fatalf("deleted item replay code=%s value=%v", code, value)
	}
	assertManifestSealed(t, memoryManifestRaw(t, f), body)
}

func TestMemoryReplayIsCredentialScoped(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "scope-replay@example.test", "bootstrap", "")
	key := f.key()
	body := memoryItemBody("global", "", "凭据隔离", "凭据隔离", "同一幂等键的内容。", nil)
	status, value := owner.withKey("POST", "/api/v1/memory/items", body, key)
	expect(t, status, 201, value)
	cookieID := value["item"].(map[string]any)["id"].(string)

	_, first := owner.memoryToken(map[string]any{"name": "First", "mode": "write", "allScopes": true, "includeGlobal": true})
	_, second := owner.memoryToken(map[string]any{"name": "Second", "mode": "write", "allScopes": true, "includeGlobal": true})

	status, raw := memoryTokenCallKey(t, f, first, "POST", "/api/v1/memory/items", body, key)
	expect(t, status, 201, memoryDecode(t, raw))
	tokenItemID := memoryDecode(t, raw)["item"].(map[string]any)["id"].(string)
	if tokenItemID == cookieID {
		t.Fatal("a memory token replayed a cookie receipt across credentials")
	}
	// A second token reusing the same key must also create its own item.
	status, raw = memoryTokenCallKey(t, f, second, "POST", "/api/v1/memory/items", body, key)
	expect(t, status, 201, memoryDecode(t, raw))
	if secondID := memoryDecode(t, raw)["item"].(map[string]any)["id"].(string); secondID == cookieID || secondID == tokenItemID {
		t.Fatal("two tokens shared one idempotency receipt")
	}
	// Retrying within the same credential still deduplicates.
	status, raw = memoryTokenCallKey(t, f, first, "POST", "/api/v1/memory/items", body, key)
	expect(t, status, 201, memoryDecode(t, raw))
	if replayID := memoryDecode(t, raw)["item"].(map[string]any)["id"].(string); replayID != tokenItemID {
		t.Fatalf("same-credential retry was not deduplicated: %s != %s", replayID, tokenItemID)
	}
}

func TestMemoryArchiveCannotBypassDeletePermission(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "archive-owner@example.test", "bootstrap", "")
	project := owner.project("Archive")
	viewer := newAccount(f, "archive-viewer@example.test", "register", owner.invite(project, "viewer", "archive-viewer@example.test"))
	item := memoryCreated(t, owner, memoryItemBody("project", project, "归档目标", "归档目标", "归档正文。", nil))
	id := item["id"].(string)

	_, noDelete := owner.memoryToken(map[string]any{"name": "No delete", "mode": "write", "allScopes": true, "includeGlobal": true})
	status, value := memoryTokenCall(t, f, noDelete, "POST", "/api/v1/memory/items/"+id, map[string]any{
		"expectedVersion": 1, "title": "归档目标", "summary": "归档目标", "content": "归档正文。", "status": "archived",
	})
	expect(t, status, 403, value)
	if code := errorCode(value); code != "MEMORY_TOKEN_DELETE_DENIED" {
		t.Fatalf("archived update bypassed allowDelete=false: %s %v", code, value)
	}
	status, value = viewer.request("POST", "/api/v1/memory/items/"+id, map[string]any{
		"expectedVersion": 1, "title": "归档目标", "summary": "归档目标", "content": "归档正文。", "status": "archived",
	})
	expect(t, status, 403, value)
	if code := errorCode(value); code != "PROJECT_READ_ONLY" {
		t.Fatalf("viewer archived update code=%s", code)
	}

	// MCP memory_save must reject "archived" outright.
	_, secret := owner.memoryToken(map[string]any{"name": "MCP", "mode": "write", "allScopes": true, "includeGlobal": true, "allowDelete": true})
	status, raw := memoryTokenCallKey(t, f, secret, "POST", "/api/v1/mcp/memory", map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "memory_save", "arguments": map[string]any{
			"scope": "project", "projectId": project, "title": "MCP 归档", "summary": "MCP 归档", "content": "MCP 归档。", "status": "archived",
		}},
	}, "")
	if status != 200 || !strings.Contains(string(raw), "-32602") {
		t.Fatalf("MCP memory_save status=archived must be -32602, got %d %s", status, raw)
	}

	// The owner can still archive through the dedicated update path.
	status, value = owner.request("POST", "/api/v1/memory/items/"+id, map[string]any{
		"expectedVersion": 1, "title": "归档目标", "summary": "归档目标", "content": "归档正文。", "status": "archived",
	})
	expect(t, status, 200, value)
	if value["item"].(map[string]any)["status"] != "archived" {
		t.Fatalf("owner archiving failed: %v", value)
	}
}

func TestMemoryTagUpdatesDoNotPanic(t *testing.T) {
	if tagsEqual([]string{"a", "b"}, []string{"a"}) {
		t.Fatal("shorter tag list must not compare equal")
	}
	if tagsEqual([]string{"a"}, []string{"a", "b"}) {
		t.Fatal("longer tag list must not compare equal")
	}
	if !tagsEqual(nil, []string{}) {
		t.Fatal("nil and empty tag lists are equal")
	}
	if !tagsEqual([]string{"a", "b"}, []string{"a", "b"}) {
		t.Fatal("identical tag lists must compare equal")
	}
	f := setup(t)
	owner := newAccount(f, "tags-owner@example.test", "bootstrap", "")
	item := memoryCreated(t, owner, memoryItemBody("global", "", "标签条目", "标签摘要", "标签内容 1", map[string]any{"tags": []string{"a", "b"}}))
	id := item["id"].(string)
	status, value := owner.request("POST", "/api/v1/memory/items/"+id, map[string]any{
		"expectedVersion": 1, "title": "标签条目", "summary": "标签摘要", "content": "标签内容 1", "tags": []string{"a"},
	})
	expect(t, status, 200, value)
	if tags := value["item"].(map[string]any)["tags"].([]any); len(tags) != 1 || tags[0] != "a" {
		t.Fatalf("tag shrinkage failed: %v", tags)
	}
	status, value = owner.request("POST", "/api/v1/memory/items/"+id, map[string]any{
		"expectedVersion": 2, "title": "标签条目", "summary": "标签摘要", "content": "标签内容 1", "tags": []string{},
	})
	expect(t, status, 200, value)
	if tags := value["item"].(map[string]any)["tags"].([]any); len(tags) != 0 {
		t.Fatalf("tag clearing failed: %v", tags)
	}
	// Omitting tags entirely must not panic either.
	status, value = owner.request("POST", "/api/v1/memory/items/"+id, map[string]any{
		"expectedVersion": 3, "title": "标签条目", "summary": "标签摘要", "content": "标签内容 2",
	})
	expect(t, status, 200, value)
}

func TestMemoryReplayCapacityReservesControlPlane(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "capacity@example.test", "bootstrap", "")
	store := f.server.memories
	now := f.server.now()
	sealed, err := store.sealReplay("cookie:filler:key", []byte(`{"ok":true}`))
	if err != nil {
		t.Fatal(err)
	}
	store.mu.Lock()
	for index := 0; index < memoryMaxControlReplays-1; index++ {
		filler := fmt.Sprintf("user_filler%06d", index)
		actor := "cookie:" + filler
		store.state.Replays[fmt.Sprintf("%s:k%d", actor, index)] = memoryReplay{
			OwnerID: filler, ActorKey: actor, Action: memoryActionItemUpdate, Hash: digest([]byte("filler")),
			Status: 200, SealedBody: sealed, Expires: now.Add(time.Hour),
		}
	}
	store.mu.Unlock()

	token, _ := owner.memoryToken(map[string]any{"name": "Cleanup", "mode": "write", "allScopes": true, "includeGlobal": true})
	tokenID := token["id"].(string)
	status, value := owner.withKey("POST", "/api/v1/memory/tokens/"+tokenID+"/revoke", map[string]any{}, f.key())
	expect(t, status, 200, value)

	store.mu.Lock()
	total := len(store.state.Replays)
	revokeReceipt := false
	for _, replay := range store.state.Replays {
		if replay.Action == memoryActionTokenRevoke && replay.TokenID == tokenID {
			revokeReceipt = true
		}
	}
	store.mu.Unlock()
	if !revokeReceipt {
		t.Fatal("token revocation did not record a control-plane receipt")
	}
	if total > memoryMaxControlReplays {
		t.Fatalf("replay receipts exceeded the control-plane reserve: %d", total)
	}

	// Ordinary writes keep working and stay bounded per account.
	store.mu.Lock()
	for index := 0; index < memoryMaxReplaysPerUser+200; index++ {
		actor := "cookie:" + owner.userID
		store.state.Replays[fmt.Sprintf("%s:bulk%d", actor, index)] = memoryReplay{
			OwnerID: owner.userID, ActorKey: actor, Action: memoryActionItemCreate, Hash: digest([]byte("bulk")),
			Status: 201, SealedBody: sealed, Expires: now.Add(time.Duration(index) * time.Minute),
		}
	}
	store.mu.Unlock()
	status, value = owner.withKey("POST", "/api/v1/memory/items", memoryItemBody("global", "", "容量条目", "容量条目", "容量正文。", nil), f.key())
	expect(t, status, 201, value)
	store.mu.Lock()
	owned := 0
	for _, replay := range store.state.Replays {
		if replay.OwnerID == owner.userID && !memoryControlAction(replay.Action) {
			owned++
		}
	}
	total = len(store.state.Replays)
	store.mu.Unlock()
	if owned > memoryMaxReplaysPerUser {
		t.Fatalf("per-account receipts exceeded the bound: %d", owned)
	}
	if total > memoryMaxControlReplays {
		t.Fatalf("manifest receipts exceeded the hard reserve: %d", total)
	}
}

func TestMemoryRevokedTokensArePruned(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "prune-owner@example.test", "bootstrap", "")
	store := f.server.memories
	stale := f.server.now().Add(-40 * 24 * time.Hour)
	recent := f.server.now().Add(-2 * time.Hour)
	store.mu.Lock()
	for index := 0; index < 100; index++ {
		id := fmt.Sprintf("memtok_%032x", index+1)
		stamp := recent
		if index < 70 {
			stamp = stale
		}
		store.state.Tokens[id] = memoryTokenRecord{
			Token:   MemoryToken{ID: id, Name: "Old", Prefix: "amem_0000000", Mode: "write", AllScopes: true, IncludeGlobal: true, CreatedAt: stale, RevokedAt: &stamp},
			OwnerID: owner.userID,
			Hash:    digest([]byte(id)),
		}
	}
	store.mu.Unlock()
	owner.memoryToken(map[string]any{"name": "Fresh", "mode": "write", "allScopes": true, "includeGlobal": true})
	store.mu.Lock()
	revoked := 0
	for _, record := range store.state.Tokens {
		if record.OwnerID == owner.userID && record.Token.RevokedAt != nil {
			if record.Token.RevokedAt.Before(f.server.now().Add(-memoryRevokedTokenRetention)) {
				store.mu.Unlock()
				t.Fatal("stale revoked token was not pruned")
			}
			revoked++
		}
	}
	store.mu.Unlock()
	if revoked > memoryMaxRevokedPerUser {
		t.Fatalf("revoked tokens were not bounded: %d", revoked)
	}
	if revoked == 0 {
		t.Fatal("fresh revocations must be retained for auditability")
	}
}

func TestMemoryFullSizeReadsAndEnvelopeBudget(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "big-read@example.test", "bootstrap", "")
	content := strings.Repeat("记", 21845) + "x"
	if len(content) != 65536 {
		t.Fatalf("fixture content is %d bytes", len(content))
	}
	item := memoryCreated(t, owner, memoryItemBody("global", "", "最大条目", "最大条目", content, nil))
	id := item["id"].(string)

	status, raw, _ := memoryAccountRaw(t, owner, "POST", "/api/v1/memory/items/batch-read", map[string]any{"ids": []string{id}})
	expect(t, status, 200, memoryDecode(t, raw))
	payload := memoryDecode(t, raw)
	if payload["truncated"] != false || len(payload["items"].([]any)) != 1 {
		t.Fatalf("default batch read budget dropped a 64KiB item: %v", payload["truncated"])
	}
	if got := payload["items"].([]any)[0].(map[string]any)["content"].(string); got != content {
		t.Fatal("default batch read did not return the full body")
	}
	if len(raw) > memoryReadBudgetDef {
		t.Fatalf("default batch read response was %d bytes, above the default budget", len(raw))
	}

	status, raw, _ = memoryAccountRaw(t, owner, "POST", "/api/v1/memory/items/batch-read", map[string]any{"ids": []string{id, "mem_00000000000000000000000000000001"}, "budgetBytes": 1024})
	expect(t, status, 200, memoryDecode(t, raw))
	if len(raw) > 1024 {
		t.Fatalf("budgetBytes was not enforced over the full response: %d bytes", len(raw))
	}
	if payload := memoryDecode(t, raw); payload["truncated"] != true {
		t.Fatalf("a tiny budget must report truncation: %v", payload)
	}

	_, secret := owner.memoryToken(map[string]any{"name": "MCP", "mode": "write", "allScopes": true, "includeGlobal": true})
	status, raw = memoryTokenCallKey(t, f, secret, "POST", "/api/v1/mcp/memory", map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": "memory_read", "arguments": map[string]any{"ids": []string{id}}},
	}, "")
	expect(t, status, 200, memoryDecode(t, raw))
	result := memoryDecode(t, raw)["result"].(map[string]any)
	structured := result["structuredContent"].(map[string]any)
	if len(structured["items"].([]any)) != 1 || structured["truncated"] != false {
		t.Fatalf("MCP memory_read dropped a 64KiB item: %v", structured["truncated"])
	}
	status, raw = memoryTokenCallKey(t, f, secret, "POST", "/api/v1/mcp/memory", map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": "memory_read", "arguments": map[string]any{"ids": []string{id}, "budgetBytes": 1024}},
	}, "")
	if status != 200 || !strings.Contains(string(raw), `"truncated":true`) {
		t.Fatalf("MCP memory_read tiny budget was not applied: %d %s", status, raw)
	}
	status, raw = memoryTokenCallKey(t, f, secret, "POST", "/api/v1/mcp/memory", map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": "memory_read", "arguments": map[string]any{"ids": []string{id}, "budgetBytes": 999}},
	}, "")
	if status != 200 || !strings.Contains(string(raw), "-32602") {
		t.Fatalf("out-of-range MCP budgetBytes must be -32602: %d %s", status, raw)
	}
}

func TestMemoryAuthorizationGenerationRefreshesSnapshot(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "generation-owner@example.test", "bootstrap", "")
	project := owner.project("Generation")
	editor := newAccount(f, "generation-editor@example.test", "register", owner.invite(project, "editor", "generation-editor@example.test"))
	item := memoryCreated(t, owner, memoryItemBody("project", project, "代际条目", "代际摘要", "代际正文。", nil))
	id := item["id"].(string)

	stale, err := f.server.memoryAccessSnapshot(editor.userID, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	generation := stale.generation
	status, value := owner.request("POST", "/api/v1/projects/"+project+"/members/"+editor.userID+"/remove", map[string]any{})
	expect(t, status, 200, value)
	if f.server.authGeneration.Load() == generation {
		t.Fatal("removing a project member did not bump authGeneration")
	}
	_, err = memoryGuarded(f.server, stale, func(a *memoryAccess) (any, error) {
		return f.server.memoryItemPayload(a, id)
	})
	var declared *apiError
	if !errors.As(err, &declared) || declared.status != 404 {
		t.Fatalf("stale authorization snapshot was not refreshed: %v", err)
	}
}

func TestMemoryGlobalQuotaIsPartitionedPerAccount(t *testing.T) {
	f := setup(t)
	first := newAccount(f, "quota-first@example.test", "bootstrap", "")
	second := newAccount(f, "quota-second@example.test", "register", first.invite(first.project("Quota"), "editor", "quota-second@example.test"))
	f.server.memories.limits.MaxItemsPerScope = 2
	for index := 0; index < 2; index++ {
		memoryCreated(t, first, memoryItemBody("global", "", fmt.Sprintf("账号一 %d", index), "账号一", "账号一的内容。", nil))
		memoryCreated(t, second, memoryItemBody("global", "", fmt.Sprintf("账号二 %d", index), "账号二", "账号二的内容。", nil))
	}
	status, value := first.request("POST", "/api/v1/memory/items", memoryItemBody("global", "", "账号一溢出", "账号一", "溢出。", nil))
	expect(t, status, 507, value)
	status, value = second.request("POST", "/api/v1/memory/items", memoryItemBody("global", "", "账号二溢出", "账号二", "溢出。", nil))
	expect(t, status, 507, value)
}

func TestMemoryPinnedOnlyUpdateAdvancesVersion(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "pin-owner@example.test", "bootstrap", "")
	item := memoryCreated(t, owner, memoryItemBody("global", "", "置顶条目", "置顶摘要", "置顶正文。", nil))
	id := item["id"].(string)
	status, value := owner.request("POST", "/api/v1/memory/items/"+id, map[string]any{
		"expectedVersion": 1, "title": "置顶条目", "summary": "置顶摘要", "content": "置顶正文。", "pinned": true,
	})
	expect(t, status, 200, value)
	updated := value["item"].(map[string]any)
	if updated["version"].(float64) != 2 {
		t.Fatalf("pinned-only update did not advance the version: %v", updated["version"])
	}
	if updated["historyCount"].(float64) != 0 {
		t.Fatalf("pinned-only update must not create a history snapshot: %v", updated["historyCount"])
	}
	status, value = owner.request("POST", "/api/v1/memory/items/"+id, map[string]any{
		"expectedVersion": 1, "title": "置顶条目", "summary": "置顶摘要", "content": "置顶正文。",
	})
	expect(t, status, 409, value)
	status, value = owner.request("POST", "/api/v1/memory/items/"+id, map[string]any{
		"expectedVersion": 2, "title": "置顶条目", "summary": "置顶摘要", "content": "置顶正文 v2。",
	})
	expect(t, status, 200, value)
	if value["item"].(map[string]any)["historyCount"].(float64) != 1 {
		t.Fatalf("content update must snapshot history: %v", value)
	}
}

func TestMemorySearchFoldingIdentifiersAndTermFrequency(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "fold-owner@example.test", "bootstrap", "")
	full := memoryCreated(t, owner, memoryItemBody("global", "", "全角条目", "全角摘要", "服务监听端口 8080，参考 ﬁle 与 ＦＩＬＥ 配置。", nil))
	repeated := memoryCreated(t, owner, memoryItemBody("global", "", "词频条目", "词频摘要", "needle needle needle filler filler filler", nil))
	single := memoryCreated(t, owner, memoryItemBody("global", "", "单次条目", "单次摘要", "needle filler filler filler filler filler", nil))
	search := func(query string) []any {
		t.Helper()
		status, value := owner.request("POST", "/api/v1/memory/search", map[string]any{"query": query})
		expect(t, status, 200, value)
		return value["hits"].([]any)
	}
	for _, query := range []string{"８０８０", "ﬁle", "ＦＩＬＥ"} {
		hits := search(query)
		if len(hits) == 0 || hits[0].(map[string]any)["item"].(map[string]any)["id"] != full["id"] {
			t.Fatalf("folded query %q did not hit the fullwidth/ligature item: %v", query, hits)
		}
	}
	hits := search("needle")
	if len(hits) < 2 {
		t.Fatalf("term frequency search returned %d hits", len(hits))
	}
	if first := hits[0].(map[string]any)["item"].(map[string]any)["id"]; first != repeated["id"] {
		t.Fatalf("higher term frequency must rank first, got %v (single=%v)", first, single["id"])
	}
}

func TestMemoryMCPStrictProtocolCompliance(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "strict-mcp@example.test", "bootstrap", "")
	_, secret := owner.memoryToken(map[string]any{"name": "Strict", "mode": "write", "allScopes": true, "includeGlobal": true, "allowDelete": true})
	call := func(payload any) (int, []byte) {
		t.Helper()
		return memoryTokenCallKey(t, f, secret, "POST", "/api/v1/mcp/memory", payload, "")
	}
	rpcError := func(payload any, want int) {
		t.Helper()
		status, raw := call(payload)
		if status != 200 {
			t.Fatalf("status=%d body=%s", status, raw)
		}
		value := memoryDecode(t, raw)
		errorValue, ok := value["error"].(map[string]any)
		if !ok {
			t.Fatalf("expected JSON-RPC error %d, got %v", want, value)
		}
		if code := errorValue["code"].(float64); int(code) != want {
			t.Fatalf("expected JSON-RPC error %d, got %v", want, errorValue)
		}
	}
	for _, payload := range []any{
		map[string]any{},
		map[string]any{"jsonrpc": "1.0", "id": 1, "method": "ping"},
		map[string]any{"jsonrpc": "2.0", "id": 1},
		map[string]any{"jsonrpc": "2.0", "id": 1, "method": 5},
		map[string]any{"jsonrpc": "2.0", "id": nil, "method": "ping"},
		map[string]any{"jsonrpc": "2.0", "id": true, "method": "ping"},
		map[string]any{"jsonrpc": "2.0", "id": map[string]any{"a": 1}, "method": "ping"},
		map[string]any{"jsonrpc": "2.0", "id": []any{1}, "method": "ping"},
		map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping", "params": []any{}},
	} {
		rpcError(payload, -32600)
	}
	// An empty body is a parse error, distinct from a structurally invalid request.
	status, raw := call(nil)
	if status != 200 || !strings.Contains(string(raw), "-32700") {
		t.Fatalf("empty MCP body must be -32700, got %d %s", status, raw)
	}
	// Valid notification and notification-only batch answer 202 with no body.
	status, raw = call(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})
	if status != 202 || len(bytes.TrimSpace(raw)) != 0 {
		t.Fatalf("notification must be 202 empty, got %d %q", status, raw)
	}
	status, raw = call([]any{
		map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"},
		map[string]any{"jsonrpc": "2.0", "method": "ping"},
	})
	if status != 202 || len(bytes.TrimSpace(raw)) != 0 {
		t.Fatalf("notification-only batch must be 202 empty, got %d %q", status, raw)
	}
	// Empty and oversized batches are invalid requests.
	status, raw = call([]any{})
	if status != 200 || !strings.Contains(string(raw), "-32600") {
		t.Fatalf("empty batch must be -32600, got %d %s", status, raw)
	}
	oversized := make([]any, mcpMaxBatchEntries+1)
	for index := range oversized {
		oversized[index] = map[string]any{"jsonrpc": "2.0", "method": "ping"}
	}
	status, raw = call(oversized)
	if status != 200 || !strings.Contains(string(raw), "-32600") {
		t.Fatalf("oversized batch must be -32600, got %d %s", status, raw)
	}
	// Mixed batch returns only the requests that carried an id.
	status, raw = call([]any{
		map[string]any{"jsonrpc": "2.0", "id": "a", "method": "ping"},
		map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"},
		map[string]any{"jsonrpc": "2.0", "id": "b", "method": "ping"},
	})
	if status != 200 {
		t.Fatalf("mixed batch status=%d body=%s", status, raw)
	}
	var batch []map[string]any
	if err := json.Unmarshal(raw, &batch); err != nil {
		t.Fatalf("batch response is not an array: %s", raw)
	}
	if len(batch) != 2 || batch[0]["id"] != "a" || batch[1]["id"] != "b" {
		t.Fatalf("mixed batch responses are wrong: %v", batch)
	}
	// Protocol version negotiation.
	status, raw = call(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{"protocolVersion": "2025-03-26", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "test-client", "version": "1.0"}}})
	expect(t, status, 200, memoryDecode(t, raw))
	if version := memoryDecode(t, raw)["result"].(map[string]any)["protocolVersion"]; version != "2025-03-26" {
		t.Fatalf("previous protocol version was not negotiated: %v", version)
	}
	status, raw = call(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{"protocolVersion": "1999-01-01", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "test-client", "version": "1.0"}}})
	expect(t, status, 200, memoryDecode(t, raw))
	if version := memoryDecode(t, raw)["result"].(map[string]any)["protocolVersion"]; version != "2025-06-18" {
		t.Fatalf("unknown protocol version must default to the latest: %v", version)
	}
	// Strict tools/call decoding.
	tool := func(name string, arguments any) (int, []byte) {
		t.Helper()
		return call(map[string]any{"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": map[string]any{"name": name, "arguments": arguments}})
	}
	for _, bad := range []struct {
		name      string
		arguments any
	}{
		{"memory_list_scopes", map[string]any{"extra": true}},
		{"memory_list_scopes", []any{}},
		{"memory_index", map[string]any{"limit": 0}},
		{"memory_index", map[string]any{"limit": 201}},
		{"memory_index", map[string]any{"unknown": "x"}},
		{"memory_read", map[string]any{"ids": []string{}}},
		{"memory_read", map[string]any{"ids": []string{"mem_x"}, "budgetBytes": 100}},
		{"memory_search", map[string]any{"query": "端口", "limit": 51}},
		{"memory_save", map[string]any{"scope": "global", "title": "t", "summary": "s", "content": "c", "status": "archived"}},
		{"memory_save", map[string]any{"scope": "global", "title": "t", "summary": "s", "content": "c", "unexpected": 1}},
		{"memory_delete", map[string]any{"id": "mem_0123456789abcdef0123456789abcdef"}},
	} {
		status, raw := tool(bad.name, bad.arguments)
		if status != 200 || !strings.Contains(string(raw), "-32602") {
			t.Fatalf("%s %v must be -32602, got %d %s", bad.name, bad.arguments, status, raw)
		}
	}
	// memory_index honours the requested limit.
	for index := 0; index < 5; index++ {
		memoryCreated(t, owner, memoryItemBody("global", "", fmt.Sprintf("索引 %d", index), "索引条目", "索引正文。", nil))
	}
	status, raw = tool("memory_index", map[string]any{"limit": 2})
	expect(t, status, 200, memoryDecode(t, raw))
	indexed := memoryDecode(t, raw)["result"].(map[string]any)["structuredContent"].(map[string]any)
	if len(indexed["items"].([]any)) != 2 {
		t.Fatalf("memory_index ignored limit=2: %d items", len(indexed["items"].([]any)))
	}
	if indexed["truncated"] != true {
		t.Fatal("memory_index must report truncation when limit clips the catalog")
	}
}

func TestMemoryTokenScopeCreationAndGlobalCapabilities(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "capability-owner@example.test", "bootstrap", "")
	project := owner.project("Capability")
	status, value := owner.request("POST", "/api/v1/memory/tokens", map[string]any{"name": "All projects", "mode": "write", "allScopes": true, "includeGlobal": false})
	expect(t, status, 201, value)
	status, value = owner.request("POST", "/api/v1/memory/tokens", map[string]any{"name": "No scope", "mode": "write", "allScopes": false, "includeGlobal": false})
	expect(t, status, 400, value)
	status, value = owner.request("POST", "/api/v1/memory/tokens", map[string]any{"name": "Global only", "mode": "write", "allScopes": false, "includeGlobal": true})
	expect(t, status, 201, value)
	status, value = owner.request("POST", "/api/v1/memory/tokens", map[string]any{"name": "Project only", "mode": "write", "allScopes": false, "includeGlobal": false, "projectIds": []string{project}})
	expect(t, status, 201, value)

	_, noDelete := owner.memoryToken(map[string]any{"name": "Global no delete", "mode": "write", "allScopes": true, "includeGlobal": true})
	status, value = memoryTokenCall(t, f, noDelete, "GET", "/api/v1/memory/scopes", nil)
	expect(t, status, 200, value)
	global := value["scopes"].([]any)[0].(map[string]any)
	if global["canWrite"] != true || global["canDelete"] != false {
		t.Fatalf("global scope must reflect allowDelete=false: %v", global)
	}
	_, deleter := owner.memoryToken(map[string]any{"name": "Global delete", "mode": "write", "allScopes": true, "includeGlobal": true, "allowDelete": true})
	status, value = memoryTokenCall(t, f, deleter, "GET", "/api/v1/memory/scopes", nil)
	expect(t, status, 200, value)
	if global := value["scopes"].([]any)[0].(map[string]any); global["canDelete"] != true {
		t.Fatalf("global scope with allowDelete=true lost canDelete: %v", global)
	}
	_, reader := owner.memoryToken(map[string]any{"name": "Read", "mode": "read", "allScopes": true, "includeGlobal": true})
	status, value = memoryTokenCall(t, f, reader, "GET", "/api/v1/memory/scopes", nil)
	expect(t, status, 200, value)
	if global := value["scopes"].([]any)[0].(map[string]any); global["canWrite"] != false || global["canDelete"] != false {
		t.Fatalf("read token must not gain write/delete capability: %v", global)
	}
}
