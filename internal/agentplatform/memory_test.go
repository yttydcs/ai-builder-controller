package agentplatform

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

func memoryItemBody(scope, projectID, title, summary, content string, extra map[string]any) map[string]any {
	body := map[string]any{"scope": scope, "title": title, "summary": summary, "content": content}
	if projectID != "" {
		body["projectId"] = projectID
	}
	for key, value := range extra {
		body[key] = value
	}
	return body
}

func memoryUpdateBody(title, summary, content string, version int) map[string]any {
	return map[string]any{"title": title, "summary": summary, "content": content, "expectedVersion": version}
}

func memoryCreated(t *testing.T, client *accountClient, body map[string]any) map[string]any {
	t.Helper()
	status, value := client.request("POST", "/api/v1/memory/items", body)
	expect(t, status, 201, value)
	return value["item"].(map[string]any)
}

func memoryCallRaw(f *fixture, secret, method, path string, body any) (int, []byte, http.Header) {
	f.t.Helper()
	var raw []byte
	if body != nil {
		var err error
		raw, err = json.Marshal(body)
		if err != nil {
			f.t.Fatal(err)
		}
	}
	request := httptest.NewRequest(method, "http://controller"+path, bytes.NewReader(raw))
	request.Header.Set("Content-Type", "application/json")
	if secret != "" {
		request.Header.Set("Authorization", "Bearer "+secret)
	}
	w := httptest.NewRecorder()
	f.server.ServeHTTP(w, request)
	return w.Code, w.Body.Bytes(), w.Result().Header
}

func memoryDecode(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var value map[string]any
	if err := json.Unmarshal(raw, &value); err != nil {
		t.Fatalf("non-JSON memory response: %s", string(raw))
	}
	return value
}

func memoryTokenCall(t *testing.T, f *fixture, secret, method, path string, body any) (int, map[string]any) {
	t.Helper()
	status, raw, _ := memoryCallRaw(f, secret, method, path, body)
	return status, memoryDecode(t, raw)
}

func (c *accountClient) memoryToken(body map[string]any) (map[string]any, string) {
	c.f.t.Helper()
	status, value := c.request("POST", "/api/v1/memory/tokens", body)
	expect(c.f.t, status, 201, value)
	return value["token"].(map[string]any), value["secret"].(string)
}

func memoryBlobs(t *testing.T, f *fixture) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(f.server.memories.directory, "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

func errorCode(value map[string]any) string {
	errorValue, ok := value["error"].(map[string]any)
	if !ok {
		return ""
	}
	code, _ := errorValue["code"].(string)
	return code
}

func TestMemoryEncryptedStoragePersistenceAndRestart(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "memory-owner@example.test", "bootstrap", "")
	item := memoryCreated(t, owner, memoryItemBody("global", "", "部署笔记", "生产端口与路径", "生产端口 8080，配置在 C:\\work\\config.yaml 中，标识 ResourceSync_Worker。", map[string]any{"tags": []string{"Deploy", "OPS"}, "pinned": true}))
	id := item["id"].(string)
	if item["version"].(float64) != 1 || item["scope"] != "global" || item["pinned"] != true {
		t.Fatalf("unexpected created item: %v", item)
	}
	tags := item["tags"].([]any)
	if len(tags) != 2 || tags[0] != "deploy" || tags[1] != "ops" {
		t.Fatalf("tags were not normalized: %v", tags)
	}
	manifest, err := os.ReadFile(filepath.Join(f.server.memories.directory, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"ResourceSync_Worker", "config.yaml"} {
		if bytes.Contains(manifest, []byte(secret)) {
			t.Fatalf("manifest leaked plaintext %q", secret)
		}
	}
	blobs := memoryBlobs(t, f)
	if len(blobs) != 1 {
		t.Fatalf("expected one encrypted blob, got %v", blobs)
	}
	ciphertext, err := os.ReadFile(filepath.Join(f.server.memories.directory, "blobs", blobs[0]))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(ciphertext, []byte("8080")) || !strings.HasPrefix(blobs[0], "blob_") {
		t.Fatal("memory body was not stored as an authenticated encrypted blob")
	}
	if _, err := os.Stat(filepath.Join(f.server.memories.directory, "memories.lock")); err != nil {
		t.Fatal("memory lock file missing")
	}
	directory := f.server.memories.directory
	f.restart()
	if f.server.memories.directory != directory {
		t.Fatal("memory directory was not derived from the state file")
	}
	status, value := owner.request("GET", "/api/v1/memory/items/"+id, nil)
	expect(t, status, 200, value)
	reloaded := value["item"].(map[string]any)
	if !strings.Contains(reloaded["content"].(string), "8080") || reloaded["historyCount"].(float64) != 0 {
		t.Fatalf("restart lost memory content: %v", reloaded)
	}
	status, value = owner.request("POST", "/api/v1/memory/search", map[string]any{"query": "部署端口"})
	expect(t, status, 200, value)
	hits := value["hits"].([]any)
	if len(hits) != 1 || hits[0].(map[string]any)["item"].(map[string]any)["id"] != id {
		t.Fatalf("restart did not rebuild the Chinese search index: %v", hits)
	}
	status, value = owner.request("GET", "/api/v1/memory/scopes", nil)
	expect(t, status, 200, value)
	scopes := value["scopes"].([]any)
	if len(scopes) != 1 || scopes[0].(map[string]any)["name"] != "全局记忆" || scopes[0].(map[string]any)["activeCount"].(float64) != 1 {
		t.Fatalf("unexpected scopes payload: %v", scopes)
	}
}

func TestMemoryProjectRoleMatrixAndLiveRevocation(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "role-owner@example.test", "bootstrap", "")
	project := owner.project("Alpha")
	other := owner.project("Beta")
	editor := newAccount(f, "role-editor@example.test", "register", owner.invite(project, "editor", "role-editor@example.test"))
	viewer := newAccount(f, "role-viewer@example.test", "register", owner.invite(project, "viewer", "role-viewer@example.test"))
	outsider := newAccount(f, "role-outsider@example.test", "register", owner.invite(other, "editor", "role-outsider@example.test"))

	item := memoryCreated(t, owner, memoryItemBody("project", project, "共享部署", "端口 8080", "生产端口是 8080。", nil))
	id := item["id"].(string)
	status, value := editor.request("GET", "/api/v1/memory/items/"+id, nil)
	expect(t, status, 200, value)
	status, value = editor.request("POST", "/api/v1/memory/items/"+id, memoryUpdateBody("共享部署", "端口 9090", "生产端口是 9090。", 1))
	expect(t, status, 200, value)
	if value["item"].(map[string]any)["version"].(float64) != 2 {
		t.Fatalf("editor update did not increment version: %v", value)
	}
	status, value = viewer.request("GET", "/api/v1/memory/items/"+id, nil)
	expect(t, status, 200, value)
	status, value = viewer.request("POST", "/api/v1/memory/items/"+id, memoryUpdateBody("共享部署", "端口 7070", "生产端口是 7070。", 2))
	expect(t, status, 403, value)
	if errorCode(value) != "PROJECT_READ_ONLY" {
		t.Fatalf("viewer update code=%s", errorCode(value))
	}
	status, value = viewer.request("POST", "/api/v1/memory/items/"+id+"/delete", map[string]any{"expectedVersion": 2, "permanent": true})
	expect(t, status, 403, value)
	if errorCode(value) != "PROJECT_READ_ONLY" {
		t.Fatalf("viewer permanent delete code=%s", errorCode(value))
	}
	status, value = editor.request("POST", "/api/v1/memory/items/"+id+"/delete", map[string]any{"expectedVersion": 2, "permanent": true})
	expect(t, status, 403, value)
	if errorCode(value) != "PROJECT_OWNER_REQUIRED" {
		t.Fatalf("editor permanent delete code=%s", errorCode(value))
	}
	status, value = outsider.request("GET", "/api/v1/memory/items/"+id, nil)
	expect(t, status, 404, value)
	status, value = outsider.request("GET", "/api/v1/memory/items?scope=project&projectId="+project, nil)
	expect(t, status, 404, value)
	status, value = outsider.request("POST", "/api/v1/memory/items", memoryItemBody("project", project, "越权", "越权写入", "不该被允许。", nil))
	expect(t, status, 404, value)

	global := memoryCreated(t, owner, memoryItemBody("global", "", "私有笔记", "仅本人可见", "这是 owner 的全局记忆。", nil))
	status, value = editor.request("GET", "/api/v1/memory/items/"+global["id"].(string), nil)
	expect(t, status, 404, value)
	status, value = editor.request("GET", "/api/v1/memory/items?status=active", nil)
	expect(t, status, 200, value)
	if len(value["items"].([]any)) != 0 {
		t.Fatalf("global memory leaked across accounts: %v", value["items"])
	}

	viewerToken, secret := viewer.memoryToken(map[string]any{"name": "Viewer CLI", "mode": "write", "allScopes": true, "includeGlobal": true})
	if viewerToken["prefix"] == secret || len(viewerToken["prefix"].(string)) != 12 {
		t.Fatal("token prefix must expose exactly the first 12 characters")
	}
	status, value = memoryTokenCall(t, f, secret, "GET", "/api/v1/memory/items/"+id, nil)
	expect(t, status, 200, value)
	status, value = memoryTokenCall(t, f, secret, "POST", "/api/v1/memory/items/"+id, memoryUpdateBody("共享部署", "端口 6060", "生产端口是 6060。", 2))
	expect(t, status, 403, value)
	if errorCode(value) != "PROJECT_READ_ONLY" {
		t.Fatalf("token did not intersect live viewer role: %s", errorCode(value))
	}
	status, value = owner.request("POST", "/api/v1/projects/"+project+"/members/"+viewer.userID+"/remove", map[string]any{})
	expect(t, status, 200, value)
	status, value = memoryTokenCall(t, f, secret, "GET", "/api/v1/memory/items/"+id, nil)
	expect(t, status, 404, value)
	status, value = memoryTokenCall(t, f, secret, "GET", "/api/v1/memory/scopes", nil)
	expect(t, status, 200, value)
	for _, scope := range value["scopes"].([]any) {
		if scope.(map[string]any)["projectId"] == project {
			t.Fatal("removed member still sees the project scope through an existing token")
		}
	}
}

func TestMemoryTokenModesScopeAllowlistAndRevocation(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "token-owner@example.test", "bootstrap", "")
	projectA := owner.project("Alpha")
	projectB := owner.project("Beta")
	global := memoryCreated(t, owner, memoryItemBody("global", "", "全局配置", "全局设置", "全局端口 7000。", nil))
	itemA := memoryCreated(t, owner, memoryItemBody("project", projectA, "Alpha 配置", "Alpha 端口", "Alpha 端口 7001。", nil))
	itemB := memoryCreated(t, owner, memoryItemBody("project", projectB, "Beta 配置", "Beta 端口", "Beta 端口 7002。", nil))

	_, readSecret := owner.memoryToken(map[string]any{"name": "Read only", "mode": "read", "allScopes": true, "includeGlobal": true})
	status, value := memoryTokenCall(t, f, readSecret, "POST", "/api/v1/memory/items", memoryItemBody("global", "", "只读写入", "只读", "不应成功。", nil))
	expect(t, status, 403, value)
	if errorCode(value) != "MEMORY_TOKEN_READ_ONLY" {
		t.Fatalf("read token create code=%s", errorCode(value))
	}
	status, value = memoryTokenCall(t, f, readSecret, "POST", "/api/v1/memory/items/"+global["id"].(string)+"/delete", map[string]any{"expectedVersion": 1})
	expect(t, status, 403, value)
	if errorCode(value) != "MEMORY_TOKEN_READ_ONLY" {
		t.Fatalf("read token delete code=%s", errorCode(value))
	}
	status, value = memoryTokenCall(t, f, readSecret, "GET", "/api/v1/memory/items", nil)
	expect(t, status, 200, value)

	_, scopedSecret := owner.memoryToken(map[string]any{"name": "Alpha only", "mode": "write", "allScopes": false, "includeGlobal": false, "projectIds": []string{projectA}})
	status, value = memoryTokenCall(t, f, scopedSecret, "GET", "/api/v1/memory/items?scope=global", nil)
	expect(t, status, 403, value)
	if errorCode(value) != "MEMORY_SCOPE_DENIED" {
		t.Fatalf("scoped token global list code=%s", errorCode(value))
	}
	status, value = memoryTokenCall(t, f, scopedSecret, "GET", "/api/v1/memory/items/"+global["id"].(string), nil)
	expect(t, status, 404, value)
	status, value = memoryTokenCall(t, f, scopedSecret, "GET", "/api/v1/memory/items/"+itemB["id"].(string), nil)
	expect(t, status, 404, value)
	status, value = memoryTokenCall(t, f, scopedSecret, "GET", "/api/v1/memory/items/"+itemA["id"].(string), nil)
	expect(t, status, 200, value)
	status, value = memoryTokenCall(t, f, scopedSecret, "GET", "/api/v1/memory/items?scope=project&projectId="+projectB, nil)
	expect(t, status, 403, value)
	if errorCode(value) != "MEMORY_SCOPE_DENIED" {
		t.Fatalf("scoped token foreign project list code=%s", errorCode(value))
	}
	status, value = memoryTokenCall(t, f, scopedSecret, "POST", "/api/v1/memory/search", map[string]any{"query": "端口", "projectId": projectB})
	expect(t, status, 403, value)
	status, value = memoryTokenCall(t, f, scopedSecret, "POST", "/api/v1/memory/items", memoryItemBody("project", projectB, "越权", "越权", "不应成功。", nil))
	expect(t, status, 403, value)
	status, value = memoryTokenCall(t, f, scopedSecret, "GET", "/api/v1/memory/scopes", nil)
	expect(t, status, 200, value)
	scopes := value["scopes"].([]any)
	if len(scopes) != 1 || scopes[0].(map[string]any)["projectId"] != projectA {
		t.Fatalf("scoped token saw unexpected scopes: %v", scopes)
	}

	_, noDeleteSecret := owner.memoryToken(map[string]any{"name": "No delete", "mode": "write", "allScopes": true, "includeGlobal": true})
	status, value = memoryTokenCall(t, f, noDeleteSecret, "POST", "/api/v1/memory/items/"+itemA["id"].(string)+"/delete", map[string]any{"expectedVersion": 1})
	expect(t, status, 403, value)
	if errorCode(value) != "MEMORY_TOKEN_DELETE_DENIED" {
		t.Fatalf("allowDelete=false code=%s", errorCode(value))
	}

	status, value = memoryTokenCall(t, f, scopedSecret, "GET", "/api/v1/memory/tokens", nil)
	expect(t, status, 403, value)
	if errorCode(value) != "ACCOUNT_REQUIRED" {
		t.Fatalf("token token-management code=%s", errorCode(value))
	}
	status, value = owner.request("GET", "/api/v1/memory/tokens", nil)
	expect(t, status, 200, value)
	tokens := value["tokens"].([]any)
	revoked := false
	for _, entry := range tokens {
		token := entry.(map[string]any)
		if token["prefix"].(string) == "" || token["mode"] == "" {
			t.Fatalf("token DTO incomplete: %v", token)
		}
		if strings.HasPrefix(token["id"].(string), "memtok_") && token["revokedAt"] == nil {
			status, value = owner.request("POST", "/api/v1/memory/tokens/"+token["id"].(string)+"/revoke", map[string]any{})
			expect(t, status, 200, value)
			revoked = true
		}
	}
	if !revoked {
		t.Fatal("expected active tokens to revoke")
	}
	status, value = memoryTokenCall(t, f, readSecret, "GET", "/api/v1/memory/scopes", nil)
	expect(t, status, 401, value)
	if errorCode(value) != "UNAUTHORIZED" {
		t.Fatalf("revoked token code=%s", errorCode(value))
	}
}

func TestMemoryCASHistoryRestoreReplayAndPermanentDelete(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "history-owner@example.test", "bootstrap", "")
	item := memoryCreated(t, owner, memoryItemBody("global", "", "版本标题", "版本摘要", "内容 版本 1", nil))
	id := item["id"].(string)
	for version := 2; version <= 12; version++ {
		status, value := owner.request("POST", "/api/v1/memory/items/"+id, memoryUpdateBody("版本标题", "版本摘要", fmt.Sprintf("内容 版本 %d", version), version-1))
		expect(t, status, 200, value)
		if value["item"].(map[string]any)["version"].(float64) != float64(version) {
			t.Fatalf("version did not advance to %d: %v", version, value)
		}
	}
	status, value := owner.request("GET", "/api/v1/memory/items/"+id, nil)
	expect(t, status, 200, value)
	current := value["item"].(map[string]any)
	if current["historyCount"].(float64) != 10 || current["version"].(float64) != 12 {
		t.Fatalf("history ring not capped at 10: %v", current)
	}
	status, value = owner.request("GET", "/api/v1/memory/items/"+id+"/history", nil)
	expect(t, status, 200, value)
	revisions := value["revisions"].([]any)
	if len(revisions) != 10 {
		t.Fatalf("expected 10 revisions, got %d", len(revisions))
	}
	if revisions[0].(map[string]any)["version"].(float64) != 11 || !strings.Contains(revisions[0].(map[string]any)["content"].(string), "版本 11") {
		t.Fatalf("history is not newest first: %v", revisions[0])
	}
	status, value = owner.request("POST", "/api/v1/memory/items/"+id, memoryUpdateBody("版本标题", "版本摘要", "过期写入", 5))
	expect(t, status, 409, value)
	if errorCode(value) != "MEMORY_CHANGED" {
		t.Fatalf("CAS conflict code=%s", errorCode(value))
	}
	status, value = owner.request("POST", "/api/v1/memory/items/"+id+"/restore", map[string]any{"expectedVersion": 12, "targetVersion": 3})
	expect(t, status, 200, value)
	restored := value["item"].(map[string]any)
	if restored["version"].(float64) != 13 || !strings.Contains(restored["content"].(string), "版本 3") {
		t.Fatalf("restore did not apply the retained revision: %v", restored)
	}
	status, value = owner.request("POST", "/api/v1/memory/items/"+id+"/restore", map[string]any{"expectedVersion": 13, "targetVersion": 1})
	expect(t, status, 400, value)

	key := f.key()
	status, value = owner.withKey("POST", "/api/v1/memory/items", memoryItemBody("global", "", "幂等条目", "幂等摘要", "幂等内容。", nil), key)
	expect(t, status, 201, value)
	replayedID := value["item"].(map[string]any)["id"].(string)
	status, value = owner.withKey("POST", "/api/v1/memory/items", memoryItemBody("global", "", "幂等条目", "幂等摘要", "幂等内容。", nil), key)
	expect(t, status, 201, value)
	if value["item"].(map[string]any)["id"] != replayedID {
		t.Fatal("idempotent replay created a duplicate item")
	}
	status, value = owner.withKey("POST", "/api/v1/memory/items", memoryItemBody("global", "", "改动后的标题", "幂等摘要", "幂等内容。", nil), key)
	expect(t, status, 409, value)
	if errorCode(value) != "IDEMPOTENCY_CONFLICT" {
		t.Fatalf("idempotency conflict code=%s", errorCode(value))
	}
	f.restart()
	status, value = owner.withKey("POST", "/api/v1/memory/items", memoryItemBody("global", "", "幂等条目", "幂等摘要", "幂等内容。", nil), key)
	expect(t, status, 201, value)
	if value["item"].(map[string]any)["id"] != replayedID {
		t.Fatal("restart lost the persisted replay receipt")
	}

	status, value = owner.request("GET", "/api/v1/memory/index", nil)
	expect(t, status, 200, value)
	if value["totalMatched"].(float64) != 2 {
		t.Fatalf("index should contain two active items: %v", value)
	}
	status, value = owner.request("POST", "/api/v1/memory/items/"+id+"/delete", map[string]any{"expectedVersion": 13})
	expect(t, status, 200, value)
	if value["archived"] != true || value["item"].(map[string]any)["status"] != "archived" {
		t.Fatalf("archive response unexpected: %v", value)
	}
	status, value = owner.request("GET", "/api/v1/memory/index", nil)
	expect(t, status, 200, value)
	if value["totalMatched"].(float64) != 1 {
		t.Fatalf("archived item must leave the index: %v", value)
	}
	status, value = owner.request("POST", "/api/v1/memory/search", map[string]any{"query": "版本", "status": "archived"})
	expect(t, status, 200, value)
	if value["totalMatched"].(float64) != 1 {
		t.Fatalf("archived search did not find the archived item: %v", value)
	}
	status, value = owner.request("POST", "/api/v1/memory/items/"+id+"/delete", map[string]any{"expectedVersion": 14, "permanent": true})
	expect(t, status, 200, value)
	if value["archived"] != false {
		t.Fatalf("permanent delete response unexpected: %v", value)
	}
	status, value = owner.request("GET", "/api/v1/memory/items/"+id, nil)
	expect(t, status, 404, value)
	if remaining := memoryBlobs(t, f); len(remaining) != 1 {
		t.Fatalf("permanent delete left historical blobs behind: %v", remaining)
	}
}

func TestMemoryChineseBM25IdentifiersLiteralAndBudgets(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "search-owner@example.test", "bootstrap", "")
	first := memoryCreated(t, owner, memoryItemBody("global", "", "部署手册", "生产环境端口与路径", "生产环境的服务监听端口为 9512，配置文件位于 /opt/app/config.yaml，后台标识 ResourceSync_Worker。", map[string]any{"tags": []string{"ops", "deploy"}}))
	second := memoryCreated(t, owner, memoryItemBody("global", "", "数据库迁移", "数据库 schema 变更", "使用 migrate 命令执行数据库迁移，失败错误码 ERR_DB_5001。", map[string]any{"tags": []string{"db"}}))
	third := memoryCreated(t, owner, memoryItemBody("global", "", "API 约定", "REST 接口规范", "REST API 使用 camelCase，例如 orderTotal 字段。", map[string]any{"tags": []string{"api"}}))

	search := func(body map[string]any) map[string]any {
		t.Helper()
		status, value := owner.request("POST", "/api/v1/memory/search", body)
		expect(t, status, 200, value)
		return value
	}
	chinese := search(map[string]any{"query": "生产环境端口"})
	hits := chinese["hits"].([]any)
	if len(hits) != 1 || hits[0].(map[string]any)["item"].(map[string]any)["id"] != first["id"] {
		t.Fatalf("Chinese bigram search failed: %v", hits)
	}
	hit := hits[0].(map[string]any)
	if !strings.Contains(hit["snippet"].(string), "9512") {
		t.Fatalf("snippet lost the matched context: %v", hit["snippet"])
	}
	if utf8.RuneCountInString(hit["snippet"].(string)) > 400 {
		t.Fatal("snippet exceeded 400 characters")
	}
	if !containsMatchedBy(hit["matchedBy"].([]any), "bm25") {
		t.Fatalf("expected a bm25 match: %v", hit["matchedBy"])
	}
	for _, query := range []string{"ResourceSync", "resource_sync", "resourcesync"} {
		value := search(map[string]any{"query": query})
		if len(value["hits"].([]any)) == 0 || value["hits"].([]any)[0].(map[string]any)["item"].(map[string]any)["id"] != first["id"] {
			t.Fatalf("identifier query %q failed: %v", query, value["hits"])
		}
	}
	literal := search(map[string]any{"query": "ERR_DB_5001"})
	if len(literal["hits"].([]any)) == 0 || literal["hits"].([]any)[0].(map[string]any)["item"].(map[string]any)["id"] != second["id"] {
		t.Fatalf("literal code search failed: %v", literal["hits"])
	}
	digits := search(map[string]any{"query": "5001"})
	if len(digits["hits"].([]any)) == 0 || digits["hits"].([]any)[0].(map[string]any)["item"].(map[string]any)["id"] != second["id"] {
		t.Fatalf("digit/literal fallback failed: %v", digits["hits"])
	}
	camel := search(map[string]any{"query": "orderTotal"})
	if len(camel["hits"].([]any)) == 0 || camel["hits"].([]any)[0].(map[string]any)["item"].(map[string]any)["id"] != third["id"] {
		t.Fatalf("camelCase search failed: %v", camel["hits"])
	}
	tagged := search(map[string]any{"query": "ops"})
	if len(tagged["hits"].([]any)) == 0 || tagged["hits"].([]any)[0].(map[string]any)["item"].(map[string]any)["id"] != first["id"] {
		t.Fatalf("tag search failed: %v", tagged["hits"])
	}
	if !containsMatchedBy(tagged["hits"].([]any)[0].(map[string]any)["matchedBy"].([]any), "tag") {
		t.Fatalf("tag boost not reported: %v", tagged["hits"])
	}
	filtered := search(map[string]any{"query": "端口", "tags": []string{"db"}})
	if len(filtered["hits"].([]any)) != 0 {
		t.Fatalf("tag filter did not restrict hits: %v", filtered["hits"])
	}
	for index := 0; index < 6; index++ {
		memoryCreated(t, owner, memoryItemBody("global", "", fmt.Sprintf("预算条目 %d", index), "预算测试", strings.Repeat("budgettoken 预算内容 ", 20), nil))
	}
	truncated := search(map[string]any{"query": "budgettoken", "budgetBytes": 4096, "limit": 10})
	if len(truncated["hits"].([]any)) == 0 || truncated["truncated"] != true || len(truncated["hits"].([]any)) >= int(truncated["totalMatched"].(float64)) {
		t.Fatalf("budgetBytes did not trim search hits: %v", truncated)
	}
	status, value := owner.request("GET", "/api/v1/memory/index?budgetBytes=1024&limit=200", nil)
	expect(t, status, 200, value)
	if value["truncated"] != true || len(value["items"].([]any)) >= int(value["totalMatched"].(float64)) {
		t.Fatalf("budgetBytes did not trim the index: %v", value)
	}
	status, value = owner.request("GET", "/api/v1/memory/index?includeGlobal=0", nil)
	expect(t, status, 400, value)
	status, value = owner.request("GET", "/api/v1/memory/index?limit=0", nil)
	expect(t, status, 400, value)
	status, value = owner.request("POST", "/api/v1/memory/search", map[string]any{"query": ""})
	expect(t, status, 400, value)
}

func containsMatchedBy(values []any, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func TestMemoryValidationBoundaries(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "validation-owner@example.test", "bootstrap", "")
	longTitle := strings.Repeat("字", 161)
	cases := []map[string]any{
		memoryItemBody("global", "", "", "摘要", "内容", nil),
		memoryItemBody("global", "", longTitle, "摘要", "内容", nil),
		memoryItemBody("global", "", "标题", "", "内容", nil),
		memoryItemBody("global", "", "标题", strings.Repeat("简", 241), "内容", nil),
		memoryItemBody("global", "", "标题", "摘要", "", nil),
		memoryItemBody("global", "", "标题", "摘要", "内容\x00尾", nil),
		memoryItemBody("global", "", "标题", "摘要", "内容", map[string]any{"tags": []string{"has space"}}),
		memoryItemBody("global", "", "标题", "摘要", "内容", map[string]any{"tags": make([]string, 13)}),
		memoryItemBody("global", "project_外部", "标题", "摘要", "内容", nil),
		memoryItemBody("global", "", "标题", "摘要", strings.Repeat("x", 65537), nil),
	}
	for index, body := range cases {
		status, value := owner.request("POST", "/api/v1/memory/items", body)
		if status != 400 {
			t.Fatalf("case %d expected 400, got %d %v", index, status, value)
		}
	}
	item := memoryCreated(t, owner, memoryItemBody("global", "", "标题", "摘要", "内容", nil))
	status, value := owner.request("POST", "/api/v1/memory/items/"+item["id"].(string), map[string]any{"title": "标题", "summary": "摘要", "content": "新内容"})
	expect(t, status, 400, value)
	status, value = owner.request("POST", "/api/v1/memory/items/"+item["id"].(string), map[string]any{"title": "标题", "summary": "摘要", "content": "新内容", "expectedVersion": 99})
	expect(t, status, 409, value)
	status, value = owner.request("POST", "/api/v1/memory/items/batch-read", map[string]any{"ids": []string{item["id"].(string), item["id"].(string)}})
	expect(t, status, 400, value)
	status, value = owner.request("POST", "/api/v1/memory/items/batch-read", map[string]any{"ids": []string{item["id"].(string), "mem_missing"}})
	expect(t, status, 200, value)
	if len(value["items"].([]any)) != 1 || len(value["missingIds"].([]any)) != 1 {
		t.Fatalf("batch read did not separate missing ids: %v", value)
	}
	status, value = owner.request("GET", "/api/v1/memory/items?scope=project", nil)
	expect(t, status, 400, value)
	status, value = owner.request("GET", "/api/v1/memory/items?unknown=1", nil)
	expect(t, status, 400, value)
	status, value = owner.request("POST", "/api/v1/memory/items", memoryItemBody("global", "", "会话来源", "会话来源", "内容", map[string]any{"sourceSessionId": "session_missing"}))
	expect(t, status, 404, value)
}

func TestMemoryProvenanceSessionValidation(t *testing.T) {
	f := setup(t)
	machine, _, _ := f.machine("linux", 8)
	sessionID, _ := f.open(machine, "/work")
	owner := newAccount(f, "provenance-owner@example.test", "bootstrap", "")
	other := newAccount(f, "provenance-other@example.test", "register", owner.invite(owner.project("Shared"), "viewer", "provenance-other@example.test"))
	item := memoryCreated(t, owner, memoryItemBody("global", "", "会话笔记", "来源会话", "记录自会话。", map[string]any{"sourceSessionId": sessionID}))
	if item["sourceSessionId"] != sessionID {
		t.Fatalf("sourceSessionId was not preserved: %v", item)
	}
	status, value := other.request("POST", "/api/v1/memory/items", memoryItemBody("global", "", "越权来源", "越权来源", "内容", map[string]any{"sourceSessionId": sessionID}))
	expect(t, status, 404, value)
}

func TestMemoryMCPProtocolAndTools(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "mcp-owner@example.test", "bootstrap", "")
	_, secret := owner.memoryToken(map[string]any{"name": "Codex Desktop", "mode": "write", "allScopes": true, "includeGlobal": true, "allowDelete": true})

	call := func(payload any) (int, []byte, http.Header) {
		t.Helper()
		return memoryCallRaw(f, secret, "POST", "/api/v1/mcp/memory", payload)
	}
	status, raw, _ := call(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "test-client", "version": "1.0"}}})
	if status != 200 {
		t.Fatalf("initialize status=%d body=%s", status, raw)
	}
	initialized := memoryDecode(t, raw)
	result := initialized["result"].(map[string]any)
	if result["protocolVersion"] != "2025-06-18" || result["serverInfo"].(map[string]any)["name"] != "ai-builder-memory" {
		t.Fatalf("unexpected initialize result: %v", result)
	}
	if result["capabilities"].(map[string]any)["tools"].(map[string]any)["listChanged"] != false {
		t.Fatalf("tools capability malformed: %v", result["capabilities"])
	}
	status, raw, _ = call(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})
	if status != 202 || len(bytes.TrimSpace(raw)) != 0 {
		t.Fatalf("notification must return 202 with an empty body, got %d %q", status, raw)
	}
	status, raw, _ = call(map[string]any{"jsonrpc": "2.0", "id": "ping", "method": "ping"})
	expect(t, status, 200, memoryDecode(t, raw))
	if len(memoryDecode(t, raw)["result"].(map[string]any)) != 0 {
		t.Fatal("ping must return an empty object")
	}
	status, raw, _ = call(map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
	expect(t, status, 200, memoryDecode(t, raw))
	tools := memoryDecode(t, raw)["result"].(map[string]any)["tools"].([]any)
	wanted := map[string]bool{"memory_list_scopes": true, "memory_index": true, "memory_read": true, "memory_search": true, "memory_save": true, "memory_delete": true}
	if len(tools) != len(wanted) {
		t.Fatalf("expected exactly six MCP tools, got %d", len(tools))
	}
	for _, entry := range tools {
		tool := entry.(map[string]any)
		name := tool["name"].(string)
		if !wanted[name] {
			t.Fatalf("unexpected MCP tool %q", name)
		}
		delete(wanted, name)
		if tool["inputSchema"].(map[string]any)["type"] != "object" {
			t.Fatalf("tool %q has no object input schema", name)
		}
	}

	tool := func(name string, arguments map[string]any) map[string]any {
		t.Helper()
		status, raw, _ := call(map[string]any{"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": map[string]any{"name": name, "arguments": arguments}})
		expect(t, status, 200, memoryDecode(t, raw))
		response := memoryDecode(t, raw)
		result, ok := response["result"].(map[string]any)
		if !ok {
			t.Fatalf("tool %s returned a protocol error: %v", name, response)
		}
		content := result["content"].([]any)[0].(map[string]any)
		if content["type"] != "text" {
			t.Fatalf("tool %s content type malformed", name)
		}
		structured := result["structuredContent"].(map[string]any)
		var echoed map[string]any
		if err := json.Unmarshal([]byte(content["text"].(string)), &echoed); err != nil {
			t.Fatalf("tool %s content text is not JSON: %v", name, err)
		}
		if !reflect.DeepEqual(echoed, structured) {
			t.Fatalf("tool %s text and structuredContent diverged: %v vs %v", name, echoed, structured)
		}
		return result
	}
	scopes := tool("memory_list_scopes", map[string]any{})
	if scopes["isError"] != false || len(scopes["structuredContent"].(map[string]any)["scopes"].([]any)) != 1 {
		t.Fatalf("memory_list_scopes failed: %v", scopes)
	}
	saved := tool("memory_save", map[string]any{"scope": "global", "title": "MCP 笔记", "summary": "MCP 会话记录", "content": "MCP 写入的端口 9080 与 ResourceSync。", "tags": []string{"mcp"}})
	savedItem := saved["structuredContent"].(map[string]any)["item"].(map[string]any)
	id := savedItem["id"].(string)
	if savedItem["version"].(float64) != 1 || savedItem["content"] == "" {
		t.Fatalf("memory_save create returned unexpected item: %v", savedItem)
	}
	index := tool("memory_index", map[string]any{})
	if index["isError"] != false || len(index["structuredContent"].(map[string]any)["items"].([]any)) != 1 {
		t.Fatalf("memory_index failed: %v", index)
	}
	found := tool("memory_search", map[string]any{"query": "端口 9080"})
	hits := found["structuredContent"].(map[string]any)["hits"].([]any)
	if len(hits) != 1 || hits[0].(map[string]any)["item"].(map[string]any)["id"] != id {
		t.Fatalf("memory_search failed: %v", found)
	}
	read := tool("memory_read", map[string]any{"ids": []string{id, "mem_00000000000000000000000000000000"}})
	readPayload := read["structuredContent"].(map[string]any)
	if len(readPayload["items"].([]any)) != 1 || len(readPayload["missingIds"].([]any)) != 1 {
		t.Fatalf("memory_read failed: %v", readPayload)
	}
	singleRead := tool("memory_read", map[string]any{"id": id})
	if len(singleRead["structuredContent"].(map[string]any)["items"].([]any)) != 1 {
		t.Fatalf("memory_read single id alias failed: %v", singleRead)
	}
	stale := tool("memory_save", map[string]any{"scope": "global", "id": id, "expectedVersion": 9, "title": "MCP 笔记", "summary": "MCP 会话记录", "content": "过期写入"})
	if stale["isError"] != true || stale["structuredContent"].(map[string]any)["error"].(map[string]any)["code"] != "MEMORY_CHANGED" {
		t.Fatalf("stale MCP save must be a domain error: %v", stale)
	}
	deleted := tool("memory_delete", map[string]any{"id": id, "expectedVersion": 1})
	if deleted["isError"] != false || deleted["structuredContent"].(map[string]any)["archived"] != true {
		t.Fatalf("memory_delete failed: %v", deleted)
	}

	status, raw, _ = call(map[string]any{"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": map[string]any{"name": "memory_unknown", "arguments": map[string]any{}}})
	expect(t, status, 200, memoryDecode(t, raw))
	if code := memoryDecode(t, raw)["error"].(map[string]any)["code"].(float64); code != -32601 {
		t.Fatalf("unknown tool must be -32601, got %v", code)
	}
	status, raw, _ = call(map[string]any{"jsonrpc": "2.0", "id": 5, "method": "resources/list"})
	expect(t, status, 200, memoryDecode(t, raw))
	if code := memoryDecode(t, raw)["error"].(map[string]any)["code"].(float64); code != -32601 {
		t.Fatalf("unknown method must be -32601, got %v", code)
	}
	malformed := httptest.NewRequest("POST", "http://controller/api/v1/mcp/memory", strings.NewReader("{"))
	malformed.Header.Set("Content-Type", "application/json")
	malformed.Header.Set("Authorization", "Bearer "+secret)
	recorder := httptest.NewRecorder()
	f.server.ServeHTTP(recorder, malformed)
	if recorder.Code != 200 || !strings.Contains(recorder.Body.String(), "-32700") {
		t.Fatalf("malformed JSON-RPC must be -32700, got %d %s", recorder.Code, recorder.Body.String())
	}
	status, raw, headers := memoryCallRaw(f, secret, "GET", "/api/v1/mcp/memory", nil)
	if status != 405 || headers.Get("Allow") != "POST" {
		t.Fatalf("MCP GET must be 405 with Allow: POST, got %d %q", status, headers.Get("Allow"))
	}
	status, raw, _ = memoryCallRaw(f, "", "POST", "/api/v1/mcp/memory", map[string]any{"jsonrpc": "2.0", "id": 6, "method": "ping"})
	if status != 401 {
		t.Fatalf("MCP without a memory token must be 401, got %d %s", status, raw)
	}
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
