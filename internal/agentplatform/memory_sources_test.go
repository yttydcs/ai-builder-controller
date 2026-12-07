package agentplatform

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestMemorySourcesHiddenByDefaultAndReturnedOnDemand(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "sources-test@example.com", "bootstrap", "")

	// 1. Create a memory item with structured provenance sources (including a duplicate).
	status, created := owner.withKey("POST", "/api/v1/memory/items", map[string]any{
		"scope":   "global",
		"title":   "Data V2 派生列机制",
		"summary": "派生列计算隔离与增量更新规则",
		"content": "# 派生列机制\n\n计算值与原始字段隔离存储，按版本化 DAG 增量更新。\n",
		"sources": []map[string]any{
			{"kind": "code", "path": "repo/monkeys-data-server/internal/derived/", "label": "派生列核心实现"},
			{"kind": "doc", "path": "D:/project/monkeys/docs/specs/data-v2/generic-derived-columns-v1.md", "label": "技术规格"},
			{"kind": "code", "path": "repo/monkeys-data-server/internal/derived/", "label": "重复路径应自动去重"},
		},
	}, f.key())
	expect(t, status, 201, created)
	item := created["item"].(map[string]any)
	id := item["id"].(string)
	if item["sourceCount"] != float64(2) || len(item["sources"].([]any)) != 2 {
		t.Fatalf("expected 2 deduplicated sources on create, got %v", item)
	}

	// 2. Default GET /api/v1/memory/items/{id} hides sources while reporting sourceCount.
	status, raw, _ := memoryAccountRaw(t, owner, "GET", "/api/v1/memory/items/"+id, nil)
	if status != 200 || bytes.Contains(raw, []byte("generic-derived-columns-v1.md")) {
		t.Fatalf("default GET leaked hidden source path: status=%d body=%s", status, raw)
	}
	var defDetail struct {
		Item MemoryItemDetail `json:"item"`
	}
	if err := json.Unmarshal(raw, &defDetail); err != nil {
		t.Fatal(err)
	}
	if defDetail.Item.SourceCount != 2 || len(defDetail.Item.Sources) != 0 {
		t.Fatalf("expected sourceCount=2 and empty sources on default GET, got %+v", defDetail.Item)
	}

	// 3. Explicit GET ?includeSources=1 returns full provenance sources.
	status, raw, _ = memoryAccountRaw(t, owner, "GET", "/api/v1/memory/items/"+id+"?includeSources=1", nil)
	if status != 200 {
		t.Fatalf("includeSources GET failed: status=%d body=%s", status, raw)
	}
	var srcDetail struct {
		Item MemoryItemDetail `json:"item"`
	}
	if err := json.Unmarshal(raw, &srcDetail); err != nil {
		t.Fatal(err)
	}
	if len(srcDetail.Item.Sources) != 2 || srcDetail.Item.Sources[0].Kind != "code" || srcDetail.Item.Sources[1].Kind != "doc" {
		t.Fatalf("unexpected sources: %+v", srcDetail.Item.Sources)
	}

	// 4. Default batch-read hides sources; batch-read with includeSources=true returns them.
	status, raw, _ = memoryAccountRaw(t, owner, "POST", "/api/v1/memory/items/batch-read", map[string]any{"ids": []string{id}})
	if status != 200 || bytes.Contains(raw, []byte("generic-derived-columns-v1.md")) {
		t.Fatalf("default batch-read leaked sources: status=%d body=%s", status, raw)
	}
	status, raw, _ = memoryAccountRaw(t, owner, "POST", "/api/v1/memory/items/batch-read", map[string]any{"ids": []string{id}, "includeSources": true})
	if status != 200 || !bytes.Contains(raw, []byte("generic-derived-columns-v1.md")) {
		t.Fatalf("batch-read with includeSources=true missed sources: status=%d body=%s", status, raw)
	}

	// 5. Search never matches or leaks hidden source paths.
	status, searchRes := owner.request("POST", "/api/v1/memory/search", map[string]any{"query": "generic-derived-columns-v1", "includeGlobal": true})
	expect(t, status, 200, searchRes)
	if len(searchRes["hits"].([]any)) != 0 {
		t.Fatalf("expected search not to match hidden source path, got %v", searchRes)
	}

	// 6. Updating without sources preserves existing sources; empty slice clears them; restore recovers v1 sources.
	status, keptRes := owner.withKey("POST", "/api/v1/memory/items/"+id, map[string]any{
		"title":           "Data V2 派生列机制",
		"summary":         "派生列计算隔离与增量更新规则（已校对）",
		"content":         "# 派生列机制\n\n计算值与原始字段隔离存储，按版本化 DAG 增量更新。\n",
		"expectedVersion": 1,
	}, f.key())
	expect(t, status, 200, keptRes)
	kept := keptRes["item"].(map[string]any)
	if kept["sourceCount"] != float64(2) || len(kept["sources"].([]any)) != 2 {
		t.Fatalf("update without sources should preserve them, got %v", kept)
	}

	status, clearedRes := owner.withKey("POST", "/api/v1/memory/items/"+id, map[string]any{
		"title":           "Data V2 派生列机制",
		"summary":         "派生列计算隔离与增量更新规则（已校对）",
		"content":         "# 派生列机制\n\n计算值与原始字段隔离存储，按版本化 DAG 增量更新。\n",
		"sources":         []map[string]any{},
		"expectedVersion": int(kept["version"].(float64)),
	}, f.key())
	expect(t, status, 200, clearedRes)
	cleared := clearedRes["item"].(map[string]any)
	if _, hasSources := cleared["sources"]; hasSources {
		t.Fatalf("update with empty sources should clear them, got %v", cleared)
	}

	status, restoredRes := owner.withKey("POST", "/api/v1/memory/items/"+id+"/restore", map[string]any{
		"expectedVersion": int(cleared["version"].(float64)),
		"targetVersion":   1,
	}, f.key())
	expect(t, status, 200, restoredRes)
	restored := restoredRes["item"].(map[string]any)
	if restored["sourceCount"] != float64(2) || len(restored["sources"].([]any)) != 2 {
		t.Fatalf("restore v1 should recover 2 sources, got %v", restored)
	}

	// 7. Invalid source kind is rejected with 400.
	status, badRes := owner.withKey("POST", "/api/v1/memory/items", map[string]any{
		"scope":   "global",
		"title":   "Bad source",
		"summary": "Bad source kind",
		"content": "body",
		"sources": []map[string]any{{"kind": "invalid", "path": "foo/bar"}},
	}, f.key())
	expect(t, status, 400, badRes)

	// 8. MCP memory_read hides sources by default and returns them when includeSources=true.
	status, tokPayload := owner.withKey("POST", "/api/v1/memory/tokens", map[string]any{
		"name": "mcp-src-test", "mode": "write", "includeGlobal": true, "scopes": []string{"memory"},
	}, f.key())
	expect(t, status, 201, tokPayload)
	secret := tokPayload["secret"].(string)

	callMCP := func(args map[string]any) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": "memory_read", "arguments": args},
		})
		req := httptest.NewRequest(http.MethodPost, "/mcp/memory", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+secret)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		f.server.ServeHTTP(rec, req)
		return rec
	}
	mcpDef := callMCP(map[string]any{"id": id})
	if mcpDef.Code != http.StatusOK || bytes.Contains(mcpDef.Body.Bytes(), []byte("generic-derived-columns-v1.md")) {
		t.Fatalf("MCP memory_read default should hide sources: %d %s", mcpDef.Code, mcpDef.Body.String())
	}
	mcpInc := callMCP(map[string]any{"id": id, "includeSources": true})
	if mcpInc.Code != http.StatusOK || !bytes.Contains(mcpInc.Body.Bytes(), []byte("generic-derived-columns-v1.md")) {
		t.Fatalf("MCP memory_read includeSources=true should return sources: %d %s", mcpInc.Code, mcpInc.Body.String())
	}
}
