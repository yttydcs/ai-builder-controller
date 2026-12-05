package agentplatform

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestLegacyMemoryDraftMigration(t *testing.T) {
	f, owner, _ := personalClients(t)
	item := memoryCreated(t, owner, memoryItemBody("global", "", "Legacy memory", "Review manually", "Preserved legacy text.", nil))
	itemID := item["id"].(string)
	token, secret := owner.memoryToken(map[string]any{"name": "Legacy token", "mode": "read", "allScopes": true, "allowDelete": true})
	tokenID := token["id"].(string)
	store := f.server.memories
	manifest := cloneMemoryState(store.state)
	oldItem := manifest.Items[itemID]
	oldItem.Status = "draft"
	manifest.Items[itemID] = oldItem
	oldToken := manifest.Tokens[tokenID]
	oldToken.Token.Mode, oldToken.Token.Scopes = "draft", nil
	manifest.Tokens[tokenID] = oldToken
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store.directory, "manifest.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	f.restart()

	status, result := memoryTokenCall(t, f, secret, "GET", "/api/v1/memory/items/"+itemID, nil)
	expect(t, status, 200, result)
	migrated := result["item"].(map[string]any)
	if migrated["status"] != "archived" || migrated["content"] != "Preserved legacy text." || migrated["version"] != item["version"] {
		t.Fatal(migrated)
	}
	status, result = memoryTokenCall(t, f, secret, "GET", "/api/v1/memory/items/list?status=archived", nil)
	expect(t, status, 200, result)
	if len(result["items"].([]any)) != 1 {
		t.Fatal(result)
	}
	status, result = memoryTokenCall(t, f, secret, "GET", "/api/v1/memory/index", nil)
	expect(t, status, 200, result)
	if len(result["items"].([]any)) != 0 {
		t.Fatal("legacy draft appeared in the active index", result)
	}
	status, result = memoryTokenCall(t, f, secret, "POST", "/api/v1/memory/items/"+itemID, memoryUpdateBody("Changed", "Changed", "Changed", 1))
	expect(t, status, 403, result)
	if errorCode(result) != "MEMORY_TOKEN_READ_ONLY" {
		t.Fatal(result)
	}
	status, result = owner.request("GET", "/api/v1/account/tokens", nil)
	expect(t, status, 200, result)
	migratedToken := result["tokens"].([]any)[0].(map[string]any)
	if migratedToken["mode"] != "read" || !reflect.DeepEqual(migratedToken["scopes"], []any{"memory"}) {
		t.Fatal(migratedToken)
	}
	status, result = memoryTokenCall(t, f, secret, "GET", "/api/v1/assets", nil)
	expect(t, status, 403, result)
}

func TestMemoryDraftRequestsRejected(t *testing.T) {
	f, owner, _ := personalClients(t)
	input := memoryItemBody("global", "", "Example memory", "Example", "Example", nil)
	item := memoryCreated(t, owner, input)
	input["status"] = "draft"
	update := memoryUpdateBody("Updated", "Updated", "Updated", 1)
	update["status"] = "draft"
	for _, test := range []struct {
		method, path string
		body         any
	}{
		{"POST", "/api/v1/memory/items", input},
		{"POST", "/api/v1/memory/items/" + item["id"].(string), update},
		{"GET", "/api/v1/memory/items/list?status=draft", nil},
		{"POST", "/api/v1/memory/items/list", map[string]any{"status": "draft"}},
		{"POST", "/api/v1/memory/search", map[string]any{"query": "Example", "status": "draft"}},
		{"POST", "/api/v1/memory/tokens", map[string]any{"name": "Retired mode", "mode": "draft"}},
		{"POST", "/api/v1/account/tokens", map[string]any{"name": "Retired mode", "mode": "draft"}},
	} {
		status, result := owner.request(test.method, test.path, test.body)
		expect(t, status, 400, result)
		if errorCode(result) != "INVALID_ARGUMENT" {
			t.Fatal(test.path, result)
		}
	}
	_, secret := owner.memoryToken(map[string]any{"name": "MCP", "mode": "write"})
	for _, name := range []string{"memory_save", "memory_index", "memory_search"} {
		args := map[string]any{"status": "draft"}
		if name == "memory_save" {
			args = input
		} else if name == "memory_search" {
			args["query"] = "Example"
		}
		status, raw, _ := memoryCallRaw(f, secret, "POST", "/api/v1/mcp/memory", map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": name, "arguments": args},
		})
		if status != 200 || !strings.Contains(string(raw), "-32602") {
			t.Fatalf("%s accepted draft: %d %s", name, status, raw)
		}
	}
}

func TestAccountPATAliasesAndModuleScopes(t *testing.T) {
	f, owner, _ := personalClients(t)
	const accountTokens = "/api/v1/account/tokens"
	const memoryTokens = "/api/v1/memory/tokens"
	input := map[string]any{"name": "Files and other modules", "mode": "read", "scopes": []string{"files", "scripts", "files", "tables", "messages"}}
	key := f.key()
	status, created := owner.withKey("POST", accountTokens, input, key)
	expect(t, status, 201, created)
	token := created["token"].(map[string]any)
	secret := created["secret"].(string)
	if !strings.HasPrefix(secret, "amem_") || !reflect.DeepEqual(token["scopes"], []any{"files", "scripts", "tables", "messages"}) {
		t.Fatal(token)
	}
	status, replay := owner.withKey("POST", memoryTokens, input, key)
	expect(t, status, 201, replay)
	if !reflect.DeepEqual(replay, created) {
		t.Fatal("aliases did not share token creation receipt")
	}
	status, result := owner.request("GET", accountTokens, nil)
	expect(t, status, 200, result)
	if result["limits"].(map[string]any)["maxTokensPerUser"] != float64(32) || len(result["tokens"].([]any)) != 1 {
		t.Fatal(result)
	}
	for _, path := range []string{"/api/v1/memory/index", memoryTokens, "/api/v1/memory/libraries"} {
		status, result = memoryTokenCall(t, f, secret, "GET", path, nil)
		expect(t, status, 403, result)
		if errorCode(result) != "MEMORY_SCOPE_DENIED" {
			t.Fatal(path, result)
		}
	}
	for _, path := range []string{"/api/v1/mcp/memory", "/mcp/memory"} {
		status, result = memoryTokenCall(t, f, secret, "POST", path, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
		expect(t, status, 403, result)
		if errorCode(result) != "MEMORY_SCOPE_DENIED" {
			t.Fatal(path, result)
		}
	}
	status, result = memoryTokenCall(t, f, secret, "GET", "/api/v1/assets", nil)
	expect(t, status, 200, result)
	status, result = memoryTokenCall(t, f, secret, "GET", "/api/v1/configurations", nil)
	expect(t, status, 401, result)
	for _, path := range []string{accountTokens, memoryTokens} {
		status, result = owner.request("POST", path, map[string]any{"name": "Unknown scope", "mode": "read", "scopes": []string{"unknown"}})
		expect(t, status, 400, result)
		status, result = owner.request("POST", path, map[string]any{"name": "Default scope", "mode": "read", "scopes": []string{}})
		expect(t, status, 201, result)
		if !reflect.DeepEqual(result["token"].(map[string]any)["scopes"], []any{"memory"}) {
			t.Fatal(result["token"])
		}
	}
	status, result = owner.request("POST", accountTokens+"/"+token["id"].(string)+"/revoke", map[string]any{})
	expect(t, status, 200, result)
	if result["token"].(map[string]any)["revokedAt"] == nil {
		t.Fatal(result)
	}
	status, result = memoryTokenCall(t, f, secret, "GET", "/api/v1/assets", nil)
	expect(t, status, 401, result)
}
