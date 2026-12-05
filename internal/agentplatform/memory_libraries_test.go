package agentplatform

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMemoryLibraryMCPAndTokenScopeModes(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "library-mcp-owner@example.test", "bootstrap", "")
	project := owner.project("MCP project")
	lib := createMemoryLibrary(t, owner, "MCP library")
	unbound := createMemoryLibrary(t, owner, "Unbound")
	libraryMemory(t, owner, unbound, "unbound content", nil)
	status, body := owner.withKey("PATCH", "/api/v1/projects/"+project, map[string]any{"memoryLibraryIds": []string{lib}}, f.key())
	expect(t, status, 200, body)
	item := libraryMemory(t, owner, lib, "mcpneedle shared", nil)
	memoryCreated(t, owner, memoryItemBody("project", project, "mcpneedle default", "Default project", "mcpneedle default", nil))
	memoryCreated(t, owner, memoryItemBody("global", "", "mcpneedle global", "Global", "mcpneedle global", nil))
	_, read := owner.memoryToken(map[string]any{"name": "read", "mode": "read", "projectIds": []string{project}, "includeGlobal": false})
	_, all := owner.memoryToken(map[string]any{"name": "all", "mode": "write", "allScopes": true, "includeGlobal": false})
	_, none := owner.memoryToken(map[string]any{"name": "global only", "mode": "read", "includeGlobal": true})
	status, body = memoryTokenCall(t, f, none, "GET", "/api/v1/memory/items/"+item["id"].(string), nil)
	expect(t, status, 404, body)
	status, body = memoryTokenCall(t, f, read, "POST", "/api/v1/memory/items", memoryItemBody("library", "", "Denied", "Read-only", "Denied", map[string]any{"libraryId": lib}))
	expect(t, status, 403, body)
	status, body = memoryTokenCall(t, f, all, "GET", "/api/v1/memory/scopes", nil)
	expect(t, status, 200, body)
	if len(body["scopes"].([]any)) != 4 {
		t.Fatal("allScopes must include global and unbound owned libraries", body)
	}
	call := func(name string, args map[string]any) map[string]any {
		t.Helper()
		status, raw, _ := memoryCallRaw(f, read, "POST", "/api/v1/mcp/memory", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": name, "arguments": args}})
		result := memoryDecode(t, raw)
		expect(t, status, 200, result)
		tool, ok := result["result"].(map[string]any)
		if !ok || tool["isError"] != false {
			t.Fatal(result)
		}
		return tool["structuredContent"].(map[string]any)
	}
	if body := call("memory_list_scopes", map[string]any{}); len(body["scopes"].([]any)) != 2 {
		t.Fatal(body)
	}
	if body := call("memory_index", map[string]any{"projectId": project, "includeGlobal": false}); len(body["items"].([]any)) != 2 {
		t.Fatal(body)
	}
	if body := call("memory_index", map[string]any{"libraryId": lib, "includeGlobal": false}); len(body["items"].([]any)) != 1 {
		t.Fatal(body)
	}
	if body := call("memory_search", map[string]any{"projectId": project, "includeGlobal": false, "query": "mcpneedle"}); len(body["hits"].([]any)) != 2 {
		t.Fatal(body)
	}
	if body := call("memory_search", map[string]any{"libraryId": lib, "includeGlobal": false, "query": "mcpneedle"}); len(body["hits"].([]any)) != 1 {
		t.Fatal(body)
	}
	status, raw, _ := memoryCallRaw(f, all, "POST", "/api/v1/mcp/memory", map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": map[string]any{"name": "memory_save", "arguments": memoryItemBody("library", "", "MCP saved", "Explicit library", "Saved via MCP", map[string]any{"libraryId": unbound})}})
	expect(t, status, 200, memoryDecode(t, raw))
	if memoryDecode(t, raw)["result"].(map[string]any)["isError"] != false {
		t.Fatal(string(raw))
	}
	for _, input := range []map[string]any{
		{"projectId": project, "libraryId": lib, "query": "needle"},
		{"libraryId": "../bad", "query": "needle"},
		{"libraryId": lib, "allProjects": true, "query": "needle"},
	} {
		status, body = owner.request("POST", "/api/v1/memory/search", input)
		expect(t, status, 400, body)
	}
}

func TestMemoryLibraryDeleteFailureAndRetry(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "library-retry@example.test", "bootstrap", "")
	lib := createMemoryLibrary(t, owner, "Retry")
	project := owner.project("Retry")
	status, body := owner.withKey("PATCH", "/api/v1/projects/"+project, map[string]any{"memoryLibraryIds": []string{lib}}, f.key())
	expect(t, status, 200, body)
	libraryMemory(t, owner, lib, "Retain body on failed commit", nil)
	key := f.key()
	originalDirectory := f.server.memories.directory
	// Point only this fixture's memory transaction at a missing directory.
	f.server.memories.directory = filepath.Join(t.TempDir(), "missing")
	status, body = owner.withKey("POST", "/api/v1/memory/libraries/"+lib+"/delete", map[string]any{}, key)
	expect(t, status, 500, body)
	f.server.memories.directory = originalDirectory
	if len(f.server.memories.state.Libraries) != 1 || len(f.server.memories.state.Items) != 1 || len(memoryBlobs(t, f)) != 1 {
		t.Fatal("failed deletion lost committed memory state")
	}
	if len(f.server.store.state.Projects[project].Project.MemoryLibraryIDs) != 0 {
		t.Fatal("unbind was not committed first")
	}
	status, body = owner.withKey("POST", "/api/v1/memory/libraries/"+lib+"/delete", map[string]any{}, key)
	expect(t, status, 200, body)
	if len(memoryBlobs(t, f)) != 0 {
		t.Fatal("retry did not reclaim blobs")
	}
	// Directory sync failure retains retired blobs until startup recovery.
	lib = createMemoryLibrary(t, owner, "Sync retry")
	libraryMemory(t, owner, lib, "Keep until synced", nil)
	f.server.memories.syncDir = func(string) error { return errors.New("fixture sync failure") }
	status, body = owner.request("POST", "/api/v1/memory/libraries/"+lib+"/delete", map[string]any{})
	expect(t, status, 200, body)
	if len(memoryBlobs(t, f)) != 1 {
		t.Fatal("unsynced deletion removed retired blob")
	}
	f.restart()
	if len(memoryBlobs(t, f)) != 0 {
		t.Fatal("startup did not reclaim retired blobs")
	}
}

func createMemoryLibrary(t *testing.T, c *accountClient, name string) string {
	t.Helper()
	status, body := c.request("POST", "/api/v1/memory/libraries", map[string]any{"name": name, "description": "Shared knowledge"})
	expect(t, status, 201, body)
	return body["library"].(map[string]any)["id"].(string)
}

func libraryMemory(t *testing.T, c *accountClient, libraryID, text string, extra map[string]any) map[string]any {
	t.Helper()
	input := memoryItemBody("library", "", text, "Recall library knowledge", text, map[string]any{"libraryId": libraryID})
	for k, v := range extra {
		input[k] = v
	}
	return memoryCreated(t, c, input)
}

func TestMemoryLibraryLifecycleBindingsAndEncryptedCleanup(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "library-owner@example.test", "bootstrap", "")
	key := f.key()
	input := map[string]any{"name": "Shared", "description": "Reusable"}
	status, result := owner.withKey("POST", "/api/v1/memory/libraries", input, key)
	expect(t, status, 201, result)
	id := result["library"].(map[string]any)["id"].(string)
	status, replay := owner.withKey("POST", "/api/v1/memory/libraries", input, key)
	expect(t, status, 201, replay)
	if replay["library"].(map[string]any)["id"] != id {
		t.Fatal("library create replay duplicated the library")
	}
	if result["scope"].(map[string]any)["role"] != "owner" {
		t.Fatal(result)
	}
	status, result = owner.request("POST", "/api/v1/projects", map[string]any{"name": "Library project", "memoryLibraryIds": []string{id, id}})
	expect(t, status, 201, result)
	projectID := result["id"].(string)
	if len(result["memoryLibraryIds"].([]any)) != 1 {
		t.Fatal("bindings not deduplicated", result)
	}
	second := owner.project("Second")
	status, result = owner.withKey("PATCH", "/api/v1/projects/"+second, map[string]any{"memoryLibraryIds": []string{id}}, f.key())
	expect(t, status, 200, result)
	item := libraryMemory(t, owner, id, "Encrypted reusable body", nil)
	status, result = owner.request("POST", "/api/v1/memory/items/"+item["id"].(string), memoryUpdateBody("Revised", "History survives", "New encrypted body", 1))
	expect(t, status, 200, result)
	libraryMemory(t, owner, id, "Archived", map[string]any{"status": "archived"})
	status, result = owner.request("GET", "/api/v1/projects/"+projectID, nil)
	expect(t, status, 200, result)
	libs := result["memoryLibraries"].([]any)
	if len(libs) != 2 || libs[0].(map[string]any)["scope"] != "project" || libs[0].(map[string]any)["name"] != "Library project 默认记忆库" {
		t.Fatal(libs)
	}
	counts := libs[1].(map[string]any)
	if counts["activeCount"] != float64(1) || counts["draftCount"] != nil || counts["archivedCount"] != float64(1) {
		t.Fatal(counts)
	}
	key = f.key()
	for i := 0; i < 2; i++ {
		status, result = owner.withKey("POST", "/api/v1/memory/libraries/"+id, map[string]any{"name": "Renamed", "description": ""}, key)
		expect(t, status, 200, result)
		if result["library"].(map[string]any)["name"] != "Renamed" {
			t.Fatal(result)
		}
	}
	f.restart()
	if f.server.store.state.Version != 3 || f.server.memories.state.Version != 2 {
		t.Fatal("schema version changed")
	}
	status, result = owner.request("GET", "/api/v1/memory/libraries", nil)
	expect(t, status, 200, result)
	if len(result["libraries"].([]any)) != 1 {
		t.Fatal(result)
	}
	if len(memoryBlobs(t, f)) != 3 {
		t.Fatal("expected current, history and archived blobs")
	}
	key = f.key()
	for i := 0; i < 2; i++ {
		status, result = owner.withKey("POST", "/api/v1/memory/libraries/"+id+"/delete", map[string]any{}, key)
		expect(t, status, 200, result)
	}
	if len(memoryBlobs(t, f)) != 0 || len(f.server.memories.state.Items) != 0 {
		t.Fatal("library deletion retained encrypted data")
	}
	for _, project := range []string{projectID, second} {
		if len(f.server.store.state.Projects[project].Project.MemoryLibraryIDs) != 0 {
			t.Fatal("deleted library stayed bound")
		}
	}
	f.restart()
	if len(f.server.memories.state.Libraries) != 0 {
		t.Fatal("deleted library returned after restart")
	}
}

func TestMemoryLibraryProjectRecallRolesTokensReferencesAndRevocation(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 8)
	enableM1(f, machine, node, report)
	owner := newAccount(f, "library-sharing-owner@example.test", "bootstrap", "")
	project := owner.project("Knowledge")
	editor := newAccount(f, "library-editor@example.test", "register", owner.invite(project, "editor", ""))
	viewer := newAccount(f, "library-viewer@example.test", "register", owner.invite(project, "viewer", ""))
	lib := createMemoryLibrary(t, owner, "Bound library")
	private := createMemoryLibrary(t, owner, "Private library")
	shared := libraryMemory(t, owner, lib, "needle shared", nil)
	privateItem := libraryMemory(t, owner, private, "needle private", nil)
	memoryCreated(t, owner, memoryItemBody("project", project, "needle project", "project default", "needle default", nil))
	status, result := editor.withKey("PATCH", "/api/v1/projects/"+project, map[string]any{"memoryLibraryIds": []string{private}}, f.key())
	expect(t, status, 403, result)
	status, result = owner.withKey("PATCH", "/api/v1/projects/"+project, map[string]any{"memoryLibraryIds": []string{lib}}, f.key())
	expect(t, status, 200, result)
	admin := newAccount(f, "library-admin@example.test", "register", owner.invite(project, "admin", ""))
	status, result = admin.withKey("PATCH", "/api/v1/projects/"+project, map[string]any{"memoryLibraryIds": []string{lib, lib}}, f.key())
	expect(t, status, 200, result)
	status, result = editor.request("POST", "/api/v1/projects", map[string]any{"name": "Stolen", "memoryLibraryIds": []string{lib}})
	expect(t, status, 403, result)
	status, result = viewer.withKey("PATCH", "/api/v1/projects/"+project, map[string]any{"memoryLibraryIds": []string{}}, f.key())
	expect(t, status, 403, result)
	for _, c := range []*accountClient{editor, viewer} {
		status, result = c.request("GET", "/api/v1/memory/libraries", nil)
		expect(t, status, 200, result)
		if len(result["libraries"].([]any)) != 1 {
			t.Fatal("private library exposed", result)
		}
		status, result = c.request("GET", "/api/v1/memory/items/"+privateItem["id"].(string), nil)
		expect(t, status, 404, result)
		status, result = c.request("GET", "/api/v1/memory/index?projectId="+project+"&includeGlobal=false", nil)
		expect(t, status, 200, result)
		if len(result["items"].([]any)) != 2 {
			t.Fatal("project did not recall both libraries", result)
		}
		status, result = c.request("POST", "/api/v1/memory/search", map[string]any{"projectId": project, "includeGlobal": false, "query": "needle"})
		expect(t, status, 200, result)
		if len(result["hits"].([]any)) != 2 {
			t.Fatal(result)
		}
		status, result = c.request("GET", "/api/v1/memory/index?libraryId="+lib+"&includeGlobal=false", nil)
		expect(t, status, 200, result)
		if len(result["items"].([]any)) != 1 {
			t.Fatal(result)
		}
		status, result = c.request("GET", "/api/v1/memory/items?scope=library&libraryId="+lib, nil)
		expect(t, status, 200, result)
		if len(result["items"].([]any)) != 1 {
			t.Fatal(result)
		}
		status, result = c.request("GET", "/api/v1/memory/scopes", nil)
		expect(t, status, 200, result)
		scopes := result["scopes"].([]any)
		if len(scopes) != 3 || scopes[0].(map[string]any)["scope"] != "global" || scopes[1].(map[string]any)["scope"] != "library" || scopes[2].(map[string]any)["scope"] != "project" {
			t.Fatal(scopes)
		}
		if scopes[1].(map[string]any)["canDelete"] != false || scopes[1].(map[string]any)["canWrite"] != (c == editor) {
			t.Fatal(scopes)
		}
		status, result = c.request("POST", "/api/v1/memory/libraries/"+lib+"/delete", map[string]any{})
		expect(t, status, 404, result)
	}
	status, result = viewer.request("POST", "/api/v1/memory/items/"+shared["id"].(string), memoryUpdateBody("needle shared", "Denied", "Denied", 1))
	expect(t, status, 403, result)
	status, result = editor.request("POST", "/api/v1/memory/items/"+shared["id"].(string), memoryUpdateBody("needle shared", "Updated", "needle shared updated", 1))
	expect(t, status, 200, result)
	status, result = editor.request("POST", "/api/v1/memory/items/"+shared["id"].(string)+"/delete", map[string]any{"expectedVersion": 2, "permanent": true})
	expect(t, status, 403, result)
	_, token := editor.memoryToken(map[string]any{"name": "Project", "mode": "write", "projectIds": []string{project}, "includeGlobal": false})
	status, result = memoryTokenCall(t, f, token, "GET", "/api/v1/memory/items/"+shared["id"].(string), nil)
	expect(t, status, 200, result)
	status, result = memoryTokenCall(t, f, token, "POST", "/api/v1/memory/items", memoryItemBody("library", "", "Token write", "Project binding", "needle token", map[string]any{"libraryId": lib}))
	expect(t, status, 201, result)
	status, result = memoryTokenCall(t, f, token, "GET", "/api/v1/memory/libraries", nil)
	expect(t, status, 403, result)
	personalLib := createMemoryLibrary(t, editor, "Editor private")
	personalItem := libraryMemory(t, editor, personalLib, "Private even to runtime", nil)
	status, result = owner.request("POST", "/api/v1/projects/"+project+"/locations", map[string]any{"machineId": machine, "cwd": "/work"})
	expect(t, status, 201, result)
	status, result = editor.request("POST", "/api/v1/sessions", map[string]any{"machineId": machine, "harnessId": "codex", "cwd": "/work", "title": "Library runtime", "projectId": project})
	expect(t, status, 201, result)
	session := result["id"].(string)
	runtimeToken := runtimeTokenFor(t, f, machine, node, session)
	status, result = memoryTokenCall(t, f, runtimeToken, "GET", "/api/v1/memory/index?projectId="+project+"&includeGlobal=false", nil)
	expect(t, status, 200, result)
	if len(result["items"].([]any)) != 3 {
		t.Fatal(result)
	}
	status, result = memoryTokenCall(t, f, runtimeToken, "GET", "/api/v1/memory/items/"+shared["id"].(string), nil)
	expect(t, status, 200, result)
	status, result = memoryTokenCall(t, f, runtimeToken, "GET", "/api/v1/memory/items/"+privateItem["id"].(string), nil)
	expect(t, status, 404, result)
	f.event(machine, node, session, "library-runtime-idle", "status", map[string]any{"status": "idle"})
	status, result = f.request("POST", "/api/v1/runtime/sessions/"+session+"/send", runtimeToken, f.key(), map[string]any{"message": "Recall shared memory", "references": []ResourceReference{{Kind: "memory", ID: shared["id"].(string)}}})
	expect(t, status, 202, result)
	command := f.server.store.state.Commands[len(f.server.store.state.Commands)-1].Command
	if text, _ := command.Payload["text"].(string); !strings.Contains(text, "needle shared updated") {
		t.Fatal("runtime reference did not inline library body", command)
	}
	status, result = f.request("POST", "/api/v1/runtime/sessions/"+session+"/send", runtimeToken, f.key(), map[string]any{"message": "Denied", "references": []ResourceReference{{Kind: "memory", ID: privateItem["id"].(string)}}})
	expect(t, status, 404, result)
	status, result = f.request("POST", "/api/v1/runtime/sessions/"+session+"/send", runtimeToken, f.key(), map[string]any{"message": "Denied unbound owned library", "references": []ResourceReference{{Kind: "memory", ID: personalItem["id"].(string)}}})
	expect(t, status, 404, result)
	f.server.store.mu.Lock()
	for _, c := range []*accountClient{editor, viewer} {
		refs, err := f.server.resolveReferences(&f.server.store.state, c.userID, f.server.store.state.Sessions[session], []ResourceReference{{Kind: "memory", ID: shared["id"].(string)}}, false)
		if err != nil {
			t.Fatal(err)
		}
		if prompt := f.server.referencePrompt(&f.server.store.state, "", refs); !strings.Contains(prompt, "needle shared updated") {
			t.Fatal(prompt)
		}
		if _, err := f.server.resolveReferences(&f.server.store.state, c.userID, f.server.store.state.Sessions[session], []ResourceReference{{Kind: "memory", ID: privateItem["id"].(string)}}, false); err == nil {
			t.Fatal("private library reference allowed")
		}
	}
	f.server.store.mu.Unlock()
	// A pre-change snapshot must be refreshed after bindings are removed.
	access, err := f.server.memoryAccessSnapshot(editor.userID, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	status, result = owner.withKey("PATCH", "/api/v1/projects/"+project, map[string]any{"memoryLibraryIds": []string{}}, f.key())
	expect(t, status, 200, result)
	payload, err := f.server.memoryReadPayloadGuarded(access, []string{shared["id"].(string)}, 32768)
	if err != nil {
		t.Fatal(err)
	}
	if len(payload.(map[string]any)["items"].([]MemoryItemDetail)) != 0 {
		t.Fatal("stale snapshot retained revoked library access")
	}
	status, result = memoryTokenCall(t, f, token, "GET", "/api/v1/memory/items/"+shared["id"].(string), nil)
	expect(t, status, 404, result)
	status, result = memoryTokenCall(t, f, runtimeToken, "GET", "/api/v1/memory/items/"+shared["id"].(string), nil)
	expect(t, status, 404, result)
}

func TestMemoryLibrariesLegacyManifestValidationAndLimits(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "library-limits@example.test", "bootstrap", "")
	// Existing v2 manifests omit libraries entirely.
	path := filepath.Join(f.server.memories.directory, "manifest.json")
	if err := os.WriteFile(path, []byte(`{"version":2,"items":{},"tokens":{},"replays":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	f.restart()
	if f.server.memories.state.Libraries == nil {
		t.Fatal("old manifest did not initialize libraries")
	}
	for _, input := range []map[string]any{{}, {"name": ""}, {"name": "a\nb"}, {"name": strings.Repeat("字", 121)}, {"name": "valid", "description": strings.Repeat("d", 241)}} {
		status, result := owner.request("POST", "/api/v1/memory/libraries", input)
		expect(t, status, 400, result)
	}
	id := createMemoryLibrary(t, owner, strings.Repeat("字", 120))
	for _, input := range []map[string]any{
		memoryItemBody("global", "", "Bad", "Bad", "Bad", map[string]any{"libraryId": id}),
		memoryItemBody("project", "project_x", "Bad", "Bad", "Bad", map[string]any{"libraryId": id}),
		memoryItemBody("library", "project_x", "Bad", "Bad", "Bad", map[string]any{"libraryId": id}),
	} {
		status, result := owner.request("POST", "/api/v1/memory/items", input)
		expect(t, status, 400, result)
	}
	ownerID := f.server.memories.state.Libraries[id].OwnerID
	for i := 1; i < 200; i++ {
		lib := f.server.memories.state.Libraries[id]
		lib.ID, lib.OwnerID = fmt.Sprintf("memlib_%032x", i), ownerID
		f.server.memories.state.Libraries[lib.ID] = lib
	}
	status, result := owner.request("POST", "/api/v1/memory/libraries", map[string]any{"name": "Overflow"})
	expect(t, status, 507, result)
	ids := sortedKeys(f.server.memories.state.Libraries)
	status, result = owner.request("POST", "/api/v1/projects", map[string]any{"name": "Overflow", "memoryLibraryIds": ids[:33]})
	expect(t, status, 400, result)
	status, result = owner.request("POST", "/api/v1/projects", map[string]any{"name": "Max", "memoryLibraryIds": ids[:32]})
	expect(t, status, 201, result)
	manifest, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var persisted memoryState
	if err := json.Unmarshal(manifest, &persisted); err != nil {
		t.Fatal(err)
	}
	if persisted.Version != 2 {
		t.Fatal("manifest version changed")
	}
}
