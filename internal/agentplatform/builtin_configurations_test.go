package agentplatform

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func listConfigurationIntegrations(t *testing.T, client *accountClient) map[string]map[string]any {
	t.Helper()
	status, result := client.request("GET", "/api/v1/configurations", nil)
	expect(t, status, 200, result)
	integrations := map[string]map[string]any{}
	for _, item := range result["configurations"].([]any) {
		configuration := item.(map[string]any)
		key, _ := configuration["integrationKey"].(string)
		if key == "" {
			continue
		}
		if integrations[key] != nil {
			t.Fatal("duplicate integration", key)
		}
		integrations[key] = configuration
	}
	return integrations
}

func createConfigurationIntegrations(t *testing.T, client *accountClient) map[string]map[string]any {
	t.Helper()
	for _, input := range []map[string]any{
		{"name": "AI Builder 共享记忆（MCP）", "kind": "json", "category": "mcp", "filename": "mcp.json", "integrationKey": "ai-builder-memory-mcp", "content": "{\n  \"name\": \"ai-builder-memory\",\n  \"transport\": \"http\",\n  \"url\": \"{{platform.origin}}/api/v1/mcp/memory\",\n  \"bearerToken\": \"{{secret.memory_token}}\"\n}"},
		{"name": "AI Builder", "kind": "skill", "category": "skill", "filename": "SKILL.md", "integrationKey": "ai-builder-skill", "content": builtinAIBuilderSkill},
	} {
		status, result := client.request("POST", "/api/v1/configurations", input)
		expect(t, status, 201, result)
	}
	return listConfigurationIntegrations(t, client)
}

func TestConfigurationsDefaultEmptyAndExplicitTemplates(t *testing.T) {
	for _, tc := range []struct {
		name, publicOrigin, requestOrigin string
	}{
		{"public origin", "https://builder.example.test", "http://localhost:5173"},
		{"allowed origin", "", "http://localhost:5173"},
		{"request host", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t)
			if err := f.server.Close(); err != nil {
				t.Fatal(err)
			}
			server, err := NewServer(Config{StateFile: f.path, AdminToken: ownerToken, PublicOrigin: tc.publicOrigin, AllowedOrigins: []string{"http://localhost:5173"}, Now: func() time.Time { return f.clock }})
			if err != nil {
				t.Fatal(err)
			}
			f.server = server
			owner := newAccount(f, "builtin-owner@example.test", "bootstrap", "")
			if len(f.server.resources.state.Records) != 0 {
				t.Fatal("configurations were seeded before listing")
			}
			status, result, _ := accountRequest(f, "GET", "/api/v1/configurations", nil, owner.cookie, "", "", "", tc.requestOrigin)
			expect(t, status, 200, result)
			items := result["configurations"].([]any)
			if len(items) != 0 || len(f.server.resources.state.Records) != 0 {
				t.Fatal("listing automatically created configurations", result)
			}
			createConfigurationIntegrations(t, owner)
			status, result = owner.request("GET", "/api/v1/configurations", nil)
			expect(t, status, 200, result)
			items = result["configurations"].([]any)
			if len(items) != 2 {
				t.Fatal("explicit configurations missing", result)
			}
			for _, item := range items {
				metadata := item.(map[string]any)
				if metadata["version"] != float64(1) || metadata["content"] != nil {
					t.Fatal("unexpected built-in metadata", metadata)
				}
				id := metadata["id"].(string)
				status, result = owner.request("GET", "/api/v1/configurations/"+id, nil)
				expect(t, status, 200, result)
				configuration := result["configuration"].(map[string]any)
				content := configuration["content"].(string)
				switch metadata["integrationKey"] {
				case "ai-builder-memory-mcp":
					if metadata["name"] != "AI Builder 共享记忆（MCP）" || metadata["kind"] != "json" || metadata["category"] != "mcp" || metadata["filename"] != "mcp.json" {
						t.Fatal(metadata)
					}
					var mcp map[string]string
					if err := json.Unmarshal([]byte(content), &mcp); err != nil {
						t.Fatal(err)
					}
					want := map[string]string{"name": "ai-builder-memory", "transport": "http", "url": "{{platform.origin}}/api/v1/mcp/memory", "bearerToken": "{{secret.memory_token}}"}
					if !reflect.DeepEqual(mcp, want) || !strings.Contains(content, "\n  ") {
						t.Fatal("unexpected MCP content", content)
					}
				case "ai-builder-skill":
					if metadata["name"] != "AI Builder" || metadata["kind"] != "skill" || metadata["category"] != "skill" || metadata["filename"] != "SKILL.md" {
						t.Fatal(metadata)
					}
					for _, text := range []string{"---\nname: ai-builder\n", "aib status", "aib memory index", "aib memory read", "aib memory search", "aib memory save", "expected-version", "aib session read", "aib session send"} {
						if !strings.Contains(content, text) {
							t.Fatalf("skill missing %q", text)
						}
					}
				default:
					t.Fatal("unexpected integration", metadata)
				}
				blob, err := os.ReadFile(f.server.resources.blobPath(f.server.resources.state.Records[id].BlobID))
				if err != nil || bytes.Contains(blob, []byte(content)) {
					t.Fatal("built-in content was not encrypted", err)
				}
			}
		})
	}
}

func TestPlatformOrigin(t *testing.T) {
	s := &Server{auth: &authRuntime{}, origins: map[string]bool{"https://allowed.example.test": true}}
	for _, tc := range []struct {
		name, publicOrigin, origin, host, want string
		tls                                    bool
	}{
		{"configured", "https://public.example.test", "https://allowed.example.test", "internal:24000", "https://public.example.test", false},
		{"allowed", "", "https://allowed.example.test", "internal:24000", "https://allowed.example.test", false},
		{"untrusted", "", "https://untrusted.example.test", "internal:24000", "http://internal:24000", false},
		{"tls", "", "", "builder.example.test", "https://builder.example.test", true},
		{"fallback", "", "", "", "http://127.0.0.1:24000", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s.auth.publicOrigin = tc.publicOrigin
			r := httptest.NewRequest("GET", "http://controller/api/v1/configurations", nil)
			r.Host = tc.host
			r.Header.Set("Origin", tc.origin)
			if tc.tls {
				r.TLS = &tls.ConnectionState{}
			}
			if got := s.platformOrigin(r); got != tc.want {
				t.Fatalf("origin = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestBuiltinMemoryTokenRendersAndAuthenticates(t *testing.T) {
	f, owner, _ := personalClients(t)
	integrations := createConfigurationIntegrations(t, owner)
	status, result := owner.request("GET", "/api/v1/memory/tokens", nil)
	expect(t, status, 200, result)
	tokens := result["tokens"].([]any)
	if len(tokens) != 1 {
		t.Fatal("expected one built-in memory token", result)
	}
	token := tokens[0].(map[string]any)
	if token["name"] != "平台内置共享记忆" || token["mode"] != "write" || token["allowDelete"] != false || token["allScopes"] != true || token["includeGlobal"] != true || len(token["projectIds"].([]any)) != 0 {
		t.Fatal("unexpected built-in token permissions", token)
	}
	status, result = owner.request("GET", variablesPath, nil)
	expect(t, status, 200, result)
	variables := result["variables"].([]any)
	if result["version"] != float64(1) || len(variables) != 1 {
		t.Fatal("missing built-in variable", result)
	}
	variable := variables[0].(map[string]any)
	if variable["name"] != "memory_token" || variable["secret"] != true || variable["hasValue"] != true || variable["value"] != nil {
		t.Fatal("unexpected built-in variable metadata", variable)
	}
	set := f.server.resources.state.ConfigVariables[owner.userID]
	payload, err := f.server.resources.readConfigurationSecrets(set)
	if err != nil {
		t.Fatal(err)
	}
	secret := payload.Values["memory_token"]
	if !strings.HasPrefix(secret, "amem_") || f.server.memories.state.Tokens[token["id"].(string)].Hash != digest([]byte(secret)) {
		t.Fatal("variable does not contain a real memory token")
	}
	for _, path := range []string{f.path, filepath.Join(f.server.memories.directory, "manifest.json"), filepath.Join(f.server.resources.directory, "manifest.json"), f.server.resources.blobPath(set.SecretBlobID)} {
		raw, err := os.ReadFile(path)
		if err != nil || bytes.Contains(raw, []byte(secret)) {
			t.Fatal("memory token leaked at rest", path, err)
		}
	}
	status, result = owner.request("GET", variablesPath, nil)
	expect(t, status, 200, result)
	raw, err := json.Marshal(result)
	if err != nil || bytes.Contains(raw, []byte(secret)) {
		t.Fatal("memory token leaked in variables response", err)
	}
	record := f.server.resources.state.Records[integrations["ai-builder-memory-mcp"]["id"].(string)]
	f.server.resources.mu.Lock()
	rendered, err := f.server.renderConfigurationLocked(record, Machine{}, "https://builder.example.test")
	f.server.resources.mu.Unlock()
	if err != nil {
		t.Fatal("built-in MCP did not render", err)
	}
	var mcp map[string]string
	if err := json.Unmarshal(rendered, &mcp); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(rendered, []byte("{{")) || mcp["url"] != "https://builder.example.test/api/v1/mcp/memory" || mcp["bearerToken"] != secret {
		t.Fatal("MCP placeholders were not resolved correctly")
	}
	status, result = memoryTokenCall(t, f, mcp["bearerToken"], "GET", "/api/v1/memory/scopes", nil)
	expect(t, status, 200, result)
	f.restart()
	status, result = memoryTokenCall(t, f, secret, "GET", "/api/v1/memory/scopes", nil)
	expect(t, status, 200, result)
	status, result = owner.request("POST", "/api/v1/memory/tokens/"+token["id"].(string)+"/revoke", map[string]any{})
	expect(t, status, 200, result)
	status, result = memoryTokenCall(t, f, secret, "GET", "/api/v1/memory/scopes", nil)
	expect(t, status, 401, result)
	listConfigurationIntegrations(t, owner)
	if len(f.server.memories.state.Tokens) != 1 {
		t.Fatal("listing configurations replaced the revoked token")
	}
}

func TestBuiltinMemoryTokenPreservesConfigurationVariables(t *testing.T) {
	f, owner, _ := personalClients(t)
	machine, _, _ := f.machine("linux", 4)
	putConfigurationVariables(t, owner, 0,
		map[string]any{"name": "region", "value": "default", "machineOverrides": map[string]string{machine: "local"}},
		map[string]any{"name": "other_token", "secret": true, "value": "existing-secret", "machineOverrides": map[string]string{machine: "override-secret"}},
	)
	previous := f.server.resources.state.ConfigVariables[owner.userID]
	listConfigurationIntegrations(t, owner)
	set := f.server.resources.state.ConfigVariables[owner.userID]
	payload, err := f.server.resources.readConfigurationSecrets(set)
	if err != nil {
		t.Fatal(err)
	}
	if set.Version != previous.Version+1 || len(set.Variables) != 3 || !reflect.DeepEqual(set.Variables[:2], previous.Variables) || payload.Values["other_token"] != "existing-secret" || payload.MachineOverrides["other_token"][machine] != "override-secret" || payload.Values["memory_token"] == "" {
		t.Fatal("provisioning lost existing variables or secrets")
	}
	if _, err := os.Stat(f.server.resources.blobPath(previous.SecretBlobID)); !os.IsNotExist(err) {
		t.Fatal("retired secret blob was not removed", err)
	}
	f.restart()
}

func TestBuiltinMemoryTokenDeletionPersists(t *testing.T) {
	for _, manual := range []bool{false, true} {
		t.Run(map[bool]string{false: "provisioned", true: "manual before list"}[manual], func(t *testing.T) {
			f, owner, _ := personalClients(t)
			wantTokens := 1
			if manual {
				putConfigurationVariables(t, owner, 0, map[string]any{"name": "memory_token", "secret": true, "value": "user-token"})
				wantTokens = 0
			} else {
				listConfigurationIntegrations(t, owner)
			}
			putConfigurationVariables(t, owner, 1)
			for range 2 {
				f.restart()
				listConfigurationIntegrations(t, owner)
				status, result := owner.request("GET", variablesPath, nil)
				expect(t, status, 200, result)
				if result["version"] != float64(2) || len(result["variables"].([]any)) != 0 || len(f.server.memories.state.Tokens) != wantTokens {
					t.Fatal("deleted memory_token respawned", result)
				}
			}
		})
	}
}

func TestBuiltinMemoryTokenAdoptsExistingVariable(t *testing.T) {
	for _, secret := range []bool{false, true} {
		t.Run(map[bool]string{false: "plain", true: "secret"}[secret], func(t *testing.T) {
			f, owner, _ := personalClients(t)
			owner.memoryToken(map[string]any{"name": "Existing token", "mode": "read", "allScopes": true})
			putConfigurationVariables(t, owner, 0, map[string]any{"name": "memory_token", "secret": secret, "value": "existing-value"})
			// Simulate a manifest that predates token integration history.
			next := f.server.resources.state
			next.SeededIntegrations = nil
			if err := f.server.resources.save(next); err != nil {
				t.Fatal(err)
			}
			f.restart()
			previous := f.server.resources.state.ConfigVariables[owner.userID]
			listConfigurationIntegrations(t, owner)
			if !reflect.DeepEqual(f.server.resources.state.ConfigVariables[owner.userID], previous) || len(f.server.memories.state.Tokens) != 1 || !slices.Contains(f.server.resources.state.SeededIntegrations[owner.userID], "ai-builder-memory-token") {
				t.Fatal("existing memory_token was replaced or not adopted")
			}
			f.restart()
		})
	}
}

func TestBuiltinMemoryTokenQuotaSkipsProvisioning(t *testing.T) {
	f, owner, _ := personalClients(t)
	f.server.memories.limits.MaxTokensPerUser = 1
	token, _ := owner.memoryToken(map[string]any{"name": "Existing token", "mode": "read", "allScopes": true})
	listConfigurationIntegrations(t, owner)
	if len(f.server.memories.state.Tokens) != 1 || len(f.server.resources.state.ConfigVariables[owner.userID].Variables) != 0 || slices.Contains(f.server.resources.state.SeededIntegrations[owner.userID], "ai-builder-memory-token") {
		t.Fatal("quota skip mutated token or variable state")
	}
	status, result := owner.request("POST", "/api/v1/memory/tokens/"+token["id"].(string)+"/revoke", map[string]any{})
	expect(t, status, 200, result)
	listConfigurationIntegrations(t, owner)
	if len(f.server.memories.state.Tokens) != 2 || len(f.server.resources.state.ConfigVariables[owner.userID].Variables) != 1 {
		t.Fatal("revoked token counted against the active token limit")
	}
}

func TestBuiltinMemoryTokenConcurrentProvisioning(t *testing.T) {
	f, owner, _ := personalClients(t)
	var workers sync.WaitGroup
	errors := make(chan error, 8)
	for range cap(errors) {
		workers.Go(func() { errors <- f.server.ensureBuiltinMemoryToken(owner.userID) })
	}
	workers.Wait()
	close(errors)
	for err := range errors {
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(f.server.memories.state.Tokens) != 1 || len(f.server.resources.state.ConfigVariables[owner.userID].Variables) != 1 {
		t.Fatal("concurrent provisioning left extra tokens or variables")
	}
	f.restart()
}

func TestBuiltinConfigurationsIdempotentPerAccountAndRestart(t *testing.T) {
	f, owner, other := personalClients(t)
	status, result := owner.request("GET", "/api/v1/assets", nil)
	expect(t, status, 200, result)
	status, result = owner.request("GET", "/api/v1/configurations/resource_missing", nil)
	expect(t, status, 404, result)
	if len(f.server.resources.state.Records) != 0 {
		t.Fatal("non-list request seeded configurations")
	}
	first := createConfigurationIntegrations(t, owner)
	status, result = owner.request("GET", "/api/v1/memory/tokens", nil)
	expect(t, status, 200, result)
	tokens := result["tokens"]
	if len(first) != 2 || len(f.server.resources.state.SeededIntegrations) != 1 {
		t.Fatal("seeding did not target just the requesting account", first)
	}
	for range 2 {
		if got := listConfigurationIntegrations(t, owner); !reflect.DeepEqual(got, first) {
			t.Fatal("repeated list changed built-ins", got)
		}
		f.restart()
	}
	if got := listConfigurationIntegrations(t, owner); !reflect.DeepEqual(got, first) {
		t.Fatal("restart changed built-ins", got)
	}
	status, result = owner.request("GET", "/api/v1/memory/tokens", nil)
	expect(t, status, 200, result)
	if len(tokens.([]any)) != 1 || !reflect.DeepEqual(result["tokens"], tokens) {
		t.Fatal("repeated lists or restart issued extra tokens", result)
	}
	if got := listConfigurationIntegrations(t, other); len(got) != 0 {
		t.Fatal("new account received configurations", got)
	}
	second := createConfigurationIntegrations(t, other)
	status, result = other.request("GET", "/api/v1/memory/tokens", nil)
	expect(t, status, 200, result)
	if len(result["tokens"].([]any)) != 1 || len(f.server.memories.state.Tokens) != 2 {
		t.Fatal("tokens were not provisioned per account", result)
	}
	if len(second) != 2 || len(f.server.resources.state.Records) != 4 {
		t.Fatal("second account did not receive its own built-ins", second)
	}
	for key, configuration := range first {
		if configuration["version"] != float64(1) || configuration["id"] == second[key]["id"] {
			t.Fatal("built-in identity/version was not per account", configuration)
		}
		status, result = other.request("GET", "/api/v1/configurations/"+configuration["id"].(string), nil)
		expect(t, status, 404, result)
	}
	if f.server.resources.state.Version != 1 || f.server.store.state.Version != 3 {
		t.Fatal("state or resource manifest version changed")
	}
}

func TestBuiltinConfigurationsDeletionPersists(t *testing.T) {
	f, owner, _ := personalClients(t)
	for _, configuration := range createConfigurationIntegrations(t, owner) {
		status, result := owner.request("POST", "/api/v1/configurations/"+configuration["id"].(string)+"/delete", map[string]any{"expectedVersion": 1})
		expect(t, status, 200, result)
	}
	if got := listConfigurationIntegrations(t, owner); len(got) != 0 {
		t.Fatal("deleted built-ins respawned", got)
	}
	f.restart()
	if got := listConfigurationIntegrations(t, owner); len(got) != 0 {
		t.Fatal("deleted built-ins respawned after restart", got)
	}
}

func TestBuiltinConfigurationsManualIntegrationHistory(t *testing.T) {
	for _, deleteBeforeList := range []bool{false, true} {
		t.Run(map[bool]string{false: "kept", true: "deleted before list"}[deleteBeforeList], func(t *testing.T) {
			f, owner, _ := personalClients(t)
			input := map[string]any{"name": "My memory MCP", "kind": "json", "category": "mcp", "filename": "custom.json", "integrationKey": "ai-builder-memory-mcp", "content": `{"custom":true}`}
			status, result := owner.request("POST", "/api/v1/configurations", input)
			expect(t, status, 201, result)
			id := result["configuration"].(map[string]any)["id"].(string)
			if !slices.Contains(f.server.resources.state.SeededIntegrations[owner.userID], "ai-builder-memory-mcp") {
				t.Fatal("manual creation did not record integration history")
			}
			status, result = owner.request("POST", "/api/v1/assets", map[string]any{"name": "empty.txt", "contentBase64": ""})
			expect(t, status, 201, result)
			if deleteBeforeList {
				status, result = owner.request("POST", "/api/v1/configurations/"+id+"/delete", map[string]any{"expectedVersion": 1})
				expect(t, status, 200, result)
			} else {
				input["name"], input["expectedVersion"] = "Edited MCP", 1
				status, result = owner.request("POST", "/api/v1/configurations/"+id, input)
				expect(t, status, 200, result)
			}
			f.restart()
			for range 2 {
				got := listConfigurationIntegrations(t, owner)
				if got["ai-builder-skill"] != nil {
					t.Fatal("listing created a skill", got)
				}
				if deleteBeforeList {
					if len(got) != 0 {
						t.Fatal("deleted manual integration respawned", got)
					}
				} else if len(got) != 1 || got["ai-builder-memory-mcp"]["id"] != id || got["ai-builder-memory-mcp"]["name"] != "Edited MCP" {
					t.Fatal("manual integration was replaced/duplicated", got)
				}
				f.restart()
			}
		})
	}
}

func TestBuiltinConfigurationsAdoptExistingManifestIntegration(t *testing.T) {
	f, owner, _ := personalClients(t)
	status, result := owner.request("POST", "/api/v1/configurations", map[string]any{"name": "Existing memory MCP", "kind": "json", "category": "mcp", "filename": "existing.json", "integrationKey": "ai-builder-memory-mcp", "content": `{}`})
	expect(t, status, 201, result)
	id := result["configuration"].(map[string]any)["id"]
	// Simulate a version-1 manifest written before integration history existed.
	f.server.resources.mu.Lock()
	next := f.server.resources.state
	next.SeededIntegrations = nil
	err := f.server.resources.save(next)
	f.server.resources.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	f.restart()
	got := listConfigurationIntegrations(t, owner)
	if len(got) != 1 || got["ai-builder-memory-mcp"]["id"] != id {
		t.Fatal("existing integration was duplicated", got)
	}
	if len(f.server.resources.state.SeededIntegrations[owner.userID]) != 1 {
		t.Fatal("listing rewrote existing integration history")
	}
}

func TestBuiltinConfigurationsEditAndSyncPolicy(t *testing.T) {
	f, owner, _ := personalClients(t)
	configurations := createConfigurationIntegrations(t, owner)
	for _, configuration := range configurations {
		id := configuration["id"].(string)
		path := "/api/v1/configurations/" + id
		status, result := owner.request("GET", path, nil)
		expect(t, status, 200, result)
		input := result["configuration"].(map[string]any)
		content := input["content"].(string) + "\n"
		status, result = owner.request("POST", path, map[string]any{"name": "Edited " + input["name"].(string), "kind": input["kind"], "category": input["category"], "filename": input["filename"], "content": content, "expectedVersion": 1})
		expect(t, status, 200, result)
		if result["configuration"].(map[string]any)["version"] != float64(2) {
			t.Fatal("edit did not increment resource version", result)
		}
		status, result = owner.request("GET", path+"/sync-policy", nil)
		expect(t, status, 200, result)
		if result["policy"].(map[string]any)["version"] != float64(0) {
			t.Fatal("unexpected initial sync policy", result)
		}
		configurationPolicy(t, owner, id, 0, true, "all", nil, nil)
	}
	f.restart()
	for key, configuration := range configurations {
		id := configuration["id"].(string)
		status, result := owner.request("GET", "/api/v1/configurations/"+id, nil)
		expect(t, status, 200, result)
		if got := result["configuration"].(map[string]any); got["version"] != float64(2) || got["integrationKey"] != key || !strings.HasPrefix(got["name"].(string), "Edited ") {
			t.Fatal("edited built-in did not persist", got)
		}
		status, result = owner.request("GET", "/api/v1/configurations/"+id+"/sync-policy", nil)
		expect(t, status, 200, result)
		if policy := result["policy"].(map[string]any); policy["autoSync"] != true || policy["version"] != float64(1) {
			t.Fatal("sync policy did not persist", policy)
		}
	}
}

func TestBuiltinConfigurationsFailedSaveCleansBlobs(t *testing.T) {
	f, owner, _ := personalClients(t)
	manifest := filepath.Join(f.server.resources.directory, "manifest.json")
	if err := os.Remove(manifest); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(manifest, 0700); err != nil {
		t.Fatal(err)
	}
	status, result := owner.request("GET", "/api/v1/configurations", nil)
	expect(t, status, http.StatusInternalServerError, result)
	if len(f.server.resources.state.Records) != 0 || len(f.server.resources.state.SeededIntegrations) != 0 {
		t.Fatal("failed save mutated committed resource state")
	}
	if len(f.server.resources.state.ConfigVariables) != 0 || len(f.server.memories.state.Tokens) != 0 {
		t.Fatal("failed save left variables or a provisional token")
	}
	blobs, err := os.ReadDir(filepath.Join(f.server.resources.directory, "blobs"))
	if err != nil || len(blobs) != 0 {
		t.Fatal("failed save left unreferenced blobs", blobs, err)
	}
	if err := os.Remove(manifest); err != nil {
		t.Fatal(err)
	}
	if got := listConfigurationIntegrations(t, owner); len(got) != 0 {
		t.Fatal("retry unexpectedly created configurations", got)
	}
	f.restart()
	if len(f.server.memories.state.Tokens) != 1 {
		t.Fatal("token cleanup or retry did not persist")
	}
}

func TestResourceSeededIntegrationsValidation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		seeded map[string][]string
		valid  bool
	}{
		{"absent", nil, true},
		{"valid", map[string][]string{"user_owner": {"ai-builder-memory-mcp", "ai-builder-memory-skill", "ai-builder-memory-token"}}, true},
		{"token only", map[string][]string{"user_owner": {"ai-builder-memory-token"}}, true},
		{"invalid owner", map[string][]string{"../owner": {"ai-builder-memory-mcp"}}, false},
		{"unknown key", map[string][]string{"user_owner": {"unknown"}}, false},
		{"empty key", map[string][]string{"user_owner": {""}}, false},
		{"duplicate key", map[string][]string{"user_owner": {"ai-builder-memory-mcp", "ai-builder-memory-mcp"}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &resourceStore{state: resourceState{Version: 1, Records: map[string]personalResource{}, Replays: map[string]resourceReplay{}, SeededIntegrations: tc.seeded}}
			if err := store.validate(); (err == nil) != tc.valid {
				t.Fatal("unexpected validation result", err)
			}
		})
	}
}

func TestBuiltinConfigurationsFailedMutationPreservesHistory(t *testing.T) {
	f, owner, _ := personalClients(t)
	status, result := owner.request("POST", "/api/v1/configurations", map[string]any{"name": "Memory MCP", "kind": "json", "category": "mcp", "filename": "mcp.json", "integrationKey": "ai-builder-memory-mcp", "content": `{}`})
	expect(t, status, 201, result)
	manifest := filepath.Join(f.server.resources.directory, "manifest.json")
	if err := os.Remove(manifest); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(manifest, 0700); err != nil {
		t.Fatal(err)
	}
	status, result = owner.request("POST", "/api/v1/configurations", map[string]any{"name": "Memory skill", "kind": "skill", "filename": "SKILL.md", "integrationKey": "ai-builder-memory-skill", "content": "# My skill"})
	expect(t, status, http.StatusInternalServerError, result)
	if got := f.server.resources.state.SeededIntegrations[owner.userID]; !slices.Equal(got, []string{"ai-builder-memory-mcp"}) {
		t.Fatal("failed mutation changed committed integration history", got)
	}
	if err := os.Remove(manifest); err != nil {
		t.Fatal(err)
	}
	if got := listConfigurationIntegrations(t, owner); len(got) != 1 {
		t.Fatal("failed manual creation changed existing configurations", got)
	}
}
