package agentplatform

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func createPrivateProfile(t *testing.T, client *accountClient, route, key string, input map[string]any) string {
	t.Helper()
	status, result := client.request("POST", "/api/v1/"+route, input)
	expect(t, status, 201, result)
	return result[key].(map[string]any)["id"].(string)
}

func TestDeviceResourcesCredentialsPrivateLifecycleAndRestart(t *testing.T) {
	f, owner, other := personalClients(t)
	const secret = "ONLY_DEVICE_SECRET_947826"
	credentialInput := map[string]any{"name": "SSH credential", "type": "ssh_key", "username": "dev", "secret": secret, "notes": "PRIVATE_CREDENTIAL_NOTE_832"}
	key := f.key()
	status, result := owner.withKey("POST", "/api/v1/credentials", credentialInput, key)
	expect(t, status, 201, result)
	credential := result["credential"].(map[string]any)
	credentialID := credential["id"].(string)
	if credential["hasSecret"] != true || credential["secret"] != nil || credential["notes"] != nil || credential["blobId"] != nil {
		t.Fatal("credential metadata leaked private content")
	}
	status, result = owner.withKey("POST", "/api/v1/credentials", credentialInput, key)
	expect(t, status, 201, result)
	if result["credential"].(map[string]any)["id"] != credentialID {
		t.Fatal("credential retry duplicated the record")
	}
	deviceInput := map[string]any{"name": "Build host", "type": "ssh", "endpoint": "ssh://build.example.test:2222", "username": "dev", "credentialId": credentialID, "notes": "PRIVATE_DEVICE_NOTE_983"}
	deviceID := createPrivateProfile(t, owner, "device-resources", "device", deviceInput)
	status, result = owner.request("POST", "/api/v1/credentials/"+credentialID+"/delete", map[string]any{"expectedVersion": 1})
	expect(t, status, 409, result)
	if result["error"].(map[string]any)["code"] != "CREDENTIAL_IN_USE" {
		t.Fatal(result)
	}
	for _, route := range []string{"credentials", "device-resources"} {
		status, result = other.request("GET", "/api/v1/"+route, nil)
		expect(t, status, 200, result)
		listKey := "credentials"
		if route == "device-resources" {
			listKey = "devices"
		}
		if len(result[listKey].([]any)) != 0 {
			t.Fatal("another owner listed private resources")
		}
	}
	status, result = other.request("POST", "/api/v1/device-resources", deviceInput)
	expect(t, status, 404, result)
	for _, id := range []string{credentialID, deviceID} {
		for _, route := range []string{"credentials", "device-resources"} {
			status, result = other.request("GET", "/api/v1/"+route+"/"+id, nil)
			expect(t, status, 404, result)
		}
	}
	status, result = owner.request("POST", "/api/v1/credentials/"+credentialID, map[string]any{"name": "Renamed", "type": "ssh_key", "username": "dev", "expectedVersion": 1})
	expect(t, status, 200, result)
	f.restart()
	status, result = owner.request("GET", "/api/v1/device-resources/"+deviceID, nil)
	expect(t, status, 200, result)
	if result["device"].(map[string]any)["notes"] != "PRIVATE_DEVICE_NOTE_983" {
		t.Fatal("encrypted device notes did not survive restart")
	}
	status, result = owner.request("GET", "/api/v1/credentials/"+credentialID, nil)
	expect(t, status, 200, result)
	if result["credential"].(map[string]any)["secret"] != nil {
		t.Fatal("detail GET exposed a secret")
	}
	status, result = owner.request("POST", "/api/v1/credentials/"+credentialID+"/reveal", map[string]any{"expectedVersion": 2})
	expect(t, status, 200, result)
	if result["secret"] != secret {
		t.Fatal("metadata update did not preserve the credential secret")
	}
	deviceInput["credentialId"], deviceInput["expectedVersion"] = "", 1
	status, result = owner.request("POST", "/api/v1/device-resources/"+deviceID, deviceInput)
	expect(t, status, 200, result)
	status, result = owner.request("POST", "/api/v1/credentials/"+credentialID+"/delete", map[string]any{"expectedVersion": 2})
	expect(t, status, 200, result)
	f.restart()
	status, result = owner.request("GET", "/api/v1/credentials/"+credentialID, nil)
	expect(t, status, 404, result)
}

func TestDeviceCredentialRevealHasCSRFVersionAndNoPlaintextReceipt(t *testing.T) {
	f, owner, other := personalClients(t)
	const secret = "PRIVATE_DEVICE_PASSWORD_172639"
	credentialID := createPrivateProfile(t, owner, "credentials", "credential", map[string]any{"name": "Device password", "type": "password", "secret": secret})
	path := "/api/v1/credentials/" + credentialID + "/reveal"
	status, result, _ := accountRequest(f, "POST", path, map[string]any{"expectedVersion": 1}, owner.cookie, "", f.key(), "", "http://localhost:5173")
	expect(t, status, 403, result)
	status, result = other.request("POST", path, map[string]any{"expectedVersion": 1})
	expect(t, status, 404, result)
	status, result = owner.request("POST", path, map[string]any{"expectedVersion": 2})
	expect(t, status, 409, result)
	before := len(f.server.resources.state.Replays)
	raw := bytes.NewBufferString(`{"expectedVersion":1}`)
	r := httptest.NewRequest("POST", "http://controller"+path, raw)
	r.AddCookie(owner.cookie)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-CSRF-Token", owner.csrf)
	r.Header.Set("X-AIBuilder-Request", "1")
	r.Header.Set("Origin", "http://localhost:5173")
	r.Header.Set("Idempotency-Key", f.key())
	w := httptest.NewRecorder()
	f.server.ServeHTTP(w, r)
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Body.String(), secret) {
		t.Fatal("reveal did not return a guarded noncacheable response", w.Code)
	}
	if len(f.server.resources.state.Replays) != before {
		t.Fatal("reveal persisted a replay receipt")
	}
	for _, file := range []string{filepath.Join(f.server.resources.directory, "manifest.json"), f.server.resources.blobPath(f.server.resources.state.Records[credentialID].BlobID), f.path} {
		contents, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(contents, []byte(secret)) {
			t.Fatal("plaintext credential persisted outside encryption")
		}
	}
	status, result = owner.request("POST", "/api/v1/credentials/"+credentialID, map[string]any{"name": "bad", "type": "password", "secret": "", "expectedVersion": 1})
	expect(t, status, 400, result)
	status, result = owner.request("POST", "/api/v1/credentials/"+credentialID, map[string]any{"name": "bad", "type": "api_key", "expectedVersion": 1})
	expect(t, status, 400, result)
}

func TestDeviceResourceTypesCannotReachConfigurationExportSyncOrSessions(t *testing.T) {
	f, owner, _, machine, node, resourceID, _ := syncFixture(t)
	credentialID := createPrivateProfile(t, owner, "credentials", "credential", map[string]any{"name": "Token", "type": "api_key", "secret": "PRIVATE_CONNECT_TOKEN_394"})
	deviceID := createPrivateProfile(t, owner, "device-resources", "device", map[string]any{"name": "Cluster", "type": "kubernetes", "endpoint": "https://cluster.example.test:6443", "context": "staging", "namespace": "app", "credentialId": credentialID})
	accountID := createPrivateProfile(t, owner, "subscription-accounts", "account", map[string]any{"name": "Codex subscription", "provider": "codex"})
	for _, id := range []string{credentialID, deviceID, accountID} {
		for _, prefix := range []string{"configurations", "assets"} {
			status, result := owner.request("GET", "/api/v1/"+prefix+"/"+id, nil)
			expect(t, status, 404, result)
			status, result = owner.request("POST", "/api/v1/"+prefix+"/"+id+"/delete", map[string]any{"expectedVersion": 1})
			expect(t, status, 404, result)
		}
		if response := resourceDownload(owner, "/api/v1/configurations/"+id+"/export"); response.Code != 404 {
			t.Fatal("non-configuration was exported", response.Code)
		}
		status, result := owner.request("POST", "/api/v1/resource-sync/preview", map[string]any{"machineId": machine, "harnessId": "codex", "resourceId": id, "expectedVersion": 1, "targetId": "codex-instructions", "scope": "user"})
		expect(t, status, 404, result)
	}
	status, result := owner.request("GET", "/api/v1/configurations", nil)
	expect(t, status, 200, result)
	foundCustom := false
	for _, entry := range result["configurations"].([]any) {
		configuration := entry.(map[string]any)
		if configuration["id"] == credentialID || configuration["id"] == deviceID || configuration["id"] == accountID || !validConfigurationKind(configuration["kind"].(string)) {
			t.Fatal("non-configuration appeared in configuration catalog", configuration)
		}
		if configuration["id"] == resourceID {
			foundCustom = true
		}
	}
	if !foundCustom {
		t.Fatal("custom configuration missing from configuration catalog")
	}
	status, result = owner.request("GET", "/api/v1/machines", nil)
	expect(t, status, 200, result)
	if len(result["machines"].([]any)) != 1 || result["machines"].([]any)[0].(map[string]any)["id"] != machine {
		t.Fatal("connection profile was registered as an execution machine")
	}
	status, result = owner.request("POST", "/api/v1/sessions", map[string]any{"machineId": deviceID, "harnessId": "codex", "cwd": "/work", "title": "Invalid execution target"})
	expect(t, status, 404, result)
	status, result = f.request("GET", "/api/v1/machines/"+machine+"/commands", node, "", nil)
	expect(t, status, 200, result)
	if len(result["commands"].([]any)) != 0 {
		t.Fatal("profile access queued an Agent command")
	}
}

func TestDeviceSubscriptionProfilesManualPrivateAndSecretFree(t *testing.T) {
	f, owner, other := personalClients(t)
	input := map[string]any{"name": "Work Codex", "provider": "codex", "email": "developer@example.test", "plan": "Team", "notes": "PRIVATE_SUBSCRIPTION_NOTE_183"}
	id := createPrivateProfile(t, owner, "subscription-accounts", "account", input)
	for _, field := range []string{"status", "password", "token", "secret", "machineId"} {
		bad := map[string]any{"name": "Bad", "provider": "codex", field: "no"}
		status, result := owner.request("POST", "/api/v1/subscription-accounts", bad)
		expect(t, status, 400, result)
	}
	status, result := owner.request("GET", "/api/v1/subscription-accounts", nil)
	expect(t, status, 200, result)
	entry := result["accounts"].([]any)[0].(map[string]any)
	if entry["status"] != "unverified" || entry["notes"] != nil || entry["current"] != nil || entry["quota"] != nil {
		t.Fatal("manual profile claimed native authentication or disclosed content")
	}
	status, result = other.request("GET", "/api/v1/subscription-accounts/"+id, nil)
	expect(t, status, 404, result)
	input["name"], input["expectedVersion"] = "Work subscription", 1
	status, result = owner.request("POST", "/api/v1/subscription-accounts/"+id, input)
	expect(t, status, 200, result)
	status, result = owner.request("POST", "/api/v1/subscription-accounts/"+id, input)
	expect(t, status, 409, result)
	f.restart()
	status, result = owner.request("GET", "/api/v1/subscription-accounts/"+id, nil)
	expect(t, status, 200, result)
	entry = result["account"].(map[string]any)
	if entry["status"] != "unverified" || entry["plan"] != "Team" || entry["notes"] != "PRIVATE_SUBSCRIPTION_NOTE_183" {
		t.Fatal("profile metadata did not persist")
	}
	status, result = owner.request("POST", "/api/v1/subscription-accounts/"+id+"/delete", map[string]any{"expectedVersion": 2})
	expect(t, status, 200, result)
}

func TestDeviceResourcesValidateBoundariesAndKinds(t *testing.T) {
	for _, value := range []struct {
		kind, endpoint string
		valid          bool
	}{
		{"ssh", "ssh://build.example.test:2222", true}, {"ssh", "ssh://[::1]:22", true},
		{"kubernetes", "https://cluster.example.test:6443", true}, {"http", "https://service.example.test/api", true},
		{"docker", "unix:///var/run/docker.sock", true}, {"docker", "npipe:////./pipe/docker_engine", true}, {"docker", "tcp://localhost:2375", true},
		{"other", "https://example.test/resource", true},
		{"ssh", "ssh://user:password@host:22", false}, {"ssh", "ssh://user@host:22", false}, {"ssh", "ssh://host:0", false}, {"ssh", "ssh://host:65536", false},
		{"ssh", "ssh://host/$(id)", false}, {"http", "https://host?token=secret", false}, {"http", "https://host#secret", false},
		{"http", "https://host?", false}, {"http", "javascript:alert(1)", false}, {"http", "https://host\r\n", false},
		{"kubernetes", "file:///etc/config", false}, {"docker", "unix:///var/run/../secret", false}, {"unknown", "https://host", false},
	} {
		t.Run(value.kind+"/"+value.endpoint, func(t *testing.T) {
			if got := validDeviceEndpoint(value.kind, value.endpoint); got != value.valid {
				t.Fatalf("valid=%v want=%v", got, value.valid)
			}
		})
	}
	f, owner, _ := personalClients(t)
	for _, body := range []map[string]any{
		{"name": "Bad", "type": "ssh", "endpoint": "ssh://host", "namespace": "app"},
		{"name": "Bad", "type": "ssh", "endpoint": "ssh://host", "secret": "unaccepted"},
		{"name": "Bad", "type": "ssh", "endpoint": "ssh://host", "online": true},
		{"name": "Bad", "type": "ssh", "endpoint": "ssh://host", "credentialId": "resource_unknown"},
	} {
		status, result := owner.request("POST", "/api/v1/device-resources", body)
		if body["credentialId"] != nil {
			expect(t, status, 404, result)
		} else {
			expect(t, status, 400, result)
		}
	}
	status, result := f.request("GET", "/api/v1/device-resources", ownerToken, "", nil)
	expect(t, status, 403, result)
	f.server.resources.limits.MaxConfigurationBytes = 24
	status, result = owner.request("POST", "/api/v1/credentials", map[string]any{"name": "Large", "type": "password", "secret": strings.Repeat("x", 50)})
	expect(t, status, 413, result)
}

func TestConfigurationCategoryCompatibilityAndValidation(t *testing.T) {
	f, owner, _ := personalClients(t)
	input := map[string]any{"name": "Instructions", "kind": "text", "filename": "AGENTS.md", "content": "# Instructions"}
	id := createPrivateProfile(t, owner, "configurations", "configuration", input)
	status, result := owner.request("GET", "/api/v1/configurations/"+id, nil)
	expect(t, status, 200, result)
	if result["configuration"].(map[string]any)["category"] != "general" {
		t.Fatal("legacy text did not derive a category")
	}
	input["category"], input["expectedVersion"] = "instructions", 1
	status, result = owner.request("POST", "/api/v1/configurations/"+id, input)
	expect(t, status, 200, result)
	delete(input, "category")
	input["expectedVersion"], input["content"] = 2, "Changed by old client"
	status, result = owner.request("POST", "/api/v1/configurations/"+id, input)
	expect(t, status, 200, result)
	if result["configuration"].(map[string]any)["category"] != "instructions" {
		t.Fatal("legacy update erased saved category")
	}
	for _, category := range []string{"account", "credential", "unknown", "", "skill"} {
		bad := map[string]any{"name": "Bad category", "kind": "text", "category": category, "filename": "file.txt", "content": "content"}
		status, result = owner.request("POST", "/api/v1/configurations", bad)
		expect(t, status, 400, result)
	}
	for _, category := range []string{"mcp", "harness", "command"} {
		createPrivateProfile(t, owner, "configurations", "configuration", map[string]any{"name": category, "kind": "json", "category": category, "filename": category + ".json", "content": "{}"})
	}
	skillID := createPrivateProfile(t, owner, "configurations", "configuration", map[string]any{"name": "Legacy skill", "kind": "skill", "filename": "SKILL.md", "content": "# Skill"})
	// Simulate the existing manifest schema before categories were introduced.
	record := f.server.resources.state.Records[skillID]
	record.Category = ""
	f.server.resources.state.Records[skillID] = record
	if err := f.server.resources.save(f.server.resources.state); err != nil {
		t.Fatal(err)
	}
	f.restart()
	status, result = owner.request("GET", "/api/v1/configurations/"+skillID, nil)
	expect(t, status, 200, result)
	if result["configuration"].(map[string]any)["category"] != "skill" {
		t.Fatal("old manifest skill category was not derived")
	}
	formatSwitch := map[string]any{"name": "Format switch", "kind": "text", "filename": "instructions.md", "content": "# Instructions", "expectedVersion": 1}
	status, result = owner.request("POST", "/api/v1/configurations/"+skillID, formatSwitch)
	expect(t, status, 200, result)
	if result["configuration"].(map[string]any)["category"] != "general" {
		t.Fatal("legacy skill-to-text switch did not infer a compatible category")
	}
	formatSwitch["kind"], formatSwitch["expectedVersion"] = "skill", 2
	status, result = owner.request("POST", "/api/v1/configurations/"+skillID, formatSwitch)
	expect(t, status, 200, result)
	if result["configuration"].(map[string]any)["category"] != "skill" {
		t.Fatal("legacy text-to-skill switch did not infer a compatible category")
	}
	formatSwitch["kind"], formatSwitch["category"], formatSwitch["expectedVersion"] = "text", "skill", 3
	status, result = owner.request("POST", "/api/v1/configurations/"+skillID, formatSwitch)
	expect(t, status, 400, result)
	manifest, err := os.ReadFile(filepath.Join(f.server.resources.directory, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var persisted map[string]any
	if err := json.Unmarshal(manifest, &persisted); err != nil || persisted["version"] != float64(1) {
		t.Fatal("compatible manifest version changed", err)
	}
}
