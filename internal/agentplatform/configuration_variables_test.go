package agentplatform

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const variablesPath = "/api/v1/configuration-variables"

func putConfigurationVariables(t *testing.T, owner *accountClient, version int, variables ...map[string]any) map[string]any {
	t.Helper()
	if variables == nil {
		variables = []map[string]any{}
	}
	status, response := owner.request("POST", variablesPath, map[string]any{"expectedVersion": version, "variables": variables})
	expect(t, status, 200, response)
	return response
}

func TestConfigurationVariablesPrivateEncryptedLifecycle(t *testing.T) {
	f, owner, other := personalClients(t)
	machine, node, report := f.machine("linux", 4)
	defaultMachine, _, _ := f.machine("linux", 4)
	report["controllerUrl"] = "https://machine.example.test/"
	status, response := f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
	expect(t, status, 200, response)
	status, response = owner.request("GET", variablesPath, nil)
	expect(t, status, 200, response)
	if response["version"] != float64(0) || len(response["variables"].([]any)) != 0 || len(response["builtins"].([]any)) != 3 {
		t.Fatal(response)
	}
	origins := response["machineOrigins"].(map[string]any)
	if origins[machine] != "https://machine.example.test" || origins[defaultMachine] != "http://localhost:5173" {
		t.Fatal(origins)
	}
	input := map[string]any{"expectedVersion": 0, "variables": []map[string]any{
		{"name": "region", "value": "global", "machineOverrides": map[string]string{machine: ""}},
		{"name": "memory_token", "secret": true, "value": "SECRET_DEFAULT_789", "machineOverrides": map[string]string{machine: "SECRET_OVERRIDE_456", defaultMachine: "SECRET_OVERRIDE_OTHER"}},
	}}
	key := f.key()
	status, response = owner.withKey("POST", variablesPath, input, key)
	expect(t, status, 200, response)
	encoded, _ := json.Marshal(response)
	if bytes.Contains(encoded, []byte("SECRET_")) {
		t.Fatal("plaintext secret in response")
	}
	secret := response["variables"].([]any)[1].(map[string]any)
	if secret["hasValue"] != true || secret["value"] != nil || secret["machineOverrides"] != nil {
		t.Fatal(secret)
	}
	wantIDs := sortedKeys(map[string]bool{machine: true, defaultMachine: true})
	if !reflect.DeepEqual(secret["overrideMachines"], []any{wantIDs[0], wantIDs[1]}) {
		t.Fatal("secret override IDs are not sorted", secret)
	}
	status, replay := owner.withKey("POST", variablesPath, input, key)
	expect(t, status, 200, replay)
	if !reflect.DeepEqual(response, replay) {
		t.Fatal("idempotency replay changed")
	}
	status, response = owner.request("POST", variablesPath, input)
	expect(t, status, 409, response)
	set := f.server.resources.state.ConfigVariables[owner.userID]
	for _, path := range []string{f.path, filepath.Join(f.server.resources.directory, "manifest.json"), f.server.resources.blobPath(set.SecretBlobID)} {
		raw, err := os.ReadFile(path)
		if err != nil || bytes.Contains(raw, []byte("SECRET_")) {
			t.Fatal("secret leaked at rest", path, err)
		}
	}
	// Every unrelated personal-resource write must preserve the variables map.
	status, response = owner.request("POST", "/api/v1/configurations", map[string]any{"name": "Instructions", "kind": "text", "filename": "AGENTS.md", "content": "ordinary"})
	expect(t, status, 201, response)
	status, response = owner.request("POST", "/api/v1/preferences/model-pins", map[string]any{"expectedVersion": 0, "modelPins": map[string][]string{}})
	expect(t, status, 200, response)
	f.restart()
	status, response = owner.request("GET", variablesPath, nil)
	expect(t, status, 200, response)
	if response["version"] != float64(1) || len(response["variables"].([]any)) != 2 {
		t.Fatal("variables were lost", response)
	}
	status, response = other.request("GET", variablesPath, nil)
	expect(t, status, 200, response)
	if response["version"] != float64(0) || len(response["variables"].([]any)) != 0 || len(response["machineOrigins"].(map[string]any)) != 0 {
		t.Fatal("account isolation failed", response)
	}
	status, response = other.request("POST", variablesPath, map[string]any{"variables": []map[string]any{{"name": "x", "machineOverrides": map[string]string{machine: "foreign"}}}})
	expect(t, status, 404, response)
	for _, method := range []string{"GET", "POST"} {
		status, response = f.request(method, variablesPath, ownerToken, f.key(), map[string]any{"variables": []any{}})
		expect(t, status, 403, response)
	}
	putConfigurationVariables(t, owner, 1,
		map[string]any{"name": "region", "value": "new"},
		map[string]any{"name": "memory_token", "secret": true, "keepValue": true, "keepOverrideMachines": []string{machine, defaultMachine, "machine_unowned"}, "machineOverrides": map[string]string{defaultMachine: ""}},
	)
	updated := f.server.resources.state.ConfigVariables[owner.userID]
	payload, err := f.server.resources.readConfigurationSecrets(updated)
	if err != nil || payload.Values["memory_token"] != "SECRET_DEFAULT_789" || !reflect.DeepEqual(payload.MachineOverrides["memory_token"], map[string]string{machine: "SECRET_OVERRIDE_456"}) {
		t.Fatal("secret preservation failed", err)
	}
	if _, err := os.Stat(f.server.resources.blobPath(set.SecretBlobID)); !os.IsNotExist(err) {
		t.Fatal("retired blob was not removed", err)
	}
	putConfigurationVariables(t, owner, 2, map[string]any{"name": "memory_token", "secret": true, "value": "", "keepValue": true, "keepOverrideMachines": []string{machine}})
	current := f.server.resources.state.ConfigVariables[owner.userID]
	if current.Variables[0].HasValue {
		t.Fatal("explicit empty default did not clear the secret")
	}
	putConfigurationVariables(t, owner, 3)
	if _, err := os.Stat(f.server.resources.blobPath(current.SecretBlobID)); !os.IsNotExist(err) {
		t.Fatal("clearing variables left the secret blob", err)
	}
	f.restart()
}

func TestConfigurationVariablesValidation(t *testing.T) {
	f, owner, _ := personalClients(t)
	machine, _, _ := f.machine("linux", 4)
	tooMany := make([]map[string]any, 65)
	for i := range tooMany {
		tooMany[i] = map[string]any{"name": "x"}
	}
	tooManyOverrides := map[string]string{}
	tooManyKept := []string{}
	for i := 1; i <= 65; i++ {
		id := strings.Repeat("m", i)
		tooManyOverrides[id] = "value"
		tooManyKept = append(tooManyKept, id)
	}
	for _, variables := range []any{
		nil, tooMany,
		[]map[string]any{{"name": "1bad"}},
		[]map[string]any{{"name": "bad.name"}},
		[]map[string]any{{"name": strings.Repeat("a", 65)}},
		[]map[string]any{{"name": "x"}, {"name": "x"}},
		[]map[string]any{{"name": "x", "value": strings.Repeat("é", 2049)}},
		[]map[string]any{{"name": "x", "value": "a\x00b"}},
		[]map[string]any{{"name": "x", "machineOverrides": map[string]string{machine: "\x00"}}},
		[]map[string]any{{"name": "x", "secret": true}},
		[]map[string]any{{"name": "x", "secret": true, "keepValue": true}},
		[]map[string]any{{"name": "x", "secret": true, "machineOverrides": map[string]string{machine: ""}}},
		[]map[string]any{{"name": "x", "machineOverrides": tooManyOverrides}},
	} {
		status, response := owner.request("POST", variablesPath, map[string]any{"variables": variables})
		expect(t, status, 400, response)
	}
	if validConfigurationValue(string([]byte{0xff})) {
		t.Fatal("invalid UTF-8 accepted")
	}
	putConfigurationVariables(t, owner, 0, map[string]any{"name": "A" + strings.Repeat("_", 63), "value": strings.Repeat("é", 2048)})
	maximum := []map[string]any{}
	for i := 1; i <= 64; i++ {
		maximum = append(maximum, map[string]any{"name": strings.Repeat("a", i), "value": ""})
	}
	putConfigurationVariables(t, owner, 1, maximum...)
	putConfigurationVariables(t, owner, 2, map[string]any{"name": "x", "secret": true, "value": "secret", "keepOverrideMachines": tooManyKept})
	f.restart()
	status, response := owner.request("GET", variablesPath+"?other=1", nil)
	expect(t, status, 400, response)
}

func TestConfigurationVariablesBlobIntegrityRecoveryAndFailedSave(t *testing.T) {
	f, owner, _ := personalClients(t)
	putConfigurationVariables(t, owner, 0, map[string]any{"name": "token", "secret": true, "value": "PRIVATE_BLOB_VALUE"})
	store := f.server.resources
	set := store.state.ConfigVariables[owner.userID]
	path := store.blobPath(set.SecretBlobID)
	store.removeUnreferenced(set.SecretBlobID)
	orphan := "blob_orphan"
	if err := store.writeBlob(orphan, []byte("uncommitted")); err != nil {
		t.Fatal(err)
	}
	if err := store.recoverFiles(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(store.blobPath(orphan)); !os.IsNotExist(err) {
		t.Fatal("orphan survived recovery", err)
	}
	if err := store.validate(); err != nil {
		t.Fatal("referenced variable blob lost", err)
	}
	for _, change := range []func(*configurationVariableSet){
		func(s *configurationVariableSet) { s.SecretHash = digest([]byte("wrong")) },
		func(s *configurationVariableSet) { s.SecretSize++ },
		func(s *configurationVariableSet) { s.SecretBlobID = "blob_missing" },
		func(s *configurationVariableSet) {
			s.Variables = []configurationVariable{{Name: "token", Secret: true}}
		},
	} {
		bad := set
		change(&bad)
		store.state.ConfigVariables[owner.userID] = bad
		if err := store.validate(); err == nil {
			t.Fatal("invalid variable blob or metadata accepted")
		}
		store.state.ConfigVariables[owner.userID] = set
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Clone(raw)
	tampered[len(tampered)-1] ^= 1
	if err := os.WriteFile(path, tampered, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.readConfigurationSecrets(set); err == nil {
		t.Fatal("tampered secret authenticated")
	}
	// Copying ciphertext under another valid ID must fail its AAD check.
	copyID := "blob_copied"
	if err := os.WriteFile(store.blobPath(copyID), raw, 0600); err != nil {
		t.Fatal(err)
	}
	copied := set
	copied.SecretBlobID = copyID
	if _, err := store.readConfigurationSecrets(copied); err == nil {
		t.Fatal("copied secret authenticated with a different blob ID")
	}
	store.removeUnreferenced(copyID)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	manifest := filepath.Join(store.directory, "manifest.json")
	backup := manifest + ".backup"
	if err := os.Rename(manifest, backup); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(manifest, 0700); err != nil {
		t.Fatal(err)
	}
	status, response := owner.request("POST", variablesPath, map[string]any{"expectedVersion": 1, "variables": []map[string]any{{"name": "token", "secret": true, "value": "replacement"}}})
	expect(t, status, 500, response)
	if err := os.Remove(manifest); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(backup, manifest); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil || len(entries) != 1 || store.state.ConfigVariables[owner.userID].SecretBlobID != set.SecretBlobID {
		t.Fatal("failed save changed the old set or left a new blob", err)
	}
	f.restart()
}

func TestConfigurationTemplateExpansion(t *testing.T) {
	set := configurationVariableSet{Variables: []configurationVariable{
		{Name: "region", Value: "global", MachineOverrides: map[string]string{"machine": "local"}},
		{Name: "empty", Value: "default", MachineOverrides: map[string]string{"machine": ""}},
		{Name: "token", Secret: true},
		{Name: "overrideOnly", Secret: true},
		{Name: "quoted", Value: "quote\" slash\\ newline\n\t<>&"},
	}}
	secrets := configurationSecretPayload{Values: map[string]string{"token": "SECRET_DEFAULT"}, MachineOverrides: map[string]map[string]string{"token": {"machine": "SECRET_OVERRIDE"}, "overrideOnly": {"machine": "OVERRIDE_ONLY"}}}
	for _, tc := range []struct{ kind, machine, input, want string }{
		{"text", "machine", "{{platform.origin}} {{ platform.memoryMcpUrl }} {{platform.memoryRestUrl}}", "https://origin.test https://origin.test/api/v1/mcp/memory https://origin.test/api/v1/memory"},
		{"skill", "machine", "{{var.region}}|{{var.empty}}|{{secret.token}}|{{secret.overrideOnly}}", "local||SECRET_OVERRIDE|OVERRIDE_ONLY"},
		{"text", "other", "{{var.region}} {{secret.token}}", "global SECRET_DEFAULT"},
		{"text", "machine", "{{ .Values.name }} {{message}} {{ user.name }} ${{var.missing}} ${{secret.missing}} {{\tvar.region\t}}", "{{ .Values.name }} {{message}} {{ user.name }} ${{var.missing}} ${{secret.missing}} {{\tvar.region\t}}"},
		{"json", "machine", ` { "x": "{{var.quoted}}", "secret": "{{secret.token}}", "helm": "{{ .Values.foo }}", "github": "${{var.missing}}" } `, ""},
		{"json", "machine", "invalid JSON without placeholders", "invalid JSON without placeholders"},
		{"json", "machine", ` {"escaped":"a\"{{var.region}}\\b", "unknown":"{{ other }}"} `, ` {"escaped":"a\"local\\b", "unknown":"{{ other }}"} `},
		{"json", "machine", `{"x":"{{var.region}}"}`, `{"x":"local"}`},
	} {
		t.Run(tc.kind+"/"+tc.input, func(t *testing.T) {
			rendered, err := renderConfigurationTemplate(tc.kind, []byte(tc.input), set, secrets, tc.machine, "https://origin.test")
			if err != nil {
				t.Fatal(err)
			}
			if tc.want != "" && string(rendered) != tc.want {
				t.Fatalf("got %q want %q", rendered, tc.want)
			}
			if tc.want == "" {
				var decoded map[string]string
				if err := json.Unmarshal(rendered, &decoded); err != nil || decoded["x"] != set.Variables[4].Value || decoded["secret"] != "SECRET_OVERRIDE" {
					t.Fatal("JSON escaping changed the value", err)
				}
			}
		})
	}
	for _, input := range []string{"{{var.missing}}", "{{secret.missing}}", "{{var.token}}", "{{secret.region}}", "{{platform.unknown}}", "{{platform.unknown.key}}"} {
		_, err := renderConfigurationTemplate("text", []byte(input), set, secrets, "machine", "https://origin.test")
		if err == nil || strings.Contains(err.Error(), "SECRET_") || strings.Contains(err.Error(), set.Variables[4].Value) {
			t.Fatal("missing or unsafe template error", input, err)
		}
	}
	if _, err := renderConfigurationTemplate("text", []byte("{{secret.overrideOnly}}"), set, secrets, "other", ""); err == nil {
		t.Fatal("missing machine secret accepted")
	}
	for _, input := range []string{`{"x": {{var.region}}}`, `{"x":"{{var.region}}}`, `{"x":"{{var.region}}",}`} {
		if _, err := renderConfigurationTemplate("json", []byte(input), set, secrets, "machine", ""); err == nil {
			t.Fatal("invalid rendered JSON accepted", input)
		}
	}
}

func TestMachineControllerURLValidationPersistenceAndRedaction(t *testing.T) {
	for _, value := range []string{"", "http://localhost:24000", "https://example.test/", "http://[::1]:24000"} {
		if !validControllerURL(value) {
			t.Fatal("valid origin rejected", value)
		}
	}
	for _, value := range []string{"ftp://host", "//host", "http://", "https://user:pass@host", "https://host/path", "https://host//", "https://host/?q=1", "https://host?", "https://host#", "https://host/#fragment", " https://host", "https://host/%2f", "https://" + strings.Repeat("a", 505)} {
		if validControllerURL(value) {
			t.Fatal("invalid origin accepted", value)
		}
	}
	f, owner, other := personalClients(t)
	status, response := owner.request("POST", "/api/v1/enrollment-tokens", map[string]any{"name": "origin machine"})
	expect(t, status, 201, response)
	input := f.report("linux", "instance-1", 4)
	delete(input, "activeSessionIds")
	input["name"], input["controllerUrl"] = "origin machine", "https://initial.test/"
	status, response = f.request("POST", "/api/v1/machines/enroll", response["enrollmentToken"].(string), "", input)
	expect(t, status, 201, response)
	id, node := response["machineId"].(string), response["nodeToken"].(string)
	if f.server.store.state.Machines[id].Machine.ControllerURL != "https://initial.test" {
		t.Fatal("enroll origin not normalized")
	}
	delete(input, "name")
	input["controllerUrl"] = "https://updated.test/"
	status, response = f.request("POST", "/api/v1/machines/"+id+"/heartbeat", node, "", input)
	expect(t, status, 200, response)
	f.restart()
	machine := f.server.store.state.Machines[id].Machine
	if machine.ControllerURL != "https://updated.test" || publicMachine(&f.server.store.state, other.userID, machine).ControllerURL != "" || publicMachine(&f.server.store.state, owner.userID, machine).ControllerURL != machine.ControllerURL {
		t.Fatal("heartbeat persistence or ownership redaction failed")
	}
	input["controllerUrl"] = "https://host/path"
	status, response = f.request("POST", "/api/v1/machines/"+id+"/heartbeat", node, "", input)
	expect(t, status, 400, response)
	delete(input, "controllerUrl")
	status, response = f.request("POST", "/api/v1/machines/"+id+"/heartbeat", node, "", input)
	expect(t, status, 200, response)
	if f.server.store.state.Machines[id].Machine.ControllerURL != "" {
		t.Fatal("empty report did not clear controller URL")
	}
}
