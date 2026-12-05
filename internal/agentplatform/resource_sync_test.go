package agentplatform

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestResourceSyncConfigurationTemplatesAndInvalidation(t *testing.T) {
	f, owner, _, machine, node, resource, _ := syncFixture(t)
	report := f.report("linux", "instance-1", 4)
	report["resourceSync"], report["controllerUrl"] = true, "https://device.test/"
	status, value := f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
	expect(t, status, 200, value)
	content := "{{platform.origin}}|{{var.region}}|{{secret.token}}"
	status, value = owner.request("POST", "/api/v1/configurations/"+resource, map[string]any{"name": "Instructions", "kind": "text", "filename": "AGENTS.md", "content": content, "expectedVersion": 1})
	expect(t, status, 200, value)
	putConfigurationVariables(t, owner, 0,
		map[string]any{"name": "region", "value": "default", "machineOverrides": map[string]string{machine: "local"}},
		map[string]any{"name": "token", "secret": true, "value": "PRIVATE_MANUAL_TOKEN"},
	)
	syncTargets(t, f, owner, machine, node)
	previewInput := map[string]any{"machineId": machine, "harnessId": "codex", "resourceId": resource, "expectedVersion": 2, "targetId": "codex-instructions", "scope": "user"}
	preview := syncStart(t, owner, "preview", previewInput)
	rendered := "https://device.test|local|PRIVATE_MANUAL_TOKEN"
	record := f.server.store.state.ResourceSync[preview]
	if record.ResourceHash != digest([]byte(content)) || record.SnapshotHash != digest([]byte(rendered)) {
		t.Fatal("template and snapshot hashes were not kept separate")
	}
	status, value = f.request("GET", "/api/v1/machines/"+machine+"/commands", node, "", nil)
	expect(t, status, 200, value)
	var delivered bool
	for _, item := range value["commands"].([]any) {
		command := item.(map[string]any)
		if command["id"] == preview {
			payload := command["payload"].(map[string]any)
			if payload["content"] != rendered || payload["contentHash"] != digest([]byte(rendered)) {
				t.Fatal("incorrect rendered snapshot delivery")
			}
			delivered = true
		}
	}
	if !delivered {
		t.Fatal("rendered preview not delivered")
	}
	ack := func(id, content string) {
		syncAck(t, f, machine, node, id, HarnessSyncResult{Action: "preview", Supported: true, TargetID: "codex-instructions", Scope: "user", CurrentHash: "absent", ContentHash: digest([]byte(content)), CanApply: true})
	}
	ack(preview, rendered)
	putConfigurationVariables(t, owner, 1,
		map[string]any{"name": "region", "value": "new-region"},
		map[string]any{"name": "token", "secret": true, "keepValue": true},
	)
	status, value = owner.request("POST", "/api/v1/resource-sync/apply", map[string]any{"previewId": preview})
	expect(t, status, 409, value)
	if value["error"].(map[string]any)["code"] != "RESOURCE_CHANGED" {
		t.Fatal(value)
	}
	preview = syncStart(t, owner, "preview", previewInput)
	rendered = "https://device.test|new-region|PRIVATE_MANUAL_TOKEN"
	ack(preview, rendered)
	report["controllerUrl"] = "https://changed.test"
	status, value = f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
	expect(t, status, 200, value)
	status, value = owner.request("POST", "/api/v1/resource-sync/apply", map[string]any{"previewId": preview})
	expect(t, status, 409, value)
	preview = syncStart(t, owner, "preview", previewInput)
	rendered = "https://changed.test|new-region|PRIVATE_MANUAL_TOKEN"
	ack(preview, rendered)
	apply := syncStart(t, owner, "apply", map[string]any{"previewId": preview})
	syncAck(t, f, machine, node, apply, HarnessSyncResult{Action: "apply", Supported: true, TargetID: "codex-instructions", Scope: "user", AppliedHash: digest([]byte(rendered)), BackupID: "backup_template"})
	f.restart()
	if f.server.store.state.ResourceSync[apply].Operation.Status != "succeeded" {
		t.Fatal("rendered apply did not survive restart")
	}
	raw, err := os.ReadFile(f.path)
	if err != nil || bytes.Contains(raw, []byte("PRIVATE_MANUAL_TOKEN")) {
		t.Fatal("manual snapshot leaked secret at rest", err)
	}
}

func TestResourceSyncTemplateErrorsAndRenderedLimits(t *testing.T) {
	f, owner, _, machine, node, _, _ := syncFixture(t)
	putConfigurationVariables(t, owner, 0, map[string]any{"name": "large", "value": strings.Repeat("x", 4096)})
	id := syncStart(t, owner, "targets", map[string]any{"machineId": machine, "harnessId": "codex"})
	syncAck(t, f, machine, node, id, HarnessSyncResult{Action: "targets", Supported: true, Targets: []HarnessSyncTarget{
		{ID: "small", Label: "Small", Scopes: []string{"user"}, Kinds: []string{"text"}, MaxBytes: 100},
		{ID: "large", Label: "Large", Scopes: []string{"user"}, Kinds: []string{"text"}, MaxBytes: maximumSyncContent},
	}})
	for _, tc := range []struct {
		content, target string
		status          int
	}{
		{"{{secret.memory_token}}", "large", 422},
		{"{{platform.unknown}}", "large", 422},
		{"{{var.large}}", "small", 413},
		{strings.Repeat("{{var.large}}", 17), "large", 413},
	} {
		status, value := owner.request("POST", "/api/v1/configurations", map[string]any{"name": "Template", "kind": "text", "filename": "AGENTS.md", "content": tc.content})
		expect(t, status, 201, value)
		resource := value["configuration"].(map[string]any)["id"].(string)
		status, value = owner.request("POST", "/api/v1/resource-sync/preview", map[string]any{"machineId": machine, "harnessId": "codex", "resourceId": resource, "expectedVersion": 1, "targetId": tc.target, "scope": "user"})
		expect(t, status, tc.status, value)
		if tc.status == 422 && value["error"].(map[string]any)["code"] != "UNRESOLVED_CONFIGURATION_VARIABLE" {
			t.Fatal(value)
		}
	}
}

func TestResourceSyncTemplateRequestOriginFallback(t *testing.T) {
	f, owner, _, machine, node, resource, _ := syncFixture(t)
	content := "{{platform.origin}}"
	status, value := owner.request("POST", "/api/v1/configurations/"+resource, map[string]any{"name": "Origin", "kind": "text", "filename": "AGENTS.md", "content": content, "expectedVersion": 1})
	expect(t, status, 200, value)
	syncTargets(t, f, owner, machine, node)
	preview := syncStart(t, owner, "preview", map[string]any{"machineId": machine, "harnessId": "codex", "resourceId": resource, "expectedVersion": 2, "targetId": "codex-instructions", "scope": "user"})
	syncAck(t, f, machine, node, preview, HarnessSyncResult{Action: "preview", Supported: true, TargetID: "codex-instructions", Scope: "user", CurrentHash: "absent", ContentHash: digest([]byte("http://localhost:5173")), CanApply: true})
	f.restart()
	apply := syncStart(t, owner, "apply", map[string]any{"previewId": preview})
	syncAck(t, f, machine, node, apply, HarnessSyncResult{Action: "apply", Supported: true, TargetID: "codex-instructions", Scope: "user", AppliedHash: digest([]byte("http://localhost:5173")), BackupID: "backup_request_origin"})
	record := f.server.store.state.ResourceSync[preview]
	f.server.auth.publicOrigin = "https://public.test"
	if err := f.server.syncFresh(&f.server.store.state, record); err == nil {
		t.Fatal("changed public origin did not invalidate the snapshot")
	}
}

func syncFixture(t *testing.T) (*fixture, *accountClient, *accountClient, string, string, string, string) {
	f, owner, other := personalClients(t)
	machine, node, report := f.machine("linux", 4)
	report["resourceSync"] = true
	status, result := f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
	expect(t, status, 200, result)
	content := "# PRIVATE_SYNC_CONFIGURATION\nUse the approved coding conventions.\n"
	status, result = owner.request("POST", "/api/v1/configurations", map[string]any{"name": "Instructions", "kind": "text", "filename": "AGENTS.md", "content": content})
	expect(t, status, 201, result)
	resource := result["configuration"].(map[string]any)["id"].(string)
	return f, owner, other, machine, node, resource, content
}

func syncStart(t *testing.T, owner *accountClient, action string, body any) string {
	t.Helper()
	status, result := owner.request("POST", "/api/v1/resource-sync/"+action, body)
	expect(t, status, 202, result)
	return result["operation"].(map[string]any)["id"].(string)
}

func syncAck(t *testing.T, f *fixture, machine, node, id string, result HarnessSyncResult) {
	t.Helper()
	status, value := f.request("POST", "/api/v1/machines/"+machine+"/commands/"+id+"/result", node, "", map[string]any{"ok": true, "syncResult": result})
	expect(t, status, 200, value)
}

func syncTargets(t *testing.T, f *fixture, owner *accountClient, machine, node string) string {
	id := syncStart(t, owner, "targets", map[string]any{"machineId": machine, "harnessId": "codex"})
	syncAck(t, f, machine, node, id, HarnessSyncResult{Action: "targets", Supported: true, Targets: []HarnessSyncTarget{{ID: "codex-instructions", Label: "User instructions", Scopes: []string{"user"}, Kinds: []string{"text"}, MaxBytes: maximumSyncContent}}})
	return id
}

func syncPreview(t *testing.T, f *fixture, owner *accountClient, machine, node, resource, content string) string {
	syncTargets(t, f, owner, machine, node)
	id := syncStart(t, owner, "preview", map[string]any{"machineId": machine, "harnessId": "codex", "resourceId": resource, "expectedVersion": 1, "targetId": "codex-instructions", "scope": "user"})
	syncAck(t, f, machine, node, id, HarnessSyncResult{Action: "preview", Supported: true, TargetID: "codex-instructions", Scope: "user", CurrentHash: "absent", ContentHash: digest([]byte(content)), CanApply: true, Summary: "Create the public instructions file"})
	return id
}

func TestResourceSyncMergedResultHashIsBoundToPreview(t *testing.T) {
	f, owner, _, machine, node, resource, content := syncFixture(t)
	syncTargets(t, f, owner, machine, node)
	preview := syncStart(t, owner, "preview", map[string]any{"machineId": machine, "harnessId": "codex", "resourceId": resource, "expectedVersion": 1, "targetId": "codex-instructions", "scope": "user"})
	mergedHash := digest([]byte("native existing settings plus selected cloud preferences"))
	syncAck(t, f, machine, node, preview, HarnessSyncResult{Action: "preview", Supported: true, TargetID: "codex-instructions", Scope: "user", CurrentHash: "absent", ContentHash: digest([]byte(content)), ResultHash: mergedHash, CanApply: true})
	apply := syncStart(t, owner, "apply", map[string]any{"previewId": preview})
	status, value := f.request("POST", "/api/v1/machines/"+machine+"/commands/"+apply+"/result", node, "", map[string]any{"ok": true, "syncResult": HarnessSyncResult{Action: "apply", Supported: true, TargetID: "codex-instructions", Scope: "user", AppliedHash: digest([]byte(content)), BackupID: "backup_opaque"}})
	expect(t, status, 400, value)
	syncAck(t, f, machine, node, apply, HarnessSyncResult{Action: "apply", Supported: true, TargetID: "codex-instructions", Scope: "user", AppliedHash: mergedHash, BackupID: "backup_opaque"})
	f.restart()
	status, value = owner.request("GET", "/api/v1/resource-sync/operations/"+apply, nil)
	expect(t, status, 200, value)
	if value["operation"].(map[string]any)["status"] != "succeeded" {
		t.Fatal(value)
	}
}

func TestResourceSyncQueueSnapshotScopeApplyAndRollback(t *testing.T) {
	f, owner, other, machine, node, resource, content := syncFixture(t)
	preview := syncPreview(t, f, owner, machine, node, resource, content)
	status, result := other.request("GET", "/api/v1/resource-sync/operations/"+preview, nil)
	expect(t, status, 404, result)
	apply := syncStart(t, owner, "apply", map[string]any{"previewId": preview})
	status, result = f.request("GET", "/api/v1/machines/"+machine+"/commands", node, "", nil)
	expect(t, status, 200, result)
	var delivered map[string]any
	for _, item := range result["commands"].([]any) {
		command := item.(map[string]any)
		if command["id"] == apply {
			delivered = command["payload"].(map[string]any)
		}
	}
	if delivered == nil || delivered["content"] != content || delivered["expectedTargetHash"] != "absent" {
		t.Fatal("Node did not receive the approved immutable snapshot", delivered)
	}
	raw, err := os.ReadFile(f.path)
	if err != nil || bytes.Contains(raw, []byte("PRIVATE_SYNC_CONFIGURATION")) {
		t.Fatal("sync plaintext leaked to durable Controller state", err)
	}
	for _, command := range f.server.store.state.Commands {
		if command.Command.Type == "harness_sync" && command.Command.Payload["content"] != nil {
			t.Fatal("GET mutated the persistent command payload")
		}
	}
	status, result = owner.request("POST", "/api/v1/configurations/"+resource, map[string]any{"name": "Instructions", "kind": "text", "filename": "AGENTS.md", "content": "changed", "expectedVersion": 1})
	expect(t, status, 409, result)
	syncAck(t, f, machine, node, apply, HarnessSyncResult{Action: "apply", Supported: true, TargetID: "codex-instructions", Scope: "user", AppliedHash: digest([]byte(content)), BackupID: "backup_opaque"})
	f.restart()
	status, result = owner.request("GET", "/api/v1/resource-sync/operations/"+apply, nil)
	expect(t, status, 200, result)
	if result["operation"].(map[string]any)["status"] != "succeeded" {
		t.Fatal(result)
	}
	rollback := syncStart(t, owner, "rollback", map[string]any{"operationId": apply})
	syncAck(t, f, machine, node, rollback, HarnessSyncResult{Action: "rollback", Supported: true, TargetID: "codex-instructions", Scope: "user", AppliedHash: "absent", RolledBack: true})
	status, result = owner.request("GET", "/api/v1/resource-sync/operations/"+rollback, nil)
	expect(t, status, 200, result)
	if result["operation"].(map[string]any)["result"].(map[string]any)["rolledBack"] != true {
		t.Fatal(result)
	}
}

func TestResourceSyncRejectsForeignLegacyOldNodeAndStalePreview(t *testing.T) {
	f, owner, other, machine, node, resource, content := syncFixture(t)
	status, value := other.request("POST", "/api/v1/resource-sync/targets", map[string]any{"machineId": machine, "harnessId": "codex"})
	expect(t, status, 404, value)
	status, value = f.request("POST", "/api/v1/resource-sync/targets", ownerToken, f.key(), map[string]any{"machineId": machine, "harnessId": "codex"})
	expect(t, status, 403, value)
	f.server.store.state.Machines[machine].Machine.ResourceSync = false
	status, value = owner.request("POST", "/api/v1/resource-sync/targets", map[string]any{"machineId": machine, "harnessId": "codex"})
	expect(t, status, 422, value)
	f.server.store.state.Machines[machine].Machine.ResourceSync = true
	status, value = owner.request("POST", "/api/v1/resource-sync/preview", map[string]any{"machineId": machine, "harnessId": "codex", "resourceId": resource, "expectedVersion": 1, "targetId": "arbitrary-path", "scope": "user"})
	expect(t, status, 422, value)
	preview := syncPreview(t, f, owner, machine, node, resource, content)
	status, value = owner.request("POST", "/api/v1/configurations/"+resource, map[string]any{"name": "Instructions", "kind": "text", "filename": "AGENTS.md", "content": "new revision", "expectedVersion": 1})
	expect(t, status, 200, value)
	status, value = owner.request("POST", "/api/v1/resource-sync/apply", map[string]any{"previewId": preview})
	expect(t, status, 409, value)
	status, value = owner.request("GET", "/api/v1/resource-sync/operations/"+preview, nil)
	expect(t, status, 200, value)
	if value["operation"].(map[string]any)["status"] != "failed" {
		t.Fatal("stale resource preview still looked applicable")
	}
}

func TestResourceSyncInstanceChangeAndTypedACK(t *testing.T) {
	f, owner, _, machine, node, resource, content := syncFixture(t)
	preview := syncPreview(t, f, owner, machine, node, resource, content)
	apply := syncStart(t, owner, "apply", map[string]any{"previewId": preview})
	status, value := f.request("POST", "/api/v1/machines/"+machine+"/commands/"+apply+"/result", node, "", map[string]any{"ok": true, "syncResult": HarnessSyncResult{Action: "apply", Supported: true, TargetID: "codex-instructions", Scope: "user", AppliedHash: digest([]byte("different")), BackupID: "backup_opaque"}})
	expect(t, status, 400, value)
	report := f.report("linux", "new-instance", 4)
	report["resourceSync"] = true
	status, value = f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
	expect(t, status, 200, value)
	status, value = owner.request("GET", "/api/v1/resource-sync/operations/"+apply, nil)
	expect(t, status, 200, value)
	if value["operation"].(map[string]any)["status"] != "failed" {
		t.Fatal(value)
	}
}

func TestResourceModelPinsPrivateVersionedAndPersistent(t *testing.T) {
	f, owner, other := personalClients(t)
	status, value := owner.request("GET", "/api/v1/preferences/model-pins", nil)
	expect(t, status, 200, value)
	if value["preferences"].(map[string]any)["version"] != float64(0) {
		t.Fatal(value)
	}
	input := map[string]any{"expectedVersion": 0, "modelPins": map[string][]string{"acp:antigravity": {"gemini-4-carbon"}, "pi-rpc:pi": {"kougami/deepseek-v4-1-flash", "model-no-longer-advertised"}}}
	status, value = owner.request("POST", "/api/v1/preferences/model-pins", input)
	expect(t, status, 200, value)
	status, value = owner.request("POST", "/api/v1/preferences/model-pins", input)
	expect(t, status, 409, value)
	f.restart()
	status, value = owner.request("GET", "/api/v1/preferences/model-pins", nil)
	expect(t, status, 200, value)
	if len(value["preferences"].(map[string]any)["modelPins"].(map[string]any)["pi-rpc:pi"].([]any)) != 2 {
		t.Fatal("missing native models were silently removed from pin preferences")
	}
	status, value = other.request("GET", "/api/v1/preferences/model-pins", nil)
	expect(t, status, 200, value)
	if len(value["preferences"].(map[string]any)["modelPins"].(map[string]any)) != 0 {
		t.Fatal("pins leaked across accounts")
	}
}

func TestResourceV2ToV3MigrationPreservesRawBackupAndIdentity(t *testing.T) {
	f, owner, _ := personalClients(t)
	machine, _, _ := f.machine("linux", 2)
	legacy := f.server.store.state
	legacy.Version = 2
	before, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.server.Close(); err != nil {
		t.Fatal(err)
	}
	f.server = nil
	if err := os.WriteFile(f.path, before, 0600); err != nil {
		t.Fatal(err)
	}
	f.restart()
	if f.server.store.state.Version != 3 || f.server.store.state.BootstrapUserID != owner.userID || f.server.store.state.Machines[machine].TokenHash != legacy.Machines[machine].TokenHash {
		t.Fatal("migration changed account or machine identity")
	}
	files, err := filepath.Glob(f.path + ".v2-*.bak")
	if err != nil || len(files) != 1 {
		t.Fatal(files, err)
	}
	backup, err := os.ReadFile(files[0])
	if err != nil || !bytes.Equal(backup, before) {
		t.Fatal("v2 backup was not byte-identical")
	}
	if runtime.GOOS != "windows" {
		info, _ := os.Stat(files[0])
		if info.Mode().Perm()&0077 != 0 {
			t.Fatal("v2 backup was not private")
		}
	}
	status, value := owner.request("GET", "/api/v1/machines", nil)
	expect(t, status, 200, value)
}
