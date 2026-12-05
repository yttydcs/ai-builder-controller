package agentplatform

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"
)

func TestConfigurationSyncVariablesConvergeAndSkipUnusedChanges(t *testing.T) {
	f, owner, _, machine, node, skill, report, skillContent := configurationSyncFixture(t)
	configurationPolicy(t, owner, skill, 0, true, "all", nil, nil)
	configurationDiscover(t, f, owner, machine, node, skill, "codex")
	configurationPreview(t, f, owner, machine, node, skill, skillContent, "absent", digest([]byte(skillContent)), true)
	skillApply := configurationDeployment(t, owner, skill, "codex")["operationId"].(string)
	syncAck(t, f, machine, node, skillApply, HarnessSyncResult{Action: "apply", Supported: true, TargetID: "codex-user-skills", Scope: "user", AppliedHash: digest([]byte(skillContent)), BackupID: "backup_skill"})
	mcp := createConfigurationIntegrations(t, owner)["ai-builder-memory-mcp"]["id"].(string)
	// Explicitly remove the provisioned secret to exercise missing-secret recovery.
	putConfigurationVariables(t, owner, 1)
	configurationPolicy(t, owner, mcp, 0, true, "all", nil, nil)
	discover := func() {
		t.Helper()
		deployment := configurationDeployment(t, owner, mcp, "codex")
		if deployment["status"] != "discovering" {
			t.Fatal(deployment)
		}
		syncAck(t, f, machine, node, deployment["operationId"].(string), HarnessSyncResult{Action: "targets", Supported: true, Targets: []HarnessSyncTarget{{ID: "codex-user-mcp", Label: "MCP", Scopes: []string{"user"}, Kinds: []string{"json"}, MaxBytes: maximumSyncContent}}})
	}
	discover()
	deployment := configurationDeployment(t, owner, mcp, "codex")
	if deployment["status"] != "failed" || !bytes.Contains([]byte(deployment["error"].(string)), []byte("memory_token")) {
		t.Fatal("missing secret did not fail clearly", deployment)
	}
	if f.server.hasConfigurationSync(&f.server.store.state, machine) {
		t.Fatal("missing secret triggers endless heartbeat retries")
	}
	status, response := f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
	expect(t, status, 200, response)
	if configurationDeployment(t, owner, mcp, "codex")["status"] != "failed" {
		t.Fatal("unchanged heartbeat retried unresolved secret")
	}
	putConfigurationVariables(t, owner, 2, map[string]any{"name": "memory_token", "secret": true, "value": "PRIVATE_AUTO_TOKEN"})
	if configurationDeployment(t, owner, skill, "codex")["operationId"] != skillApply {
		t.Fatal("setting an unused secret re-synced unrelated skill")
	}
	discover()
	deployment = configurationDeployment(t, owner, mcp, "codex")
	if deployment["status"] != "previewing" {
		t.Fatal("setting secret did not automatically resume synchronization", deployment)
	}
	preview := deployment["operationId"].(string)
	operation := f.server.store.state.ResourceSync[preview]
	rendered, err := f.server.store.unseal(operation.EncryptedSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	var entry map[string]string
	if err := json.Unmarshal(rendered, &entry); err != nil || entry["bearerToken"] != "PRIVATE_AUTO_TOKEN" || entry["url"] != "http://127.0.0.1:24000/api/v1/mcp/memory" {
		t.Fatal("automatic template did not use its origin and secret", err)
	}
	if operation.ResourceHash == operation.SnapshotHash || operation.snapshotHash() != digest(rendered) {
		t.Fatal("automatic snapshot hashes not separated")
	}
	syncAck(t, f, machine, node, preview, HarnessSyncResult{Action: "preview", Supported: true, TargetID: "codex-user-mcp", Scope: "user", PathLabel: "~/.codex/config.toml", CurrentHash: "absent", ContentHash: digest(rendered), ResultHash: digest(rendered), CanApply: true, SafeToAutoApply: true})
	apply := configurationDeployment(t, owner, mcp, "codex")["operationId"].(string)
	syncAck(t, f, machine, node, apply, HarnessSyncResult{Action: "apply", Supported: true, TargetID: "codex-user-mcp", Scope: "user", AppliedHash: digest(rendered), BackupID: "backup_memory_mcp"})
	f.restart()
	if configurationDeployment(t, owner, mcp, "codex")["status"] != "synced" {
		t.Fatal("memory MCP did not converge")
	}
	beforeCommands := len(f.server.store.state.Commands)
	putConfigurationVariables(t, owner, 3,
		map[string]any{"name": "memory_token", "secret": true, "keepValue": true},
		map[string]any{"name": "unused", "value": "ignored"},
	)
	for resource, operationID := range map[string]string{mcp: apply, skill: skillApply} {
		deployment := configurationDeployment(t, owner, resource, "codex")
		internal := f.server.store.state.ConfigurationSync[resource].Deployments[configurationSyncKey(machine, "codex")]
		if deployment["status"] != "synced" || deployment["operationId"] != operationID || internal.VariablesVersion != 4 {
			t.Fatal("unused variable re-queued synced configuration", deployment)
		}
	}
	if len(f.server.store.state.Commands) != beforeCommands || f.server.hasConfigurationSync(&f.server.store.state, machine) {
		t.Fatal("unused change created work")
	}
	report["controllerUrl"] = "https://machine-origin.test/"
	status, response = f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
	expect(t, status, 200, response)
	if configurationDeployment(t, owner, mcp, "codex")["status"] != "discovering" || configurationDeployment(t, owner, skill, "codex")["operationId"] != skillApply {
		t.Fatal("origin change did not selectively re-queue rendered content")
	}
	discover()
	stalePreview := configurationDeployment(t, owner, mcp, "codex")["operationId"].(string)
	// A variable change during a pending preview must retire it, otherwise its
	// target reservation blocks convergence until that obsolete preview expires.
	putConfigurationVariables(t, owner, 4, map[string]any{"name": "memory_token", "secret": true, "value": "PRIVATE_AUTO_TOKEN_NEW"})
	if stale := f.server.store.state.ResourceSync[stalePreview]; stale != nil && stale.Operation.Status != "failed" {
		t.Fatal("stale automatic preview was not retired")
	}
	discover()
	deployment = configurationDeployment(t, owner, mcp, "codex")
	if deployment["status"] != "previewing" {
		t.Fatal("obsolete operation blocked the new preview", deployment)
	}
	operation = f.server.store.state.ResourceSync[deployment["operationId"].(string)]
	rendered, err = f.server.store.unseal(operation.EncryptedSnapshot)
	if err != nil || json.Unmarshal(rendered, &entry) != nil || entry["url"] != "https://machine-origin.test/api/v1/mcp/memory" || entry["bearerToken"] != "PRIVATE_AUTO_TOKEN_NEW" {
		t.Fatal("automatic origin or secret update missing", err)
	}
	manualSource := *operation
	manualSource.AutoResourceID, manualSource.AutoPolicyVersion, manualSource.AutoDeploymentKey = "", 0, ""
	machineRecord := f.server.store.state.Machines[machine]
	origin := machineRecord.Machine.ControllerURL
	machineRecord.Machine.ControllerURL = ""
	if err := f.server.syncFresh(&f.server.store.state, &manualSource); err == nil {
		t.Fatal("clearing the machine origin did not invalidate manual use of an automatic preview")
	}
	machineRecord.Machine.ControllerURL = origin
	f.restart()
}

func TestConfigurationSyncAdditiveStateValidation(t *testing.T) {
	f, owner, _, machine, _, resource, _, _ := configurationSyncFixture(t)
	configurationPolicy(t, owner, resource, 0, true, "all", nil, nil)
	st := &f.server.store.state
	deployment := st.ConfigurationSync[resource].Deployments[configurationSyncKey(machine, "codex")]
	original := *deployment
	for _, change := range []func(*configurationSyncDeployment){
		func(d *configurationSyncDeployment) { d.VariablesVersion = -1 },
		func(d *configurationSyncDeployment) { d.PlatformOrigin = "https://host/path" },
		func(d *configurationSyncDeployment) { d.RenderedHash = "bad" },
	} {
		change(deployment)
		if err := validateConfigurationSyncState(*st); err == nil {
			t.Fatal("invalid rendered deployment metadata accepted")
		}
		*deployment = original
	}
	operation := st.ResourceSync[deployment.OperationID]
	operation.SnapshotHash = "invalid"
	if err := validateSyncState(*st); err == nil {
		t.Fatal("invalid snapshot hash accepted")
	}
	operation.SnapshotHash = ""
	if err := validateSyncState(*st); err != nil {
		t.Fatal("optional snapshot hash became mandatory", err)
	}
	if st.Version != 3 || f.server.resources.state.Version != 1 {
		t.Fatal("state or manifest version changed")
	}
	f.server.auth.publicOrigin = "https://public.test"
	if origin := f.server.automaticConfigurationOrigin(st.Machines[machine].Machine); origin != "https://public.test" {
		t.Fatal("automatic sync ignored the public origin", origin)
	}
}

func configurationSyncFixture(t *testing.T) (*fixture, *accountClient, *accountClient, string, string, string, map[string]any, string) {
	t.Helper()
	f, owner, other := personalClients(t)
	machine, node, report := f.machine("linux", 4)
	report["resourceSync"] = true
	status, value := f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
	expect(t, status, 200, value)
	content := "---\nname: shared-memory\ndescription: Read shared memory.\n---\n\nPRIVATE_AUTO_SKILL_PAYLOAD\n"
	status, value = owner.request("POST", "/api/v1/configurations", map[string]any{"name": "Memory skill", "kind": "skill", "filename": "SKILL.md", "content": content})
	expect(t, status, 201, value)
	resource := value["configuration"].(map[string]any)["id"].(string)
	return f, owner, other, machine, node, resource, report, content
}

func configurationPolicy(t *testing.T, owner *accountClient, resource string, expected int, enabled bool, scope string, machines []string, harnesses []ConfigurationSyncHarness) map[string]any {
	t.Helper()
	status, value := owner.request("POST", "/api/v1/configurations/"+resource+"/sync-policy", map[string]any{"expectedVersion": expected, "autoSync": enabled, "scope": scope, "machineIds": machines, "harnesses": harnesses})
	expect(t, status, 200, value)
	return value
}

func configurationDeployment(t *testing.T, owner *accountClient, resource, harness string) map[string]any {
	t.Helper()
	status, value := owner.request("GET", "/api/v1/configurations/"+resource+"/sync-policy", nil)
	expect(t, status, 200, value)
	for _, entry := range value["deployments"].([]any) {
		deployment := entry.(map[string]any)
		if deployment["harnessId"] == harness {
			return deployment
		}
	}
	t.Fatal("deployment is missing", value)
	return nil
}

func configurationDiscover(t *testing.T, f *fixture, owner *accountClient, machine, node, resource, harness string) string {
	t.Helper()
	deployment := configurationDeployment(t, owner, resource, harness)
	if deployment["status"] != "discovering" {
		t.Fatal(deployment)
	}
	id := deployment["operationId"].(string)
	syncAck(t, f, machine, node, id, HarnessSyncResult{Action: "targets", Supported: true, Targets: []HarnessSyncTarget{{ID: "codex-user-skills", Label: "User skills", Scopes: []string{"user"}, Kinds: []string{"skill"}, MaxBytes: maximumSyncContent}}})
	return id
}

func configurationPreview(t *testing.T, f *fixture, owner *accountClient, machine, node, resource, content, currentHash, resultHash string, safe bool) string {
	t.Helper()
	deployment := configurationDeployment(t, owner, resource, "codex")
	if deployment["status"] != "previewing" {
		t.Fatal(deployment)
	}
	id := deployment["operationId"].(string)
	syncAck(t, f, machine, node, id, HarnessSyncResult{Action: "preview", Supported: true, TargetID: "codex-user-skills", Scope: "user", PathLabel: "~/.agents/skills/shared-memory/SKILL.md", CurrentHash: currentHash, ContentHash: digest([]byte(content)), ResultHash: resultHash, CanApply: true, SafeToAutoApply: safe})
	return id
}

func TestConfigurationSyncPolicyOwnershipCASAndIndependentSwitch(t *testing.T) {
	f, owner, other, machine, _, resource, _, _ := configurationSyncFixture(t)
	path := "/api/v1/configurations/" + resource + "/sync-policy"
	status, value := owner.request("GET", path, nil)
	expect(t, status, 200, value)
	policy := value["policy"].(map[string]any)
	if policy["version"] != float64(0) || policy["autoSync"] != false || policy["scope"] != "all" || len(value["deployments"].([]any)) != 0 {
		t.Fatal(value)
	}
	status, value = other.request("GET", path, nil)
	expect(t, status, 404, value)
	status, value = f.request("POST", path, ownerToken, f.key(), map[string]any{"expectedVersion": 0, "autoSync": true, "scope": "all"})
	expect(t, status, 403, value)
	configurationPolicy(t, owner, resource, 0, false, "machines", []string{machine}, nil)
	if len(f.server.store.state.ResourceSync) != 0 {
		t.Fatal("saving disabled scope dispatched a sync")
	}
	status, value = owner.request("POST", path, map[string]any{"expectedVersion": 0, "autoSync": true, "scope": "all"})
	expect(t, status, 409, value)
	for _, input := range []map[string]any{
		{"expectedVersion": 1, "autoSync": nil, "scope": "all"},
		{"expectedVersion": 1, "autoSync": true, "scope": "projects"},
		{"expectedVersion": 1, "autoSync": true, "scope": "machines", "machineIds": []string{"machine_foreign"}},
		{"expectedVersion": 1, "autoSync": true, "scope": "harnesses", "harnesses": []ConfigurationSyncHarness{{MachineID: machine, HarnessID: "not-installed"}}},
	} {
		status, value = owner.request("POST", path, input)
		if status != 400 && status != 404 {
			t.Fatal("invalid policy was accepted", status, value)
		}
	}
	f.restart()
	status, value = owner.request("GET", path, nil)
	expect(t, status, 200, value)
	if value["policy"].(map[string]any)["scope"] != "machines" || value["policy"].(map[string]any)["autoSync"] != false {
		t.Fatal("scope and switch did not persist independently", value)
	}
}

func TestConfigurationSyncDurableLifecycleAndVersionUpdate(t *testing.T) {
	f, owner, _, machine, node, resource, report, content := configurationSyncFixture(t)
	configurationPolicy(t, owner, resource, 0, true, "all", nil, nil)
	discovery := configurationDiscover(t, f, owner, machine, node, resource, "codex")
	configurationPreview(t, f, owner, machine, node, resource, content, "absent", digest([]byte(content)), true)
	deployment := configurationDeployment(t, owner, resource, "codex")
	if deployment["status"] != "applying" {
		t.Fatal(deployment)
	}
	apply := deployment["operationId"].(string)
	syncAck(t, f, machine, node, apply, HarnessSyncResult{Action: "apply", Supported: true, TargetID: "codex-user-skills", Scope: "user", AppliedHash: digest([]byte(content)), BackupID: "backup_initial"})
	f.restart()
	deployment = configurationDeployment(t, owner, resource, "codex")
	if deployment["status"] != "synced" || deployment["syncedVersion"] != float64(1) {
		t.Fatal(deployment)
	}
	if raw, err := os.ReadFile(f.path); err != nil || bytes.Contains(raw, []byte("PRIVATE_AUTO_SKILL_PAYLOAD")) {
		t.Fatal("automatic snapshot leaked into state", err)
	}
	// A lost discovery ACK response is replayable after its heavy operation was
	// compacted. Node outbox recovery must not get permanently stuck on 404.
	syncAck(t, f, machine, node, discovery, HarnessSyncResult{Action: "targets", Supported: true, Targets: []HarnessSyncTarget{{ID: "codex-user-skills", Label: "User skills", Scopes: []string{"user"}, Kinds: []string{"skill"}, MaxBytes: maximumSyncContent}}})
	newContent := content + "Second revision.\n"
	status, value := owner.request("POST", "/api/v1/configurations/"+resource, map[string]any{"name": "Memory skill", "kind": "skill", "filename": "SKILL.md", "content": newContent, "expectedVersion": 1})
	expect(t, status, 200, value)
	status, value = f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
	expect(t, status, 200, value)
	configurationDiscover(t, f, owner, machine, node, resource, "codex")
	configurationPreview(t, f, owner, machine, node, resource, newContent, digest([]byte(content)), digest([]byte(newContent)), false)
	deployment = configurationDeployment(t, owner, resource, "codex")
	if deployment["status"] != "applying" {
		t.Fatal("confirmed prior baseline did not allow its new revision", deployment)
	}
}

func TestConfigurationSyncExternalConflictAndManualBaseline(t *testing.T) {
	f, owner, _, machine, node, resource, report, content := configurationSyncFixture(t)
	configurationPolicy(t, owner, resource, 0, true, "all", nil, nil)
	configurationDiscover(t, f, owner, machine, node, resource, "codex")
	configurationPreview(t, f, owner, machine, node, resource, content, digest([]byte("local edit")), digest([]byte(content)), false)
	deployment := configurationDeployment(t, owner, resource, "codex")
	if deployment["status"] != "conflict" {
		t.Fatal("unknown local content was overwritten automatically", deployment)
	}
	manual := syncStart(t, owner, "apply", map[string]any{"previewId": deployment["operationId"]})
	syncAck(t, f, machine, node, manual, HarnessSyncResult{Action: "apply", Supported: true, TargetID: "codex-user-skills", Scope: "user", AppliedHash: digest([]byte(content)), BackupID: "backup_manual"})
	deployment = configurationDeployment(t, owner, resource, "codex")
	if deployment["status"] != "synced" || deployment["syncedVersion"] != float64(1) {
		t.Fatal("explicit apply did not establish the automatic baseline", deployment)
	}
	rollback := syncStart(t, owner, "rollback", map[string]any{"operationId": manual})
	syncAck(t, f, machine, node, rollback, HarnessSyncResult{Action: "rollback", Supported: true, TargetID: "codex-user-skills", Scope: "user", AppliedHash: digest([]byte("local edit")), RolledBack: true})
	deployment = configurationDeployment(t, owner, resource, "codex")
	if deployment["status"] != "conflict" || deployment["syncedVersion"] != nil {
		t.Fatal("rollback must pause automatic reinstallation", deployment)
	}
	status, value := owner.request("POST", "/api/v1/configurations/"+resource, map[string]any{"name": "Memory skill", "kind": "skill", "filename": "SKILL.md", "content": content + "A later cloud revision.\n", "expectedVersion": 1})
	expect(t, status, 200, value)
	report["instanceId"] = "instance-after-rollback"
	status, value = f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
	expect(t, status, 200, value)
	f.restart()
	if deployment = configurationDeployment(t, owner, resource, "codex"); deployment["status"] != "conflict" {
		t.Fatal("a new cloud revision or Node instance silently undid manual rollback", deployment)
	}
	configurationPolicy(t, owner, resource, 1, true, "all", nil, nil)
	if deployment = configurationDeployment(t, owner, resource, "codex"); deployment["status"] != "discovering" {
		t.Fatal("saving the same policy must allow an explicit retry", deployment)
	}
}

func TestConfigurationSyncPolicyReplacementKeepsUnacknowledgedTombstone(t *testing.T) {
	f, owner, _, machine, node, resource, _, content := configurationSyncFixture(t)
	configurationPolicy(t, owner, resource, 0, true, "all", nil, nil)
	configurationDiscover(t, f, owner, machine, node, resource, "codex")
	configurationPreview(t, f, owner, machine, node, resource, content, "absent", digest([]byte(content)), true)
	apply := configurationDeployment(t, owner, resource, "codex")["operationId"].(string)
	configurationPolicy(t, owner, resource, 1, true, "all", nil, nil)
	f.restart()
	result := HarnessSyncResult{Action: "apply", Supported: true, TargetID: "codex-user-skills", Scope: "user", AppliedHash: digest([]byte(content)), BackupID: "backup_late"}
	syncAck(t, f, machine, node, apply, result)
	syncAck(t, f, machine, node, apply, result)
	if deployment := configurationDeployment(t, owner, resource, "codex"); deployment["status"] != "discovering" || deployment["operationId"] == apply {
		t.Fatal("a late old apply overwrote the current policy deployment", deployment)
	}
}

func TestConfigurationSyncDisableStopsUndeliveredWriteAndAllowsManualApply(t *testing.T) {
	f, owner, _, machine, node, resource, _, content := configurationSyncFixture(t)
	configurationPolicy(t, owner, resource, 0, true, "all", nil, nil)
	configurationDiscover(t, f, owner, machine, node, resource, "codex")
	configurationPreview(t, f, owner, machine, node, resource, content, "absent", digest([]byte(content)), true)
	apply := configurationDeployment(t, owner, resource, "codex")["operationId"].(string)
	configurationPolicy(t, owner, resource, 1, false, "all", nil, nil)
	status, value := f.request("GET", "/api/v1/machines/"+machine+"/commands", node, "", nil)
	expect(t, status, 200, value)
	for _, command := range value["commands"].([]any) {
		if command.(map[string]any)["id"] == apply {
			t.Fatal("disabled automatic write was delivered")
		}
	}
	// A Node may already have received the apply before the policy switch.
	syncAck(t, f, machine, node, apply, HarnessSyncResult{Action: "apply", Supported: true, TargetID: "codex-user-skills", Scope: "user", AppliedHash: digest([]byte(content)), BackupID: "backup_racing"})
	// A fresh explicit preview/apply remains independent of the automatic switch.
	targets := syncStart(t, owner, "targets", map[string]any{"machineId": machine, "harnessId": "codex"})
	syncAck(t, f, machine, node, targets, HarnessSyncResult{Action: "targets", Supported: true, Targets: []HarnessSyncTarget{{ID: "codex-user-skills", Label: "User skills", Scopes: []string{"user"}, Kinds: []string{"skill"}, MaxBytes: maximumSyncContent}}})
	manualPreview := syncStart(t, owner, "preview", map[string]any{"machineId": machine, "harnessId": "codex", "resourceId": resource, "expectedVersion": 1, "targetId": "codex-user-skills", "scope": "user"})
	syncAck(t, f, machine, node, manualPreview, HarnessSyncResult{Action: "preview", Supported: true, TargetID: "codex-user-skills", Scope: "user", CurrentHash: "absent", ContentHash: digest([]byte(content)), ResultHash: digest([]byte(content)), CanApply: true})
	manual := syncStart(t, owner, "apply", map[string]any{"previewId": manualPreview})
	syncAck(t, f, machine, node, manual, HarnessSyncResult{Action: "apply", Supported: true, TargetID: "codex-user-skills", Scope: "user", AppliedHash: digest([]byte(content)), BackupID: "backup_explicit"})
	if configurationDeployment(t, owner, resource, "codex")["status"] != "disabled" {
		t.Fatal("manual apply enabled automatic synchronization")
	}
}

func TestConfigurationSyncSharedProfilesAndHarnessScope(t *testing.T) {
	f, owner, _, machine, node, resource, report, content := configurationSyncFixture(t)
	report["harnesses"] = []Harness{{ID: "codex", Name: "Codex", Protocol: "codex-app-server", Available: true}, {ID: "codex-second", Name: "Codex second", Protocol: "codex-app-server", Available: true}}
	status, value := f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
	expect(t, status, 200, value)
	configurationPolicy(t, owner, resource, 0, true, "all", nil, nil)
	configurationDiscover(t, f, owner, machine, node, resource, "codex")
	configurationDiscover(t, f, owner, machine, node, resource, "codex-second")
	shared := configurationDeployment(t, owner, resource, "codex-second")
	if shared["sharedWithHarnessId"] != "codex" {
		t.Fatal("shared user configuration was treated as isolated", shared)
	}
	configurationPreview(t, f, owner, machine, node, resource, content, "absent", digest([]byte(content)), true)
	apply := configurationDeployment(t, owner, resource, "codex")["operationId"].(string)
	syncAck(t, f, machine, node, apply, HarnessSyncResult{Action: "apply", Supported: true, TargetID: "codex-user-skills", Scope: "user", AppliedHash: digest([]byte(content)), BackupID: "backup_shared"})
	if configurationDeployment(t, owner, resource, "codex-second")["status"] != "synced" {
		t.Fatal("shared profile did not reflect confirmed native write")
	}
	configurationPolicy(t, owner, resource, 1, true, "harnesses", nil, []ConfigurationSyncHarness{{MachineID: machine, HarnessID: "codex-second"}})
	status, value = owner.request("GET", "/api/v1/configurations/"+resource+"/sync-policy", nil)
	expect(t, status, 200, value)
	if len(value["deployments"].([]any)) != 1 || value["deployments"].([]any)[0].(map[string]any)["harnessId"] != "codex-second" {
		t.Fatal("scope change retained unselected Agent delivery", value)
	}
}

func TestConfigurationSyncHeartbeatPrunesRemovedHarnesses(t *testing.T) {
	for _, scope := range []string{"all", "machines", "harnesses"} {
		for _, removeAll := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/removeAll=%t", scope, removeAll), func(t *testing.T) {
				f, owner, _, machine, node, resource, report, _ := configurationSyncFixture(t)
				harnesses := []Harness{{ID: "codex", Name: "Codex", Protocol: "codex-app-server", Available: true}, {ID: "codex-second", Name: "Codex second", Protocol: "codex-app-server", Available: true}}
				report["harnesses"] = harnesses
				status, value := f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
				expect(t, status, 200, value)
				var machines []string
				var targets []ConfigurationSyncHarness
				if scope == "machines" {
					machines = []string{machine}
				} else if scope == "harnesses" {
					targets = []ConfigurationSyncHarness{{MachineID: machine, HarnessID: "codex"}, {MachineID: machine, HarnessID: "codex-second"}}
				}
				value = configurationPolicy(t, owner, resource, 0, true, scope, machines, targets)
				if len(value["deployments"].([]any)) != 2 {
					t.Fatal("initial deployments are missing", value)
				}
				remaining := harnesses[:1]
				if removeAll {
					remaining = harnesses[:0]
				}
				report["harnesses"] = remaining
				status, value = f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
				expect(t, status, 200, value)
				f.restart()
				status, value = owner.request("GET", "/api/v1/configurations/"+resource+"/sync-policy", nil)
				expect(t, status, 200, value)
				want := len(remaining)
				if scope == "harnesses" {
					want = 2
				}
				if len(value["deployments"].([]any)) != want {
					t.Fatal("removed Harness deployments did not follow the scope", value)
				}
				deployments := f.server.store.state.ConfigurationSync[resource].Deployments
				if (deployments[configurationSyncKey(machine, "codex-second")] != nil) != (scope == "harnesses") {
					t.Fatal("removed Harness deployment did not follow the scope", deployments)
				}
				if !removeAll && deployments[configurationSyncKey(machine, "codex")] == nil {
					t.Fatal("advertised Harness deployment was pruned")
				}
			})
		}
	}
}

func TestConfigurationSyncRemovedSharedHarnessResumesRemainingDeployment(t *testing.T) {
	for _, scope := range []string{"all", "machines"} {
		t.Run(scope, func(t *testing.T) {
			f, owner, _, machine, node, resource, report, content := configurationSyncFixture(t)
			report["harnesses"] = []Harness{{ID: "codex", Name: "Codex", Protocol: "codex-app-server", Available: true}, {ID: "codex-second", Name: "Codex second", Protocol: "codex-app-server", Available: true}}
			status, value := f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
			expect(t, status, 200, value)
			var machines []string
			if scope == "machines" {
				machines = []string{machine}
			}
			configurationPolicy(t, owner, resource, 0, true, scope, machines, nil)
			configurationDiscover(t, f, owner, machine, node, resource, "codex")
			configurationDiscover(t, f, owner, machine, node, resource, "codex-second")
			configurationPreview(t, f, owner, machine, node, resource, content, "absent", digest([]byte(content)), true)
			apply := configurationDeployment(t, owner, resource, "codex")["operationId"].(string)
			syncAck(t, f, machine, node, apply, HarnessSyncResult{Action: "apply", Supported: true, TargetID: "codex-user-skills", Scope: "user", AppliedHash: digest([]byte(content)), BackupID: "backup_shared"})
			shared := configurationDeployment(t, owner, resource, "codex-second")
			if shared["sharedWithHarnessId"] != "codex" || shared["status"] != "synced" {
				t.Fatal("shared deployment was not established", shared)
			}
			report["harnesses"] = []Harness{{ID: "codex-second", Name: "Codex second", Protocol: "codex-app-server", Available: true}}
			status, value = f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
			expect(t, status, 200, value)
			shared = configurationDeployment(t, owner, resource, "codex-second")
			if shared["sharedWithHarnessId"] != nil || shared["status"] != "discovering" || shared["operationId"] == apply {
				t.Fatal("remaining deployment did not resume independent synchronization", shared)
			}
			configurationDiscover(t, f, owner, machine, node, resource, "codex-second")
			if shared = configurationDeployment(t, owner, resource, "codex-second"); shared["status"] != "previewing" {
				t.Fatal("remaining deployment did not advance after discovery", shared)
			}
		})
	}
}

func TestConfigurationSyncCapacityDoesNotRejectHeartbeatOrACK(t *testing.T) {
	f, owner, _, machine, node, resource, report, content := configurationSyncFixture(t)
	configurationPolicy(t, owner, resource, 0, true, "all", nil, nil)
	configurationDiscover(t, f, owner, machine, node, resource, "codex")
	for i := len(f.server.store.state.ResourceSync); i < maximumSyncOperations; i++ {
		id := fmt.Sprintf("sync_budget_%d", i)
		f.server.store.state.ResourceSync[id] = &resourceSyncRecord{OwnerID: owner.userID, InstanceID: "instance-1", Operation: ResourceSyncOperation{ID: id, Action: "targets", Status: "succeeded", MachineID: machine, HarnessID: "codex", CreatedAt: f.clock, ExpiresAt: f.clock.Add(time.Hour)}}
	}
	configurationPreview(t, f, owner, machine, node, resource, content, "absent", digest([]byte(content)), true)
	if configurationDeployment(t, owner, resource, "codex")["status"] != "failed" {
		t.Fatal("queue capacity must be visible as a failed deployment")
	}
	status, value := f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
	expect(t, status, 200, value)
	f.restart()
	// A growing all-devices scope reports its own bounded error, not a liveness
	// rejection for the next newly enrolled or advertised Agent.
	// Fill another machine's deployments so this heartbeat does not prune them.
	otherMachine, _, _ := f.machine("linux", 4)
	record := f.server.store.state.ConfigurationSync[resource]
	for len(record.Deployments) < maximumConfigurationSyncTargets {
		id := fmt.Sprintf("bounded_%d", len(record.Deployments))
		record.Deployments[configurationSyncKey(otherMachine, id)] = &configurationSyncDeployment{ConfigurationSyncDeployment: ConfigurationSyncDeployment{MachineID: otherMachine, HarnessID: id, Status: "failed", UpdatedAt: f.clock}, InstanceID: "instance-1", PolicyVersion: 1}
	}
	report["harnesses"] = append(report["harnesses"].([]Harness), Harness{ID: "new-agent", Name: "New Agent", Protocol: "acp", Available: true})
	status, value = f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
	expect(t, status, 200, value)
	status, value = owner.request("GET", "/api/v1/configurations/"+resource+"/sync-policy", nil)
	expect(t, status, 200, value)
	if value["policy"].(map[string]any)["error"] == nil {
		t.Fatal("target capacity was silently truncated", value)
	}
}

func TestConfigurationIntegrationKeyUniqueAndBackwardCompatible(t *testing.T) {
	f, owner, other := personalClients(t)
	input := map[string]any{"name": "Memory MCP", "kind": "json", "category": "mcp", "filename": "mcp.json", "content": `{"name":"memory","transport":"http","url":"https://example.test/mcp"}`, "integrationKey": "ai-builder-memory-mcp"}
	status, value := owner.request("POST", "/api/v1/configurations", input)
	expect(t, status, 201, value)
	id := value["configuration"].(map[string]any)["id"].(string)
	status, value = owner.request("POST", "/api/v1/configurations", input)
	expect(t, status, 409, value)
	status, value = other.request("POST", "/api/v1/configurations", input)
	expect(t, status, 201, value)
	delete(input, "integrationKey")
	input["expectedVersion"] = 1
	status, value = owner.request("POST", "/api/v1/configurations/"+id, input)
	expect(t, status, 200, value)
	if value["configuration"].(map[string]any)["integrationKey"] != "ai-builder-memory-mcp" {
		t.Fatal("an old client erased the integration identity")
	}
	f.restart()
	status, value = owner.request("GET", "/api/v1/configurations/"+id, nil)
	expect(t, status, 200, value)
	if value["configuration"].(map[string]any)["integrationKey"] != "ai-builder-memory-mcp" {
		t.Fatal(value)
	}
}

func TestConfigurationSyncMCPKnownMergeHashChainPreservesExternalConflict(t *testing.T) {
	f, owner, _, machine, node, _, report, _ := configurationSyncFixture(t)
	create := func(name string) (string, string) {
		body := fmt.Sprintf(`{"name":%q,"transport":"http","url":"https://example.test/%s"}`, name, name)
		status, value := owner.request("POST", "/api/v1/configurations", map[string]any{"name": name, "kind": "json", "category": "mcp", "filename": "mcp.json", "content": body})
		expect(t, status, 201, value)
		return value["configuration"].(map[string]any)["id"].(string), body
	}
	a, contentA := create("server-a")
	b, contentB := create("server-b")
	ackTargets := func(resource string) {
		deployment := configurationDeployment(t, owner, resource, "codex")
		syncAck(t, f, machine, node, deployment["operationId"].(string), HarnessSyncResult{Action: "targets", Supported: true, Targets: []HarnessSyncTarget{{ID: "codex-user-mcp", Label: "Codex MCP", Scopes: []string{"user"}, Kinds: []string{"json"}, MaxBytes: maximumSyncContent}}})
	}
	ackPreview := func(resource, content, before, after string, safe bool) {
		deployment := configurationDeployment(t, owner, resource, "codex")
		syncAck(t, f, machine, node, deployment["operationId"].(string), HarnessSyncResult{Action: "preview", Supported: true, TargetID: "codex-user-mcp", Scope: "user", PathLabel: "$CODEX_HOME/config.toml", CurrentHash: before, ContentHash: digest([]byte(content)), ResultHash: after, CanApply: true, SafeToAutoApply: safe})
	}
	ackApply := func(resource, hash string) {
		deployment := configurationDeployment(t, owner, resource, "codex")
		if deployment["status"] != "applying" {
			t.Fatal(deployment)
		}
		syncAck(t, f, machine, node, deployment["operationId"].(string), HarnessSyncResult{Action: "apply", Supported: true, TargetID: "codex-user-mcp", Scope: "user", AppliedHash: hash, BackupID: "backup_mcp"})
	}
	h1, h2, h3 := digest([]byte("file with A1")), digest([]byte("file with A1 and B1")), digest([]byte("file with A2 and B1"))
	configurationPolicy(t, owner, a, 0, true, "all", nil, nil)
	ackTargets(a)
	ackPreview(a, contentA, "absent", h1, true)
	ackApply(a, h1)
	configurationPolicy(t, owner, b, 0, true, "all", nil, nil)
	ackTargets(b)
	ackPreview(b, contentB, h1, h2, true)
	ackApply(b, h2)
	if actual := f.server.store.state.ConfigurationSync[a].Deployments[configurationSyncKey(machine, "codex")].AppliedHash; actual != h2 {
		t.Fatal("known independent MCP merge did not advance the complete file baseline", actual)
	}
	newContent := `{"name":"server-a","transport":"http","url":"https://example.test/a2"}`
	status, value := owner.request("POST", "/api/v1/configurations/"+a, map[string]any{"name": "server-a", "kind": "json", "category": "mcp", "filename": "mcp.json", "content": newContent, "expectedVersion": 1})
	expect(t, status, 200, value)
	status, value = f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
	expect(t, status, 200, value)
	ackTargets(a)
	ackPreview(a, newContent, h2, h3, false)
	ackApply(a, h3)
	if actual := f.server.store.state.ConfigurationSync[b].Deployments[configurationSyncKey(machine, "codex")].AppliedHash; actual != h3 {
		t.Fatal("second managed MCP merge broke the first entry baseline", actual)
	}
	configurationPolicy(t, owner, a, 1, true, "all", nil, nil)
	ackTargets(a)
	ackPreview(a, newContent, digest([]byte("external native edit")), h3, false)
	if deployment := configurationDeployment(t, owner, a, "codex"); deployment["status"] != "conflict" {
		t.Fatal("known merge baseline masked an external edit", deployment)
	}
}

func TestConfigurationSyncDuplicateNativeSkillCannotAlternateWriters(t *testing.T) {
	f, owner, _, machine, node, a, report, content := configurationSyncFixture(t)
	configurationPolicy(t, owner, a, 0, true, "all", nil, nil)
	configurationDiscover(t, f, owner, machine, node, a, "codex")
	configurationPreview(t, f, owner, machine, node, a, content, "absent", digest([]byte(content)), true)
	apply := configurationDeployment(t, owner, a, "codex")["operationId"].(string)
	syncAck(t, f, machine, node, apply, HarnessSyncResult{Action: "apply", Supported: true, TargetID: "codex-user-skills", Scope: "user", AppliedHash: digest([]byte(content)), BackupID: "backup_original"})
	status, value := owner.request("POST", "/api/v1/configurations", map[string]any{"name": "Same native Skill", "kind": "skill", "filename": "SKILL.md", "content": content})
	expect(t, status, 201, value)
	b := value["configuration"].(map[string]any)["id"].(string)
	configurationPolicy(t, owner, b, 0, true, "all", nil, nil)
	configurationDiscover(t, f, owner, machine, node, b, "codex")
	configurationPreview(t, f, owner, machine, node, b, content, digest([]byte(content)), digest([]byte(content)), true)
	newContent := content + "New instructions.\n"
	status, value = owner.request("POST", "/api/v1/configurations/"+a, map[string]any{"name": "Memory skill", "kind": "skill", "filename": "SKILL.md", "content": newContent, "expectedVersion": 1})
	expect(t, status, 200, value)
	status, value = f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
	expect(t, status, 200, value)
	configurationDiscover(t, f, owner, machine, node, a, "codex")
	configurationPreview(t, f, owner, machine, node, a, newContent, digest([]byte(content)), digest([]byte(newContent)), false)
	if deployment := configurationDeployment(t, owner, a, "codex"); deployment["status"] != "conflict" {
		t.Fatal("two resources were allowed to alternate writes to one native Skill", deployment)
	}
}

func TestConfigurationSyncExplicitOtherResourceOverridePersistsPauseUntilCASRetry(t *testing.T) {
	f, owner, _, machine, node, a, report, contentA := configurationSyncFixture(t)
	path := "~/.agents/skills/shared-memory/SKILL.md"
	configurationPolicy(t, owner, a, 0, true, "all", nil, nil)
	configurationDiscover(t, f, owner, machine, node, a, "codex")
	configurationPreview(t, f, owner, machine, node, a, contentA, "absent", digest([]byte(contentA)), true)
	applyA := configurationDeployment(t, owner, a, "codex")["operationId"].(string)
	syncAck(t, f, machine, node, applyA, HarnessSyncResult{Action: "apply", Supported: true, TargetID: "codex-user-skills", Scope: "user", AppliedHash: digest([]byte(contentA)), BackupID: "backup_a"})
	contentB := contentA + "Explicit replacement from a different cloud resource.\n"
	status, value := owner.request("POST", "/api/v1/configurations", map[string]any{"name": "Manual replacement", "kind": "skill", "filename": "SKILL.md", "content": contentB})
	expect(t, status, 201, value)
	b := value["configuration"].(map[string]any)["id"].(string)
	targets := syncStart(t, owner, "targets", map[string]any{"machineId": machine, "harnessId": "codex"})
	syncAck(t, f, machine, node, targets, HarnessSyncResult{Action: "targets", Supported: true, Targets: []HarnessSyncTarget{{ID: "codex-user-skills", Label: "User skills", Scopes: []string{"user"}, Kinds: []string{"skill"}, MaxBytes: maximumSyncContent}}})
	previewB := syncStart(t, owner, "preview", map[string]any{"machineId": machine, "harnessId": "codex", "resourceId": b, "expectedVersion": 1, "targetId": "codex-user-skills", "scope": "user"})
	syncAck(t, f, machine, node, previewB, HarnessSyncResult{Action: "preview", Supported: true, TargetID: "codex-user-skills", Scope: "user", PathLabel: path, CurrentHash: digest([]byte(contentA)), ContentHash: digest([]byte(contentB)), ResultHash: digest([]byte(contentB)), CanApply: true})
	applyB := syncStart(t, owner, "apply", map[string]any{"previewId": previewB})
	syncAck(t, f, machine, node, applyB, HarnessSyncResult{Action: "apply", Supported: true, TargetID: "codex-user-skills", Scope: "user", PathLabel: path, AppliedHash: digest([]byte(contentB)), BackupID: "backup_b"})
	if deployment := configurationDeployment(t, owner, a, "codex"); deployment["status"] != "conflict" || deployment["syncedVersion"] != nil {
		t.Fatal("explicit replacement must withdraw A's written-version claim", deployment)
	}
	contentA2 := contentA + "A second cloud revision.\n"
	status, value = owner.request("POST", "/api/v1/configurations/"+a, map[string]any{"name": "Memory skill", "kind": "skill", "filename": "SKILL.md", "content": contentA2, "expectedVersion": 1})
	expect(t, status, 200, value)
	report["instanceId"] = "instance-after-manual-override"
	status, value = f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
	expect(t, status, 200, value)
	f.restart()
	if deployment := configurationDeployment(t, owner, a, "codex"); deployment["status"] != "conflict" {
		t.Fatal("resource update or Node restart bypassed the explicit override pause", deployment)
	}
	configurationPolicy(t, owner, a, 1, true, "all", nil, nil)
	configurationDiscover(t, f, owner, machine, node, a, "codex")
	configurationPreview(t, f, owner, machine, node, a, contentA2, digest([]byte(contentB)), digest([]byte(contentA2)), false)
	if deployment := configurationDeployment(t, owner, a, "codex"); deployment["status"] != "applying" {
		t.Fatal("an explicit policy retry did not restore the known managed baseline", deployment)
	}
}

func TestConfigurationSyncFailedRevisionRetainsPreviousSuccessfulRollback(t *testing.T) {
	f, owner, _, machine, node, resource, report, content := configurationSyncFixture(t)
	configurationPolicy(t, owner, resource, 0, true, "all", nil, nil)
	configurationDiscover(t, f, owner, machine, node, resource, "codex")
	configurationPreview(t, f, owner, machine, node, resource, content, "absent", digest([]byte(content)), true)
	apply := configurationDeployment(t, owner, resource, "codex")["operationId"].(string)
	syncAck(t, f, machine, node, apply, HarnessSyncResult{Action: "apply", Supported: true, TargetID: "codex-user-skills", Scope: "user", AppliedHash: digest([]byte(content)), BackupID: "backup_last_success"})
	newContent := content + "A later cloud revision.\n"
	status, value := owner.request("POST", "/api/v1/configurations/"+resource, map[string]any{"name": "Memory skill", "kind": "skill", "filename": "SKILL.md", "content": newContent, "expectedVersion": 1})
	expect(t, status, 200, value)
	status, value = f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
	expect(t, status, 200, value)
	f.restart()
	status, value = owner.request("GET", "/api/v1/resource-sync/operations/"+apply, nil)
	expect(t, status, 200, value)
	configurationDiscover(t, f, owner, machine, node, resource, "codex")
	preview := configurationDeployment(t, owner, resource, "codex")["operationId"].(string)
	syncAck(t, f, machine, node, preview, HarnessSyncResult{Action: "preview", Supported: true, TargetID: "codex-user-skills", Scope: "user", CurrentHash: digest([]byte(content)), ContentHash: digest([]byte(newContent)), ResultHash: digest([]byte(newContent)), CanApply: false})
	if deployment := configurationDeployment(t, owner, resource, "codex"); deployment["status"] != "conflict" {
		t.Fatal(deployment)
	}
	status, value = owner.request("GET", "/api/v1/resource-sync/operations/"+apply, nil)
	expect(t, status, 200, value)
	rollback := syncStart(t, owner, "rollback", map[string]any{"operationId": apply})
	syncAck(t, f, machine, node, rollback, HarnessSyncResult{Action: "rollback", Supported: true, TargetID: "codex-user-skills", Scope: "user", AppliedHash: "absent", RolledBack: true})
	f.restart()
	if deployment := configurationDeployment(t, owner, resource, "codex"); deployment["status"] != "conflict" || deployment["syncedVersion"] != nil {
		t.Fatal("the retained successful receipt could not complete a reviewed rollback", deployment)
	}
}

func TestConfigurationSyncLastAppliedReceiptRejectsInvalidBinding(t *testing.T) {
	f, owner, other, machine, node, resource, _, content := configurationSyncFixture(t)
	configurationPolicy(t, owner, resource, 0, true, "all", nil, nil)
	configurationDiscover(t, f, owner, machine, node, resource, "codex")
	preview := configurationPreview(t, f, owner, machine, node, resource, content, "absent", digest([]byte(content)), true)
	apply := configurationDeployment(t, owner, resource, "codex")["operationId"].(string)
	syncAck(t, f, machine, node, apply, HarnessSyncResult{Action: "apply", Supported: true, TargetID: "codex-user-skills", Scope: "user", AppliedHash: digest([]byte(content)), BackupID: "backup_binding"})
	for name, corrupt := range map[string]func(*state){
		"unsafe handle": func(st *state) {
			st.ConfigurationSync[resource].Deployments[configurationSyncKey(machine, "codex")].LastAppliedOperationID = "not a safe id"
		},
		"different owner": func(st *state) { st.ResourceSync[apply].OwnerID = other.userID },
		"preview instead of apply": func(st *state) {
			st.ConfigurationSync[resource].Deployments[configurationSyncKey(machine, "codex")].LastAppliedOperationID = preview
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate, err := cloneState(f.server.store.state)
			if err != nil {
				t.Fatal(err)
			}
			corrupt(&candidate)
			if err := validateState(candidate); err == nil {
				t.Fatal("corrupt last-success receipt binding was accepted")
			}
		})
	}
}

func TestConfigurationSyncCanDisableUnavailablePriorTargets(t *testing.T) {
	for _, unavailable := range []string{"revoked device", "removed Agent"} {
		t.Run(unavailable, func(t *testing.T) {
			f, owner, other, machine, node, resource, report, _ := configurationSyncFixture(t)
			targets := []ConfigurationSyncHarness{{MachineID: machine, HarnessID: "codex"}}
			configurationPolicy(t, owner, resource, 0, true, "harnesses", nil, targets)
			if unavailable == "revoked device" {
				status, value := owner.request("POST", "/api/v1/machines/"+machine+"/revoke", map[string]any{})
				expect(t, status, 200, value)
			} else {
				report["harnesses"] = []Harness{}
				status, value := f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
				expect(t, status, 200, value)
			}
			value := configurationPolicy(t, owner, resource, 1, false, "harnesses", nil, targets)
			if value["policy"].(map[string]any)["autoSync"] != false {
				t.Fatal("stopping the unchanged unavailable target was rejected", value)
			}
			status, value := owner.request("POST", "/api/v1/configurations/"+resource+"/sync-policy", map[string]any{"expectedVersion": 2, "autoSync": true, "scope": "harnesses", "harnesses": targets})
			if status != 400 && status != 404 {
				t.Fatal("re-enabling an unavailable target bypassed validation", status, value)
			}
			status, issue := other.request("POST", "/api/v1/enrollment-tokens", map[string]any{"name": "Other account device"})
			expect(t, status, 201, issue)
			foreignReport := f.report("linux", "foreign-instance", 2)
			delete(foreignReport, "activeSessionIds")
			foreignReport["name"] = "Other account device"
			status, enrolled := f.request("POST", "/api/v1/machines/enroll", issue["enrollmentToken"].(string), "", foreignReport)
			expect(t, status, 201, enrolled)
			foreign := enrolled["machineId"].(string)
			status, value = owner.request("POST", "/api/v1/configurations/"+resource+"/sync-policy", map[string]any{"expectedVersion": 2, "autoSync": false, "scope": "harnesses", "harnesses": []ConfigurationSyncHarness{{MachineID: foreign, HarnessID: "codex"}}})
			expect(t, status, 404, value)
			f.restart()
			status, value = owner.request("GET", "/api/v1/configurations/"+resource+"/sync-policy", nil)
			expect(t, status, 200, value)
			if value["policy"].(map[string]any)["autoSync"] != false || value["policy"].(map[string]any)["version"] != float64(2) {
				t.Fatal("failed target replacement changed the stopped policy", value)
			}
		})
	}
}

func TestConfigurationSyncPolicyReplayStillRequiresAccountCookie(t *testing.T) {
	f, owner, other, _, _, resource, _, _ := configurationSyncFixture(t)
	path := "/api/v1/configurations/" + resource + "/sync-policy"
	body := map[string]any{"expectedVersion": 0, "autoSync": false, "scope": "all"}
	key := f.key()
	status, value := owner.withKey("POST", path, body, key)
	expect(t, status, 200, value)
	status, value = f.request("POST", path, ownerToken, key, body)
	expect(t, status, 403, value)
	if value["error"].(map[string]any)["code"] != "ACCOUNT_REQUIRED" {
		t.Fatal("legacy replay did not preserve the personal-account boundary", value)
	}
	status, value = f.request("GET", path, ownerToken, "", nil)
	expect(t, status, 403, value)
	status, value = other.withKey("POST", path, body, key)
	expect(t, status, 404, value)
	status, value = owner.withKey("POST", path, body, key)
	expect(t, status, 200, value)
	if value["policy"].(map[string]any)["version"] != float64(1) {
		t.Fatal("valid account replay incremented the policy again", value)
	}
}
