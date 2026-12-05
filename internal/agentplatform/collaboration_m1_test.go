package agentplatform

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func enableM1(f *fixture, machine, node string, report map[string]any) {
	f.t.Helper()
	enableV2(f, machine, node, report)
	report["workspaceProbe"], report["aibRuntime"], report["controllerUrl"] = true, true, "http://controller"
	status, value := f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
	expect(f.t, status, 200, value)
}
func runtimeTokenFor(t *testing.T, f *fixture, machine, node, session string) string {
	t.Helper()
	status, result := f.request("GET", "/api/v1/machines/"+machine+"/commands", node, "", nil)
	expect(t, status, 200, result)
	for _, v := range result["commands"].([]any) {
		c := v.(map[string]any)
		if c["sessionId"] == session && c["type"] == "open" {
			return c["payload"].(map[string]any)["sessionToken"].(string)
		}
	}
	t.Fatal("no runtime open command")
	return ""
}
func TestM1ProjectGroundingAtomicCreatePatchRoles(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 4)
	enableM1(f, machine, node, report)
	owner := newAccount(f, "m1-owner@example.test", "bootstrap", "")
	body := map[string]any{"name": "Workspace", "description": "multi repo", "repoManifest": map[string]any{"primaryRemoteUrl": "https://github.com/org/repo.git"}, "initialLocations": []any{map[string]any{"machineId": machine, "cwd": "/work/project", "mode": "attached", "gitRemoteFingerprint": "github.com/org/repo"}}}
	status, result := owner.request("POST", "/api/v1/projects", body)
	expect(t, status, 201, result)
	id := result["id"].(string)
	if result["defaultMachineId"] != machine || result["description"] != "multi repo" {
		t.Fatal(result)
	}
	status, result = owner.request("GET", "/api/v1/projects/"+id, nil)
	expect(t, status, 200, result)
	if len(result["locations"].([]any)) != 1 || result["locations"].([]any)[0].(map[string]any)["mode"] != "attached" {
		t.Fatal(result)
	}
	before := len(f.server.store.state.Projects)
	body["initialLocations"] = []any{map[string]any{"machineId": machine, "cwd": "/outside"}}
	status, result = owner.request("POST", "/api/v1/projects", body)
	expect(t, status, 400, result)
	if len(f.server.store.state.Projects) != before {
		t.Fatal("partial project committed")
	}
	viewer := newAccount(f, "m1-viewer@example.test", "register", owner.invite(id, "viewer", ""))
	status, result = viewer.withKey("PATCH", "/api/v1/projects/"+id, map[string]any{"name": "denied"}, f.key())
	expect(t, status, 403, result)
	status, result = owner.withKey("PATCH", "/api/v1/projects/"+id, map[string]any{"description": "updated", "defaultMachineId": machine, "defaultHarnessId": "codex", "defaultModelId": "model"}, f.key())
	expect(t, status, 200, result)
	if result["project"].(map[string]any)["description"] != "updated" {
		t.Fatal(result)
	}
	status, result = owner.withKey("PATCH", "/api/v1/projects/"+id, map[string]any{"repoManifest": map[string]any{"primaryRemoteUrl": "https://user:secret@example.test/repo"}}, f.key())
	expect(t, status, 400, result)
	f.restart()
	if f.server.store.state.Version != 3 || f.server.store.state.Projects[id].Project.DefaultModelID != "model" {
		t.Fatal("grounding not durable")
	}
}
func TestM1InboxBusyBatchResumeCircuitAndIngest(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 2)
	enableM1(f, machine, node, report)
	id, _ := f.open(machine, "/work")
	f.event(machine, node, id, "native-m1", "native_session", map[string]any{"nativeSessionId": "native-1"})
	f.event(machine, node, id, "idle-m1", "status", map[string]any{"status": "idle"})
	status, result := f.request("POST", "/api/v1/sessions/"+id+"/messages", ownerToken, f.key(), map[string]any{"text": "first"})
	expect(t, status, 202, result)
	f.event(machine, node, id, "running-m1", "status", map[string]any{"status": "running"})
	for _, text := range []string{"second", "third"} {
		status, result = f.request("POST", "/api/v1/sessions/"+id+"/messages", ownerToken, f.key(), map[string]any{"text": text, "queueIfBusy": true})
		expect(t, status, 202, result)
		if result["queued"] != true {
			t.Fatal(result)
		}
	}
	if len(f.server.store.state.Sessions[id].Inbox) != 2 {
		t.Fatal("messages not queued")
	}
	f.restart()
	f.event(machine, node, id, "idle-after-turn", "status", map[string]any{"status": "idle"})
	record := f.server.store.state.Sessions[id]
	if len(record.Inbox) != 0 || record.Session.Status != "running" {
		t.Fatal("idle did not pump", record.Session)
	}
	last := record.Events[len(record.Events)-1]
	if last.Data["inboxEvents"] == nil || last.Text != "Inbox events" {
		t.Fatal(last)
	}
	command := f.server.store.state.Commands[len(f.server.store.state.Commands)-1]
	if !strings.Contains(command.Command.Payload["text"].(string), "<inbox_events>") {
		t.Fatal(command)
	}
	// Resume queues an open before the coalesced message and retains the inbox
	// while the machine is offline or full.
	record.Session.Status = "idle"
	record.Hibernated = true
	record.TurnStarted = false
	status, result = f.request("POST", "/api/v1/sessions/"+id+"/events/ingest", ownerToken, f.key(), map[string]any{"kind": "connector", "source": "mail:inbox", "summary": "new mail", "dedupKey": "mail-1"})
	expect(t, status, 202, result)
	commands := f.server.store.state.Commands
	if commands[len(commands)-2].Command.Type != "open" || commands[len(commands)-1].Command.Type != "message" {
		t.Fatal("missing ordered resume")
	}
	status, result = f.request("POST", "/api/v1/sessions/"+id+"/events/ingest", ownerToken, f.key(), map[string]any{"kind": "connector", "source": "mail:inbox", "summary": "new mail", "dedupKey": "mail-1"})
	expect(t, status, 200, result)
	if result["deduplicated"] != true {
		t.Fatal(result)
	}
	record = f.server.store.state.Sessions[id]
	record.Session.Status = "idle"
	record.AutoHopCount = maxAutoHops - 1
	status, result = f.request("POST", "/api/v1/runtime/sessions/"+id+"/send", ownerToken, f.key(), map[string]any{"message": "automatic"})
	expect(t, status, 202, result)
	record = f.server.store.state.Sessions[id]
	if !record.CircuitBroken || len(record.Inbox) != 1 {
		t.Fatal("circuit did not retain envelope")
	}
	status, result = f.request("POST", "/api/v1/sessions/"+id+"/events/ingest", ownerToken, f.key(), map[string]any{"kind": "schedule", "source": "cron:daily", "summary": "fresh event", "dedupKey": "day-1"})
	expect(t, status, 202, result)
	record = f.server.store.state.Sessions[id]
	if record.CircuitBroken || record.AutoHopCount != 0 || len(record.Inbox) != 0 {
		t.Fatal("fresh external event did not reset circuit")
	}
	status, result = f.request("POST", "/api/v1/sessions/"+id+"/messages", ownerToken, f.key(), map[string]any{"text": "withdraw", "queueIfBusy": true})
	expect(t, status, 202, result)
	status, result = f.request("DELETE", "/api/v1/sessions/"+id+"/inbox/"+result["envelopeId"].(string), ownerToken, f.key(), nil)
	expect(t, status, 200, result)
}
func TestM1RuntimeTokenMemoryReferencesAndRevocation(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 4)
	enableM1(f, machine, node, report)
	owner := newAccount(f, "runtime-owner@example.test", "bootstrap", "")
	project := owner.project("Runtime")
	status, result := owner.request("POST", "/api/v1/projects/"+project+"/locations", map[string]any{"machineId": machine, "cwd": "/work"})
	expect(t, status, 201, result)
	status, result = owner.request("POST", "/api/v1/sessions", map[string]any{"machineId": machine, "harnessId": "codex", "cwd": "/work", "title": "Runtime", "projectId": project})
	expect(t, status, 201, result)
	id := result["id"].(string)
	token := runtimeTokenFor(t, f, machine, node, id)
	if len(token) != 38 {
		t.Fatal("invalid token length")
	}
	stateBytes, err := os.ReadFile(f.path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(stateBytes, []byte(token)) {
		t.Fatal("plaintext token persisted")
	}
	global := memoryCreated(t, owner, memoryItemBody("global", "", "Global", "global hint", "global body", nil))
	item := memoryCreated(t, owner, memoryItemBody("project", project, "Project", "project hint", "body", nil))
	other := owner.project("Other")
	otherItem := memoryCreated(t, owner, memoryItemBody("project", other, "Other", "other hint", "body", nil))
	for _, tc := range []struct {
		id     string
		status int
	}{{global["id"].(string), 200}, {item["id"].(string), 200}, {otherItem["id"].(string), 404}} {
		status, result = memoryTokenCall(t, f, token, "GET", "/api/v1/memory/items/"+tc.id, nil)
		expect(t, status, tc.status, result)
	}
	status, result = memoryTokenCall(t, f, token, "POST", "/api/v1/memory/items", memoryItemBody("global", "", "Forbidden", "hint", "body", nil))
	expect(t, status, 403, result)
	status, result = memoryTokenCall(t, f, token, "POST", "/api/v1/memory/items", memoryItemBody("project", project, "Allowed", "hint", "body", nil))
	expect(t, status, 201, result)
	status, result = memoryTokenCall(t, f, token, "GET", "/api/v1/memory/tokens", nil)
	expect(t, status, 403, result)
	status, result = f.request("GET", "/api/v1/runtime/status", token, "", nil)
	expect(t, status, 200, result)
	f.event(machine, node, id, "runtime-idle", "status", map[string]any{"status": "idle"})
	status, result = owner.request("POST", "/api/v1/sessions/"+id+"/messages", map[string]any{"text": "reference @Project", "references": []any{map[string]any{"kind": "memory", "id": item["id"]}, map[string]any{"kind": "memory", "id": item["id"]}}})
	expect(t, status, 202, result)
	record := f.server.store.state.Sessions[id]
	event := record.Events[len(record.Events)-1]
	refs := event.Data["references"].([]ResourceReference)
	if event.Text != "reference @Project" || len(refs) != 1 {
		t.Fatal(event)
	}
	last := f.server.store.state.Commands[len(f.server.store.state.Commands)-1]
	if !strings.HasPrefix(last.Command.Payload["text"].(string), "<referenced_resources>") {
		t.Fatal(last)
	}
	// Live role downgrades constrain a token immediately.
	p := f.server.store.state.Projects[project]
	member := p.Members[owner.userID]
	member.Role = "viewer"
	p.Members[owner.userID] = member
	status, result = memoryTokenCall(t, f, token, "POST", "/api/v1/memory/items", memoryItemBody("project", project, "Denied", "hint", "body", nil))
	expect(t, status, 403, result)
	member.Role = "owner"
	p.Members[owner.userID] = member
	status, result = owner.request("POST", "/api/v1/sessions/"+id+"/close", map[string]any{})
	expect(t, status, 202, result)
	status, result = f.request("GET", "/api/v1/runtime/status", token, "", nil)
	expect(t, status, 401, result)
	status, result = memoryTokenCall(t, f, token, "GET", "/api/v1/memory/items/"+item["id"].(string), nil)
	expect(t, status, 401, result)
}
func TestM1WorkspaceProbeSynchronousAndScope(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 4)
	enableM1(f, machine, node, report)
	request := httptest.NewRequest("POST", "http://controller/api/v1/machines/"+machine+"/workspace-probe", strings.NewReader(`{"cwd":"/work"}`))
	request.Header.Set("Authorization", "Bearer "+ownerToken)
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { f.server.ServeHTTP(w, request); close(done) }()
	var commandID string
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		f.server.store.mu.Lock()
		for _, c := range f.server.store.state.Commands {
			if c.Command.Type == "workspace_probe" {
				commandID = c.Command.ID
			}
		}
		f.server.store.mu.Unlock()
		if commandID != "" {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if commandID == "" {
		t.Fatal("probe was not dispatched")
	}
	status, result := f.request("POST", fmt.Sprintf("/api/v1/machines/%s/commands/%s/result", machine, commandID), node, "", map[string]any{"ok": true, "workspaceProbe": map[string]any{"roots": []string{"/work"}, "currentCwd": "/work", "entries": []any{}}})
	expect(t, status, 200, result)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("probe did not complete")
	}
	if w.Code != 200 || !strings.Contains(w.Body.String(), "currentCwd") || strings.Contains(w.Body.String(), "operationId") {
		t.Fatal(w.Code, w.Body.String())
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	request = httptest.NewRequest(http.MethodPost, "http://controller/api/v1/machines/"+machine+"/workspace-probe", strings.NewReader(`{}`)).WithContext(ctx)
	request.Header.Set("Authorization", "Bearer "+ownerToken)
	w = httptest.NewRecorder()
	f.server.ServeHTTP(w, request)
	if w.Code != 504 {
		t.Fatal(w.Code, w.Body.String())
	}
	f.restart()
}

func TestM1InboxCapacityAndHeartbeatWakeups(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 1)
	enableM1(f, machine, node, report)
	target, _ := f.open(machine, "/work")
	f.event(machine, node, target, "capacity-native", "native_session", map[string]any{"nativeSessionId": "native-capacity"})
	f.event(machine, node, target, "capacity-idle", "status", map[string]any{"status": "idle", "hibernated": true})
	busy, _ := f.open(machine, "/work")
	status, result := f.request("POST", "/api/v1/runtime/sessions/"+target+"/send", ownerToken, f.key(), map[string]any{"message": "queued while full"})
	expect(t, status, 202, result)
	if result["delivery"] != "queued" {
		t.Fatal(result)
	}
	f.event(machine, node, busy, "slot-freed", "status", map[string]any{"status": "idle"})
	if len(f.server.store.state.Sessions[target].Inbox) != 0 || !f.server.store.state.Sessions[busy].Hibernated {
		t.Fatal("freed idle slot did not wake target")
	}
	record := f.server.store.state.Sessions[target]
	record.Session.Status = "idle"
	record.Hibernated = true
	m := f.server.store.state.Machines[machine]
	m.Machine.LastSeen = f.clock.Add(-time.Minute)
	status, result = f.request("POST", "/api/v1/sessions/"+target+"/events/ingest", ownerToken, f.key(), map[string]any{"kind": "schedule", "source": "cron:test", "summary": "while offline", "dedupKey": "offline"})
	expect(t, status, 202, result)
	if result["delivery"] != "queued" {
		t.Fatal(result)
	}
	status, result = f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
	expect(t, status, 200, result)
	if len(f.server.store.state.Sessions[target].Inbox) != 0 {
		t.Fatal("heartbeat did not wake inbox")
	}
}

func TestM1ProjectIngestReferencesDevicesAndRuntimeScope(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 4)
	enableM1(f, machine, node, report)
	owner := newAccount(f, "routing-owner@example.test", "bootstrap", "")
	project := owner.project("Routing")
	status, result := owner.request("POST", "/api/v1/projects/"+project+"/locations", map[string]any{"machineId": machine, "cwd": "/work"})
	expect(t, status, 201, result)
	open := func(project string) string {
		t.Helper()
		status, result := owner.request("POST", "/api/v1/sessions", map[string]any{"machineId": machine, "harnessId": "codex", "cwd": "/work", "title": "Agent", "projectId": project})
		expect(t, status, 201, result)
		return result["id"].(string)
	}
	source, target := open(project), open(project)
	personal := open("")
	token := runtimeTokenFor(t, f, machine, node, source)
	status, result = owner.withKey("PATCH", "/api/v1/projects/"+project, map[string]any{"superAgentSessionId": target}, f.key())
	expect(t, status, 200, result)
	status, result = owner.request("POST", "/api/v1/projects/"+project+"/events/ingest", map[string]any{"kind": "connector", "source": "mail", "summary": "summary", "dedupKey": "one"})
	expect(t, status, 202, result)
	if len(f.server.store.state.Sessions[target].Inbox) != 1 || f.server.store.state.Sessions[target].Session.Role != "superagent" {
		t.Fatal("project route missed SuperAgent")
	}
	key := f.key()
	status, result = f.request("POST", "/api/v1/runtime/sessions/"+target+"/send", token, key, map[string]any{"message": "same project"})
	expect(t, status, 202, result)
	status, result = f.request("POST", "/api/v1/runtime/sessions/"+personal+"/send", token, f.key(), map[string]any{"message": "escape"})
	expect(t, status, 403, result)
	status, result = f.request("GET", "/api/v1/runtime/sessions/"+personal+"/read", token, "", nil)
	expect(t, status, 403, result)
	device := createPrivateProfile(t, owner, "device-resources", "device", map[string]any{"name": "Device", "type": "http", "endpoint": "https://example.test", "notes": "PRIVATE_NOTES"})
	status, result = owner.request("POST", "/api/v1/sessions/"+personal+"/messages", map[string]any{"text": "use device", "queueIfBusy": true, "references": []any{map[string]any{"kind": "device", "id": device}, map[string]any{"kind": "machine", "id": machine}, map[string]any{"kind": "session", "id": source}}})
	expect(t, status, 202, result)
	if f.server.store.state.Sessions[personal].TempDeviceGrants[device] != "ask" {
		t.Fatal("missing temporary ask grant")
	}
	status, result = owner.withKey("PATCH", "/api/v1/projects/"+project, map[string]any{"boundDevices": []any{map[string]any{"deviceId": device, "mode": "read_only"}}}, f.key())
	expect(t, status, 200, result)
	f.restart()
	status, result = f.request("POST", "/api/v1/runtime/sessions/"+target+"/send", token, key, map[string]any{"message": "same project"})
	expect(t, status, 202, result)
	// Shared-machine viewers can probe only their bound project directory.
	viewer := newAccount(f, "probe-viewer@example.test", "register", owner.invite(project, "viewer", ""))
	status, result = viewer.request("POST", "/api/v1/machines/"+machine+"/workspace-probe", map[string]any{})
	expect(t, status, 403, result)
	status, result = viewer.request("POST", "/api/v1/machines/"+machine+"/workspace-probe", map[string]any{"projectId": project, "cwd": "/outside"})
	expect(t, status, 403, result)
}

func TestM1LegacyBuiltinSkillAndUserEditsPreserved(t *testing.T) {
	for _, edited := range []bool{false, true} {
		t.Run(fmt.Sprint(edited), func(t *testing.T) {
			f := setup(t)
			owner := newAccount(f, "upgrade@example.test", "bootstrap", "")
			content := builtinMemorySkill
			if edited {
				content = "---\nname: custom\ndescription: user version\n---\nKeep my edits\n"
			}
			status, result := owner.request("POST", "/api/v1/configurations", map[string]any{"name": "Old Skill", "kind": "skill", "category": "skill", "filename": "SKILL.md", "integrationKey": "ai-builder-memory-skill", "content": content})
			expect(t, status, 201, result)
			id := result["configuration"].(map[string]any)["id"].(string)
			integrations := listConfigurationIntegrations(t, owner)
			if len(integrations) != 1 || integrations["ai-builder-memory-skill"]["id"] != id {
				t.Fatal("listing rewrote or duplicated legacy skill", integrations)
			}
			status, result = owner.request("GET", "/api/v1/configurations/"+id, nil)
			expect(t, status, 200, result)
			got := result["configuration"].(map[string]any)["content"]
			want := content
			if got != want {
				t.Fatal("incorrect upgraded content", got)
			}
			f.restart()
		})
	}
}

func TestM1InboxAcceptsLongUnicodePromptWithinWireBudget(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 2)
	enableM1(f, machine, node, report)
	id, _ := f.open(machine, "/work")
	status, result := f.request("POST", "/api/v1/sessions/"+id+"/messages", ownerToken, f.key(), map[string]any{"text": strings.Repeat("🧪", 100000), "queueIfBusy": true})
	expect(t, status, 202, result)
	f.event(machine, node, id, "unicode-idle", "status", map[string]any{"status": "idle"})
	record := f.server.store.state.Sessions[id]
	if len(record.Inbox) != 0 {
		t.Fatal("long prompt stayed queued")
	}
	command := f.server.store.state.Commands[len(f.server.store.state.Commands)-1]
	raw, err := json.Marshal(command.Command)
	if err != nil || len(raw) > 1<<20 {
		t.Fatal("wire budget exceeded", len(raw), err)
	}
}
