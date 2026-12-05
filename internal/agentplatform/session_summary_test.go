package agentplatform

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"testing"
)

func expectResultSequence(t *testing.T, value map[string]any, want int64) {
	t.Helper()
	got, ok := value["lastResultSequence"].(float64)
	if !ok || got != float64(want) {
		t.Fatalf("lastResultSequence=%v want=%d", value["lastResultSequence"], want)
	}
}

func (f *fixture) expectSessionResult(id string, want int64) {
	f.t.Helper()
	status, value := f.request("GET", "/api/v1/sessions/"+id, ownerToken, "", nil)
	expect(f.t, status, 200, value)
	expectResultSequence(f.t, value, want)
	status, listed := f.request("GET", "/api/v1/sessions", ownerToken, "", nil)
	expect(f.t, status, 200, listed)
	for _, raw := range listed["sessions"].([]any) {
		item := raw.(map[string]any)
		if item["id"] == id {
			expectResultSequence(f.t, item, want)
			return
		}
	}
	f.t.Fatal("session missing from authorized list")
}

func TestSessionResultSequenceTracksOnlyPersistedResults(t *testing.T) {
	f := setup(t)
	machine, node, _ := f.machine("linux", 4)
	id, opened := f.open(machine, "/work")
	if _, exists := opened["lastResultSequence"]; exists {
		t.Fatal("result projection leaked into the create/Node Session representation")
	}
	f.expectSessionResult(id, 0)
	sequence, expected := int64(0), int64(0)
	for _, kind := range []string{"status", "user_message", "notice", "tool_call", "assistant_delta", "notice", "assistant_message", "status", "tool_result", "user_message", "error", "notice", "status"} {
		sequence++
		data := map[string]any{}
		if kind == "status" {
			data["status"] = "idle"
		}
		incoming := IncomingEvent{EventID: fmt.Sprintf("result-%d", sequence), Type: kind, Text: "native event", Data: data}
		status, value := f.request("POST", "/api/v1/machines/"+machine+"/sessions/"+id+"/events", node, "", map[string]any{"events": []IncomingEvent{incoming}})
		expect(t, status, 200, value)
		if kind == "assistant_delta" || kind == "assistant_message" || kind == "tool_result" || kind == "error" {
			expected = sequence
		}
		f.expectSessionResult(id, expected)
		// Replayed reports must not invent another result or sequence.
		status, value = f.request("POST", "/api/v1/machines/"+machine+"/sessions/"+id+"/events", node, "", map[string]any{"events": []IncomingEvent{incoming}})
		expect(t, status, 200, value)
		f.expectSessionResult(id, expected)
	}
}

func TestSessionResultSequenceIncludesControllerCommandErrors(t *testing.T) {
	f := setup(t)
	machine, node, _ := f.machine("linux", 2)
	id, _ := f.open(machine, "/work")
	f.expectSessionResult(id, 0)
	command := f.server.store.state.Commands[len(f.server.store.state.Commands)-1].Command
	status, value := f.request("POST", "/api/v1/machines/"+machine+"/commands/"+command.ID+"/result", node, "", map[string]any{"ok": false, "error": "Native initialization failed"})
	expect(t, status, 200, value)
	f.expectSessionResult(id, 1)
}

func TestSessionResultSequenceIsReadOnlyAndRebuiltFromOldState(t *testing.T) {
	f := setup(t)
	machine, node, _ := f.machine("linux", 2)
	id, _ := f.open(machine, "/work")
	f.event(machine, node, id, "old-output", "assistant_message", nil)
	f.event(machine, node, id, "old-noise", "notice", nil)
	before, err := os.ReadFile(f.path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(before, []byte("lastResultSequence")) {
		t.Fatal("read projection changed the persistence schema")
	}
	f.expectSessionResult(id, 1)
	f.expectSessionResult(id, 1)
	after, err := os.ReadFile(f.path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("reading the result projection rewrote state")
	}
	wire, err := json.Marshal(f.server.store.state.Sessions[id].Session)
	if err != nil || bytes.Contains(wire, []byte("lastResultSequence")) {
		t.Fatal("result projection leaked into the persisted/Node wire Session")
	}
	f.restart()
	f.expectSessionResult(id, 1)
	if f.server.store.state.Version != 3 {
		t.Fatal("summary did not preserve the current state schema")
	}
}

func TestSessionResultSequencePreservesAccountAndProjectVisibility(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 6)
	enableV2(f, machine, node, report)
	privateID, _ := f.open(machine, "/work/private")
	f.event(machine, node, privateID, "private-result", "assistant_message", nil)
	owner := newAccount(f, "summary-owner@example.test", "bootstrap", "")
	project := owner.project("Shared summaries")
	status, value := owner.request("POST", "/api/v1/projects/"+project+"/locations", map[string]any{"machineId": machine, "cwd": "/work/shared"})
	expect(t, status, 201, value)
	viewer := newAccount(f, "summary-viewer@example.test", "register", owner.invite(project, "viewer", ""))
	status, value = owner.request("POST", "/api/v1/sessions", map[string]any{"machineId": machine, "harnessId": "codex", "cwd": "/work/shared", "projectId": project, "title": "Shared result"})
	expect(t, status, 201, value)
	sharedID := value["id"].(string)
	owner.shareProject(sharedID, "read")
	f.event(machine, node, sharedID, "shared-status", "status", map[string]any{"status": "idle"})
	f.event(machine, node, sharedID, "shared-result", "assistant_delta", nil)
	status, value = viewer.request("GET", "/api/v1/sessions/"+sharedID, nil)
	expect(t, status, 200, value)
	expectResultSequence(t, value, 2)
	status, value = viewer.request("GET", "/api/v1/sessions?projectId="+project, nil)
	expect(t, status, 200, value)
	items := value["sessions"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["id"] != sharedID {
		t.Fatal("project list leaked another conversation")
	}
	expectResultSequence(t, items[0].(map[string]any), 2)
	status, value = viewer.request("GET", "/api/v1/sessions/"+privateID, nil)
	expect(t, status, 404, value)
	if _, leaked := value["lastResultSequence"]; leaked {
		t.Fatal("private summary leaked through a denied lookup")
	}
	status, value = f.request("GET", "/api/v1/sessions/"+sharedID, "", "", nil)
	expect(t, status, 401, value)
}
