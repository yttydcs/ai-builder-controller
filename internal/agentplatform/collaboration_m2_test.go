package agentplatform

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func m2Root(t *testing.T, capacity int) (*fixture, string, string, string, string) {
	t.Helper()
	f := setup(t)
	machine, node, report := f.machine("linux", capacity)
	enableM1(f, machine, node, report)
	newAccount(f, "m2-owner@example.test", "bootstrap", "")
	id, _ := f.open(machine, "/work/project")
	token := runtimeTokenFor(t, f, machine, node, id)
	f.event(machine, node, id, "root-idle", "status", map[string]any{"status": "idle"})
	return f, machine, node, id, token
}

func m2Start(t *testing.T, f *fixture, token, harness string) map[string]any {
	t.Helper()
	status, result := f.request("POST", "/api/v1/runtime/sessions/start", token, f.key(), map[string]any{"harnessId": harness, "prompt": "Implement the child task", "modelId": "requested-model"})
	expect(t, status, 201, result)
	return result
}

func TestM2DelegationAffinityDepthAndAtomicQueue(t *testing.T) {
	f, machine, node, root, token := m2Root(t, 8)
	result := m2Start(t, f, token, "codex")
	child := result["session"].(map[string]any)
	id := child["id"].(string)
	if child["machineId"] != machine || child["cwd"] != "/work/project" || child["parentSessionId"] != root || child["delegationDepth"] != float64(1) || child["role"] != "delegate" || result["routedCrossMachine"] != false || result["watchRegistered"] != true || child["modelId"] != "requested-model" {
		t.Fatal(result)
	}
	commands := f.server.store.state.Commands
	open, message := commands[len(commands)-2].Command, commands[len(commands)-1].Command
	if open.Type != "open" || message.Type != "message" || open.SessionID != id || message.SessionID != id || message.Payload["text"] != "Implement the child task" {
		t.Fatal(open, message)
	}
	events := f.server.store.state.Sessions[root].Events
	e := events[len(events)-1]
	if e.Type != "delegation_started" || e.Data["childSessionId"] != id || e.Data["machineName"] == nil || e.Data["modelId"] != "requested-model" {
		t.Fatal(e)
	}
	childToken := runtimeTokenFor(t, f, machine, node, id)
	grandchild := m2Start(t, f, childToken, "codex")["session"].(map[string]any)
	if grandchild["delegationDepth"] != float64(2) {
		t.Fatal(grandchild)
	}
	grandToken := runtimeTokenFor(t, f, machine, node, grandchild["id"].(string))
	before := len(f.server.store.state.Commands)
	status, result := f.request("POST", "/api/v1/runtime/sessions/start", grandToken, f.key(), map[string]any{"harnessId": "codex", "prompt": "too deep"})
	expect(t, status, 422, result)
	if result["error"].(map[string]any)["code"] != "DELEGATION_DEPTH_EXCEEDED" || len(f.server.store.state.Commands) != before {
		t.Fatal(result)
	}
	f.restart()
	if f.server.store.state.Version != 3 || len(f.server.store.state.Sessions[id].Watches) != 1 {
		t.Fatal("delegation state did not survive restart")
	}
}

func TestM2CapabilityRoutingAndUnavailable(t *testing.T) {
	f, machine, _, root, token := m2Root(t, 6)
	other, otherNode, report := f.machine("linux", 4)
	report["harnesses"] = []Harness{{ID: "pi", Name: "Pi", Protocol: "pi-rpc", Available: true, Capabilities: Capabilities{Inspect: true, Prompt: true, Resume: true}}}
	enableM1(f, other, otherNode, report)
	result := m2Start(t, f, token, "pi")
	child := result["session"].(map[string]any)
	if child["machineId"] != other || child["cwd"] != "/work" || result["routedCrossMachine"] != true || result["crossMachineHint"] == nil || child["parentSessionId"] != root {
		t.Fatal(result)
	}
	status, result := f.request("POST", "/api/v1/runtime/sessions/start", token, f.key(), map[string]any{"harnessId": "missing-harness", "prompt": "task"})
	expect(t, status, 422, result)
	failure := result["error"].(map[string]any)
	if failure["code"] != "HARNESS_UNAVAILABLE" || len(failure["availableTargets"].([]any)) != 2 {
		t.Fatal(result)
	}
	status, result = f.request("POST", "/api/v1/runtime/sessions/start", token, f.key(), map[string]any{"harnessId": "pi", "machineId": machine, "prompt": "explicit machine"})
	expect(t, status, 422, result)
	before := len(f.server.store.state.Commands)
	status, result = f.request("POST", "/api/v1/runtime/sessions/start", token, f.key(), map[string]any{"harnessId": "pi", "cwd": "/escape", "prompt": "invalid scope"})
	expect(t, status, 403, result)
	if len(f.server.store.state.Commands) != before {
		t.Fatal("partial queue escaped transaction")
	}
}

func TestM2TargetsAndRealCatalog(t *testing.T) {
	f, machine, node, _, token := m2Root(t, 4)
	for _, credential := range []string{token, ownerToken} {
		status, result := f.request("GET", "/api/v1/runtime/targets", credential, "", nil)
		expect(t, status, 200, result)
		items := result["targets"].([]any)
		if len(items) != 1 || items[0].(map[string]any)["machineId"] != machine || result["inspection"] != nil {
			t.Fatal(result)
		}
	}
	r := httptest.NewRequest("GET", "http://controller/api/v1/runtime/targets?machineId="+machine+"&inspectHarnessId=codex", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { f.server.ServeHTTP(w, r); close(done) }()
	var command string
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		f.server.store.mu.Lock()
		for _, c := range f.server.store.state.Commands {
			if c.Command.Type == "inspect" {
				command = c.Command.ID
			}
		}
		f.server.store.mu.Unlock()
		if command != "" {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if command == "" {
		t.Fatal("catalog was not queued")
	}
	data := &InspectResult{Kind: "catalog", Capabilities: InspectCapabilities{Models: true, ModelSelection: true}, Models: []InspectModel{{ID: "provider-real-model", Name: "Real Model"}}, ConfigOptions: []InspectConfigOption{{ID: "thinking", Name: "Thinking", Type: "select", CurrentValue: "high", Options: []InspectConfigChoice{{Value: "high", Name: "High"}}}}}
	status, result := f.request("POST", "/api/v1/machines/"+machine+"/commands/"+command+"/result", node, "", map[string]any{"ok": true, "data": data})
	expect(t, status, 200, result)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("targets did not wake")
	}
	if w.Code != 200 || !strings.Contains(w.Body.String(), "provider-real-model") || !strings.Contains(w.Body.String(), "thinking") {
		t.Fatal(w.Code, w.Body.String())
	}
	before := len(f.server.store.state.Commands)
	status, result = f.request("GET", r.URL.RequestURI(), token, "", nil)
	expect(t, status, 200, result)
	if len(f.server.store.state.Commands) != before {
		t.Fatal("fresh catalog was not reused")
	}
	status, result = f.request("GET", "/api/v1/runtime/targets?projectId=project_other", token, "", nil)
	expect(t, status, 403, result)
}

func TestM2WatchInboxResumeAndOneShot(t *testing.T) {
	for _, hibernated := range []bool{false, true} {
		t.Run(map[bool]string{false: "live", true: "hibernated"}[hibernated], func(t *testing.T) {
			f, machine, node, root, token := m2Root(t, 4)
			child := m2Start(t, f, token, "codex")["session"].(map[string]any)["id"].(string)
			f.event(machine, node, root, "native-root", "native_session", map[string]any{"nativeSessionId": "native-root"})
			if hibernated {
				f.event(machine, node, root, "hibernate-root", "status", map[string]any{"status": "idle", "hibernated": true})
			}
			// Register twice: one envelope must be delivered.
			for i := 0; i < 2; i++ {
				status, result := f.request("POST", "/api/v1/runtime/sessions/"+child+"/watch", token, f.key(), map[string]any{})
				expect(t, status, 200, result)
			}
			if len(f.server.store.state.Sessions[child].Watches) != 1 {
				t.Fatal("duplicate watch")
			}
			f.event(machine, node, child, "child-running", "status", map[string]any{"status": "running"})
			before := len(f.server.store.state.Commands)
			f.event(machine, node, child, "child-idle", "status", map[string]any{"status": "idle"})
			state := &f.server.store.state
			parent := state.Sessions[root]
			if parent.Session.Status != "running" || len(parent.Inbox) != 0 || len(state.Sessions[child].Watches) != 0 {
				t.Fatal("watch did not wake parent")
			}
			newCommands := state.Commands[before:]
			if hibernated && (len(newCommands) != 2 || newCommands[0].Command.Type != "open" || newCommands[0].Command.Payload["resumeSessionId"] != "native-root") {
				t.Fatal("missing native resume", newCommands)
			}
			last := newCommands[len(newCommands)-1].Command
			if last.Type != "message" || !strings.Contains(last.Payload["text"].(string), "aib session read "+child) || !strings.Contains(last.Payload["text"].(string), "session_watch") {
				t.Fatal(last)
			}
			if hibernated {
				secret, err := f.server.store.unseal(newCommands[0].RuntimeTokenCipher)
				if err != nil {
					t.Fatal(err)
				}
				token = string(secret)
			}
			status, result := f.request("POST", "/api/v1/runtime/sessions/"+child+"/watch", token, f.key(), map[string]any{})
			expect(t, status, 200, result)
			if result["state"] != "already_idle" {
				t.Fatal(result)
			}
		})
	}
}

func TestM2WaitAnswerCancelAndPermissionWatch(t *testing.T) {
	f, machine, node, _, token := m2Root(t, 6)
	child := m2Start(t, f, token, "codex")["session"].(map[string]any)["id"].(string)
	path := "/api/v1/runtime/sessions/" + child
	status, result := f.request("POST", path+"/wait", token, "", map[string]any{"timeoutMs": 0})
	expect(t, status, 200, result)
	if result["timedOut"] != true {
		t.Fatal(result)
	}
	status, result = f.request("POST", path+"/wait", token, "", map[string]any{"timeoutMs": 60001})
	expect(t, status, 400, result)
	r := httptest.NewRequest("POST", "http://controller"+path+"/wait", strings.NewReader(`{"timeoutMs":1000}`))
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { f.server.ServeHTTP(w, r); close(done) }()
	// Ensure a waiter has observed the running state before posting permission.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		f.server.store.mu.Lock()
		waiting := f.server.runtimeChanged != nil
		f.server.store.mu.Unlock()
		if waiting {
			break
		}
		time.Sleep(time.Millisecond)
	}
	f.event(machine, node, child, "permission-one", "permission_request", map[string]any{"requestId": "request_one", "title": "Allow tool?", "options": []map[string]any{{"id": "allow", "name": "Allow"}}})
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("wait did not wake")
	}
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"timedOut":false`) || !strings.Contains(w.Body.String(), "request_one") {
		t.Fatal(w.Code, w.Body.String())
	}
	status, result = f.request("POST", path+"/watch", token, f.key(), map[string]any{})
	expect(t, status, 200, result)
	if result["state"] != "already_waiting_permission" {
		t.Fatal(result)
	}
	status, result = f.request("POST", path+"/answer", token, f.key(), map[string]any{"requestId": "request_one", "optionId": "wrong"})
	expect(t, status, 409, result)
	status, result = f.request("POST", path+"/answer", token, f.key(), map[string]any{"requestId": "request_one", "optionId": "allow"})
	expect(t, status, 202, result)
	if f.server.store.state.Commands[len(f.server.store.state.Commands)-1].Command.Type != "permission" {
		t.Fatal("not a native permission reply")
	}
	status, result = f.request("POST", path+"/cancel", token, f.key(), map[string]any{})
	expect(t, status, 200, result)
	if result["commandId"] == nil || result["ok"] != true || len(f.server.store.state.Sessions[child].Watches) != 0 {
		t.Fatal(result)
	}
	if f.server.store.state.Commands[len(f.server.store.state.Commands)-1].Command.Type != "interrupt" {
		t.Fatal("not an interrupt")
	}
}

func TestM2HandoffFirstDispatchOnly(t *testing.T) {
	f, machine, node, source, _ := m2Root(t, 6)
	status, result := f.request("POST", "/api/v1/machines/"+machine+"/sessions/"+source+"/events", node, "", map[string]any{"events": []IncomingEvent{{EventID: "source-conclusion", Type: "assistant_message", Text: "Use the existing queue."}}})
	expect(t, status, 200, result)
	status, result = f.request("POST", "/api/v1/sessions", ownerToken, f.key(), map[string]any{"machineId": machine, "harnessId": "codex", "cwd": "/work/project", "title": "Handoff", "handoffFromSessionId": source})
	expect(t, status, 201, result)
	id := result["id"].(string)
	if result["handoffFromSessionId"] != source || result["handoffMode"] != "handoff" || result["handoffUpToSequence"] != nil {
		t.Fatal(result)
	}
	f.event(machine, node, id, "handoff-idle", "status", map[string]any{"status": "idle"})
	status, result = f.request("POST", "/api/v1/sessions/"+id+"/messages", ownerToken, f.key(), map[string]any{"text": "Continue"})
	expect(t, status, 202, result)
	record := f.server.store.state.Sessions[id]
	e := record.Events[len(record.Events)-1]
	if e.Text != "Continue" || e.Data["handoffFrom"] == nil || record.HandoffPending {
		t.Fatal(e)
	}
	text := f.server.store.state.Commands[len(f.server.store.state.Commands)-1].Command.Payload["text"].(string)
	if !strings.HasPrefix(text, "<handoff_context>") || !strings.Contains(text, "Use the existing queue.") || !strings.Contains(text, "Read full history: aib session read "+source) {
		t.Fatal(text)
	}
	f.event(machine, node, id, "handoff-running", "status", map[string]any{"status": "running"})
	f.event(machine, node, id, "handoff-done", "status", map[string]any{"status": "idle"})
	status, result = f.request("POST", "/api/v1/sessions/"+id+"/messages", ownerToken, f.key(), map[string]any{"text": "Next"})
	expect(t, status, 202, result)
	if f.server.store.state.Commands[len(f.server.store.state.Commands)-1].Command.Payload["text"] != "Next" {
		t.Fatal("handoff repeated")
	}
	// No runtime secrets may enter the event history.
	raw, _ := json.Marshal(record.Events)
	if bytes.Contains(raw, []byte("asess_")) {
		t.Fatal("runtime token leaked")
	}
}

func TestM2SuppressReplayOnAutoResumeAndCoalesceReadDeltas(t *testing.T) {
	f, machine, node, source, token := m2Root(t, 6)
	f.event(machine, node, source, "native-id", "native_session", map[string]any{"nativeSessionId": "thread_1"})
	status, result := f.request("POST", "/api/v1/machines/"+machine+"/sessions/"+source+"/events", node, "", map[string]any{"events": []IncomingEvent{
		{EventID: "u-1", Type: "user_message", Text: "First question"},
		{EventID: "d-1", Type: "assistant_delta", Text: "Ans"},
		{EventID: "d-2", Type: "assistant_delta", Text: "wer"},
		{EventID: "d-3", Type: "assistant_delta", Text: " one."},
		{EventID: "a-1", Type: "assistant_message", Text: "Answer one."},
		{EventID: "s-hib", Type: "status", Data: map[string]any{"status": "idle", "hibernated": true}},
	}})
	expect(t, status, 200, result)

	// runtimeRead coalesces assistant_delta runs and deduplicates authoritative assistant_message.
	status, result = f.request("GET", "/api/v1/runtime/sessions/"+source+"/read", token, "", nil)
	expect(t, status, 200, result)
	readEvents := result["events"].([]any)
	if len(readEvents) != 2 || readEvents[0].(map[string]any)["text"] != "First question" || readEvents[1].(map[string]any)["text"] != "Answer one." {
		t.Fatalf("unexpected coalesced runtimeRead events: %+v", readEvents)
	}

	// Auto-resuming a hibernated session passes suppressReplay=true so Node will not replay old turns after the new user_message.
	status, result = f.request("POST", "/api/v1/sessions/"+source+"/messages", ownerToken, f.key(), map[string]any{"text": "Second question"})
	expect(t, status, 202, result)
	commands := f.server.store.state.Commands
	var openCmd *Command
	for i := len(commands) - 1; i >= 0; i-- {
		if commands[i].Command.SessionID == source && commands[i].Command.Type == "open" {
			openCmd = &commands[i].Command
			break
		}
	}
	if openCmd == nil || openCmd.Payload["suppressReplay"] != true {
		t.Fatalf("expected auto-resume open command to set suppressReplay=true, got %+v", openCmd)
	}
}

func TestM2TurnPurifiedSessionReadAndReferencePreview(t *testing.T) {
	f, machine, node, source, token := m2Root(t, 6)
	longConclusion := "Turn 2 final conclusion: " + strings.Repeat("MCP_OK_", 450)
	f.event(machine, node, source, "native-initial", "native_session", map[string]any{"nativeSessionId": "pi_session_1"})
	status, result := f.request("POST", "/api/v1/machines/"+machine+"/sessions/"+source+"/events", node, "", map[string]any{"events": []IncomingEvent{
		{EventID: "t1-u", Type: "user_message", Text: "What MCP servers exist?"},
		{EventID: "t1-c1", Type: "assistant_message", Text: "Let me inspect the configuration files first..."},
		{EventID: "t1-tc", Type: "tool_call", Text: "read mcp.json"},
		{EventID: "t1-tr", Type: "tool_result", Text: `{"mcpServers":{"ai-builder-memory":{}}}`},
		{EventID: "t1-c2", Type: "assistant_message", Text: "Checking one more directory..."},
		{EventID: "t1-final", Type: "assistant_message", Text: "Turn 1 conclusion: ai-builder-memory is active."},
		{EventID: "t1-int", Type: "status", Data: map[string]any{"status": "interrupted"}},
		// Historical resume replay after interrupted status before 2nd native_session must be stripped!
		{EventID: "replay-u1", Type: "user_message", Text: "What MCP servers exist?"},
		{EventID: "replay-a1", Type: "assistant_message", Text: "Turn 1 conclusion: ai-builder-memory is active."},
		{EventID: "native-resumed", Type: "native_session", Data: map[string]any{"nativeSessionId": "pi_session_1"}},
		{EventID: "t2-u", Type: "user_message", Text: "Summarize all details without omitting anything."},
		{EventID: "t2-c1", Type: "assistant_message", Text: "Reading full schema..."},
		{EventID: "t2-tc", Type: "tool_call", Text: "read schema.json"},
		{EventID: "t2-tr", Type: "tool_result", Text: "schema ok"},
		{EventID: "t2-final", Type: "assistant_message", Text: longConclusion},
		{EventID: "t2-idle", Type: "status", Data: map[string]any{"status": "idle"}},
	}})
	expect(t, status, 200, result)

	// Default read returns purified turns (stripping intermediate commentary & tool logs, without 2000-char chopping).
	status, result = f.request("GET", "/api/v1/runtime/sessions/"+source+"/read", token, "", nil)
	expect(t, status, 200, result)
	if result["view"] != "turns" || result["totalTurns"] != float64(2) || result["truncated"] != false {
		t.Fatalf("unexpected default turns metadata: %+v", result)
	}
	turns := result["turns"].([]any)
	if len(turns) != 2 {
		t.Fatalf("expected 2 turns, got %d", len(turns))
	}
	turn1 := turns[0].(map[string]any)
	turn2 := turns[1].(map[string]any)
	if turn1["assistant"] != "Turn 1 conclusion: ai-builder-memory is active." {
		t.Fatalf("intermediate commentary was not stripped from turn 1: %+v", turn1)
	}
	if turn2["assistant"] != longConclusion {
		t.Fatalf("turn 2 conclusion was unexpectedly truncated: len=%d want=%d", len(turn2["assistant"].(string)), len(longConclusion))
	}

	// --view result returns only the latest turn's final conclusion.
	status, result = f.request("GET", "/api/v1/runtime/sessions/"+source+"/read?view=result", token, "", nil)
	expect(t, status, 200, result)
	latest := result["latestTurn"].(map[string]any)
	if result["totalTurns"] != float64(2) || latest["turn"] != float64(2) || latest["assistant"] != longConclusion || len(result["events"].([]any)) != 2 {
		t.Fatalf("unexpected result view: %+v", result)
	}

	// Turn range pagination (--from 1 --to 1) returns only Turn 1.
	status, result = f.request("GET", "/api/v1/runtime/sessions/"+source+"/read?from=1&to=1", token, "", nil)
	expect(t, status, 200, result)
	if len(result["turns"].([]any)) != 1 || result["turns"].([]any)[0].(map[string]any)["turn"] != float64(1) {
		t.Fatalf("unexpected paginated turns: %+v", result)
	}

	// --full preserves raw tool_call and tool_result events for debugging.
	status, result = f.request("GET", "/api/v1/runtime/sessions/"+source+"/read?full=true", token, "", nil)
	expect(t, status, 200, result)
	if result["view"] != "events" || len(result["events"].([]any)) < 10 {
		t.Fatalf("expected raw events in --full mode, got %+v", result)
	}

	// @session reference inlines totalTurns + bounded latestTurn preview alongside shellCommand.
	peer, _ := f.open(machine, "/work/project")
	f.event(machine, node, peer, "peer-idle", "status", map[string]any{"status": "idle"})
	status, result = f.request("POST", "/api/v1/sessions/"+peer+"/messages", ownerToken, f.key(), map[string]any{
		"text":       "Summarize @Agent",
		"references": []any{map[string]any{"kind": "session", "id": source}},
	})
	expect(t, status, 202, result)
	dispatchedText := f.server.store.state.Commands[len(f.server.store.state.Commands)-1].Command.Payload["text"].(string)
	if !strings.HasPrefix(dispatchedText, "<referenced_resources>\n") ||
		!strings.Contains(dispatchedText, `"totalTurns":2`) ||
		!strings.Contains(dispatchedText, `"latestTurn":`) ||
		!strings.Contains(dispatchedText, `"Turn 2 final conclusion: `) ||
		!strings.Contains(dispatchedText, `"truncated":true`) ||
		!strings.Contains(dispatchedText, `"shellCommand":"aib session read `+source+`"`) {
		t.Fatalf("unexpected @session referencePrompt: %s", dispatchedText)
	}
}

func TestSessionDelegationPermissionRequiresHumanForHighRiskOptions(t *testing.T) {
	f, machine, node, root, token := m2Root(t, 6)
	child := m2Start(t, f, token, "codex")["session"].(map[string]any)["id"].(string)
	const requestID = "delegated_permission"
	f.event(machine, node, child, "delegated-permission", "permission_request", map[string]any{
		"requestId": requestID, "title": "Select approval",
		"options": []map[string]string{
			{"id": "allow_always", "name": "Always allow"},
			{"id": "opaque_option", "name": "Trust this action", "kind": "allow_always"},
			{"id": "allow_once", "name": "Allow once", "kind": "allow_once"},
		},
	})
	path := "/api/v1/runtime/sessions/" + child + "/answer"
	answer := func(option string, want int) {
		t.Helper()
		code, response := f.request("POST", path, token, f.key(), map[string]string{"requestId": requestID, "optionId": option})
		expect(t, code, want, response)
		if want == 403 && errorCode(response) != "HUMAN_APPROVAL_REQUIRED" {
			t.Fatal(response)
		}
	}
	st := &f.server.store.state
	st.Sessions[root].AutoHopCount = 2
	before := len(st.Commands)
	answer("allow_always", 403)
	answer("opaque_option", 403)
	// Old persisted sessions can have option IDs without their metadata.
	delete(st.Sessions[child].PendingPermissionDetails, requestID)
	answer("allow_always", 403)
	if len(st.Commands) != before || len(st.Sessions[child].PendingPermissions[requestID]) != 3 || st.Sessions[root].AutoHopCount != 2 {
		t.Fatal("denied responses changed permission or automation state")
	}
	answer("allow_once", 202)
	last := st.Commands[len(st.Commands)-1].Command
	if last.Type != "permission" || last.Payload["optionId"] != "allow_once" || st.Sessions[root].AutoHopCount != 1 {
		t.Fatal(last)
	}
}

func TestSessionDelegationRecoversLegacyPermissionKind(t *testing.T) {
	for _, tc := range []struct {
		name string
		kind string
		want int
	}{
		{name: "persistent approval", kind: "allow_always", want: 403},
		{name: "one-time approval", kind: "allow_once", want: 202},
		{name: "unrecognized kind", kind: "unverified", want: 403},
		{name: "missing kind", want: 403},
		{name: "missing request history", want: 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, machine, node, _, token := m2Root(t, 6)
			child := m2Start(t, f, token, "codex")["session"].(map[string]any)["id"].(string)
			const req, option = "legacy_permission", "opt_1"
			if tc.name == "missing request history" {
				record := f.server.store.state.Sessions[child]
				record.PendingPermissions = map[string][]string{req: {option}}
				record.Session.Status = "waiting_permission"
			} else {
				f.event(machine, node, child, "legacy-permission", "permission_request", map[string]any{
					"requestId": req, "title": "Legacy approval",
					"options": []map[string]string{{"id": option, "name": "Allow", "kind": tc.kind}},
				})
				delete(f.server.store.state.Sessions[child].PendingPermissionDetails, req)
			}
			status, response := f.request("POST", "/api/v1/runtime/sessions/"+child+"/answer", token, f.key(),
				map[string]string{"requestId": req, "optionId": option})
			expect(t, status, tc.want, response)
			if tc.want == 403 && errorCode(response) != "HUMAN_APPROVAL_REQUIRED" {
				t.Fatal(response)
			}
		})
	}
}
