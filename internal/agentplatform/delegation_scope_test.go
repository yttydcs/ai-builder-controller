package agentplatform

import "testing"

func TestM2ProjectScopeRolesAndHandoffAuthorization(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 6)
	enableM1(f, machine, node, report)
	owner := newAccount(f, "m2-project-owner@example.test", "bootstrap", "")
	project := owner.project("Delegation scope")
	status, result := owner.request("POST", "/api/v1/projects/"+project+"/locations", map[string]any{"machineId": machine, "cwd": "/work/bound"})
	expect(t, status, 201, result)
	status, result = owner.request("POST", "/api/v1/sessions", map[string]any{"machineId": machine, "harnessId": "codex", "cwd": "/work/bound", "title": "Project parent", "projectId": project})
	expect(t, status, 201, result)
	root := result["id"].(string)
	token := runtimeTokenFor(t, f, machine, node, root)
	// Another machine belongs to the user but is not bound to the project.
	other, otherNode, otherReport := f.machine("linux", 6)
	otherReport["harnesses"] = []Harness{{ID: "pi", Name: "Pi", Protocol: "pi-rpc", Available: true, Capabilities: Capabilities{Prompt: true, Inspect: true}}}
	enableM1(f, other, otherNode, otherReport)
	status, result = f.request("GET", "/api/v1/runtime/targets", token, "", nil)
	expect(t, status, 200, result)
	if len(result["targets"].([]any)) != 1 || result["targets"].([]any)[0].(map[string]any)["cwd"] != "/work/bound" {
		t.Fatal(result)
	}
	status, result = f.request("POST", "/api/v1/runtime/sessions/start", token, f.key(), map[string]any{"harnessId": "pi", "prompt": "out of project"})
	expect(t, status, 422, result)
	status, result = owner.request("POST", "/api/v1/projects/"+project+"/locations", map[string]any{"machineId": other, "cwd": "/work/remote-project"})
	expect(t, status, 201, result)
	child := m2Start(t, f, token, "pi")["session"].(map[string]any)
	if child["machineId"] != other || child["cwd"] != "/work/remote-project" {
		t.Fatal(child)
	}
	status, result = f.request("POST", "/api/v1/runtime/sessions/start", token, f.key(), map[string]any{"harnessId": "pi", "cwd": "/work/sibling", "prompt": "out of scope"})
	expect(t, status, 403, result)
	owner.shareProject(root, "read")
	viewer := newAccount(f, "m2-viewer@example.test", "register", owner.invite(project, "viewer", ""))
	status, result = viewer.request("GET", "/api/v1/runtime/targets?projectId="+project, nil)
	expect(t, status, 200, result)
	status, result = viewer.request("POST", "/api/v1/runtime/sessions/start", map[string]any{"harnessId": "codex", "prompt": "read only", "projectId": project})
	expect(t, status, 403, result)
	for _, action := range []string{"answer", "cancel"} {
		body := map[string]any{}
		if action == "answer" {
			body = map[string]any{"requestId": "req", "optionId": "allow"}
		}
		status, result = viewer.request("POST", "/api/v1/runtime/sessions/"+root+"/"+action, body)
		expect(t, status, 403, result)
	}
	// A user-authenticated watch must explicitly name a writable watcher.
	status, result = owner.request("POST", "/api/v1/runtime/sessions/"+child["id"].(string)+"/watch", map[string]any{})
	expect(t, status, 400, result)
	status, result = owner.request("POST", "/api/v1/runtime/sessions/"+child["id"].(string)+"/watch", map[string]any{"notifySessionId": root})
	expect(t, status, 200, result)
	personal, _ := f.open(machine, "/work/personal")
	status, result = f.request("POST", "/api/v1/runtime/sessions/"+personal+"/wait", token, "", map[string]any{"timeoutMs": 0})
	expect(t, status, 403, result)
	// The viewer owns a machine but cannot read the owner's personal handoff.
	status, result = viewer.request("POST", "/api/v1/enrollment-tokens", map[string]any{"name": "viewer-machine"})
	expect(t, status, 201, result)
	viewerReport := f.report("linux", "viewer-instance", 2)
	delete(viewerReport, "activeSessionIds")
	viewerReport["name"] = "viewer-machine"
	status, enrolled := f.request("POST", "/api/v1/machines/enroll", result["enrollmentToken"].(string), "", viewerReport)
	expect(t, status, 201, enrolled)
	status, result = viewer.request("POST", "/api/v1/sessions", map[string]any{"machineId": enrolled["machineId"], "harnessId": "codex", "cwd": "/work", "title": "Private handoff denied", "handoffFromSessionId": personal})
	expect(t, status, 404, result)
}

func TestM2WatchStoppedStatusesCancelAndCapacity(t *testing.T) {
	for _, state := range []string{"idle", "waiting_permission", "error", "interrupted", "closed"} {
		t.Run(state, func(t *testing.T) {
			f, machine, node, root, token := m2Root(t, 4)
			child := m2Start(t, f, token, "codex")["session"].(map[string]any)["id"].(string)
			f.event(machine, node, child, "started", "status", map[string]any{"status": "running"})
			f.event(machine, node, child, "stopped", "status", map[string]any{"status": state})
			if len(f.server.store.state.Sessions[child].Watches) != 0 || f.server.store.state.Sessions[root].Session.Status != "running" {
				t.Fatal("watch was not delivered for", state)
			}
			status, result := f.request("POST", "/api/v1/runtime/sessions/"+child+"/watch", token, f.key(), map[string]any{})
			expect(t, status, 200, result)
			if result["state"] == "watching" {
				t.Fatal("registered watch for stopped target", result)
			}
			status, result = f.request("POST", "/api/v1/runtime/sessions/"+child+"/wait", token, "", map[string]any{})
			expect(t, status, 200, result)
			if result["timedOut"] != false {
				t.Fatal(result)
			}
		})
	}
	f, machine, node, root, token := m2Root(t, 1)
	f.event(machine, node, root, "root-native", "native_session", map[string]any{"nativeSessionId": "root-native"})
	child := m2Start(t, f, token, "codex")["session"].(map[string]any)["id"].(string)
	if !f.server.store.state.Sessions[root].Hibernated {
		t.Fatal("idle slot was not reclaimed")
	}
	before := len(f.server.store.state.Sessions)
	status, result := f.request("POST", "/api/v1/runtime/sessions/start", token, f.key(), map[string]any{"harnessId": "codex", "prompt": "full"})
	expect(t, status, 409, result)
	if len(f.server.store.state.Sessions) != before {
		t.Fatal("capacity failure partially created a child")
	}
	status, result = f.request("POST", "/api/v1/runtime/sessions/"+child+"/cancel", token, f.key(), map[string]any{})
	expect(t, status, 200, result)
	f.event(machine, node, child, "cancelled-child", "status", map[string]any{"status": "interrupted"})
	if len(f.server.store.state.Sessions[root].Inbox) != 0 || f.server.store.state.Sessions[root].Session.Status != "idle" {
		t.Fatal("cancelled watch woke parent")
	}
}
