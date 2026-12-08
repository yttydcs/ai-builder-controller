package agentplatform

import (
	"fmt"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSessionAutoApproveToggleAllStates(t *testing.T) {
	f := setup(t)
	machine, _, _ := f.machine("linux", 4)
	id, _ := f.open(machine, "/work")
	path := "/api/v1/sessions/" + id + "/auto-approve"
	for _, payload := range []map[string]any{{}, {"autoApprove": nil}, {"autoApprove": "true"}, {"autoApprove": true, "extra": true}} {
		status, result := f.request("POST", path, ownerToken, f.key(), payload)
		expect(t, status, 400, result)
	}
	for _, state := range []string{"idle", "running", "waiting_permission", "opening", "closed", "interrupted", "hibernated", "offline", "old-instance", "revoked"} {
		t.Run(state, func(t *testing.T) {
			record := f.server.store.state.Sessions[id]
			m := f.server.store.state.Machines[machine]
			record.Session.Status, record.Hibernated = state, false
			record.InstanceID, m.Machine.Revoked = m.Machine.InstanceID, false
			m.Machine.LastSeen = f.clock
			live := true
			switch state {
			case "closed", "interrupted":
				live = false
			case "hibernated":
				record.Session.Status, record.Hibernated, live = "idle", true, false
			case "offline":
				record.Session.Status, m.Machine.LastSeen, live = "idle", f.clock.Add(-time.Hour), false
			case "old-instance":
				record.Session.Status, record.InstanceID, live = "idle", "old-instance", false
			case "revoked":
				record.Session.Status, m.Machine.Revoked, live = "idle", true, false
			}
			record.PendingPermissions = map[string][]string{"approval-1": {"accept"}, "devperm_fixture": {"allow"}}
			before := len(f.server.store.state.Commands)
			status, result := f.request("POST", path, ownerToken, f.key(), map[string]any{"autoApprove": true})
			expect(t, status, 200, result)
			record = f.server.store.state.Sessions[id]
			if !record.Session.AutoApprove || !record.EverAutoApproved || record.Session.UpdatedAt != f.clock {
				t.Fatal(record.Session)
			}
			if live {
				if len(f.server.store.state.Commands) != before+1 {
					t.Fatal("missing toggle command")
				}
				command := f.server.store.state.Commands[before].Command
				if command.Type != "set_auto_approve" || command.Payload["autoApprove"] != true {
					t.Fatal(command)
				}
				if len(record.PendingPermissions) != 2 {
					t.Fatal("toggle cleared unresolved permissions", record.PendingPermissions)
				}
			} else if len(f.server.store.state.Commands) != before || len(record.PendingPermissions) != 2 {
				t.Fatal("sent to unavailable session")
			}
			status, result = f.request("POST", path, ownerToken, f.key(), map[string]any{"autoApprove": false})
			expect(t, status, 200, result)
			if f.server.store.state.Sessions[id].Session.AutoApprove {
				t.Fatal("false did not persist")
			}
		})
	}
	if !usesControlReserve("POST /api/v1/sessions/{id}/auto-approve", nil) {
		t.Fatal("toggle lacks control reserve")
	}
	st := &f.server.store.state
	st.Machines[machine].Machine.Revoked = false
	st.Sessions[id].Session.Status = "closed"
	st.Sessions[id].PendingPermissions = map[string][]string{}
	status, result := f.request("POST", path, ownerToken, f.key(), map[string]any{"autoApprove": true})
	expect(t, status, 200, result)
	f.restart()
	if !f.server.store.state.Sessions[id].Session.AutoApprove {
		t.Fatal("toggle lost after restart")
	}
}

func TestProjectAutoApproveDefaultsRolesAndRuntime(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 12)
	enableM1(f, machine, node, report)
	owner := newAccount(f, "auto-owner@example.test", "bootstrap", "")
	status, result := owner.request("POST", "/api/v1/projects", map[string]any{"name": "Auto approval", "defaultAutoApprove": true, "initialLocations": []any{map[string]any{"machineId": machine, "cwd": "/work/project"}}})
	expect(t, status, 201, result)
	project := result["id"].(string)
	if result["defaultAutoApprove"] != true {
		t.Fatal(result)
	}
	viewer := newAccount(f, "auto-viewer@example.test", "register", owner.invite(project, "viewer", ""))
	editor := newAccount(f, "auto-editor@example.test", "register", owner.invite(project, "editor", ""))
	open := func(value *bool) string {
		body := map[string]any{"machineId": machine, "harnessId": "codex", "cwd": "/work/project", "title": "Approval", "projectId": project}
		if value != nil {
			body["autoApprove"] = *value
		}
		status, result := owner.request("POST", "/api/v1/sessions", body)
		expect(t, status, 201, result)
		return result["id"].(string)
	}
	id := open(nil)
	if !f.server.store.state.Sessions[id].Session.AutoApprove || !f.server.store.state.Sessions[id].EverAutoApproved {
		t.Fatal("did not inherit project default")
	}
	last := f.server.store.state.Commands[len(f.server.store.state.Commands)-1].Command
	if last.Payload["autoApprove"] != true {
		t.Fatal(last)
	}
	no := false
	idFalse := open(&no)
	if f.server.store.state.Sessions[idFalse].Session.AutoApprove {
		t.Fatal("explicit false ignored")
	}
	owner.shareProject(id, "write")
	path := "/api/v1/sessions/" + id + "/auto-approve"
	status, result = viewer.request("POST", path, map[string]any{"autoApprove": false})
	expect(t, status, 403, result)
	status, result = editor.request("POST", path, map[string]any{"autoApprove": false})
	expect(t, status, 403, result)
	status, result = owner.request("POST", path, map[string]any{"autoApprove": false})
	expect(t, status, 200, result)
	status, result = viewer.withKey("PATCH", "/api/v1/projects/"+project, map[string]any{"defaultAutoApprove": false}, f.key())
	expect(t, status, 403, result)
	token := runtimeTokenFor(t, f, machine, node, id)
	status, result = f.request("POST", path, token, f.key(), map[string]any{"autoApprove": true})
	expect(t, status, 403, result)
	if result["error"].(map[string]any)["code"] != "HUMAN_APPROVAL_REQUIRED" {
		t.Fatal(result)
	}
	// runtimeStart uses openSession internally and must not inherit human defaults.
	status, result = f.request("POST", "/api/v1/runtime/sessions/start", token, f.key(), map[string]any{"harnessId": "codex", "prompt": "task"})
	expect(t, status, 201, result)
	child := result["session"].(map[string]any)["id"].(string)
	if f.server.store.state.Sessions[child].Session.AutoApprove {
		t.Fatal("runtime inherited privilege")
	}
	status, result = editor.withKey("PATCH", "/api/v1/projects/"+project, map[string]any{"defaultAutoApprove": false}, f.key())
	expect(t, status, 403, result)
	status, result = owner.withKey("PATCH", "/api/v1/projects/"+project, map[string]any{"defaultAutoApprove": false}, f.key())
	expect(t, status, 200, result)
	if f.server.store.state.Projects[project].Project.DefaultAutoApprove {
		t.Fatal("project false ignored")
	}
	f.restart()
	if f.server.store.state.Projects[project].Project.DefaultAutoApprove {
		t.Fatal("project false lost after restart")
	}
	if f.server.store.state.Sessions[id].Session.AutoApprove {
		t.Fatal("session false lost after restart")
	}
	// Project defaultWorktree defaults false, persists when enabled, and allows explicit false override.
	status, result = owner.withKey("PATCH", "/api/v1/projects/"+project, map[string]any{"defaultWorktree": true}, f.key())
	expect(t, status, 200, result)
	if !f.server.store.state.Projects[project].Project.DefaultWorktree {
		t.Fatal("project defaultWorktree not saved")
	}
	status, result = editor.request("POST", "/api/v1/sessions", map[string]any{"projectId": project, "machineId": machine, "harnessId": "codex", "cwd": "/work/project", "title": "wt-inherited"})
	expect(t, status, 201, result)
	wtInheritedID := result["id"].(string)
	if !f.server.store.state.Sessions[wtInheritedID].Session.Worktree {
		t.Fatal("expected human session to inherit defaultWorktree=true")
	}
	status, result = editor.request("POST", "/api/v1/sessions", map[string]any{"projectId": project, "machineId": machine, "harnessId": "codex", "cwd": "/work/project", "title": "wt-explicit-false", "worktree": false})
	expect(t, status, 201, result)
	wtExplicitFalseID := result["id"].(string)
	if f.server.store.state.Sessions[wtExplicitFalseID].Session.Worktree {
		t.Fatal("explicit worktree=false failed to override project defaultWorktree=true")
	}
}

func TestAutoApproveMessagesInboxAndResume(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 4)
	enableM1(f, machine, node, report)
	id, _ := f.open(machine, "/work")
	record := f.server.store.state.Sessions[id]
	record.Session.Status, record.Session.NativeSessionID = "idle", "native-auto"
	path := "/api/v1/sessions/" + id + "/messages"
	status, result := f.request("POST", path, ownerToken, f.key(), map[string]any{"text": "first", "autoApprove": true})
	expect(t, status, 202, result)
	last := f.server.store.state.Commands[len(f.server.store.state.Commands)-1].Command
	if !f.server.store.state.Sessions[id].Session.AutoApprove || last.Payload["autoApprove"] != true {
		t.Fatal(last)
	}
	// A batch's last explicit setting wins; a later omitted field must preserve it.
	for i, setting := range []any{false, true, nil} {
		body := map[string]any{"text": fmt.Sprintf("queued %d", i), "queueIfBusy": true}
		if setting != nil {
			body["autoApprove"] = setting
		}
		status, result := f.request("POST", path, ownerToken, f.key(), body)
		expect(t, status, 202, result)
	}
	record = f.server.store.state.Sessions[id]
	if record.Inbox[0].AutoApprove == nil || *record.Inbox[0].AutoApprove {
		t.Fatal("queued false was lost")
	}
	f.event(machine, node, id, "auto-idle", "status", map[string]any{"status": "idle"})
	last = f.server.store.state.Commands[len(f.server.store.state.Commands)-1].Command
	if last.Payload["autoApprove"] != true {
		t.Fatal(last)
	}
	// Single queued false also reaches the Node, including its resume open.
	record = f.server.store.state.Sessions[id]
	no := false
	record.Inbox = []InboxEnvelope{{ID: "env-auto", Kind: "user", Text: "resume", AutoApprove: &no}}
	record.Session.Status, record.Hibernated = "closed", true
	before := len(f.server.store.state.Commands)
	if dispatched, err := f.server.pumpSessionInbox(&f.server.store.state, record); err != nil || !dispatched {
		t.Fatal(dispatched, err)
	}
	commands := f.server.store.state.Commands[before:]
	if len(commands) != 2 || commands[0].Command.Type != "open" || commands[0].Command.Payload["autoApprove"] != nil || commands[0].Command.Payload["resetAutoApprove"] != true || commands[1].Command.Payload["autoApprove"] != false || record.Session.AutoApprove {
		t.Fatal(commands)
	}
	// Both normal resume and wakeup build from the same persisted session value.
	record.Session.AutoApprove = true
	for _, resume := range []string{"", "native-auto"} {
		payload := sessionOpenPayload(&f.server.store.state, record, resume)
		if payload["autoApprove"] != true {
			t.Fatal(payload)
		}
	}
	// Missing and archived sessions cannot be modified.
	r := httptest.NewRequest("POST", "/", nil)
	r.SetPathValue("id", "missing")
	withActor(r, principal{UserID: record.Session.OwnerID})
	if _, _, err := f.server.setSessionAutoApprove(&f.server.store.state, r, []byte(`{"autoApprove":true}`)); err == nil {
		t.Fatal("missing session accepted")
	}
	r.SetPathValue("id", id)
	now := f.clock
	record.Session.ArchivedAt = &now
	if _, _, err := f.server.setSessionAutoApprove(&f.server.store.state, r, []byte(`{"autoApprove":true}`)); err == nil {
		t.Fatal("archived session accepted")
	}
}

func TestAutoApprovePreservesUnresolvedPermissionForManualDenial(t *testing.T) {
	f := setup(t)
	machine, node, _ := f.machine("linux", 4)
	id, _ := f.open(machine, "/work")
	record := f.server.store.state.Sessions[id]
	record.Session.Status = "waiting_permission"
	record.PendingPermissions = map[string][]string{"acp-allow": {"allow"}, "acp-deny": {"deny"}}
	status, result := f.request("POST", "/api/v1/sessions/"+id+"/auto-approve", ownerToken, f.key(), map[string]any{"autoApprove": true})
	expect(t, status, 200, result)
	if len(f.server.store.state.Sessions[id].PendingPermissions) != 2 {
		t.Fatal("toggle deleted unresolved requests")
	}
	f.event(machine, node, id, "allow-resolved", "permission_resolved", map[string]any{"requestId": "acp-allow"})
	record = f.server.store.state.Sessions[id]
	if len(record.PendingPermissions) != 1 || record.PendingPermissions["acp-deny"] == nil || record.Session.Status != "waiting_permission" {
		t.Fatal(record.PendingPermissions, record.Session.Status)
	}
	status, result = f.request("POST", "/api/v1/sessions/"+id+"/permissions", ownerToken, f.key(), map[string]any{"requestId": "acp-deny", "optionId": "deny"})
	expect(t, status, 202, result)
	last := f.server.store.state.Commands[len(f.server.store.state.Commands)-1].Command
	if last.Type != "permission" || last.Payload["optionId"] != "deny" {
		t.Fatal(last)
	}
}

func TestAutoApproveResetSurvivesRestartAndResume(t *testing.T) {
	for _, hibernated := range []bool{false, true} {
		t.Run(fmt.Sprint(hibernated), func(t *testing.T) {
			f := setup(t)
			machine, node, report := f.machine("linux", 4)
			enableM1(f, machine, node, report)
			id, _ := f.open(machine, "/work")
			path := "/api/v1/sessions/" + id
			for _, enabled := range []bool{true, false} {
				status, result := f.request("POST", path+"/auto-approve", ownerToken, f.key(), map[string]any{"autoApprove": enabled})
				expect(t, status, 200, result)
			}
			f.restart()
			record := f.server.store.state.Sessions[id]
			if record.Session.AutoApprove || !record.EverAutoApproved {
				t.Fatal("approval history was lost")
			}
			record.Session.Status, record.Session.NativeSessionID, record.Hibernated = "closed", "native-reset", hibernated
			status, result := f.request("POST", path+"/messages", ownerToken, f.key(), map[string]any{"text": "resume"})
			expect(t, status, 202, result)
			commands := f.server.store.state.Commands
			open := commands[len(commands)-2].Command
			if open.Type != "open" || open.Payload["resetAutoApprove"] != true || open.Payload["autoApprove"] != nil {
				t.Fatal(open)
			}
		})
	}
}

func TestResidentAgentAutoApproveInheritanceRolloverAndInbox(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "resident-auto@example.test", "bootstrap", "")
	machine, node, report := f.machine("linux", 4)
	enableM1(f, machine, node, report)

	// 1. Project with defaultAutoApprove=true -> resident session inherits autoApprove=true
	status, projRes := owner.request("POST", "/api/v1/projects", map[string]any{
		"name": "Resident Auto", "defaultAutoApprove": true,
		"initialLocations": []any{map[string]any{"machineId": machine, "cwd": "/work/auto"}},
	})
	expect(t, status, 201, projRes)
	projectID := projRes["id"].(string)

	status, created := owner.request("POST", "/api/v1/resident-agents", map[string]any{
		"scope": "project", "projectId": projectID, "name": "Detective", "roleKind": "specialist",
		"machineId": machine, "cwd": "/work/auto", "openSession": true,
	})
	expect(t, status, 201, created)
	agentID := created["agent"].(map[string]any)["id"].(string)
	sess1ID := created["session"].(map[string]any)["id"].(string)
	rec1 := f.server.store.state.Sessions[sess1ID]
	if !rec1.Session.AutoApprove || !rec1.EverAutoApproved {
		t.Fatalf("expected project resident session to inherit defaultAutoApprove=true, got autoApprove=%v ever=%v", rec1.Session.AutoApprove, rec1.EverAutoApproved)
	}

	// 2. Connector/automated inbox event on a defaultAutoApprove=true project preserves autoApprove=true
	rec1.Session.Status = "idle"
	rec1.Inbox = []InboxEnvelope{{
		ID: "env-auto-conn", Kind: "connector", Source: "event:evsrc_1", Text: "check env",
		AutomationScopes: automationScopePointer([]string{"scripts", "tables"}),
	}}
	pumped, err := f.server.pumpSessionInbox(&f.server.store.state, rec1)
	if err != nil || !pumped {
		t.Fatalf("pumpSessionInbox failed: pumped=%v err=%v", pumped, err)
	}
	if !rec1.Session.AutoApprove {
		t.Fatal("automated inbox event on defaultAutoApprove=true project unexpectedly cleared autoApprove")
	}

	// 3. Rollover preserves explicit autoApprove=false after user toggles it off
	status, toggled := owner.request("POST", "/api/v1/sessions/"+sess1ID+"/auto-approve", map[string]any{"autoApprove": false})
	expect(t, status, 200, toggled)
	status, rolledOff := owner.request("POST", "/api/v1/resident-agents/"+agentID+"/rollover", map[string]any{"expectedEpoch": 1})
	expect(t, status, 200, rolledOff)
	sess2ID := rolledOff["session"].(map[string]any)["id"].(string)
	if f.server.store.state.Sessions[sess2ID].Session.AutoApprove {
		t.Fatal("rollover did not preserve explicit autoApprove=false")
	}

	// 4. Rollover of a legacy session (AutoApprove=false, EverAutoApproved=false) upgrades to project defaultAutoApprove=true
	rec2 := f.server.store.state.Sessions[sess2ID]
	rec2.Session.AutoApprove, rec2.EverAutoApproved = false, false
	status, rolledLegacy := owner.request("POST", "/api/v1/resident-agents/"+agentID+"/rollover", map[string]any{"expectedEpoch": 2})
	expect(t, status, 200, rolledLegacy)
	sess3ID := rolledLegacy["session"].(map[string]any)["id"].(string)
	if !f.server.store.state.Sessions[sess3ID].Session.AutoApprove {
		t.Fatal("rollover of legacy session did not inherit project defaultAutoApprove=true")
	}

	// 5. Project with defaultAutoApprove=false -> automated inbox event STILL forces autoApprove=false
	status, projOffRes := owner.request("POST", "/api/v1/projects", map[string]any{
		"name": "Resident Strict", "defaultAutoApprove": false,
		"initialLocations": []any{map[string]any{"machineId": machine, "cwd": "/work/strict"}},
	})
	expect(t, status, 201, projOffRes)
	strictProjID := projOffRes["id"].(string)
	status, strictCreated := owner.request("POST", "/api/v1/resident-agents", map[string]any{
		"scope": "project", "projectId": strictProjID, "name": "Strict Agent", "roleKind": "specialist",
		"machineId": machine, "cwd": "/work/strict", "openSession": true,
	})
	expect(t, status, 201, strictCreated)
	strictSessID := strictCreated["session"].(map[string]any)["id"].(string)
	strictRec := f.server.store.state.Sessions[strictSessID]
	if strictRec.Session.AutoApprove {
		t.Fatal("strict project resident session should default to autoApprove=false")
	}
	status, _ = owner.request("POST", "/api/v1/sessions/"+strictSessID+"/auto-approve", map[string]any{"autoApprove": true})
	expect(t, status, 200, nil)
	strictRec = f.server.store.state.Sessions[strictSessID]
	strictRec.Session.Status = "idle"
	strictRec.Inbox = []InboxEnvelope{{
		ID: "env-strict-conn", Kind: "connector", Source: "event:evsrc_2", Text: "webhook",
		AutomationScopes: automationScopePointer([]string{"scripts"}),
	}}
	pumped, err = f.server.pumpSessionInbox(&f.server.store.state, strictRec)
	if err != nil || !pumped {
		t.Fatalf("strict pumpSessionInbox failed: pumped=%v err=%v", pumped, err)
	}
	if strictRec.Session.AutoApprove {
		t.Fatal("automated inbox event on defaultAutoApprove=false project must force autoApprove=false")
	}
}
