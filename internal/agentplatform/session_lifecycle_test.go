package agentplatform

import (
	"reflect"
	"testing"
	"time"
)

func TestSessionArchiveLifecycle(t *testing.T) {
	f := setup(t)
	machine, node, _ := f.machine("linux", 1)
	id, _ := f.open(machine, "/work")
	f.event(machine, node, id, "native", "native_session", map[string]any{"nativeSessionId": "history"})
	f.event(machine, node, id, "ready", "status", map[string]any{"status": "idle"})
	f.clock = f.clock.Add(time.Second)
	path := "/api/v1/sessions/" + id
	status, archived := f.request("POST", path+"/archive", ownerToken, f.key(), map[string]any{})
	expect(t, status, 200, archived)
	if archived["archivedAt"] != f.clock.Format(time.RFC3339Nano) || archived["updatedAt"] != archived["archivedAt"] || archived["hibernated"] != true || archived["status"] != "idle" {
		t.Fatal(archived)
	}
	expectResultSequence(t, archived, 0)
	commands := f.server.store.state.Commands
	reclaim := commands[len(commands)-1].Command
	if reclaim.Type != "reclaim" || reclaim.SessionID != id || len(reclaim.Payload) != 0 {
		t.Fatal(reclaim)
	}
	f.clock = f.clock.Add(time.Second)
	status, again := f.request("POST", path+"/archive", ownerToken, f.key(), map[string]any{})
	expect(t, status, 200, again)
	if !reflect.DeepEqual(archived, again) || len(f.server.store.state.Commands) != len(commands) {
		t.Fatal("archive must be idempotent", again)
	}
	f.restart()
	status, listed := f.request("GET", "/api/v1/sessions", ownerToken, "", nil)
	expect(t, status, 200, listed)
	if !reflect.DeepEqual(listed["sessions"].([]any)[0], archived) || f.server.store.state.Version != 3 {
		t.Fatal("archive was lost or hidden", listed)
	}
	status, value := f.request("POST", path+"/unarchive", ownerToken, f.key(), map[string]any{})
	expect(t, status, 200, value)
	if value["archivedAt"] != nil || value["hibernated"] != true || value["updatedAt"] != f.clock.Format(time.RFC3339Nano) || len(f.server.store.state.Commands) != len(commands) {
		t.Fatal("unarchive must not start a process", value)
	}
	if record := f.server.store.state.Sessions[id]; record.Session.NativeSessionID != "history" || len(record.Events) != 2 {
		t.Fatal("archive changed history", record)
	}
}

func TestSessionArchiveBusyAndAbsentProcesses(t *testing.T) {
	for _, state := range []string{"opening", "running", "waiting_permission", "closing", "closed", "interrupted", "offline", "old-instance", "hibernated"} {
		t.Run(state, func(t *testing.T) {
			f := setup(t)
			machine, _, _ := f.machine("linux", 1)
			id, _ := f.open(machine, "/work")
			record := f.server.store.state.Sessions[id]
			record.Session.Status = state
			switch state {
			case "offline":
				record.Session.Status = "idle"
				f.clock = f.clock.Add(31 * time.Second)
			case "old-instance":
				record.Session.Status, record.InstanceID = "idle", "previous"
			case "hibernated":
				record.Session.Status, record.Hibernated = "idle", true
			}
			status, value := f.request("POST", "/api/v1/sessions/"+id+"/archive", ownerToken, f.key(), map[string]any{})
			want := 200
			switch state {
			case "opening", "running", "waiting_permission", "closing":
				want = 409
			}
			expect(t, status, want, value)
			if len(f.server.store.state.Commands) != 1 {
				t.Fatal("unexpected reclaim for an absent or busy process")
			}
		})
	}
}

func TestReclaimIdleLRUAndCapacity(t *testing.T) {
	st := emptyState()
	now := time.Now().UTC()
	m := &machineRecord{Machine: Machine{ID: "machine", Capacity: 5}}
	for i, id := range []string{"old", "recent", "archived", "running", "sleeping", "closed", "foreign"} {
		record := &sessionRecord{Session: Session{ID: id, MachineID: "machine", Status: "idle", UpdatedAt: now.Add(time.Duration(i) * time.Second)}, InstanceID: "instance"}
		st.Sessions[id] = record
	}
	st.Sessions["archived"].Session.ArchivedAt = &now
	st.Sessions["running"].Session.Status = "running"
	st.Sessions["sleeping"].Hibernated = true
	st.Sessions["closed"].Session.Status = "closed"
	st.Sessions["foreign"].Session.MachineID = "other"
	s := &Server{now: func() time.Time { return now }}
	if occupiedSessionSlots(&st, "machine") != 4 {
		t.Fatal("slot count includes absent processes or another machine")
	}
	if err := s.reclaimIdleIfFull(&st, m); err != nil || len(st.Commands) != 0 {
		t.Fatal("reclaimed below capacity", err)
	}
	// A reduced capacity can require more than one reclaim before opening.
	m.Machine.Capacity = 2
	if err := s.reclaimIdleIfFull(&st, m); err != nil {
		t.Fatal(err)
	}
	for i, id := range []string{"archived", "old", "recent"} {
		if st.Commands[i].Command.SessionID != id || st.Commands[i].Command.Type != "reclaim" || !st.Sessions[id].Hibernated {
			t.Fatal("wrong reclaim order", st.Commands[i])
		}
	}
	if occupiedSessionSlots(&st, "machine") != 1 || !st.Sessions["old"].Session.UpdatedAt.Equal(now) {
		t.Fatal("reclaim changed recency or retained slots")
	}
	m.Machine.Capacity = 1
	if err := s.reclaimIdleIfFull(&st, m); err == nil || len(st.Commands) != 3 {
		t.Fatal("running sessions must not be reclaimed", err)
	}
}

func TestOpenSessionReclaimsIdle(t *testing.T) {
	f := setup(t)
	machine, node, _ := f.machine("linux", 1)
	first, _ := f.open(machine, "/work")
	f.event(machine, node, first, "idle", "status", map[string]any{"status": "idle"})
	second, _ := f.open(machine, "/work/second")
	st := &f.server.store.state
	if !st.Sessions[first].Hibernated || occupiedSessionSlots(st, machine) != 1 || st.Commands[1].Command.Type != "reclaim" || st.Commands[2].Command.SessionID != second {
		t.Fatal("open did not reclaim before starting")
	}
	status, value := f.request("POST", "/api/v1/sessions", ownerToken, f.key(), map[string]any{"machineId": machine, "harnessId": "codex", "cwd": "/work", "title": "full"})
	expect(t, status, 409, value)
}

func TestMessageAutoResumeSameSession(t *testing.T) {
	for _, state := range []string{"hibernated", "closed", "interrupted", "old-instance"} {
		t.Run(state, func(t *testing.T) {
			f := setup(t)
			machine, node, report := f.machine("linux", 2)
			enableV2(f, machine, node, report)
			f.server.store.state.Machines[machine].Machine.SessionConfig = true
			id, _ := f.open(machine, "/work")
			f.event(machine, node, id, "native", "native_session", map[string]any{"nativeSessionId": "native-history"})
			f.event(machine, node, id, "output", "assistant_message", nil)
			record := f.server.store.state.Sessions[id]
			record.Session.Status = "idle"
			switch state {
			case "hibernated":
				record.Hibernated = true
			case "old-instance":
				record.InstanceID = "previous"
			default:
				record.Session.Status = state
			}
			record.Session.ArchivedAt = &f.clock
			record.Session.Error = "old error"
			record.Session.ModelID = "saved-model"
			record.Session.ConfigOptions = map[string]string{"reasoning": "high"}
			other, _ := f.open(machine, "/work/other")
			f.event(machine, node, other, "other-idle", "status", map[string]any{"status": "idle"})
			f.server.store.state.Machines[machine].Machine.Capacity = 1
			before := len(f.server.store.state.Commands)
			path := "/api/v1/sessions/" + id + "/messages"
			key := f.key()
			status, value := f.request("POST", path, ownerToken, key, map[string]any{"text": "continue", "modelId": "next-model"})
			expect(t, status, 202, value)
			st := &f.server.store.state
			record = st.Sessions[id]
			commands := st.Commands[before:]
			if len(st.Sessions) != 2 || len(commands) != 3 || commands[0].Command.Type != "reclaim" || commands[0].Command.SessionID != other || commands[1].Command.Type != "open" || commands[2].Command.Type != "message" {
				t.Fatal("resume must reclaim, open, then prompt on the original session", commands)
			}
			open := commands[1]
			if open.Command.SessionID != id || open.InstanceID != "instance-1" || open.Command.Payload["resumeSessionId"] != "native-history" || open.Command.Payload["modelId"] != "saved-model" || !reflect.DeepEqual(open.Command.Payload["configOptions"], map[string]string{"reasoning": "high"}) || commands[2].Command.Payload["modelId"] != "next-model" {
				t.Fatal("resume lost native identity or choices", open)
			}
			if record.Hibernated || record.Session.ArchivedAt != nil || record.Session.Error != "" || record.Session.Status != "running" || len(record.Events) != 2 || record.Session.NativeSessionID != "native-history" {
				t.Fatal("resume changed history or retained stale state", record)
			}
			status, replay := f.request("POST", path, ownerToken, key, map[string]any{"text": "continue", "modelId": "next-model"})
			expect(t, status, 202, replay)
			if value["commandId"] != replay["commandId"] || len(st.Commands) != before+3 {
				t.Fatal("retry duplicated resume")
			}
			// Open can report idle before the queued prompt reports running.
			f.event(machine, node, id, "resumed-idle", "status", map[string]any{"status": "idle"})
			f.event(machine, node, id, "resumed-running", "status", map[string]any{"status": "running"})
			if current := f.server.store.state.Sessions[id]; current.Session.Status != "running" || current.Hibernated {
				t.Fatal("resume status events were ignored", current)
			}
			f.event(machine, node, id, "resumed-output", "assistant_message", nil)
			f.event(machine, node, id, "reclaimed", "status", map[string]any{"status": "idle", "hibernated": true})
			if record = f.server.store.state.Sessions[id]; !record.Hibernated || record.Session.Status != "idle" || record.Session.Error != "" {
				t.Fatal("hibernation event terminated the session", record)
			}
			f.event(machine, node, id, "ordinary-idle", "status", map[string]any{"status": "idle"})
			if f.server.store.state.Sessions[id].Hibernated {
				t.Fatal("ordinary idle must clear hibernation")
			}
			f.restart()
			f.expectSessionResult(id, 5)
		})
	}
}

func TestMessageAutoResumeRequirements(t *testing.T) {
	for _, reason := range []string{"no-history", "no-resume", "offline", "revoked", "unavailable", "busy", "full"} {
		t.Run(reason, func(t *testing.T) {
			f := setup(t)
			machine, _, _ := f.machine("linux", 1)
			id, _ := f.open(machine, "/work")
			st := &f.server.store.state
			record, m := st.Sessions[id], st.Machines[machine]
			record.Hibernated = true
			record.Session.Status, record.Session.NativeSessionID = "idle", "history"
			switch reason {
			case "no-history":
				record.Session.NativeSessionID = ""
			case "no-resume":
				m.Machine.Harnesses[0].Capabilities.Resume = false
			case "offline":
				f.clock = f.clock.Add(31 * time.Second)
			case "revoked":
				m.Machine.Revoked = true
			case "unavailable":
				m.Machine.Harnesses[0].Available = false
			case "busy":
				record.Session.Status = "running"
			case "full":
				f.open(machine, "/work/busy")
			}
			before := len(f.server.store.state.Commands)
			status, value := f.request("POST", "/api/v1/sessions/"+id+"/messages", ownerToken, f.key(), map[string]any{"text": "continue"})
			expect(t, status, 409, value)
			if len(f.server.store.state.Commands) != before || value["error"].(map[string]any)["message"] == "" {
				t.Fatal("failed resume mutated commands or lacks a useful error", value)
			}
		})
	}
}

func TestNodeRestartHibernatesOnlyResumableIdleSessions(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 8)
	ids := map[string]string{}
	for _, state := range []string{"idle", "opening", "running", "waiting_permission", "closing", "no-history", "no-resume"} {
		id, _ := f.open(machine, "/work")
		ids[state] = id
		record := f.server.store.state.Sessions[id]
		record.Session.Status, record.Session.NativeSessionID = state, "history-"+state
		if state == "no-history" || state == "no-resume" {
			record.Session.Status = "idle"
		}
		if state == "no-history" {
			record.Session.NativeSessionID = ""
		}
		if state == "no-resume" {
			record.Session.Capabilities.Resume = false
		}
	}
	report["instanceId"] = "instance-2"
	status, value := f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
	expect(t, status, 200, value)
	for state, id := range ids {
		record := f.server.store.state.Sessions[id]
		if state == "idle" {
			if record.Session.Status != "idle" || !record.Hibernated || record.Session.Error != "" || len(record.Events) != 0 {
				t.Fatal("resumable idle session was interrupted", record)
			}
		} else if record.Session.Status != "interrupted" || record.Session.Error == "" {
			t.Fatal("lost process must be interrupted", state, record)
		}
	}
	f.event(machine, node, ids["idle"], "old-running", "status", map[string]any{"status": "running"})
	if f.server.store.state.Sessions[ids["idle"]].Session.Status != "idle" {
		t.Fatal("old outbox revived the process")
	}
	f.restart()
	status, value = f.request("POST", "/api/v1/sessions/"+ids["idle"]+"/messages", ownerToken, f.key(), map[string]any{"text": "continue"})
	expect(t, status, 202, value)
	if f.server.store.state.Sessions[ids["idle"]].InstanceID != "instance-2" {
		t.Fatal("resume kept the previous instance")
	}
}

func TestArchivePermissionsAndProjectAutoResume(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 2)
	enableV2(f, machine, node, report)
	private, _ := f.open(machine, "/work/private")
	f.event(machine, node, private, "private-idle", "status", map[string]any{"status": "idle"})
	owner := newAccount(f, "archive-owner@example.test", "bootstrap", "")
	project := owner.project("Archive access")
	status, value := owner.request("POST", "/api/v1/projects/"+project+"/locations", map[string]any{"machineId": machine, "cwd": "/work/shared"})
	expect(t, status, 201, value)
	editor := newAccount(f, "archive-editor@example.test", "register", owner.invite(project, "editor", ""))
	viewer := newAccount(f, "archive-viewer@example.test", "register", owner.invite(project, "viewer", ""))
	status, value = owner.request("POST", "/api/v1/sessions", map[string]any{"machineId": machine, "harnessId": "codex", "cwd": "/work/shared", "projectId": project, "title": "Shared"})
	expect(t, status, 201, value)
	id := value["id"].(string)
	owner.shareProject(id, "write")
	f.event(machine, node, id, "shared-idle", "status", map[string]any{"status": "idle"})
	f.event(machine, node, id, "shared-native", "native_session", map[string]any{"nativeSessionId": "shared-history"})
	for _, action := range []string{"archive", "unarchive"} {
		path := "/api/v1/sessions/" + id + "/" + action
		status, value = viewer.request("POST", path, map[string]any{})
		expect(t, status, 403, value)
		status, value = editor.request("POST", "/api/v1/sessions/"+private+"/"+action, map[string]any{})
		expect(t, status, 404, value)
		status, value = editor.request("POST", path, map[string]any{})
		expect(t, status, 403, value)
		status, value = owner.request("POST", path, map[string]any{})
		expect(t, status, 200, value)
	}
	status, value = editor.request("POST", "/api/v1/sessions/"+id+"/messages", map[string]any{"text": "continue shared work"})
	expect(t, status, 202, value)
	commands := f.server.store.state.Commands
	open := commands[len(commands)-2].Command
	if open.Type != "open" || open.SessionID != id || open.Payload["projectId"] != project || open.Payload["scopeCwd"] != "/work/shared" || open.Payload["cwd"] != "/work/shared" || open.Payload["title"] != "Shared" || open.Payload["harnessId"] != "codex" {
		t.Fatal("project scope was lost during auto-resume", open)
	}
	status, value = owner.request("POST", "/api/v1/sessions/"+private+"/archive", map[string]any{})
	expect(t, status, 200, value)
}
