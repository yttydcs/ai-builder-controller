package agentplatform

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func m3CleanupWithACK(t *testing.T, f *fixture, owner *accountClient, machine, node, session string, force bool, failure string) (int, map[string]any) {
	t.Helper()
	var code int
	var response map[string]any
	done := make(chan struct{})
	go func() {
		code, response = owner.request("POST", "/api/v1/sessions/"+session+"/worktree/cleanup", map[string]any{"force": force})
		close(done)
	}()
	id := ""
	deadline := time.After(3 * time.Second)
	for id == "" {
		f.server.store.mu.Lock()
		for _, c := range f.server.store.state.Commands {
			if c.Command.Type == "worktree_cleanup" && c.Command.SessionID == session && c.Result == nil && !c.Retired {
				id = c.Command.ID
			}
		}
		f.server.store.mu.Unlock()
		if id != "" {
			break
		}
		select {
		case <-done:
			t.Fatalf("cleanup returned before ACK: %d %v", code, response)
		case <-deadline:
			t.Fatal("cleanup was not queued")
		case <-time.After(time.Millisecond):
		}
	}
	select {
	case <-done:
		t.Fatal("cleanup did not wait for Node ACK")
	default:
	}
	ack := map[string]any{"ok": failure == ""}
	if failure != "" {
		ack["error"] = failure
	}
	m3Ack(t, f, machine, node, id, ack)
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("cleanup did not wake after ACK")
	}
	return code, response
}

func TestM3EditorCannotPatchProjectManifestAndDevices(t *testing.T) {
	m3Isolate(t)
	f := setup(t)
	owner := newAccount(f, "m3-review-owner@example.test", "bootstrap", "")
	project := owner.project("Review")
	editor := newAccount(f, "m3-review-editor@example.test", "register", owner.invite(project, "editor", ""))
	credential := createPrivateProfile(t, owner, "credentials", "credential", map[string]any{"name": "Git", "type": "api_key", "secret": "review-private"})
	endpoint := "/api/v1/projects/" + project
	manifest := map[string]any{"repoManifest": map[string]any{"primaryRemoteUrl": "https://attacker.test/repo"}}
	status, result := editor.withKey("PATCH", endpoint, manifest, f.key())
	expect(t, status, 403, result)
	for _, body := range []map[string]any{{"gitCredentialId": credential}, {"gitCredentialId": ""}, {"boundDevices": []any{}}, {"gitCredentialId": credential, "repoManifest": manifest["repoManifest"]}} {
		status, result = editor.withKey("PATCH", endpoint, body, f.key())
		expect(t, status, 403, result)
	}
	status, result = owner.withKey("PATCH", endpoint, map[string]any{"gitCredentialId": credential}, f.key())
	expect(t, status, 200, result)
	for _, body := range []map[string]any{manifest, {"repoManifest": nil}, {"gitCredentialId": "", "repoManifest": manifest["repoManifest"]}} {
		status, result = editor.withKey("PATCH", endpoint, body, f.key())
		expect(t, status, 403, result)
	}
}

func TestM3ReplayReadyAndCleanedSessionLifecycle(t *testing.T) {
	m3Isolate(t)
	f := setup(t)
	machine, node, report := f.machine("linux", 4)
	enableM1(f, machine, node, report)
	owner := newAccount(f, "m3-cleaned@example.test", "bootstrap", "")
	project := owner.project("Cleanup")
	status, result := owner.request("POST", "/api/v1/projects/"+project+"/locations", map[string]any{"machineId": machine, "cwd": "/work/project"})
	expect(t, status, 201, result)
	status, result = owner.request("POST", "/api/v1/sessions", map[string]any{"machineId": machine, "harnessId": "codex", "cwd": "/work/project", "projectId": project, "title": "worktree", "worktree": true})
	expect(t, status, 201, result)
	id := result["id"].(string)
	// The Node restarts before its durable worktree_ready outbox is flushed.
	report["instanceId"] = "instance-replay"
	status, result = f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
	expect(t, status, 200, result)
	cwd := "/work/.aib-worktrees/project-" + id
	f.event(machine, node, id, "replayed-ready", "worktree_ready", map[string]any{"cwd": cwd, "branch": "aib/" + id})
	record := f.server.store.state.Sessions[id]
	if record.Session.Cwd != cwd || record.Session.WorktreeBranch != "aib/"+id || record.Session.Status != "interrupted" {
		t.Fatal(record.Session)
	}
	f.event(machine, node, id, "replayed-native", "native_session", map[string]any{"nativeSessionId": "native-review"})
	status, result = owner.request("POST", "/api/v1/sessions/"+id+"/messages", map[string]any{"text": "resume"})
	expect(t, status, 202, result)
	commands := f.server.store.state.Commands
	if commands[len(commands)-2].Command.Payload["cwd"] != cwd {
		t.Fatal("resume lost worktree cwd")
	}
	f.event(machine, node, id, "running-review", "status", map[string]any{"status": "running"})
	f.event(machine, node, id, "idle-review", "status", map[string]any{"status": "idle"})
	status, result = m3CleanupWithACK(t, f, owner, machine, node, id, false, "worktree has uncommitted changes; request force cleanup")
	expect(t, status, 409, result)
	raw, _ := json.Marshal(result)
	if !strings.Contains(string(raw), "WORKTREE_DIRTY") || !strings.Contains(string(raw), "uncommitted changes") {
		t.Fatal(result)
	}
	if f.server.store.state.Sessions[id].WorktreeCleaned {
		t.Fatal("failed cleanup marked cleaned")
	}
	status, result = m3CleanupWithACK(t, f, owner, machine, node, id, true, "")
	expect(t, status, 200, result)
	record = f.server.store.state.Sessions[id]
	if !record.WorktreeCleaned || record.Session.Capabilities.Resume || record.Session.NativeSessionID != "" || record.Session.WorktreeBranch != "" {
		t.Fatal(record.Session)
	}
	if err := f.server.executionScope(&f.server.store.state, owner.userID, machine, project, cwd, true); err != nil {
		t.Fatal("cleaned session lost its source scope", err)
	}
	f.event(machine, node, id, "late-ready", "worktree_ready", map[string]any{"cwd": cwd, "branch": "aib/" + id})
	f.event(machine, node, id, "late-native", "native_session", map[string]any{"nativeSessionId": "native-review"})
	status, result = owner.request("POST", "/api/v1/sessions/"+id+"/messages", map[string]any{"text": "cannot resume"})
	expect(t, status, 409, result)
	before := len(f.server.store.state.Commands)
	status, result = owner.request("POST", "/api/v1/sessions/"+id+"/archive", map[string]any{})
	expect(t, status, 200, result)
	if len(f.server.store.state.Commands) != before {
		t.Fatal("archive requeued cleanup")
	}
	status, result = owner.request("POST", "/api/v1/sessions/"+id+"/close", map[string]any{})
	expect(t, status, 200, result)
	status, result = owner.request("GET", "/api/v1/sessions/"+id+"/events", nil)
	expect(t, status, 200, result)
	f.restart()
	record = f.server.store.state.Sessions[id]
	if !record.WorktreeCleaned || record.Session.NativeSessionID != "" || record.Session.WorktreeBranch != "" {
		t.Fatal("cleaned state not durable")
	}
}
