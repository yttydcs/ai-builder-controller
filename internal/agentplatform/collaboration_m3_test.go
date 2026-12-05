package agentplatform

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func m3Isolate(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
}
func m3Git(t *testing.T, cwd string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", cwd}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
	return string(out)
}
func m3Ack(t *testing.T, f *fixture, machine, node, id string, body map[string]any) {
	t.Helper()
	status, result := f.request("POST", "/api/v1/machines/"+machine+"/commands/"+id+"/result", node, "", body)
	expect(t, status, 200, result)
}

func TestM3ManagedLocationsCredentialSealingAndSyncRoles(t *testing.T) {
	m3Isolate(t)
	f := setup(t)
	machine, node, report := f.machine("windows", 8)
	enableM1(f, machine, node, report)
	owner := newAccount(f, "m3-owner@example.test", "bootstrap", "")
	credential := createPrivateProfile(t, owner, "credentials", "credential", map[string]any{"name": "Git credential", "type": "password", "username": "git", "secret": "M3_PRIVATE_GIT_SECRET"})
	body := map[string]any{"name": "Managed", "gitCredentialId": credential, "repoManifest": map[string]any{"primaryRemoteUrl": "https://example.test/repo.git"}, "initialLocations": []any{map[string]any{"machineId": machine, "mode": "managed"}}}
	status, result := owner.request("POST", "/api/v1/projects", body)
	expect(t, status, 201, result)
	project := result["id"].(string)
	var loc *ProjectLocation
	for _, l := range f.server.store.state.Locations {
		if l.ProjectID == project {
			loc = l
		}
	}
	if loc == nil || loc.Cwd != `C:\work\.aib-workspaces\projects\`+project || loc.SyncStatus != "syncing" {
		t.Fatal(loc)
	}
	command := f.server.store.state.Commands[len(f.server.store.state.Commands)-1]
	if command.Command.Type != "repo_sync" || len(command.GitCredentialCipher) == 0 || command.Command.Payload["gitCredential"] != nil {
		t.Fatal("credential not sealed")
	}
	raw, err := os.ReadFile(f.path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "M3_PRIVATE_GIT_SECRET") {
		t.Fatal("secret persisted")
	}
	f.restart()
	status, result = f.request("GET", "/api/v1/machines/"+machine+"/commands", node, "", nil)
	expect(t, status, 200, result)
	payload := result["commands"].([]any)[0].(map[string]any)["payload"].(map[string]any)
	if payload["gitCredential"].(map[string]any)["secret"] != "M3_PRIVATE_GIT_SECRET" {
		t.Fatal("credential delivery missing")
	}
	m3Ack(t, f, machine, node, command.Command.ID, map[string]any{"ok": true})
	loc = f.server.store.state.Locations[loc.ID]
	if loc.SyncStatus != "ready" || loc.LastSyncedAt == nil || loc.SyncError != "" {
		t.Fatal(loc)
	}
	viewer := newAccount(f, "m3-viewer@example.test", "register", owner.invite(project, "viewer", ""))
	editor := newAccount(f, "m3-editor@example.test", "register", owner.invite(project, "editor", ""))
	endpoint := "/api/v1/projects/" + project + "/locations/" + loc.ID + "/sync"
	status, result = viewer.request("POST", endpoint, map[string]any{})
	expect(t, status, 403, result)
	status, result = editor.request("POST", endpoint, map[string]any{})
	expect(t, status, 202, result)
	m3Ack(t, f, machine, node, result["commandId"].(string), map[string]any{"ok": false, "error": "remote failed"})
	loc = f.server.store.state.Locations[loc.ID]
	if loc.SyncStatus != "failed" || loc.SyncError == "" {
		t.Fatal(loc)
	}
	status, result = editor.withKey("PATCH", "/api/v1/projects/"+project, map[string]any{"gitCredentialId": credential}, f.key())
	expect(t, status, 403, result)
	status, result = owner.withKey("PATCH", "/api/v1/projects/"+project, map[string]any{"gitCredentialId": "missing"}, f.key())
	expect(t, status, 400, result)
	foreign := createPrivateProfile(t, viewer, "credentials", "credential", map[string]any{"name": "Private", "type": "api_key", "secret": "foreign"})
	status, result = owner.withKey("PATCH", "/api/v1/projects/"+project, map[string]any{"gitCredentialId": foreign}, f.key())
	expect(t, status, 400, result)
	status, result = owner.request("GET", "/api/v1/projects/"+project, nil)
	expect(t, status, 200, result)
	encoded, _ := json.Marshal(result)
	if strings.Contains(string(encoded), "M3_PRIVATE_GIT_SECRET") {
		t.Fatal("browser secret leak")
	}
}

func TestM3WorktreeReadyResumePatchArchiveAndScope(t *testing.T) {
	m3Isolate(t)
	f := setup(t)
	machine, node, report := f.machine("linux", 8)
	enableM1(f, machine, node, report)
	owner := newAccount(f, "m3-sessions@example.test", "bootstrap", "")
	status, result := owner.request("POST", "/api/v1/projects", map[string]any{"name": "Managed", "repoManifest": map[string]any{"primaryRemoteUrl": "https://example.test/repo.git"}, "initialLocations": []any{map[string]any{"machineId": machine, "mode": "managed"}}})
	expect(t, status, 201, result)
	project := result["id"].(string)
	var loc *ProjectLocation
	for _, l := range f.server.store.state.Locations {
		if l.ProjectID == project {
			loc = l
		}
	}
	// Default session (worktree: false) opens directly in the project's primary managed checkout (<loc.Cwd>/base).
	status, result = owner.request("POST", "/api/v1/sessions", map[string]any{"machineId": machine, "harnessId": "codex", "cwd": loc.Cwd, "title": "primary-checkout", "projectId": project, "worktree": false})
	expect(t, status, 201, result)
	if result["worktree"] == true || result["cwd"] != loc.Cwd+"/base" {
		t.Fatalf("expected primary checkout session in %s/base, got %+v", loc.Cwd, result)
	}
	primaryOpen := f.server.store.state.Commands[len(f.server.store.state.Commands)-1]
	if primaryOpen.Command.Payload["worktree"] != nil || primaryOpen.Command.Payload["locationMode"] != "managed" || primaryOpen.Command.Payload["repoManifest"] == nil {
		t.Fatalf("unexpected primary managed open payload: %+v", primaryOpen.Command.Payload)
	}

	// Owner's unbound machine can also run a repo-only project directly in its default workspace without pre-binding a location.
	status, result = owner.request("POST", "/api/v1/projects", map[string]any{"name": "RepoOnly", "repoManifest": map[string]any{"primaryRemoteUrl": "https://example.test/repo2.git"}})
	expect(t, status, 201, result)
	repoOnlyProj := result["id"].(string)
	autoRoot := "/work/.aib-workspaces/projects/" + repoOnlyProj
	status, result = owner.request("POST", "/api/v1/sessions", map[string]any{"machineId": machine, "harnessId": "codex", "cwd": autoRoot, "title": "auto-machine", "projectId": repoOnlyProj})
	expect(t, status, 201, result)
	if result["cwd"] != autoRoot+"/base" {
		t.Fatalf("expected auto-managed primary cwd, got %+v", result)
	}

	// Explicit worktree: true creates an isolated session worktree.
	status, result = owner.request("POST", "/api/v1/sessions", map[string]any{"machineId": machine, "harnessId": "codex", "cwd": loc.Cwd, "title": "isolated", "projectId": project, "worktree": true})
	expect(t, status, 201, result)
	id := result["id"].(string)
	if result["worktree"] != true {
		t.Fatal(result)
	}
	command := f.server.store.state.Commands[len(f.server.store.state.Commands)-1]
	if command.Command.Payload["worktree"] != true || command.Command.Payload["locationMode"] != "managed" || command.Command.Payload["repoManifest"] == nil {
		t.Fatal(command)
	}
	cwd := loc.Cwd + "/worktrees/" + id
	status, result = f.request("POST", "/api/v1/machines/"+machine+"/sessions/"+id+"/events", node, "", map[string]any{"events": []IncomingEvent{{EventID: "bad-worktree", Type: "worktree_ready", Data: map[string]any{"cwd": "/work/sibling", "branch": "aib/" + id}}}})
	expect(t, status, 400, result)
	f.event(machine, node, id, "worktree-ready", "worktree_ready", map[string]any{"cwd": cwd, "branch": "aib/" + id})
	f.event(machine, node, id, "native-ready", "native_session", map[string]any{"nativeSessionId": "native-m3"})
	f.event(machine, node, id, "hibernate", "status", map[string]any{"status": "idle", "hibernated": true})
	f.restart()
	status, result = owner.request("POST", "/api/v1/sessions/"+id+"/messages", map[string]any{"text": "resume"})
	expect(t, status, 202, result)
	commands := f.server.store.state.Commands
	open := commands[len(commands)-2].Command
	if open.Type != "open" || open.Payload["cwd"] != cwd || open.Payload["resumeSessionId"] != "native-m3" || open.Payload["repoManifest"] != nil || open.Payload["worktree"] != nil {
		t.Fatal(open)
	}
	status, result = owner.request("GET", "/api/v1/sessions/"+id, nil)
	expect(t, status, 200, result)
	if result["worktree"] != true || result["worktreeBranch"] != "aib/"+id || result["cwd"] != cwd {
		t.Fatal(result)
	}
	secret, err := f.server.store.unseal(commands[len(commands)-2].RuntimeTokenCipher)
	if err != nil {
		t.Fatal(err)
	}
	token := string(secret)
	status, result = f.request("POST", "/api/v1/runtime/sessions/start", token, f.key(), map[string]any{"harnessId": "codex", "prompt": "delegate", "uncommittedPatch": "fixture patch"})
	expect(t, status, 201, result)
	commands = f.server.store.state.Commands
	open = commands[len(commands)-2].Command
	if open.Payload["uncommittedPatch"] != "fixture patch" || open.Payload["worktree"] != true {
		t.Fatal(open)
	}
	status, result = f.request("POST", "/api/v1/runtime/sessions/start", token, f.key(), map[string]any{"harnessId": "codex", "prompt": "large", "uncommittedPatch": strings.Repeat("x", (512<<10)+1)})
	expect(t, status, 400, result)
	f.event(machine, node, id, "resume-running", "status", map[string]any{"status": "running"})
	f.event(machine, node, id, "resume-idle", "status", map[string]any{"status": "idle"})
	status, result = owner.request("POST", "/api/v1/sessions/"+id+"/archive", map[string]any{})
	expect(t, status, 200, result)
	commands = f.server.store.state.Commands
	cleanup := commands[len(commands)-1].Command
	if cleanup.Type != "worktree_cleanup" || cleanup.Payload["cwd"] != cwd || cleanup.Payload["force"] != false {
		t.Fatal(cleanup)
	}
	m3Ack(t, f, machine, node, cleanup.ID, map[string]any{"ok": false, "error": "worktree has uncommitted changes"})
	status, result = m3CleanupWithACK(t, f, owner, machine, node, id, true, "")
	expect(t, status, 200, result)
	if f.server.store.state.Version != 3 {
		t.Fatal("state version changed")
	}
}

func TestM3RealGitWorktreeAndSynchronousDiffEndpoints(t *testing.T) {
	m3Isolate(t)
	root := t.TempDir()
	m3Git(t, root, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(root, "file.txt"), []byte("original\n"), 0600); err != nil {
		t.Fatal(err)
	}
	m3Git(t, root, "add", ".")
	m3Git(t, root, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test", "commit", "-m", "initial")
	f := setup(t)
	machine, node, report := f.machine(runtime.GOOS, 8)
	report["roots"] = []string{root}
	enableM1(f, machine, node, report)
	owner := newAccount(f, "m3-diff@example.test", "bootstrap", "")
	project := owner.project("Git fixture")
	status, result := owner.request("POST", "/api/v1/projects/"+project+"/locations", map[string]any{"machineId": machine, "cwd": root})
	expect(t, status, 201, result)
	location := result["id"].(string)
	status, result = owner.request("POST", "/api/v1/sessions", map[string]any{"machineId": machine, "harnessId": "codex", "cwd": root, "title": "Git worktree", "projectId": project, "worktree": true})
	expect(t, status, 201, result)
	id := result["id"].(string)
	cwd := filepath.Join(root, ".aib-worktrees", id)
	if err := os.MkdirAll(filepath.Join(root, ".git", "info"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".git", "info", "exclude"), []byte(".aib-worktrees/\n"), 0600); err != nil {
		t.Fatal(err)
	}
	m3Git(t, root, "worktree", "add", "-B", "aib/"+id, cwd, "HEAD")
	f.event(machine, node, id, "git-ready", "worktree_ready", map[string]any{"cwd": cwd, "branch": "aib/" + id})
	if err := os.WriteFile(filepath.Join(cwd, "file.txt"), []byte("modified\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := m3Git(t, root, "status", "--porcelain"); got != "" {
		t.Fatal(got)
	}
	owner.shareProject(id, "read")
	viewer := newAccount(f, "m3-diff-viewer@example.test", "register", owner.invite(project, "viewer", ""))
	for _, endpoint := range []string{"/api/v1/sessions/" + id + "/diff", "/api/v1/projects/" + project + "/locations/" + location + "/diff"} {
		r := httptest.NewRequest("POST", "http://controller"+endpoint, strings.NewReader("{}"))
		r.AddCookie(viewer.cookie)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-AIBuilder-Request", "1")
		r.Header.Set("X-CSRF-Token", viewer.csrf)
		r.Header.Set("Origin", "http://localhost:5173")
		w := httptest.NewRecorder()
		done := make(chan struct{})
		go func() { f.server.ServeHTTP(w, r); close(done) }()
		var command Command
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			f.server.store.mu.Lock()
			for _, c := range f.server.store.state.Commands {
				if c.Command.Type == "git_diff" && c.Result == nil && !c.Retired {
					command = c.Command
				}
			}
			f.server.store.mu.Unlock()
			if command.ID != "" {
				break
			}
			time.Sleep(time.Millisecond)
		}
		if command.ID == "" {
			select {
			case <-done:
				t.Fatalf("diff not queued: %d %s", w.Code, w.Body.String())
			default:
				t.Fatal("diff not queued")
			}
		}
		requested := command.Payload["cwd"].(string)
		diff := m3Git(t, requested, "diff", "HEAD")
		m3Ack(t, f, machine, node, command.ID, map[string]any{"ok": true, "gitDiff": map[string]any{"cwd": requested, "isGitRepo": true, "branch": strings.TrimSpace(m3Git(t, requested, "rev-parse", "--abbrev-ref", "HEAD")), "worktree": requested == cwd, "files": []any{}, "diff": diff, "truncated": false}})
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("diff did not wake")
		}
		if w.Code != 200 {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
		if requested == cwd && !strings.Contains(w.Body.String(), "+modified") {
			t.Fatal(w.Body.String())
		}
		if len(f.server.diffWaiters) != 0 {
			t.Fatal("waiter retained")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	request := httptest.NewRequest(http.MethodPost, "http://controller/api/v1/sessions/"+id+"/diff", strings.NewReader("{}")).WithContext(ctx)
	request.Header.Set("Authorization", "Bearer "+ownerToken)
	w := httptest.NewRecorder()
	f.server.ServeHTTP(w, request)
	if w.Code != 504 {
		t.Fatal(w.Code, w.Body.String())
	}
	command := f.server.store.state.Commands[len(f.server.store.state.Commands)-1]
	if !command.Retired || len(f.server.diffWaiters) != 0 {
		t.Fatal("cancelled diff retained")
	}
}
