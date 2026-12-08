package agentplatform

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

type workspaceHTTPResult struct {
	status int
	body   map[string]any
}

func workspaceTestMachine(t *testing.T, f *fixture) (string, string) {
	t.Helper()
	machine, token, report := f.machine("linux", 8)
	report["workspaceRuntime"], report["aibRuntime"], report["controllerUrl"] = true, true, "https://controller.example.test"
	report["gitProxyRuntime"] = true
	var harnesses []Harness
	harnesses = append(harnesses, report["harnesses"].([]Harness)...)
	harnesses[0].Capabilities.Inspect = true
	report["harnesses"] = harnesses
	status, value := f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", token, "", report)
	expect(t, status, 200, value)
	return machine, token
}

func awaitWorkspaceCommand(t *testing.T, f *fixture, machine, node, kind string) map[string]any {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		status, res := f.request("GET", "/api/v1/machines/"+machine+"/commands", node, "", nil)
		expect(t, status, 200, res)
		for _, raw := range res["commands"].([]any) {
			cmd := raw.(map[string]any)
			if cmd["type"] == kind {
				return cmd
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("Node never received %s", kind)
	return nil
}

func finishWorkspaceCommand(t *testing.T, f *fixture, machine, node string, cmd map[string]any, ok bool, value any) {
	t.Helper()
	body := map[string]any{"ok": ok, "workspaceResult": value}
	if !ok {
		body["error"] = "Fixture conflict."
	}
	status, result := f.request("POST", "/api/v1/machines/"+machine+"/commands/"+cmd["id"].(string)+"/result", node, "", body)
	expect(t, status, 200, result)
}

func startWorkspaceRequest(f *fixture, method, path, token, key string, body any) <-chan workspaceHTTPResult {
	ch := make(chan workspaceHTTPResult, 1)
	go func() {
		status, response := f.request(method, path, token, key, body)
		ch <- workspaceHTTPResult{status, response}
	}()
	return ch
}

func awaitWorkspaceResponse(t *testing.T, ch <-chan workspaceHTTPResult, expected int) map[string]any {
	t.Helper()
	select {
	case res := <-ch:
		expect(t, res.status, expected, res.body)
		return res.body
	case <-time.After(8 * time.Second):
		t.Fatal("workspace HTTP request did not complete")
		return nil
	}
}

func readyWorkspacePayload(cmd map[string]any) map[string]any {
	workspace := cmd["payload"].(map[string]any)["workspace"].(map[string]any)
	workspace["hasGit"] = true
	workspace["repos"] = []WorkspaceRepoSnapshot{{RelPath: ".", Branch: "main", RemoteURL: "https://git.example.test/org/repo.git"}}
	if workspace["kind"] == "branch" {
		workspace["baseRef"] = "main@fixture"
		workspace["repos"] = []WorkspaceRepoSnapshot{{RelPath: ".", Branch: workspace["branchName"].(string), BaseBranch: "main", BaseCommit: strings.Repeat("c", 40)}}
	}
	return workspace
}

func TestFirstClassWorkspaceHTTPAndSessionBinding(t *testing.T) {
	f := setup(t)
	_ = newAccount(f, "workspace-admin@example.test", "bootstrap", "")
	machine, node := workspaceTestMachine(t, f)
	key := f.key()
	request := map[string]any{"kind": "main", "name": "Main", "machineId": machine, "path": "/work/main"}
	pending := startWorkspaceRequest(f, "POST", "/api/v1/workspaces", ownerToken, key, request)
	cmd := awaitWorkspaceCommand(t, f, machine, node, "workspace_prepare")
	finishWorkspaceCommand(t, f, machine, node, cmd, true, readyWorkspacePayload(cmd))
	main := awaitWorkspaceResponse(t, pending, 201)["workspace"].(map[string]any)
	id := main["id"].(string)
	status, replay := f.request("POST", "/api/v1/workspaces", ownerToken, key, request)
	expect(t, status, 201, replay)
	if replay["workspace"].(map[string]any)["id"] != id || !workspaceIDPattern.MatchString(id) {
		t.Fatal("workspace replay changed identity")
	}

	pending = startWorkspaceRequest(f, "POST", "/api/v1/workspaces", ownerToken, f.key(), map[string]any{"kind": "branch", "name": "Feature One", "parentWorkspaceId": id, "includeUncommitted": true})
	cmd = awaitWorkspaceCommand(t, f, machine, node, "workspace_derive")
	if cmd["payload"].(map[string]any)["includeUncommitted"] != true {
		t.Fatal("fork patch flag lost")
	}
	finishWorkspaceCommand(t, f, machine, node, cmd, true, readyWorkspacePayload(cmd))
	branch := awaitWorkspaceResponse(t, pending, 201)["workspace"].(map[string]any)
	if branch["branchName"] != "ws/feature-one" || branch["parentWorkspaceId"] != id || branch["originPath"] != "/work/main" {
		t.Fatal(branch)
	}
	branchID := branch["id"].(string)
	path := "/api/v1/workspaces/" + branchID

	for _, title := range []string{"First", "Second"} {
		status, session := f.request("POST", "/api/v1/sessions", ownerToken, f.key(), map[string]any{"workspaceId": branchID, "harnessId": "codex", "title": title, "worktree": true})
		expect(t, status, 201, session)
		if session["cwd"] != branch["path"] || session["workspaceId"] != branchID || session["worktree"] == true || session["workspaceOriginPath"] != "/work/main" {
			t.Fatal(session)
		}
	}
	status, polled := f.request("GET", "/api/v1/machines/"+machine+"/commands", node, "", nil)
	expect(t, status, 200, polled)
	var token string
	opened := 0
	for _, raw := range polled["commands"].([]any) {
		cmd := raw.(map[string]any)
		if cmd["type"] != "open" {
			continue
		}
		payload := cmd["payload"].(map[string]any)
		ws := payload["workspace"].(map[string]any)
		if ws["id"] != branchID || ws["originPath"] != "/work/main" || payload["worktree"] == true {
			t.Fatal("invalid Node workspace payload")
		}
		token = payload["sessionToken"].(string)
		opened++
	}
	if opened != 2 {
		t.Fatal(opened)
	}
	status, result := f.request("GET", "/api/v1/runtime/workspace", token, "", nil)
	expect(t, status, 200, result)
	if len(result["workspace"].(map[string]any)["activeSessions"].([]any)) != 2 {
		t.Fatal("missing active collaborators")
	}

	status, result = f.request("DELETE", path+"?force=true&force=false", ownerToken, f.key(), nil)
	expect(t, status, 400, result)
	status, result = f.request("DELETE", path+"?force=false", ownerToken, f.key(), nil)
	expect(t, status, 409, result)
	if failure := result["error"].(map[string]any); failure["code"] != "WORKSPACE_IN_USE" || failure["activeSessionCount"] != float64(2) || len(failure["activeSessions"].([]any)) != 2 {
		t.Fatal(result)
	}
	status, result = f.request("PATCH", path, ownerToken, f.key(), map[string]string{"name": "Renamed"})
	expect(t, status, 200, result)
	status, result = f.request("GET", "/api/v1/sessions", ownerToken, "", nil)
	expect(t, status, 200, result)
	for _, raw := range result["sessions"].([]any) {
		if raw.(map[string]any)["workspaceName"] != "Renamed" {
			t.Fatal("session name projection was stale")
		}
	}

	pending = startWorkspaceRequest(f, "GET", path+"/diff", ownerToken, "", nil)
	cmd = awaitWorkspaceCommand(t, f, machine, node, "workspace_diff")
	finishWorkspaceCommand(t, f, machine, node, cmd, true, map[string]any{"workspaceId": branchID, "repos": []any{}, "clean": true})
	if result := awaitWorkspaceResponse(t, pending, 200); result["workspaceId"] != branchID {
		t.Fatal(result)
	}
	pending = startWorkspaceRequest(f, "POST", path+"/merge-back", ownerToken, f.key(), map[string]any{"strategy": "merge"})
	cmd = awaitWorkspaceCommand(t, f, machine, node, "workspace_merge_back")
	finishWorkspaceCommand(t, f, machine, node, cmd, false, map[string]any{"code": "MERGE_CONFLICT", "details": map[string]any{"relPath": ".", "files": []string{"tracked.txt"}}})
	if failure := awaitWorkspaceResponse(t, pending, 409)["error"].(map[string]any); failure["code"] != "MERGE_CONFLICT" || failure["relPath"] != "." || failure["files"].([]any)[0] != "tracked.txt" {
		t.Fatal(failure)
	}
	pending = startWorkspaceRequest(f, "POST", path+"/merge-back", ownerToken, f.key(), map[string]any{"includeNonGit": true})
	cmd = awaitWorkspaceCommand(t, f, machine, node, "workspace_merge_back")
	if payload := cmd["payload"].(map[string]any); payload["strategy"] != "ff-only" || payload["includeNonGit"] != true {
		t.Fatal(payload)
	}
	finishWorkspaceCommand(t, f, machine, node, cmd, false, map[string]any{"code": "ORIGIN_DIRTY", "details": map[string]any{"files": []string{"notes.txt"}}})
	if failure := awaitWorkspaceResponse(t, pending, 409)["error"].(map[string]any); failure["code"] != "ORIGIN_DIRTY" || failure["files"].([]any)[0] != "notes.txt" {
		t.Fatal(failure)
	}

	pending = startWorkspaceRequest(f, "DELETE", path+"?force=true", ownerToken, f.key(), nil)
	_ = awaitWorkspaceCommand(t, f, machine, node, "close")
	status, polled = f.request("GET", "/api/v1/machines/"+machine+"/commands", node, "", nil)
	expect(t, status, 200, polled)
	for _, raw := range polled["commands"].([]any) {
		command := raw.(map[string]any)
		if command["type"] == "workspace_delete" {
			t.Fatal("branch cleanup raced session closure")
		}
		if command["type"] == "close" {
			f.event(machine, node, command["sessionId"].(string), "fixture-closed", "status", map[string]any{"status": "closed"})
			status, value := f.request("POST", "/api/v1/machines/"+machine+"/commands/"+command["id"].(string)+"/result", node, "", map[string]bool{"ok": true})
			expect(t, status, 200, value)
		}
	}
	cmd = awaitWorkspaceCommand(t, f, machine, node, "workspace_delete")
	finishWorkspaceCommand(t, f, machine, node, cmd, true, map[string]bool{"deleted": true})
	awaitWorkspaceResponse(t, pending, 200)

	f.restart()
	status, result = f.request("GET", path, ownerToken, "", nil)
	expect(t, status, 404, result)
	status, result = f.request("GET", "/api/v1/workspaces/"+id, ownerToken, "", nil)
	expect(t, status, 200, result)
	if result["workspace"].(map[string]any)["id"] != id {
		t.Fatal("main workspace did not persist")
	}
	status, result = f.request("DELETE", "/api/v1/workspaces/"+id, ownerToken, f.key(), nil)
	expect(t, status, 200, result)
	status, polled = f.request("GET", "/api/v1/machines/"+machine+"/commands", node, "", nil)
	expect(t, status, 200, polled)
	for _, raw := range polled["commands"].([]any) {
		if raw.(map[string]any)["type"] == "workspace_delete" {
			t.Fatal("main deletion sent a disk cleanup")
		}
	}
}

func TestWorkspaceCollaborationKeepsPrivateSessionTitlesPrivate(t *testing.T) {
	f := setup(t)
	st := &f.server.store.state
	w := &workspaceRecord{Workspace: Workspace{ID: "ws_00000000000000000000000000000001", Kind: "main"}}
	persistWorkspace(st, w)
	st.Sessions["session_one"] = &sessionRecord{Session: Session{ID: "session_one", OwnerID: "user_one", WorkspaceID: w.Workspace.ID, Title: "Private first session", Status: "idle"}}
	st.Sessions["session_two"] = &sessionRecord{Session: Session{ID: "session_two", OwnerID: "user_two", WorkspaceID: w.Workspace.ID, Title: "Private second session", Status: "idle"}}
	if refs := f.server.workspaceViewFor(st, w, "user_one").ActiveSessions; len(refs) != 1 || refs[0].SessionID != "session_one" {
		t.Fatal("workspace detail exposed another user's private session")
	}
	if len(workspaceSessions(st, w.Workspace.ID)) != 2 {
		t.Fatal("workspace deletion must count private active sessions too")
	}
}

func TestWorkspacePersonalDefaultAndLocationProjection(t *testing.T) {
	f := setup(t)
	machine, node := workspaceTestMachine(t, f)
	projectOwner := newAccount(f, "workspace-owner@example.test", "bootstrap", "")
	project := projectOwner.project("Example")
	status, created := projectOwner.request("POST", "/api/v1/projects/"+project+"/locations", map[string]any{"machineId": machine, "cwd": "/work/attached", "mode": "attached", "name": "Attached"})
	expect(t, status, 201, created)
	status, list := projectOwner.request("GET", "/api/v1/workspaces?projectId="+project, nil)
	expect(t, status, 200, list)
	projected := list["workspaces"].([]any)[0].(map[string]any)
	if projected["kind"] != "main" || projected["path"] != "/work/attached" || projected["sourceLocationId"] != created["id"] {
		t.Fatal(projected)
	}
	status, session := projectOwner.request("POST", "/api/v1/sessions", map[string]any{"projectId": project, "machineId": machine, "harnessId": "codex", "title": "Legacy", "cwd": "/work/attached"})
	expect(t, status, 201, session)
	if session["workspaceId"] != projected["id"] || session["cwd"] != "/work/attached" {
		t.Fatal(session)
	}

	personalList := "/api/v1/workspaces?projectId=personal&machineId=" + machine
	status, list = f.request("GET", personalList, ownerToken, "", nil)
	expect(t, status, 200, list)
	if len(list["workspaces"].([]any)) != 0 {
		t.Fatal("listing personal workspaces must not provision a directory")
	}
	pending := startWorkspaceRequest(f, "POST", "/api/v1/workspaces/ensure-personal", ownerToken, f.key(), map[string]string{"machineId": machine})
	cmd := awaitWorkspaceCommand(t, f, machine, node, "workspace_prepare")
	finishWorkspaceCommand(t, f, machine, node, cmd, true, readyWorkspacePayload(cmd))
	personal := awaitWorkspaceResponse(t, pending, 200)["workspace"].(map[string]any)
	if personal["isPersonal"] != true || personal["isDefault"] != true || personal["projectId"] != "" {
		t.Fatal(personal)
	}
	status, value := f.request("POST", "/api/v1/workspaces/ensure-personal", ownerToken, f.key(), map[string]string{"machineId": machine})
	expect(t, status, 200, value)
	if value["workspace"].(map[string]any)["id"] != personal["id"] {
		t.Fatal("ensure-personal changed the default identity")
	}
	status, list = f.request("GET", personalList, ownerToken, "", nil)
	expect(t, status, 200, list)
	if len(list["workspaces"].([]any)) != 1 || list["workspaces"].([]any)[0].(map[string]any)["id"] != personal["id"] {
		t.Fatal("personal filter did not return only the personal workspace")
	}
}

func TestWorkspaceRuntimeForkAndRetiredCredentialRoute(t *testing.T) {
	m3Isolate(t)
	f := setup(t)
	machine, node := workspaceTestMachine(t, f)
	owner := newAccount(f, "credential-owner@example.test", "bootstrap", "")
	host := createPrivateProfile(t, owner, "credentials", "credential", map[string]any{"name": "Scoped", "type": "api_key", "username": "scoped", "secret": "synthetic-host-credential"})
	fallback := createPrivateProfile(t, owner, "credentials", "credential", map[string]any{"name": "Fallback", "type": "password", "username": "fallback", "secret": "synthetic-fallback-credential"})
	status, value := owner.request("POST", "/api/v1/projects", map[string]any{
		"name": "Workspace credentials", "gitPushPolicy": "branch_only", "gitCredentialId": fallback,
		"gitCredentialIds": map[string]string{"git.example.test": host},
		"repoManifest":     map[string]any{"primaryRemoteUrl": "https://fallback.example.test/team/repo.git", "defaultBranch": "main"},
		"initialLocations": []map[string]any{{"machineId": machine, "cwd": "/work/source", "mode": "attached"}},
	})
	expect(t, status, 201, value)
	projectID := value["id"].(string)
	status, value = owner.request("GET", "/api/v1/workspaces?projectId="+projectID, nil)
	expect(t, status, 200, value)
	parent := value["workspaces"].([]any)[0].(map[string]any)["id"].(string)
	pending := startWorkspaceRequest(f, "POST", "/api/v1/workspaces", ownerToken, f.key(), map[string]any{"parentWorkspaceId": parent, "kind": "branch", "name": "Feature"})
	cmd := awaitWorkspaceCommand(t, f, machine, node, "workspace_derive")
	finishWorkspaceCommand(t, f, machine, node, cmd, true, readyWorkspacePayload(cmd))
	workspace := awaitWorkspaceResponse(t, pending, 201)["workspace"].(map[string]any)
	status, value = owner.request("POST", "/api/v1/sessions", map[string]any{"workspaceId": workspace["id"], "harnessId": "codex", "title": "Credential broker"})
	expect(t, status, 201, value)
	cmd = awaitWorkspaceCommand(t, f, machine, node, "open")
	token := cmd["payload"].(map[string]any)["sessionToken"].(string)
	pending = startWorkspaceRequest(f, "POST", "/api/v1/runtime/workspace/fork", token, f.key(), map[string]string{"name": "Child", "branchName": "ws/child"})
	cmd = awaitWorkspaceCommand(t, f, machine, node, "workspace_derive")
	finishWorkspaceCommand(t, f, machine, node, cmd, true, readyWorkspacePayload(cmd))
	child := awaitWorkspaceResponse(t, pending, 201)["workspace"].(map[string]any)
	if child["parentWorkspaceId"] != workspace["id"] || child["originPath"] != workspace["path"] {
		t.Fatal("runtime fork lost lineage")
	}
	status, value = f.request(http.MethodPost, "/api/v1/runtime/git-credential", token, "",
		map[string]string{"protocol": "https", "host": "git.example.test", "operation": "fetch"})
	expect(t, status, 200, value)
	if value["username"] != "scoped" || value["secret"] != "synthetic-host-credential" {
		t.Fatalf("unexpected host-scoped credential: %#v", value)
	}
	status, value = f.request(http.MethodPost, "/api/v1/runtime/git-credential", token, "",
		map[string]string{"protocol": "https", "host": "fallback.example.test", "operation": "fetch"})
	expect(t, status, 200, value)
	if value["username"] != "fallback" || value["secret"] != "synthetic-fallback-credential" {
		t.Fatalf("unexpected fallback credential: %#v", value)
	}
	status, value = f.request(http.MethodPost, "/api/v1/runtime/git-credential", token, "",
		map[string]string{"protocol": "https", "host": "unknown.example.test", "operation": "fetch"})
	expect(t, status, 404, value)
	status, value = f.request(http.MethodPost, "/api/v1/runtime/git-credential", token, "",
		map[string]string{"protocol": "https", "host": "git.example.test", "operation": "push", "branch": "main"})
	expect(t, status, 403, value)
	if errorCode(value) != "GIT_PUSH_DENIED" {
		t.Fatalf("expected protected branch push denial: %#v", value)
	}
	status, value = f.request(http.MethodPost, "/api/v1/runtime/git-credential", token, "",
		map[string]string{"protocol": "https", "host": "git.example.test", "operation": "push", "branch": workspace["branchName"].(string)})
	expect(t, status, 200, value)
	if value["secret"] != "synthetic-host-credential" {
		t.Fatalf("expected branch push credential: %#v", value)
	}
	var state map[string]json.RawMessage
	raw, err := os.ReadFile(f.path)
	if err != nil || json.Unmarshal(raw, &state) != nil || strings.Contains(string(raw), "synthetic-host-credential") {
		t.Fatal("credential was persisted in Controller transaction state")
	}
}

func TestWorkspaceClusterRWOConfigAndNativeOnlyOpen(t *testing.T) {
	f, id := clusterFixture(t)
	status, value := poolRequest(f.owner, "PATCH", "/api/v1/machines/"+id+"/cluster-config", map[string]any{"clusterConfig": map[string]any{"workspaceStorage": "pvc", "workspaceStorageAccessMode": "rwo", "existingPvcName": "existing-workspace", "maxReplicas": 4}})
	expect(t, status, 200, value)
	s := f.f.server
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	st := &s.store.state
	m := st.Machines[id]
	spec := s.clusterPodSpec(m, "w-fixture", "aib-worker-w-fixture", nil)
	if spec.WorkspaceStorageAccessMode != "rwo" || spec.ExistingPVCName != "existing-workspace" || !spec.SharedWorkspace {
		t.Fatal("PVC config not forwarded")
	}
	rec := &sessionRecord{Session: Session{MachineID: id, HarnessID: "codex", Cwd: "/workspace/personal/example/default"}, NeedsArchiveRestore: true}
	payload := sessionOpenPayload(st, rec, "native-fixture")
	if payload["archiveMode"] != "native_only" || payload["persistArchive"] != true || payload["restoreArchive"] != true {
		t.Fatal(payload)
	}
}
