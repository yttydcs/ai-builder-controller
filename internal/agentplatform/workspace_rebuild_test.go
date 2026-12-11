package agentplatform

import (
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func reconcileWorkspaceFixture(t *testing.T, f *remoteFixture, cluster string, expected ...string) map[string]any {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- f.f.server.reconcileCluster(ctx, cluster) }()
	var replacement map[string]any
	for _, kind := range expected {
		for {
			req := remoteRead(t, f.node)
			if req["type"] != "run_operation" {
				continue
			}
			inner := req["request"].(map[string]any)
			if inner["kind"] != kind {
				t.Fatalf("cluster sent %s; expected %s", inner["kind"], kind)
			}
			result := map[string]any{"deleted": true, "podStopped": true}
			if kind == "kubernetes_cluster_ensure_pod" {
				replacement = inner["clusterPod"].(map[string]any)
				result = map[string]any{"phase": "Running"}
			}
			remoteWrite(t, f.node, map[string]any{"type": "operation_result", "operationId": req["operationId"], "result": result})
			break
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	return replacement
}

func TestWorkspaceEmptyDirClusterRebuildAfterIdleAndRotation(t *testing.T) {
	for _, name := range []string{"idle-ttl", "image-rotation"} {
		t.Run(name, func(t *testing.T) {
			f, cluster := clusterFixture(t)
			s := f.f.server
			floor := 0
			if name == "image-rotation" {
				floor = 1
			}
			status, value := poolRequest(f.owner, "PATCH", "/api/v1/machines/"+cluster+"/cluster-config", map[string]any{"clusterConfig": map[string]any{
				"workspaceStorage": "emptyDir", "maxReplicas": 1, "minReplicas": floor,
			}})
			expect(t, status, 200, value)
			oldWorker := "worker-original"
			oldToken := clusterFakeWorker(t, f, cluster, oldWorker)
			status, value = f.owner.request("POST", "/api/v1/projects", map[string]any{
				"name":         "Ephemeral workspaces",
				"repoManifest": map[string]any{"primaryRemoteUrl": "https://git.example.test/org/repo.git", "defaultBranch": "main"},
			})
			expect(t, status, 201, value)
			project := value["id"]
			pending := startWorkspaceRequest(f.f, "POST", "/api/v1/workspaces", ownerToken, f.f.key(), map[string]any{
				"name": "Main", "kind": "main", "projectId": project, "machineId": cluster, "bootstrapFromManifest": true,
			})
			command := awaitWorkspaceCommand(t, f.f, oldWorker, oldToken, "workspace_prepare")
			finishWorkspaceCommand(t, f.f, oldWorker, oldToken, command, true, readyWorkspacePayload(command))
			mainID := awaitWorkspaceResponse(t, pending, 201)["workspace"].(map[string]any)["id"].(string)
			pending = startWorkspaceRequest(f.f, "POST", "/api/v1/workspaces", ownerToken, f.f.key(), map[string]any{
				"name": "Branch", "kind": "branch", "parentWorkspaceId": mainID,
			})
			command = awaitWorkspaceCommand(t, f.f, oldWorker, oldToken, "workspace_derive")
			finishWorkspaceCommand(t, f.f, oldWorker, oldToken, command, true, readyWorkspacePayload(command))
			branch := awaitWorkspaceResponse(t, pending, 201)["workspace"].(map[string]any)
			branchID := branch["id"].(string)

			s.store.mu.Lock()
			st := &s.store.state
			w := st.Machines[oldWorker]
			w.LastActiveAt = f.f.clock.Add(-90 * time.Second)
			st.Sessions["session-hibernated"] = &sessionRecord{Session: Session{
				ID: "session-hibernated", OwnerID: f.owner.userID, MachineID: cluster, ProjectID: project.(string), WorkspaceID: branchID,
				HarnessID: "codex", Title: "Hibernated session", Cwd: branch["path"].(string), Status: "idle", NativeSessionID: "native-fixture",
				CreatedAt: f.f.now(), UpdatedAt: f.f.now(),
			}, WorkerMachineID: oldWorker, Hibernated: true, InstanceID: w.Machine.InstanceID,
				Events: []Event{}, EventHashes: map[string]string{}, PendingPermissions: map[string][]string{}}
			s.store.mu.Unlock()
			var archive bytes.Buffer
			zipped := gzip.NewWriter(&archive)
			_, _ = zipped.Write([]byte("fixture session archive"))
			if err := zipped.Close(); err != nil {
				t.Fatal(err)
			}
			requestArchive := func(method, machine, token string, body []byte) *httptest.ResponseRecorder {
				t.Helper()
				r := httptest.NewRequest(method, "/api/v1/machines/"+machine+"/sessions/session-hibernated/archive", bytes.NewReader(body))
				r.Header.Set("Authorization", "Bearer "+token)
				r.Header.Set("Content-Type", "application/gzip")
				w := httptest.NewRecorder()
				s.ServeHTTP(w, r)
				return w
			}
			if reply := requestArchive(http.MethodPut, oldWorker, oldToken, archive.Bytes()); reply.Code != 200 {
				t.Fatal("archive fixture was rejected", reply.Code)
			}

			operations := []string{"kubernetes_cluster_delete_pod"}
			if name == "image-rotation" {
				status, value = poolRequest(f.owner, "PATCH", "/api/v1/machines/"+cluster+"/cluster-config", map[string]any{"clusterConfig": map[string]any{
					"image": "registry.example.test/worker:next",
				}})
				expect(t, status, 200, value)
				operations = append(operations, "kubernetes_cluster_ensure_pod")
			}
			pod := reconcileWorkspaceFixture(t, f, cluster, operations...)
			s.store.mu.Lock()
			st = &s.store.state
			mainRecord, branchRecord := st.Workspaces[mainID], st.Workspaces[branchID]
			oldSession := st.Sessions["session-hibernated"]
			detached := mainRecord.WorkerMachineID == "" && branchRecord.WorkerMachineID == "" && mainRecord.Workspace.NeedsRebuild &&
				branchRecord.Workspace.NeedsRebuild && mainRecord.BootstrapManifest != nil && branchRecord.Workspace.OriginPath == branch["originPath"] &&
				oldSession.Session.PlatformArchived && oldSession.LastWorkerMachineID == oldWorker && st.Machines[oldWorker] == nil &&
				s.clusterWorkerCount(st, cluster) == floor
			s.store.mu.Unlock()
			if !detached {
				t.Fatal("idle workspace retained the retired Worker or lost rebuild/SessionArchive metadata")
			}

			status, value = f.owner.request("POST", "/api/v1/sessions", map[string]any{"workspaceId": branchID, "harnessId": "codex", "title": "Open after Worker loss"})
			expect(t, status, 201, value)
			sessionID := value["id"].(string)
			diff := startWorkspaceRequest(f.f, "GET", "/api/v1/workspaces/"+branchID+"/diff", ownerToken, "", nil)
			if pod == nil {
				pod = reconcileWorkspaceFixture(t, f, cluster, "kubernetes_cluster_ensure_pod")
			}
			status, value = f.f.request("POST", "/api/v1/machines/enroll", pod["enrollmentToken"].(string), "", map[string]any{
				"name": "Fixture replacement", "controllerUrl": "https://controller.example.test", "os": "linux", "arch": "amd64", "version": "1",
				"instanceId": "replacement-instance", "capacity": 1, "roots": []string{"/workspace"}, "workspaceRuntime": true,
				"aibRuntime": true, "accountSync": true, "gitProxyRuntime": true,
				"harnesses": []Harness{{ID: "codex", Name: "Codex", Protocol: "codex-app-server", Available: true, Capabilities: Capabilities{Prompt: true, Resume: true, Inspect: true}}},
			})
			expect(t, status, 201, value)
			workerID, token := value["machineId"].(string), value["nodeToken"].(string)
			main := awaitWorkspaceCommand(t, f.f, workerID, token, "workspace_prepare")
			if main["payload"].(map[string]any)["repoManifest"] == nil || main["payload"].(map[string]any)["rebuild"] != true {
				t.Fatal("replacement did not receive the saved manifest")
			}
			assertHeld := func(wanted string) {
				t.Helper()
				status, polled := f.f.request("GET", "/api/v1/machines/"+workerID+"/commands", token, "", nil)
				expect(t, status, 200, polled)
				for _, raw := range polled["commands"].([]any) {
					if kind := raw.(map[string]any)["type"]; kind == "open" || kind == "workspace_diff" || kind == wanted {
						t.Fatalf("%v escaped the workspace materialization barrier", kind)
					}
				}
			}
			assertHeld("workspace_derive")
			finishWorkspaceCommand(t, f.f, workerID, token, main, true, readyWorkspacePayload(main))
			derive := awaitWorkspaceCommand(t, f.f, workerID, token, "workspace_derive")
			assertHeld("")
			if derive["payload"].(map[string]any)["workspaceArchiveSessionId"] != "session-hibernated" {
				t.Fatal("rebuild did not select the shared workspace archive")
			}
			commandArchive := func(auth string) *httptest.ResponseRecorder {
				r := httptest.NewRequest(http.MethodGet, "/api/v1/machines/"+workerID+"/workspace-commands/"+derive["id"].(string)+"/archive", nil)
				r.Header.Set("Authorization", "Bearer "+auth)
				reply := httptest.NewRecorder()
				s.ServeHTTP(reply, r)
				return reply
			}
			if reply := commandArchive(oldToken); reply.Code < 400 {
				t.Fatal("retired Worker accessed the replacement rebuild archive")
			}
			if reply := commandArchive(token); reply.Code != 200 || !bytes.Equal(reply.Body.Bytes(), archive.Bytes()) {
				t.Fatal("replacement Worker could not read the archive before releasing the rebuild barrier", reply.Code)
			}
			finishWorkspaceCommand(t, f.f, workerID, token, derive, true, readyWorkspacePayload(derive))
			if reply := commandArchive(token); reply.Code != 404 {
				t.Fatal("completed rebuild command retained access to the shared archive", reply.Code)
			}
			open := awaitWorkspaceCommand(t, f.f, workerID, token, "open")
			diffCommand := awaitWorkspaceCommand(t, f.f, workerID, token, "workspace_diff")
			finishWorkspaceCommand(t, f.f, workerID, token, diffCommand, true, map[string]any{"workspaceId": branchID, "repos": []any{}, "nonGitChanges": []any{}})
			awaitWorkspaceResponse(t, diff, 200)
			if open["sessionId"] != sessionID || open["payload"].(map[string]any)["cwd"] != branch["path"] {
				t.Fatal("session did not open the rebuilt branch on the replacement Worker")
			}
			s.store.mu.Lock()
			st = &s.store.state
			ready := st.Workspaces[mainID].WorkerMachineID == workerID && st.Workspaces[branchID].WorkerMachineID == workerID &&
				!st.Workspaces[mainID].Workspace.NeedsRebuild && !st.Workspaces[branchID].Workspace.NeedsRebuild && s.clusterWorkerCount(st, cluster) == 1
			s.store.mu.Unlock()
			if !ready {
				t.Fatal("rebuilt workspaces were not colocated or retained an obsolete replica")
			}
			m3Ack(t, f.f, workerID, token, open["id"].(string), map[string]any{"ok": true})
			status, value = f.owner.request("POST", "/api/v1/sessions/"+sessionID+"/close", map[string]any{})
			expect(t, status, 202, value)
			close := awaitWorkspaceCommand(t, f.f, workerID, token, "close")
			f.f.event(workerID, token, sessionID, f.f.key(), "status", map[string]any{"status": "closed"})
			m3Ack(t, f.f, workerID, token, close["id"].(string), map[string]any{"ok": true})
			status, value = f.owner.request("POST", "/api/v1/sessions/session-hibernated/messages", map[string]any{"text": "Resume fixture"})
			expect(t, status, 202, value)
			resume := awaitWorkspaceCommand(t, f.f, workerID, token, "open")
			if resume["sessionId"] != "session-hibernated" || resume["payload"].(map[string]any)["restoreArchive"] != true ||
				resume["payload"].(map[string]any)["restoreNativeOnly"] != true {
				t.Fatal("cold wake did not restore the retained SessionArchive on the replacement Worker")
			}
			if reply := requestArchive(http.MethodGet, workerID, token, nil); reply.Code != 200 || !bytes.Equal(reply.Body.Bytes(), archive.Bytes()) {
				t.Fatal("replacement Worker could not recover the archive", reply.Code)
			}
		})
	}
}
