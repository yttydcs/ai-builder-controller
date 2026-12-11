package agentplatform

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func clusterFixture(t *testing.T) (*remoteFixture, string) {
	t.Helper()
	f := newRemoteFixture(t, "kubernetes")
	f.f.server.clusterCancel()
	f.f.server.clusterWG.Wait()
	status, value := poolRequest(f.owner, "POST", "/api/v1/machines/clusters", map[string]any{"name": "Elastic cluster", "clusterConfig": map[string]any{"deviceResourceId": f.device, "controllerUrl": "http://controller.invalid", "minReplicas": 0, "maxReplicas": 2, "idleTtlSeconds": 60}})
	expect(t, status, 201, value)
	return f, value["machine"].(map[string]any)["id"].(string)
}
func clusterFakeWorker(t *testing.T, f *remoteFixture, cluster, id string) string {
	t.Helper()
	s := f.f.server
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	next, err := cloneState(s.store.state)
	if err != nil {
		t.Fatal(err)
	}
	parent := next.Machines[cluster]
	m := parent.Machine
	m.ControllerURL = "http://controller.invalid"
	m.ID = id
	m.Kind = ""
	m.ClusterConfig = nil
	m.ClusterStatus = nil
	m.InstanceID = id + "-instance"
	m.Capacity = 1
	m.Online = true
	m.LastSeen = f.f.clock
	next.Machines[id] = &machineRecord{Machine: m, TokenHash: digest([]byte(id + "-token")), HiddenClusterID: cluster, WorkerID: id, PodName: "aib-worker-" + id, LastActiveAt: f.f.clock, WorkerCreatedAt: f.f.clock}
	if err := s.saveRuntimeState(next); err != nil {
		t.Fatal(err)
	}
	return id + "-token"
}
func TestClusterMachineCRUDVisibilityAndPoolCleanup(t *testing.T) {
	f, id := clusterFixture(t)
	status, value := poolRequest(f.owner, "GET", "/api/v1/machines", nil)
	expect(t, status, 200, value)
	var logical map[string]any
	for _, raw := range value["machines"].([]any) {
		m := raw.(map[string]any)
		if m["id"] == id {
			logical = m
		}
	}
	if logical == nil || logical["online"] != true || logical["kind"] != "kubernetes_cluster" || logical["clusterConfig"].(map[string]any)["namespace"] != "ai-builder-agents" {
		t.Fatal(logical)
	}
	clusterFakeWorker(t, f, id, "worker-test")
	status, value = poolRequest(f.owner, "GET", "/api/v1/machines", nil)
	expect(t, status, 200, value)
	for _, raw := range value["machines"].([]any) {
		m := raw.(map[string]any)
		if m["id"] == "worker-test" {
			t.Fatal("internal worker exposed")
		}
		if m["id"] == id && len(m["clusterStatus"].(map[string]any)["workers"].([]any)) != 1 {
			t.Fatal("worker summary missing")
		}
	}
	status, value = poolRequest(f.other, "PATCH", "/api/v1/machines/"+id+"/cluster-config", map[string]any{"name": "stolen"})
	expect(t, status, 404, value)
	for _, patch := range []map[string]any{{"namespace": "Invalid_Name"}, {"controllerUrl": "https://user:pass@host/"}, {"env": map[string]string{"AI_BUILDER_CONTROLLER_URL": "http://evil"}}, {"env": map[string]string{"AIB_SESSION_TOKEN": "evil"}}, {"env": map[string]string{"PATH": "/evil"}}, {"env": map[string]string{"MISSING_REF": "{{var.NOT_DEFINED}}"}}, {"maxReplicas": 0}, {"workspaceStorage": "pvc", "storageSizeGiB": 1025}} {
		status, value = poolRequest(f.owner, "PATCH", "/api/v1/machines/"+id+"/cluster-config", map[string]any{"clusterConfig": patch})
		expect(t, status, 400, value)
	}
	status, value = poolRequest(f.owner, "POST", "/api/v1/configuration-variables", map[string]any{
		"expectedVersion": 0,
		"variables": []map[string]any{
			{"name": "TEAM_REGION", "secret": false, "value": "ap-southeast-1"},
			{"name": "DEPLOY_TOKEN", "secret": true, "value": "sec_k8s_var_99"},
		},
	})
	expect(t, status, 200, value)
	status, value = poolRequest(f.owner, "PATCH", "/api/v1/machines/"+id+"/cluster-config", map[string]any{"clusterConfig": map[string]any{"env": map[string]string{"APP_REGION": "{{var.TEAM_REGION}}", "APP_SECRET": "{{secret.DEPLOY_TOKEN}}", "PLATFORM_ORIGIN": "{{platform.origin}}"}}})
	expect(t, status, 200, value)
	if f.f.server.store.state.Machines[id].Machine.ClusterConfig.Env["APP_SECRET"] != "{{secret.DEPLOY_TOKEN}}" || !f.f.server.store.state.Machines["worker-test"].Draining {
		t.Fatal("env update did not persist template placeholder or mark existing worker draining")
	}
	f.f.server.resources.mu.Lock()
	resolvedEnv, envErr := f.f.server.resolveClusterEnvLocked(f.owner.userID, id, "http://controller.invalid", f.f.server.store.state.Machines[id].Machine.ClusterConfig.Env)
	f.f.server.resources.mu.Unlock()
	if envErr != nil || resolvedEnv["APP_REGION"] != "ap-southeast-1" || resolvedEnv["APP_SECRET"] != "sec_k8s_var_99" || resolvedEnv["PLATFORM_ORIGIN"] != "http://controller.invalid" {
		t.Fatalf("unexpected resolved cluster env: err=%v map=%v", envErr, resolvedEnv)
	}
	status, value = poolRequest(f.owner, "PATCH", "/api/v1/machines/"+id+"/cluster-config", map[string]any{"clusterConfig": map[string]any{"env": map[string]string{}}})
	expect(t, status, 200, value)
	if len(f.f.server.store.state.Machines[id].Machine.ClusterConfig.Env) != 0 {
		t.Fatal("env map not cleared")
	}
	pool := newPool(t, f.owner, poolAccounts(t, f.owner, 1))
	status, value = poolRequest(f.owner, "PATCH", "/api/v1/machines/"+id+"/cluster-config", map[string]any{"clusterConfig": map[string]any{"accountPoolIds": map[string]string{"codex": pool}}})
	expect(t, status, 200, value)
	status, value = poolRequest(f.owner, "PATCH", "/api/v1/machines/"+id+"/cluster-config", map[string]any{"clusterConfig": map[string]any{"accountPoolIds": map[string]string{}}})
	expect(t, status, 200, value)
	if len(f.f.server.store.state.Machines[id].Machine.ClusterConfig.AccountPoolIDs) != 0 {
		t.Fatal("cluster pool map merged instead of replaced")
	}
	status, value = poolRequest(f.owner, "PATCH", "/api/v1/machines/"+id+"/cluster-config", map[string]any{"clusterConfig": map[string]any{"accountPoolIds": map[string]string{"codex": pool}}})
	expect(t, status, 200, value)
	status, value = poolRequest(f.owner, "POST", "/api/v1/account-pools/"+pool+"/delete", map[string]any{"expectedVersion": 1})
	expect(t, status, 200, value)
	if len(f.f.server.store.state.Machines[id].Machine.ClusterConfig.AccountPoolIDs) != 0 {
		t.Fatal("deleted pool retained by cluster")
	}
	public := publicMachine(&f.f.server.store.state, f.other.userID, f.f.server.store.state.Machines[id].Machine)
	if public.ClusterConfig != nil || public.ClusterStatus != nil || public.Kind != "kubernetes_cluster" {
		t.Fatal("collaborator cluster visibility")
	}
}
func TestClusterSchedulingUsesPrivateWorkersAndAccountLeases(t *testing.T) {
	f, cluster := clusterFixture(t)
	ids := poolAccounts(t, f.owner, 2)
	pool := newPool(t, f.owner, ids)
	status, value := poolRequest(f.owner, "PATCH", "/api/v1/machines/"+cluster+"/cluster-config", map[string]any{"clusterConfig": map[string]any{"accountPoolIds": map[string]string{"codex": pool}}})
	expect(t, status, 200, value)
	sessions := []string{}
	for i := 0; i < 2; i++ {
		status, value = poolRequest(f.owner, "POST", "/api/v1/sessions", map[string]any{"machineId": cluster, "harnessId": "codex", "cwd": "/workspace", "title": "cluster test"})
		expect(t, status, 201, value)
		id := value["id"].(string)
		sessions = append(sessions, id)
		if !f.f.server.store.state.Sessions[id].WaitingClusterWorker {
			t.Fatal("cold session not queued")
		}
	}
	for i, worker := range []string{"worker-a", "worker-b"} {
		token := clusterFakeWorker(t, f, cluster, worker)
		s := f.f.server
		s.store.mu.Lock()
		next, err := cloneState(s.store.state)
		if err == nil {
			err = s.assignWaitingClusterSessions(&next, cluster)
		}
		if err == nil {
			err = s.saveRuntimeState(next)
		}
		s.store.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		var r *sessionRecord
		for _, id := range sessions {
			if candidate := s.store.state.Sessions[id]; candidate.WorkerMachineID == worker {
				r = candidate
				break
			}
		}
		if r == nil {
			t.Fatal("waiting session not assigned")
		}
		if r.Session.MachineID != cluster || r.WorkerMachineID != worker || r.PendingPoolSwitch == nil {
			t.Fatalf("binding/routing: %+v", r)
		}
		if r.PendingPoolSwitch.TargetAccountID != ids[i] {
			t.Fatal("busy/pending peer account reservation ignored")
		}
		for _, cmd := range poolPendingCommands(f.f, "") {
			if cmd.SessionID == r.Session.ID {
				t.Fatal("open raced credential sync")
			}
		}
		ackPoolPush(t, f.f, worker, token, r.PendingPoolSwitch.AccountSyncOpID)
		commands := poolPendingCommands(f.f, r.Session.ID)
		if len(commands) != 1 || commands[0].Type != "open" || commands[0].MachineID != worker || commands[0].Payload["persistArchive"] != true {
			t.Fatal(commands)
		}
		if poolResult(t, f.f, worker, token, commands[0].ID, map[string]any{"ok": true}) != 200 {
			t.Fatal("worker command receipt rejected")
		}
		f.f.event(worker, token, r.Session.ID, f.f.key(), "status", map[string]any{"status": "running"})
	}
}
func TestClusterArchiveEncryptedRoundTripAndAuthorization(t *testing.T) {
	f, cluster := clusterFixture(t)
	token := clusterFakeWorker(t, f, cluster, "worker-archive")
	status, value := poolRequest(f.owner, "POST", "/api/v1/sessions", map[string]any{"machineId": cluster, "harnessId": "codex", "cwd": "/workspace", "title": "cluster test"})
	expect(t, status, 201, value)
	id := value["id"].(string)
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	_, _ = gz.Write([]byte("synthetic confidential archive"))
	_ = gz.Close()
	request := func(method, machine, bearer string, body []byte) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/api/v1/machines/"+machine+"/sessions/"+id+"/archive", bytes.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+bearer)
		r.Header.Set("Content-Type", "application/gzip")
		w := httptest.NewRecorder()
		f.f.server.ServeHTTP(w, r)
		return w
	}
	if w := request("PUT", "worker-archive", token, b.Bytes()); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := request("GET", "worker-archive", token, nil); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), b.Bytes()) {
		t.Fatal("archive roundtrip")
	}
	disk, err := os.ReadFile(filepath.Join(f.f.path+".sessions", id, "archive.bin"))
	if err != nil || bytes.Contains(disk, []byte("confidential")) || bytes.Equal(disk, b.Bytes()) {
		t.Fatal("archive not encrypted")
	}
	if w := request("GET", f.machine, f.token, nil); w.Code != 404 {
		t.Fatal("unrelated node read archive", w.Code)
	}
	r := f.f.server.store.state.Sessions[id]
	if !r.Session.PlatformArchived || r.Session.ArchiveUpdatedAt == nil {
		t.Fatal("archive metadata missing")
	}
	encoded, _ := json.Marshal(r)
	if bytes.Contains(encoded, b.Bytes()) {
		t.Fatal("archive bloated state")
	}
	s := f.f.server
	s.store.mu.Lock()
	next, _ := cloneState(s.store.state)
	delete(next.Sessions, id)
	commands := next.Commands[:0]
	for _, c := range next.Commands {
		if c.Command.SessionID != id {
			commands = append(commands, c)
		}
	}
	next.Commands = commands
	err = s.saveRuntimeState(next)
	s.store.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(f.f.path+".sessions", id)); !os.IsNotExist(err) {
		t.Fatal("permanently removed session archive retained")
	}
}
func TestClusterIdleScaleDownWaitsForArchiveReclaim(t *testing.T) {
	f, cluster := clusterFixture(t)
	clusterFakeWorker(t, f, cluster, "worker-idle")
	s := f.f.server
	s.store.mu.Lock()
	next, _ := cloneState(s.store.state)
	w := next.Machines["worker-idle"]
	w.LastActiveAt = f.f.clock.Add(-61 * time.Second)
	next.Sessions["session-idle"] = &sessionRecord{Session: Session{
		ID: "session-idle", MachineID: cluster, HarnessID: "codex", Cwd: "/workspace", Title: "Idle session",
		Status: "idle", CreatedAt: f.f.clock, UpdatedAt: f.f.clock, OwnerID: f.owner.userID,
	}, WorkerMachineID: w.Machine.ID, InstanceID: w.Machine.InstanceID,
		Events: []Event{}, EventHashes: map[string]string{}, PendingPermissions: map[string][]string{}}
	err := s.saveRuntimeState(next)
	s.store.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	// No remote delete is queued until the reclaim receipt confirms archival.
	if err := s.reconcileCluster(context.Background(), cluster); err != nil {
		t.Fatal(err)
	}
	r := s.store.state.Sessions["session-idle"]
	if r.ClusterReclaimCommandID == "" || s.store.state.Machines[w.Machine.ID].Machine.Revoked || !s.store.state.Machines[w.Machine.ID].Draining {
		t.Fatal("drain skipped reclaim barrier")
	}
}

func TestClusterQueuedTurnCanBeInterruptedAndClosedWithoutWorker(t *testing.T) {
	f, cluster := clusterFixture(t)
	status, value := poolRequest(f.owner, "POST", "/api/v1/sessions", map[string]any{"machineId": cluster, "harnessId": "codex", "cwd": "/workspace", "title": "queued"})
	expect(t, status, 201, value)
	id := value["id"].(string)
	status, value = poolRequest(f.owner, "POST", "/api/v1/sessions/"+id+"/messages", map[string]any{"text": "do work"})
	expect(t, status, 202, value)
	status, value = poolRequest(f.owner, "POST", "/api/v1/sessions/"+id+"/interrupt", map[string]any{})
	expect(t, status, 200, value)
	r := f.f.server.store.state.Sessions[id]
	if r.WaitingClusterWorker || r.PendingClusterMessage != nil || r.Session.Status != "idle" {
		t.Fatal("queued turn not canceled")
	}
	status, value = poolRequest(f.owner, "POST", "/api/v1/sessions/"+id+"/messages", map[string]any{"text": "try again"})
	expect(t, status, 202, value)
	status, value = poolRequest(f.owner, "POST", "/api/v1/sessions/"+id+"/close", map[string]any{})
	expect(t, status, 200, value)
	if f.f.server.store.state.Sessions[id].Session.Status != "closed" || len(poolPendingCommands(f.f, id)) != 0 {
		t.Fatal("queued close dispatched to logical machine")
	}
}
func TestClusterManualArchiveKeepsWorkerReservedUntilSuccessfulReclaim(t *testing.T) {
	f, cluster := clusterFixture(t)
	token := clusterFakeWorker(t, f, cluster, "worker-manual")
	status, value := poolRequest(f.owner, "POST", "/api/v1/sessions", map[string]any{"machineId": cluster, "harnessId": "codex", "cwd": "/workspace", "title": "archive"})
	expect(t, status, 201, value)
	id := value["id"].(string)
	command := poolPendingCommands(f.f, id)[0]
	if poolResult(t, f.f, "worker-manual", token, command.ID, map[string]any{"ok": true}) != 200 {
		t.Fatal("open receipt")
	}
	f.f.event("worker-manual", token, id, f.f.key(), "status", map[string]any{"status": "idle"})
	status, value = poolRequest(f.owner, "POST", "/api/v1/sessions/"+id+"/archive", map[string]any{})
	expect(t, status, 200, value)
	r := f.f.server.store.state.Sessions[id]
	if r.ClusterReclaimCommandID == "" || workerLiveSessions(&f.f.server.store.state, "worker-manual") != 1 {
		t.Fatal("archive did not reserve its worker")
	}
	if poolResult(t, f.f, "worker-manual", token, r.ClusterReclaimCommandID, map[string]any{"ok": false, "error": "synthetic upload failed"}) != 200 {
		t.Fatal("reclaim receipt")
	}
	if f.f.server.store.state.Sessions[id].Hibernated || workerLiveSessions(&f.f.server.store.state, "worker-manual") != 1 {
		t.Fatal("failed archival released live worker")
	}
}

func TestClusterSessionDiffUsesItsWorkerWhenCwdIsShared(t *testing.T) {
	f, cluster := clusterFixture(t)
	tokens := map[string]string{}
	for _, worker := range []string{"worker-diff-a", "worker-diff-b"} {
		tokens[worker] = clusterFakeWorker(t, f, cluster, worker)
	}
	for i := 0; i < 2; i++ {
		status, value := poolRequest(f.owner, "POST", "/api/v1/sessions", map[string]any{"machineId": cluster, "harnessId": "codex", "cwd": "/workspace", "title": "diff"})
		expect(t, status, 201, value)
	}
	s := f.f.server
	ids := sortedKeys(s.store.state.Sessions)
	id := ids[len(ids)-1]
	expected := s.store.state.Sessions[id].WorkerMachineID
	request := httptest.NewRequest(http.MethodPost, "/api/v1/sessions/"+id+"/diff", nil)
	request.AddCookie(f.owner.cookie)
	request.Header.Set("Origin", "http://localhost:5173")
	request.Header.Set("X-CSRF-Token", f.owner.csrf)
	request.Header.Set("X-AIBuilder-Request", "1")
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { defer close(done); s.ServeHTTP(response, request) }()
	var command Command
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		s.store.mu.Lock()
		for _, c := range s.store.state.Commands {
			if c.Command.Type == "git_diff" {
				command = c.Command
			}
		}
		s.store.mu.Unlock()
		if command.ID != "" {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if command.ID == "" {
		select {
		case <-done:
			t.Fatal("diff command not queued", response.Code, response.Body.String())
		default:
			t.Fatal("diff command not queued")
		}
	}
	if command.SessionID != "" {
		t.Fatalf("git_diff must have an empty SessionID, got %q", command.SessionID)
	}
	if poolResult(t, f.f, command.MachineID, tokens[command.MachineID], command.ID, map[string]any{"ok": false, "error": "synthetic unavailable diff"}) != 200 {
		t.Fatal("diff receipt")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("diff waiter not released")
	}
	if command.MachineID != expected {
		t.Fatalf("session diff went to peer workspace: %s want %s", command.MachineID, expected)
	}
}

func TestClusterRaisedReplicaFloorRetainsUsableDrainingWorker(t *testing.T) {
	f, cluster := clusterFixture(t)
	clusterFakeWorker(t, f, cluster, "worker-floor")
	s := f.f.server
	s.store.mu.Lock()
	next, _ := cloneState(s.store.state)
	next.Machines[cluster].Machine.ClusterConfig.MinReplicas = 1
	next.Machines["worker-floor"].Draining = true
	next.Machines["worker-floor"].LastActiveAt = f.f.clock.Add(-time.Hour)
	err := s.saveRuntimeState(next)
	s.store.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.reconcileCluster(context.Background(), cluster); err != nil {
		t.Fatal(err)
	}
	w := s.store.state.Machines["worker-floor"]
	if w.Draining || w.Machine.Revoked {
		t.Fatal("new replica floor retained an unusable draining worker")
	}
}

func TestClusterImageUpdateRotatesWorkersWithMinReplicas(t *testing.T) {
	f, cluster := clusterFixture(t)
	clusterFakeWorker(t, f, cluster, "worker-old-1")
	clusterFakeWorker(t, f, cluster, "worker-old-2")
	s := f.f.server
	s.store.mu.Lock()
	next, _ := cloneState(s.store.state)
	next.Machines[cluster].Machine.ClusterConfig.MinReplicas = 2
	next.Machines[cluster].Machine.ClusterConfig.MaxReplicas = 4
	err := s.saveRuntimeState(next)
	s.store.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	status, value := poolRequest(f.owner, "PATCH", "/api/v1/machines/"+cluster+"/cluster-config", map[string]any{
		"clusterConfig": map[string]any{"image": "registry.example.test/ai-builder-node-worker:v2"},
	})
	expect(t, status, 200, value)
	for _, id := range []string{"worker-old-1", "worker-old-2"} {
		w := s.store.state.Machines[id]
		if !w.Draining || !w.RotateOut {
			t.Fatalf("worker %s was not marked for config rotation: draining=%v rotateOut=%v", id, w.Draining, w.RotateOut)
		}
	}
	done := make(chan error, 1)
	go func() { done <- s.reconcileCluster(context.Background(), cluster) }()
	deletes, ensures := 0, 0
	for deletes+ensures < 4 {
		req := remoteRead(t, f.node)
		if req["type"] != "run_operation" {
			continue
		}
		inner, _ := req["request"].(map[string]any)
		switch inner["kind"] {
		case "kubernetes_cluster_delete_pod":
			deletes++
			remoteWrite(t, f.node, map[string]any{"type": "operation_result", "operationId": req["operationId"], "result": map[string]any{"deleted": true, "podStopped": true}})
		case "kubernetes_cluster_ensure_pod":
			ensures++
			remoteWrite(t, f.node, map[string]any{"type": "operation_result", "operationId": req["operationId"], "result": map[string]any{"phase": "Running"}})
		default:
			t.Fatalf("unexpected relay operation kind %v", inner["kind"])
		}
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reconcileCluster did not complete rotation")
	}
	if deletes != 2 || ensures != 2 {
		t.Fatalf("expected 2 delete + 2 ensure ops, got deletes=%d ensures=%d", deletes, ensures)
	}
	for _, id := range []string{"worker-old-1", "worker-old-2"} {
		if w := s.store.state.Machines[id]; w != nil && (!w.Machine.Revoked || !w.PodDeleted) {
			t.Fatalf("outdated idle worker %s was not revoked+deleted despite MinReplicas=2", id)
		}
	}
	if got := len(s.store.state.Machines[cluster].ClusterProvisioning); got != 2 {
		t.Fatalf("expected 2 replacement workers provisioning after rotation, got %d", got)
	}
}

func TestClusterRotationFailedReclaimKeepsDrainingWithBackoff(t *testing.T) {
	f, cluster := clusterFixture(t)
	clusterFakeWorker(t, f, cluster, "worker-sticky")
	s := f.f.server
	status, created := poolRequest(f.owner, "POST", "/api/v1/sessions", map[string]any{"machineId": cluster, "harnessId": "codex", "cwd": "/workspace", "title": "sticky idle"})
	expect(t, status, 201, created)
	sid := created["id"].(string)
	s.store.mu.Lock()
	next, _ := cloneState(s.store.state)
	next.Machines[cluster].Machine.ClusterConfig.MinReplicas = 1
	next.Sessions[sid].WorkerMachineID = "worker-sticky"
	next.Sessions[sid].WaitingClusterWorker = false
	next.Sessions[sid].Session.Status = "idle"
	err := s.saveRuntimeState(next)
	s.store.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	status, value := poolRequest(f.owner, "PATCH", "/api/v1/machines/"+cluster+"/cluster-config", map[string]any{
		"clusterConfig": map[string]any{"image": "registry.example.test/ai-builder-node-worker:v3"},
	})
	expect(t, status, 200, value)
	if err := s.reconcileCluster(context.Background(), cluster); err != nil {
		t.Fatal(err)
	}
	reclaimID := s.store.state.Sessions[sid].ClusterReclaimCommandID
	if reclaimID == "" {
		t.Fatal("expected rotation to queue reclaim for idle session")
	}
	// Simulate failed reclaim (e.g. workspace archive has too many files).
	s.store.mu.Lock()
	token := "node_worker_sticky_secret_0123456789"
	s.store.state.Machines["worker-sticky"].TokenHash = digest([]byte(token))
	s.store.mu.Unlock()
	if code := poolResult(t, f.f, "worker-sticky", token, reclaimID, map[string]any{"ok": false, "error": "workspace archive has too many files"}); code != 200 {
		t.Fatalf("unexpected reclaim result code %d", code)
	}
	w := s.store.state.Machines["worker-sticky"]
	if !w.Draining || !w.RotateOut || w.RotateReclaimAfter == nil {
		t.Fatalf("failed reclaim cleared rotation drain or backoff: draining=%v rotateOut=%v backoff=%v", w.Draining, w.RotateOut, w.RotateReclaimAfter)
	}
	// Immediate reconcile during backoff must not tight-loop another reclaim.
	if err := s.reconcileCluster(context.Background(), cluster); err != nil {
		t.Fatal(err)
	}
	if s.store.state.Sessions[sid].ClusterReclaimCommandID != "" {
		t.Fatal("reconcile queued another reclaim during backoff window")
	}
}

func TestClusterSessionWaitsForPendingWorkerHarnessDiscovery(t *testing.T) {
	f, cluster := clusterFixture(t)
	status, value := poolRequest(f.owner, "POST", "/api/v1/sessions", map[string]any{"machineId": cluster, "harnessId": "codex", "cwd": "/workspace", "title": "pending discovery"})
	expect(t, status, 201, value)
	sessionID := value["id"].(string)

	s := f.f.server
	s.store.mu.Lock()
	next, _ := cloneState(s.store.state)
	enrollHash := digest([]byte("enroll_pending_worker_token_0123456789abcdef"))
	next.Enrollments[enrollHash] = &enrollment{OwnerID: f.owner.userID, Name: "aib-worker-w-pending", Hash: enrollHash, ExpiresAt: f.f.clock.Add(time.Hour), ClusterMachineID: cluster, WorkerID: "w-pending"}
	if next.Machines[cluster].ClusterProvisioning == nil {
		next.Machines[cluster].ClusterProvisioning = map[string]*clusterWorkerProvision{}
	}
	next.Machines[cluster].ClusterProvisioning["w-pending"] = &clusterWorkerProvision{WorkerID: "w-pending", PodName: "aib-worker-w-pending", EnrollmentHash: enrollHash, CreatedAt: f.f.clock}
	if err := s.saveRuntimeState(next); err != nil {
		s.store.mu.Unlock()
		t.Fatal(err)
	}
	s.store.mu.Unlock()

	enrollBody := map[string]any{
		"name":           "aib-worker-w-pending",
		"controllerUrl":  "http://controller.invalid",
		"os":             "linux",
		"arch":           "amd64",
		"version":        "1",
		"instanceId":     "inst_pending_1",
		"capacity":       1,
		"roots":          []string{"/workspace"},
		"accountSync":    true,
		"aibRuntime":     true,
		"workspaceProbe": true,
		"resourceSync":   true,
		"sessionConfig":  true,
		"harnesses": []map[string]any{
			{"id": "codex", "name": "Codex", "protocol": "codex-app-server", "available": false, "reason": "Executable discovery pending; configure an absolute local executable if PATH lookup is slow.", "capabilities": map[string]any{}},
		},
	}
	code, enrolled := f.f.request("POST", "/api/v1/machines/enroll", "enroll_pending_worker_token_0123456789abcdef", "", enrollBody)
	expect(t, code, 201, enrolled)
	workerID := enrolled["machineId"].(string)
	workerToken := enrolled["nodeToken"].(string)

	rec := s.store.state.Sessions[sessionID]
	if rec.Session.Status == "error" || !rec.WaitingClusterWorker {
		t.Fatalf("session prematurely failed during pending discovery: status=%s waiting=%v err=%s", rec.Session.Status, rec.WaitingClusterWorker, rec.Session.Error)
	}

	hbBody := map[string]any{
		"controllerUrl":    "http://controller.invalid",
		"os":               "linux",
		"arch":             "amd64",
		"version":          "1",
		"instanceId":       "inst_pending_1",
		"capacity":         1,
		"roots":            []string{"/workspace"},
		"activeSessionIds": []string{},
		"accountSync":      true,
		"aibRuntime":       true,
		"workspaceProbe":   true,
		"resourceSync":     true,
		"sessionConfig":    true,
		"harnesses": []map[string]any{
			{"id": "codex", "name": "Codex", "protocol": "codex-app-server", "available": true, "reason": "Executable found.", "capabilities": map[string]any{"prompt": true, "interrupt": true, "permissions": true, "resume": true, "inspect": true}},
		},
	}
	hbCode, hb := f.f.request("POST", "/api/v1/machines/"+workerID+"/heartbeat", workerToken, "", hbBody)
	expect(t, hbCode, 200, hb)
	rec = s.store.state.Sessions[sessionID]
	if rec.WaitingClusterWorker || rec.WorkerMachineID != workerID {
		t.Fatalf("session not bound on post-discovery heartbeat: waiting=%v worker=%s", rec.WaitingClusterWorker, rec.WorkerMachineID)
	}
}

func TestK8sNodeCreateEnrollUpdateAndDelete(t *testing.T) {
	f, _ := clusterFixture(t)
	status, value := poolRequest(f.owner, "POST", "/api/v1/configuration-variables", map[string]any{
		"expectedVersion": 0,
		"variables": []map[string]any{
			{"name": "NODE_TAG", "secret": false, "value": "primary-devbox"},
		},
	})
	expect(t, status, 200, value)

	status, created := poolRequest(f.owner, "POST", "/api/v1/machines/k8s-nodes", map[string]any{
		"name":        "NAS · 主力开发节点",
		"description": "Stateful K8s devbox",
		"k8sNodeConfig": map[string]any{
			"deviceResourceId": f.device,
			"namespace":        "ai-builder-agents",
			"image":            "worker:v1",
			"imagePullPolicy":  "IfNotPresent",
			"controllerUrl":    "http://controller.invalid:24000",
			"capacity":         6,
			"storageSizeGiB":   30,
			"env":              map[string]string{"DEVBOX_ROLE": "{{var.NODE_TAG}}"},
		},
	})
	expect(t, status, 201, created)
	nodeMap := created["machine"].(map[string]any)
	nodeID := nodeMap["id"].(string)
	if nodeMap["kind"] != nil && nodeMap["kind"] != "" {
		t.Fatalf("expected stateful K8s node to behave as normal machine, got kind=%v", nodeMap["kind"])
	}
	if nodeMap["online"] != false {
		t.Fatalf("expected newly created K8s node to start offline before pod enrolls")
	}

	s := f.f.server
	s.store.mu.Lock()
	rec := s.store.state.Machines[nodeID]
	rawTok, err := s.store.unseal(rec.K8sNodeTokenCipher)
	s.store.mu.Unlock()
	if err != nil || !strings.HasPrefix(string(rawTok), "enroll_") {
		t.Fatalf("expected sealed enrollment token on K8s node: %v", err)
	}

	// Simulate the K8s Deployment Pod booting and calling POST /machines/enroll -> binds to SAME nodeID!
	enrollBody := map[string]any{
		"name":           "NAS · 主力开发节点",
		"controllerUrl":  "http://controller.invalid:24000",
		"os":             "linux",
		"arch":           "amd64",
		"version":        "1",
		"instanceId":     "inst_k8s_node_1",
		"capacity":       6,
		"roots":          []string{"/workspace"},
		"accountSync":    true,
		"aibRuntime":     true,
		"workspaceProbe": true,
		"resourceSync":   true,
		"sessionConfig":  true,
		"harnesses": []map[string]any{
			{"id": "codex", "name": "Codex", "protocol": "codex-app-server", "available": true, "reason": "Executable found.", "capabilities": map[string]any{"prompt": true, "interrupt": true, "permissions": true, "resume": true, "inspect": true}},
		},
	}
	code, enrolled := f.f.request("POST", "/api/v1/machines/enroll", string(rawTok), "", enrollBody)
	expect(t, code, 201, enrolled)
	if enrolled["machineId"] != nodeID {
		t.Fatalf("expected enrollment to bind to pre-created K8s node %s, got %v", nodeID, enrolled["machineId"])
	}

	// Patch image & capacity -> increments generation while keeping exact same machine ID!
	status, patched := poolRequest(f.owner, "PATCH", "/api/v1/machines/"+nodeID+"/k8s-node", map[string]any{
		"k8sNodeConfig": map[string]any{
			"image":    "worker:v2",
			"capacity": 8,
			"env":      map[string]string{},
		},
	})
	expect(t, status, 200, patched)
	patchedCfg := patched["machine"].(map[string]any)["k8sNodeConfig"].(map[string]any)
	if patchedCfg["image"] != "worker:v2" || int(patchedCfg["capacity"].(float64)) != 8 || int(patchedCfg["generation"].(float64)) != 2 {
		t.Fatalf("unexpected patched k8sNodeConfig: %v", patchedCfg)
	}

	// Non-owner public view hides k8sNodeConfig/k8sNodeStatus
	pub := publicMachine(&s.store.state, f.other.userID, s.store.state.Machines[nodeID].Machine)
	if pub.K8sNodeConfig != nil || pub.K8sNodeStatus != nil {
		t.Fatal("non-owner should not see K8sNodeConfig or K8sNodeStatus")
	}

	// Delete K8s node with deleteStorage=true
	status, delResp := poolRequest(f.owner, "POST", "/api/v1/machines/"+nodeID+"/k8s-node/delete", map[string]any{"deleteStorage": true})
	expect(t, status, 200, delResp)
	if !s.store.state.Machines[nodeID].Machine.Revoked || !s.store.state.Machines[nodeID].K8sNodeDeleteStorage {
		t.Fatal("expected K8s node to be marked revoked with deleteStorage=true")
	}
}

func TestClusterAndAccountPoolCrossMachineDelegation(t *testing.T) {
	f, cluster := clusterFixture(t)
	ids := poolAccounts(t, f.owner, 2)
	pool := newPool(t, f.owner, ids)

	// Enroll an online stateful machine owned by f.owner with AIBRuntime + AccountSync enabled.
	hostID, hostToken, hostReport := accountMachine(t, f.owner)
	enableM1(f.f, hostID, hostToken, hostReport)
	s := f.f.server

	// Create a project bound to both hostID (/work) and cluster (/workspace), and bind AccountPool to host & cluster.
	status, projVal := poolRequest(f.owner, "POST", "/api/v1/projects", map[string]any{
		"name": "Cross-Machine Delegation Project",
	})
	expect(t, status, 201, projVal)
	projectID := projVal["id"].(string)
	status, _ = poolRequest(f.owner, "PATCH", "/api/v1/projects/"+projectID, map[string]any{"defaultMachineId": hostID})
	expect(t, status, 200, nil)
	bindPool(t, f.owner, hostID, pool)
	status, clusterPatch := poolRequest(f.owner, "PATCH", "/api/v1/machines/"+cluster+"/cluster-config", map[string]any{
		"clusterConfig": map[string]any{"accountPoolIds": map[string]string{"codex": pool}},
	})
	expect(t, status, 200, clusterPatch)

	for _, loc := range []map[string]any{
		{"machineId": hostID, "cwd": "/work", "mode": "attached"},
		{"machineId": cluster, "cwd": "/workspace", "mode": "attached"},
	} {
		code, res := poolRequest(f.owner, "POST", "/api/v1/projects/"+projectID+"/locations", loc)
		expect(t, code, 201, res)
	}

	// Open parent session on hostID (triggers initial AccountPool sync on hostID).
	status, parentResp := poolRequest(f.owner, "POST", "/api/v1/sessions", map[string]any{
		"projectId": projectID,
		"machineId": hostID,
		"harnessId": "codex",
		"cwd":       "/work",
		"title":     "Lead Coordinator",
	})
	expect(t, status, 201, parentResp)
	parentID := parentResp["id"].(string)
	parentRec := s.store.state.Sessions[parentID]
	if parentRec.PendingPoolSwitch == nil {
		t.Fatal("expected initial pool switch on host")
	}
	ackPoolPush(t, f.f, hostID, hostToken, parentRec.PendingPoolSwitch.AccountSyncOpID)
	parentToken := runtimeTokenFor(t, f.f, hostID, hostToken, parentID)
	openCmd := poolPendingCommands(f.f, parentID)[0]
	if poolResult(t, f.f, hostID, hostToken, openCmd.ID, map[string]any{"ok": true}) != 200 {
		t.Fatal("host open receipt failed")
	}
	f.f.event(hostID, hostToken, parentID, f.f.key(), "native_session", map[string]any{"nativeSessionId": "native-lead"})
	f.f.event(hostID, hostToken, parentID, f.f.key(), "status", map[string]any{"status": "idle"})

	// Advance clock > heartbeatTTL while refreshing only hostID heartbeat; cluster has 0 workers but active relay!
	f.f.advance(2 * time.Minute)
	enableM1(f.f, hostID, hostToken, hostReport)
	relayMachine := s.store.state.Machines[f.machine].Machine
	f.f.request("POST", "/api/v1/machines/"+f.machine+"/heartbeat", f.token, "", map[string]any{
		"os": relayMachine.OS, "arch": relayMachine.Arch, "version": relayMachine.Version,
		"instanceId": relayMachine.InstanceID, "capacity": relayMachine.Capacity,
		"roots": relayMachine.Roots, "harnesses": relayMachine.Harnesses,
	})

	// 1) runtimeTargets must STILL expose the logical kubernetes_cluster and NEVER leak hidden workers.
	status, targetsResp := f.f.request("GET", "/api/v1/runtime/targets", parentToken, "", nil)
	expect(t, status, 200, targetsResp)
	targets := targetsResp["targets"].([]any)
	if len(targets) != 2 {
		t.Fatalf("expected 2 targets (host + elastic cluster), got %d: %+v", len(targets), targets)
	}

	// 2) Test Pool-backed delegation on a second stateful node (verifies PendingPoolSwitch attaches MessagePayload cleanly without NeedsClose).
	nodeB, nodeBToken, nodeBReport := accountMachine(t, f.owner)
	enableM1(f.f, nodeB, nodeBToken, nodeBReport)
	bindPool(t, f.owner, nodeB, pool)
	status, locRes := poolRequest(f.owner, "POST", "/api/v1/projects/"+projectID+"/locations", map[string]any{"machineId": nodeB, "cwd": "/work", "mode": "attached"})
	expect(t, status, 201, locRes)
	status, childPoolResp := f.f.request("POST", "/api/v1/runtime/sessions/start", parentToken, f.f.key(), map[string]any{
		"harnessId":        "codex",
		"machineId":        nodeB,
		"prompt":           "Build dual-stack DNS probe",
		"uncommittedPatch": "diff --git a/probe.js b/probe.js\n",
	})
	expect(t, status, 201, childPoolResp)
	if childPoolResp["routedCrossMachine"] != true {
		t.Fatalf("expected routedCrossMachine=true, got %+v", childPoolResp)
	}
	childPoolID := childPoolResp["session"].(map[string]any)["id"].(string)
	childPoolRec := s.store.state.Sessions[childPoolID]
	if childPoolRec.PendingPoolSwitch == nil || childPoolRec.PendingPoolSwitch.NeedsClose || childPoolRec.PendingPoolSwitch.MessagePayload == nil {
		t.Fatalf("expected clean pre_open PendingPoolSwitch with MessagePayload, got %+v", childPoolRec.PendingPoolSwitch)
	}
	for _, cmd := range poolPendingCommands(f.f, childPoolID) {
		if cmd.Type == "close" {
			t.Fatal("bogus close command queued for unopened delegated session")
		}
	}
	ackPoolPush(t, f.f, nodeB, nodeBToken, childPoolRec.PendingPoolSwitch.AccountSyncOpID)
	nodeBCmds := poolPendingCommands(f.f, childPoolID)
	if len(nodeBCmds) != 2 || nodeBCmds[0].Type != "open" || nodeBCmds[0].Payload["uncommittedPatch"] != "diff --git a/probe.js b/probe.js\n" || nodeBCmds[1].Type != "message" || nodeBCmds[1].Payload["text"] != "Build dual-stack DNS probe" {
		t.Fatalf("expected open (with uncommittedPatch) + message after pool sync, got %+v", nodeBCmds)
	}

	// 3) Cross-machine delegation from parent to 0-replica kubernetes_cluster with uncommittedPatch + AccountPool!
	status, clusterChildResp := f.f.request("POST", "/api/v1/runtime/sessions/start", parentToken, f.f.key(), map[string]any{
		"harnessId":        "codex",
		"machineId":        cluster,
		"prompt":           "Audit in ephemeral K8s pod",
		"uncommittedPatch": "diff --git a/audit.js b/audit.js\n",
	})
	expect(t, status, 201, clusterChildResp)
	clusterChildID := clusterChildResp["session"].(map[string]any)["id"].(string)
	clusterChild := s.store.state.Sessions[clusterChildID]
	if !clusterChild.WaitingClusterWorker || clusterChild.PendingClusterMessage == nil || clusterChild.Session.Status != "running" {
		t.Fatalf("expected cold-start cluster child to wait with PendingClusterMessage, got %+v", clusterChild)
	}

	// Bring up an ephemeral worker Pod; verify hidden worker is NOT leaked in runtimeTargets!
	workerToken := clusterFakeWorker(t, f, cluster, "worker-delegate-1")
	status, targetsAfterWorker := f.f.request("GET", "/api/v1/runtime/targets", parentToken, "", nil)
	expect(t, status, 200, targetsAfterWorker)
	for _, raw := range targetsAfterWorker["targets"].([]any) {
		if raw.(map[string]any)["machineId"] == "worker-delegate-1" {
			t.Fatal("hidden cluster worker leaked into runtimeTargets")
		}
	}

	// Assign waiting cluster session -> triggers AccountPool push to worker-delegate-1, then open + message!
	s.store.mu.Lock()
	next, err := cloneState(s.store.state)
	if err == nil {
		err = s.assignWaitingClusterSessions(&next, cluster)
	}
	if err == nil {
		err = s.saveRuntimeState(next)
	}
	s.store.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	clusterChild = s.store.state.Sessions[clusterChildID]
	if clusterChild.WorkerMachineID != "worker-delegate-1" || clusterChild.PendingPoolSwitch == nil {
		t.Fatalf("expected worker binding + pool switch, got %+v", clusterChild)
	}
	ackPoolPush(t, f.f, "worker-delegate-1", workerToken, clusterChild.PendingPoolSwitch.AccountSyncOpID)
	workerCmds := poolPendingCommands(f.f, clusterChildID)
	if len(workerCmds) != 2 || workerCmds[0].Type != "open" || workerCmds[0].Payload["uncommittedPatch"] != "diff --git a/audit.js b/audit.js\n" || workerCmds[1].Type != "message" || workerCmds[1].Payload["text"] != "Audit in ephemeral K8s pod" {
		t.Fatalf("expected open (with uncommittedPatch) + message on K8s worker, got %+v", workerCmds)
	}

	// Complete open receipt + turn on K8s worker -> verify cross-machine session_watch wakes parent on hostID!
	if poolResult(t, f.f, "worker-delegate-1", workerToken, workerCmds[0].ID, map[string]any{"ok": true}) != 200 {
		t.Fatal("worker open receipt rejected")
	}
	if poolResult(t, f.f, "worker-delegate-1", workerToken, workerCmds[1].ID, map[string]any{"ok": true}) != 200 {
		t.Fatal("worker message receipt rejected")
	}
	f.f.event("worker-delegate-1", workerToken, clusterChildID, f.f.key(), "status", map[string]any{"status": "running"})
	beforeHostCmds := len(poolPendingCommands(f.f, parentID))
	f.f.event("worker-delegate-1", workerToken, clusterChildID, f.f.key(), "status", map[string]any{"status": "idle"})
	afterHostCmds := poolPendingCommands(f.f, parentID)
	if len(afterHostCmds) <= beforeHostCmds || !strings.Contains(afterHostCmds[len(afterHostCmds)-1].Payload["text"].(string), "session_watch") || !strings.Contains(afterHostCmds[len(afterHostCmds)-1].Payload["text"].(string), clusterChildID) {
		t.Fatalf("expected cross-machine session_watch wakeup on parent, got %+v", afterHostCmds)
	}

	// 4) Verify runtimeCancel cleanly cancels a WaitingClusterWorker child without queuing raw interrupt.
	f.f.event(hostID, hostToken, parentID, f.f.key(), "status", map[string]any{"status": "idle"})
	// Mark worker-delegate-1 busy so next cluster child enters WaitingClusterWorker.
	f.f.event("worker-delegate-1", workerToken, clusterChildID, f.f.key(), "status", map[string]any{"status": "running"})
	status, cancelChildResp := f.f.request("POST", "/api/v1/runtime/sessions/start", parentToken, f.f.key(), map[string]any{
		"harnessId": "codex",
		"machineId": cluster,
		"prompt":    "Cancel before pod ready",
	})
	expect(t, status, 201, cancelChildResp)
	cancelChildID := cancelChildResp["session"].(map[string]any)["id"].(string)
	if !s.store.state.Sessions[cancelChildID].WaitingClusterWorker {
		t.Fatal("expected second cluster child to wait for worker")
	}
	status, cancelRes := f.f.request("POST", "/api/v1/runtime/sessions/"+cancelChildID+"/cancel", parentToken, f.f.key(), map[string]any{})
	expect(t, status, 200, cancelRes)
	if s.store.state.Sessions[cancelChildID].WaitingClusterWorker || s.store.state.Sessions[cancelChildID].Session.Status != "idle" || len(poolPendingCommands(f.f, cancelChildID)) != 0 {
		t.Fatalf("expected WaitingClusterWorker child to cancel cleanly without queued commands")
	}
}

func TestClusterSessionClearsStaleErrorStatusOnInboxRecovery(t *testing.T) {
	f, cluster := clusterFixture(t)
	workerToken := clusterFakeWorker(t, f, cluster, "worker-recover-1")
	s := f.f.server

	// 1) Create a session on the cluster (status=opening) and queue a message while opening.
	status, created := poolRequest(f.owner, "POST", "/api/v1/sessions", map[string]any{
		"machineId": cluster,
		"harnessId": "codex",
		"cwd":       "/workspace",
		"title":     "recover after open failure",
	})
	expect(t, status, 201, created)
	sid := created["id"].(string)

	status, queued := poolRequest(f.owner, "POST", "/api/v1/sessions/"+sid+"/messages", map[string]any{
		"text":        "Run review after retry",
		"queueIfBusy": true,
	})
	expect(t, status, 202, queued)
	if queued["queued"] != true {
		t.Fatalf("expected queued inbox message while opening, got %+v", queued)
	}

	// 2) Initial open fails (e.g. transient git clone timeout) -> transitions to error,
	//    which immediately pumps the inbox and dispatches a fresh open + message on the worker.
	openCmds := poolPendingCommands(f.f, sid)
	if len(openCmds) != 1 || openCmds[0].Type != "open" {
		t.Fatalf("expected initial open command, got %+v", openCmds)
	}
	if code := poolResult(t, f.f, "worker-recover-1", workerToken, openCmds[0].ID, map[string]any{"ok": false, "error": "git clone failed: signal: killed"}); code != 200 {
		t.Fatalf("unexpected open failure receipt code %d", code)
	}

	// Next worker heartbeat pumps the session inbox onto the recovered cluster worker.
	wMachine := s.store.state.Machines["worker-recover-1"].Machine
	hbCode, hbBody := f.f.request("POST", "/api/v1/machines/worker-recover-1/heartbeat", workerToken, "", map[string]any{
		"os": wMachine.OS, "arch": wMachine.Arch, "version": wMachine.Version,
		"instanceId": wMachine.InstanceID, "capacity": wMachine.Capacity,
		"roots": wMachine.Roots, "harnesses": wMachine.Harnesses,
	})
	expect(t, hbCode, 200, hbBody)

	// Session must have cleared stale error status so subsequent worker status events apply.
	rec := s.store.state.Sessions[sid]
	if rec.Session.Status != "running" || rec.Session.Error != "" {
		t.Fatalf("expected inbox recovery to clear stale error status, got status=%q error=%q", rec.Session.Status, rec.Session.Error)
	}

	recoveryCmds := poolPendingCommands(f.f, sid)
	if len(recoveryCmds) != 2 || recoveryCmds[0].Type != "open" || recoveryCmds[1].Type != "message" {
		t.Fatalf("expected recovery open + message commands, got %+v", recoveryCmds)
	}
	if code := poolResult(t, f.f, "worker-recover-1", workerToken, recoveryCmds[0].ID, map[string]any{"ok": true}); code != 200 {
		t.Fatalf("unexpected recovery open receipt code %d", code)
	}
	if code := poolResult(t, f.f, "worker-recover-1", workerToken, recoveryCmds[1].ID, map[string]any{"ok": true}); code != 200 {
		t.Fatalf("unexpected recovery message receipt code %d", code)
	}

	// 3) Worker runs and finishes the turn -> session must reach idle (not stay stuck on error).
	f.f.event("worker-recover-1", workerToken, sid, f.f.key(), "status", map[string]any{"status": "running"})
	f.f.event("worker-recover-1", workerToken, sid, f.f.key(), "status", map[string]any{"status": "idle"})
	status, got := poolRequest(f.owner, "GET", "/api/v1/sessions/"+sid, nil)
	expect(t, status, 200, got)
	if got["status"] != "idle" || (got["error"] != nil && got["error"] != "") {
		t.Fatalf("expected recovered session to end in idle with empty error, got status=%v error=%v", got["status"], got["error"])
	}
}
