package agentplatform

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func reviewClusterSession(t *testing.T, f *remoteFixture, cluster string) string {
	t.Helper()
	status, value := poolRequest(f.owner, "POST", "/api/v1/sessions", map[string]any{"machineId": cluster, "harnessId": "codex", "cwd": "/workspace", "title": "review"})
	expect(t, status, 201, value)
	return value["id"].(string)
}
func assertAcceptedCommandID(t *testing.T, status int, value map[string]any) string {
	t.Helper()
	expect(t, status, 202, value)
	id, _ := value["commandId"].(string)
	if id == "" || !safeID(id) {
		t.Fatalf("accepted message returned invalid commandId %q", id)
	}
	return id
}
func TestReviewDeferredMessageAlwaysHasCommandID(t *testing.T) {
	t.Run("cluster_worker", func(t *testing.T) {
		f, cluster := clusterFixture(t)
		id := reviewClusterSession(t, f, cluster)
		status, value := poolRequest(f.owner, "POST", "/api/v1/sessions/"+id+"/messages", map[string]any{"text": "saved for a new worker"})
		command := assertAcceptedCommandID(t, status, value)
		if !strings.HasPrefix(command, "deferred_") || !f.f.server.store.state.Sessions[id].WaitingClusterWorker {
			t.Fatal("missing deferred receipt")
		}
	})
	t.Run("slot_and_close", func(t *testing.T) {
		f, owner, machine, node, _, ids, _, first := livePoolReviewFixture(t)
		second := poolIdleSession(t, owner, machine, node)
		f.server.resources.state.AccountHealth[ids[0]] = AccountHealthState{Status: "auth_invalid"}
		status, value := poolRequest(owner, "POST", "/api/v1/sessions/"+first+"/messages", map[string]any{"text": "first turn"})
		assertAcceptedCommandID(t, status, value)
		status, value = poolRequest(owner, "POST", "/api/v1/sessions/"+second+"/messages", map[string]any{"text": "second turn"})
		command := assertAcceptedCommandID(t, status, value)
		if !strings.HasPrefix(command, "deferred_") || !f.server.store.state.Sessions[second].PendingPoolSwitch.WaitingForSlot {
			t.Fatal("slot waiter receipt")
		}
	})
}
func TestReviewBindSyncNowPreservesLiveSlotBarriers(t *testing.T) {
	for _, phase := range []string{"live", "close", "sync", "open"} {
		t.Run(phase, func(t *testing.T) {
			f, owner, machine, node, _, ids, pool, session := livePoolReviewFixture(t)
			if phase != "live" {
				f.server.resources.state.AccountHealth[ids[0]] = AccountHealthState{Status: "auth_invalid"}
				submitPoolReviewMessage(t, owner, session)
			}
			if phase == "sync" || phase == "open" {
				pending := ackPoolClose(t, f, machine, node, session)
				if phase == "open" {
					ackPoolPush(t, f, machine, node, pending.AccountSyncOpID)
				}
			}
			before := f.server.store.state.Sessions[session].PendingPoolSwitch
			closeID, syncID, openID := "", "", ""
			if before != nil {
				closeID, syncID, openID = before.CloseCommandID, before.AccountSyncOpID, before.OpenCommandID
			}
			pushes := pendingPoolPushes(f)
			replacement := newPool(t, owner, []string{ids[2]})
			status, value := poolRequest(owner, "POST", "/api/v1/account-pools/bind", map[string]any{"machineId": machine, "harnessId": "codex", "poolId": replacement, "syncNow": true})
			expect(t, status, 200, value)
			if value["deferred"] != true || f.server.store.state.AccountBindings[machine+":codex"].PoolID != replacement || replacement == pool || pendingPoolPushes(f) != pushes {
				t.Fatal("bind raced slot", value)
			}
			after := f.server.store.state.Sessions[session].PendingPoolSwitch
			if before != nil && (after == nil || after.CloseCommandID != closeID || after.AccountSyncOpID != syncID || after.OpenCommandID != openID) {
				t.Fatal("bind cancelled an in-flight switch")
			}

			if phase == "sync" || phase == "open" {
				if phase == "sync" {
					ackPoolPush(t, f, machine, node, syncID)
				}
				if f.server.store.state.Sessions[session].Session.Status == "error" {
					t.Fatal("deferred rebind aborted the existing turn")
				}
				commands := poolPendingCommands(f, session)
				for _, command := range commands {
					if poolResult(t, f, machine, node, command.ID, map[string]any{"ok": true}) != 200 {
						t.Fatal("deferred turn completion")
					}
				}
				f.event(machine, node, session, f.key(), "status", map[string]any{"status": "idle"})
				submitPoolReviewMessage(t, owner, session)
				pending := f.server.store.state.Sessions[session].PendingPoolSwitch
				if pending == nil || pending.CloseCommandID == "" || pending.AccountSyncOpID != "" || pendingPoolPushes(f) != 0 {
					t.Fatal("new binding bypassed next-turn close barrier")
				}
			}
			if phase == "close" {
				if poolResult(t, f, machine, node, closeID, map[string]any{"ok": true}) != 200 {
					t.Fatal("close receipt")
				}
				if pendingPoolPushes(f) != 1 {
					t.Fatal("credentials did not wait for close")
				}
			}
		})
	}
	t.Run("empty_slot_pushes", func(t *testing.T) {
		f, owner, _ := personalClients(t)
		machine, _, _ := accountMachine(t, owner)
		pool := newPool(t, owner, poolAccounts(t, owner, 1))
		status, value := poolRequest(owner, "POST", "/api/v1/account-pools/bind", map[string]any{"machineId": machine, "harnessId": "codex", "poolId": pool, "syncNow": true})
		expect(t, status, 202, value)
		if pendingPoolPushes(f) != 1 {
			t.Fatal("empty slot failed to sync")
		}
	})
}
func reviewReconcileReply(t *testing.T, f *remoteFixture, cluster, code, phase string) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- f.f.server.reconcileCluster(context.Background(), cluster) }()
	var request map[string]any
	for {
		request = remoteRead(t, f.node)
		if request["type"] == "run_operation" {
			break
		}
	}
	response := map[string]any{"type": "operation_result", "operationId": request["operationId"], "result": map[string]any{"phase": phase, "deleted": true}}
	if code != "" {
		delete(response, "result")
		response["errorCode"] = code
		response["message"] = "synthetic provisioning failure"
	}
	remoteWrite(t, f.node, response)
	select {
	case err := <-done:
		return err
	case <-time.After(3 * time.Second):
		t.Fatal("reconcile did not finish")
		return nil
	}
}
func assertProvisionFailure(t *testing.T, f *remoteFixture, id, want string) {
	t.Helper()
	r := f.f.server.store.state.Sessions[id]
	if r.WaitingClusterWorker || r.PendingClusterMessage != nil || r.Session.Status != want || !strings.HasPrefix(r.Session.Error, "K8s 弹性节点拉起失败：") {
		t.Fatalf("waiting session leaked: %+v", r)
	}
	errors, statuses := 0, 0
	for _, event := range r.Events {
		if event.Type == "error" {
			errors++
		}
		if event.Type == "status" && event.Data["status"] == want {
			statuses++
		}
	}
	if errors != 1 || statuses != 1 {
		t.Fatal("failure events missing or duplicated", errors, statuses)
	}
}
func TestReviewClusterProvisionFailureBudgetAndTimeout(t *testing.T) {
	for _, tc := range []struct {
		name, code, phase string
		attempts          int
	}{{"RBAC", "KUBERNETES_FORBIDDEN", "", 1}, {"Pod_failed", "", "Failed", 1}, {"transient_budget", "REMOTE_FAILED", "", 2}, {"disconnected_relay", "offline", "", 2}, {"enrollment_timeout", "", "Pending", 0}} {
		t.Run(tc.name, func(t *testing.T) {
			f, cluster := clusterFixture(t)
			id := reviewClusterSession(t, f, cluster)
			status, value := poolRequest(f.owner, "POST", "/api/v1/sessions/"+id+"/messages", map[string]any{"text": "pending first turn"})
			assertAcceptedCommandID(t, status, value)
			if tc.attempts == 0 {
				if err := reviewReconcileReply(t, f, cluster, "", "Pending"); err != nil {
					t.Fatal(err)
				}
				f.f.clock = f.f.clock.Add(91 * time.Second)
				if err := f.f.server.reconcileCluster(context.Background(), cluster); err == nil {
					t.Fatal("offline cleanup should report relay failure")
				}
			} else {
				for attempt := 1; attempt <= tc.attempts; attempt++ {
					var err error
					if tc.code == "offline" {
						if attempt == 1 {
							_ = f.node.CloseNow()
							clusterWaitDisconnect(t, f)
						}
						err = f.f.server.reconcileCluster(context.Background(), cluster)
					} else {
						err = reviewReconcileReply(t, f, cluster, tc.code, tc.phase)
					}
					if err == nil {
						t.Fatal("provision error was swallowed")
					}
					if attempt < tc.attempts && !f.f.server.store.state.Sessions[id].WaitingClusterWorker {
						t.Fatal("transient error exhausted budget early")
					}
				}
			}
			assertProvisionFailure(t, f, id, "error")
		})
	}
	t.Run("restored_session_interrupted", func(t *testing.T) {
		f, cluster := clusterFixture(t)
		id := reviewClusterSession(t, f, cluster)
		f.f.server.store.state.Sessions[id].Session.NativeSessionID = "previous-native"
		if err := reviewReconcileReply(t, f, cluster, "KUBERNETES_FORBIDDEN", ""); err == nil {
			t.Fatal("expected error")
		}
		assertProvisionFailure(t, f, id, "interrupted")
	})
}
func clusterWaitDisconnect(t *testing.T, f *remoteFixture) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if !f.f.server.remote.connected(f.machine, "instance-1") {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("relay did not disconnect")
}
func TestReviewProvisionFailureKeepsHealthyWorkInFlight(t *testing.T) {
	f, cluster := clusterFixture(t)
	id := reviewClusterSession(t, f, cluster)
	s := f.f.server
	st := &s.store.state
	m := st.Machines[cluster]
	m.Machine.ClusterStatus = &ClusterMachineStatus{}
	m.ClusterProvisioning = map[string]*clusterWorkerProvision{"failed": {Failed: true, LastError: "synthetic error"}, "healthy": {}}
	if err := s.failUnavailableClusterSessions(st, cluster); err != nil {
		t.Fatal(err)
	}
	if !st.Sessions[id].WaitingClusterWorker {
		t.Fatal("healthy provisioning was ignored")
	}
	delete(m.ClusterProvisioning, "healthy")
	clusterFakeWorker(t, f, cluster, "idle-worker")
	if err := s.failUnavailableClusterSessions(&s.store.state, cluster); err != nil {
		t.Fatal(err)
	}
	if !s.store.state.Sessions[id].WaitingClusterWorker {
		t.Fatal("idle worker was ignored")
	}
}
func TestReviewDeletedWorkersArePrunedAndArchiveProvenanceSurvives(t *testing.T) {
	f, cluster := clusterFixture(t)
	s := f.f.server
	accounts := poolAccounts(t, f.owner, 1)
	pool := newPool(t, f.owner, accounts)
	status, value := poolRequest(f.owner, "PATCH", "/api/v1/machines/"+cluster+"/cluster-config", map[string]any{"clusterConfig": map[string]any{"accountPoolIds": map[string]string{"codex": pool}}})
	expect(t, status, 200, value)
	clusterFakeWorker(t, f, cluster, "deleted-worker")
	id := reviewClusterSession(t, f, cluster)
	st := &s.store.state
	r := st.Sessions[id]
	r.Session.Status = "idle"
	r.Session.NativeSessionID = "preserved-native"
	r.Session.PlatformArchived = true
	r.Hibernated = true
	worker := st.Machines[r.WorkerMachineID]
	worker.Machine.Revoked = true
	worker.PodDeleted = true
	pruneDeletedClusterWorkers(st, cluster)
	if st.Machines["deleted-worker"] != nil || r.WorkerMachineID != "" || r.LastWorkerMachineID != "deleted-worker" || r.PendingPoolSwitch != nil || len(st.AccountBindings) != 0 || len(st.AccountSync) != 0 || len(st.Commands) != 0 {
		t.Fatal("deleted worker left durable references")
	}
	clusterFakeWorker(t, f, cluster, "replacement-worker")
	if !s.bindClusterWorker(&s.store.state, s.store.state.Sessions[id]) {
		t.Fatal("replacement not assigned")
	}
	r = s.store.state.Sessions[id]
	if !r.NeedsArchiveRestore || !r.AllowNativeIDReset || r.Session.MachineID != cluster {
		t.Fatal("pruning lost archive restore provenance")
	}
	template := *s.store.state.Machines["replacement-worker"]
	baseline := len(s.store.state.Machines)
	for i := 0; i < 1100; i++ {
		copy := template
		copy.Machine.ID = fmt.Sprintf("worker-gc-%04d", i)
		copy.WorkerID = copy.Machine.ID
		copy.Machine.Revoked = true
		copy.PodDeleted = true
		s.store.state.Machines[copy.Machine.ID] = &copy
		pruneDeletedClusterWorkers(&s.store.state, cluster)
	}
	if len(s.store.state.Machines) != baseline {
		t.Fatal("scaling cycles leaked machine quota")
	}
	if err := validateState(s.store.state); err != nil {
		t.Fatal("prune invalidated persisted state", err)
	}
}
func TestReviewClusterInspectionCancelTargetsWorkerAndChecksInstance(t *testing.T) {
	f, cluster := clusterFixture(t)
	clusterFakeWorker(t, f, cluster, "inspect-worker")
	for _, fresh := range []bool{true, false} {
		status, value := poolRequest(f.owner, "POST", "/api/v1/machines/"+cluster+"/harnesses/codex/inspect", map[string]any{"kind": "catalog", "cwd": "/workspace"})
		expect(t, status, 202, value)
		id := value["operation"].(map[string]any)["id"].(string)
		if !fresh {
			f.f.server.store.state.Machines["inspect-worker"].Machine.InstanceID = "restarted-instance"
		}
		status, value = poolRequest(f.owner, "POST", "/api/v1/operations/"+id+"/cancel", map[string]any{})
		if !fresh {
			expect(t, status, 409, value)
			continue
		}
		expect(t, status, 202, value)
		found := false
		for _, command := range poolPendingCommands(f.f, "") {
			if command.Type == "inspect_cancel" {
				found = true
				if command.MachineID != "inspect-worker" || command.Payload["inspectionId"] != id {
					t.Fatal("cancel routed to logical cluster", command)
				}
			}
		}
		if !found {
			t.Fatal("cancel command missing")
		}
	}
}

func TestReviewProvisionFailureDeliversSessionWatch(t *testing.T) {
	f, cluster := clusterFixture(t)
	target := reviewClusterSession(t, f, cluster)
	machine, node, _ := accountMachine(t, f.owner)
	watcher := poolIdleSession(t, f.owner, machine, node)
	s := f.f.server
	s.store.state.Machines[machine].Machine.AIBRuntime = true
	s.store.state.Sessions[watcher].Session.Status = "running"
	s.store.state.Sessions[target].Watches = []SessionWatch{{WatcherSessionID: watcher, CreatedAt: f.f.clock}}
	if err := reviewReconcileReply(t, f, cluster, "KUBERNETES_FORBIDDEN", ""); err == nil {
		t.Fatal("expected provisioning failure")
	}
	if len(s.store.state.Sessions[target].Watches) != 0 {
		t.Fatal("terminal provision failure did not consume watches")
	}
	inbox := s.store.state.Sessions[watcher].Inbox
	if len(inbox) != 1 || inbox[0].Kind != "session_watch" || !strings.Contains(inbox[0].Text, "error") {
		t.Fatal("parent did not receive failure wakeup", inbox)
	}
}

func TestReviewProvisionTimeoutAlsoBoundsUnresponsiveRelay(t *testing.T) {
	f, cluster := clusterFixture(t)
	id := reviewClusterSession(t, f, cluster)
	if err := reviewReconcileReply(t, f, cluster, "", "Pending"); err != nil {
		t.Fatal(err)
	}
	s := f.f.server
	start := time.Now()
	s.store.mu.Lock()
	for _, p := range s.store.state.Machines[cluster].ClusterProvisioning {
		p.CreatedAt = f.f.clock.Add(-89800 * time.Millisecond)
	}
	s.now = func() time.Time { return f.f.clock.Add(time.Since(start)) }
	s.store.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := s.reconcileCluster(ctx, cluster); err == nil {
		t.Fatal("unresponsive relay did not fail")
	}
	if time.Since(start) >= 750*time.Millisecond {
		t.Fatal("relay request exceeded the remaining provisioning budget")
	}
	assertProvisionFailure(t, f, id, "error")
}

func TestReviewRevokedInternalWorkerCanBeGarbageCollected(t *testing.T) {
	f, cluster := clusterFixture(t)
	clusterFakeWorker(t, f, cluster, "revoked-worker")
	id := reviewClusterSession(t, f, cluster)
	status, value := poolRequest(f.owner, "POST", "/api/v1/machines/revoked-worker/revoke", map[string]any{})
	expect(t, status, 200, value)
	r := f.f.server.store.state.Sessions[id]
	if !r.Hibernated || r.Session.Status != "interrupted" {
		t.Fatal("revoked internal worker left a live session")
	}
	if err := reviewReconcileReply(t, f, cluster, "", ""); err != nil {
		t.Fatal(err)
	}
	if f.f.server.store.state.Machines["revoked-worker"] != nil || f.f.server.store.state.Sessions[id].WorkerMachineID != "" {
		t.Fatal("revoked worker leaked machine quota")
	}
}
