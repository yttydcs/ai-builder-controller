package agentplatform

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func testCatalog() *InspectResult {
	opt := InspectConfigOption{ID: "reasoning_effort", Name: "Thinking", Category: "thought_level", Type: "select", CurrentValue: "deep", Options: []InspectConfigChoice{{Value: "deep", Name: "Deep"}}}
	return &InspectResult{Kind: "catalog", HarnessKey: "codex-app-server:codex", DefaultModelID: "m1",
		Capabilities: InspectCapabilities{Models: true, ModelSelection: true}, Models: []InspectModel{{ID: "m1", Name: "Model 1", ConfigOptions: []InspectConfigOption{opt}}, {ID: "m2", Name: "Model 2", IsDefault: true}}, Catalog: &InspectCatalogState{State: "ready", ModelID: "m2"}}
}

func TestCatalogArchitectureLastGood(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 4)
	report["sessionConfig"] = true
	enableV2(f, machine, node, report)
	path := "/api/v1/machines/" + machine + "/harnesses/codex/inspect"
	projectFor := func(name, cwd string) string {
		t.Helper()
		status, value := f.request("POST", "/api/v1/projects", ownerToken, f.key(), map[string]any{"name": name})
		expect(t, status, 201, value)
		id := value["id"].(string)
		status, value = f.request("POST", "/api/v1/projects/"+id+"/locations", ownerToken, f.key(), map[string]any{"machineId": machine, "cwd": cwd})
		expect(t, status, 201, value)
		return id
	}
	project, cwd := projectFor("Project One", "/work/one"), "/work/one"
	request := func(model, policy string, want int) map[string]any {
		t.Helper()
		status, value := f.request("POST", path, ownerToken, f.key(), map[string]any{"kind": "catalog", "cwd": cwd, "projectId": project, "modelId": model, "refreshPolicy": policy})
		expect(t, status, want, value)
		return value["operation"].(map[string]any)
	}
	ack := func(id string, result *InspectResult) {
		t.Helper()
		status, value := f.request("POST", "/api/v1/machines/"+machine+"/commands/"+id+"/result", node, "", map[string]any{"ok": result != nil, "data": result})
		expect(t, status, 200, value)
	}
	base := testCatalog()
	base.Tokens = []InspectToken{{ID: "cwd-token", Name: "Local skill", Kind: "skill", Prefix: "$", InsertText: "$local"}}
	ack(request("", "force", 202)["id"].(string), base)
	key := catalogKey(machine, "codex")
	original := f.server.store.state.CatalogRecords[key].Snapshot
	if original.DefaultModelID != "m1" || !original.Models[0].IsDefault || original.Models[1].IsDefault || original.Models[0].ConfigOptions[0].CurrentValue != "deep" || len(original.Tokens) != 0 {
		t.Fatal("unsafe or incomplete projection", original)
	}
	for _, state := range []string{"unloaded", "stale", "failed"} {
		id := request("", "force", 202)["id"].(string)
		result := testCatalog()
		result.Models[0].Name = "Do not cache"
		result.Catalog.State = state
		if state == "failed" {
			result = nil
		}
		ack(id, result)
		st := f.server.store.state
		record := st.CatalogRecords[key]
		if record.Revision != 1 || !reflect.DeepEqual(original, record.Snapshot) || st.Operations[id].Operation.Result.Catalog.State != "stale" {
			t.Fatalf("%s hid or overwrote lastGood", state)
		}
	}
	probe := testCatalog()
	probe.Models = []InspectModel{{ID: "m2", Name: "Do not replace this name", ConfigOptions: []InspectConfigOption{}}}
	probe.DefaultModelID = ""
	ack(request("m2", "auto", 202)["id"].(string), probe)
	f.restart()
	project, cwd = projectFor("Project Two", "/work/two"), "/work/two"
	result := request("m2", "auto", 200)["result"].(map[string]any)
	models := result["models"].([]any)
	if len(models) != 2 || models[1].(map[string]any)["name"] != "Model 2" || models[1].(map[string]any)["configOptions"] == nil || result["tokens"] != nil {
		t.Fatal(result)
	}
	id := request("", "force", 202)["id"].(string)
	f.server.store.mu.Lock()
	f.server.store.state.Operations[id].OwnerID = "removed-user"
	f.server.store.mu.Unlock()
	ack(id, testCatalog())
	if f.server.store.state.Operations[id].Operation.Status != "failed" || f.server.store.state.CatalogRecords[key].Revision != 2 {
		t.Fatal("unauthorized completion wrote the cache")
	}
}

func TestCatalogArchitectureObservation(t *testing.T) {
	f := setup(t)
	machine, node, _ := f.machine("linux", 4)
	status, value := f.request("POST", "/api/v1/sessions", ownerToken, f.key(), map[string]any{"machineId": machine, "harnessId": "codex", "cwd": "/work", "title": "Session"})
	expect(t, status, 201, value)
	id := value["id"].(string)
	result := testCatalog()
	input := map[string]any{"harnessKey": result.HarnessKey, "defaultModelId": result.DefaultModelID, "capabilities": result.Capabilities, "models": result.Models, "fetchedAt": f.clock.Format(time.RFC3339Nano)}
	input["openId"] = f.server.store.state.Sessions[id].CatalogOpenID
	path := "/api/v1/machines/" + machine + "/sessions/" + id + "/catalog-observed"
	for _, receipt := range []string{"observe", "observe", "observe-repeated-content"} {
		status, value := f.request("POST", path, node, "", IncomingEvent{Type: "catalog_observed", EventID: receipt, Data: input})
		expect(t, status, 200, value)
		if value["dropped"] != false {
			t.Fatal(value)
		}
	}
	f.restart()
	st := &f.server.store.state
	session := st.Sessions[id]
	view := publicMachine(st, session.Session.OwnerID, st.Machines[machine].Machine)
	h, _ := findHarness(view, "codex")
	if h.CatalogRevision != 1 || len(session.Events) != 0 || len(session.EventHashes) != 2 {
		t.Fatal("observation was not persisted idempotently", h.CatalogRevision, session.Events, session.EventHashes)
	}
}

func TestCatalogArchitectureColdCluster(t *testing.T) {
	f, id := clusterFixture(t)
	s := f.f.server
	path := "/api/v1/machines/" + id + "/harnesses/codex/inspect"
	query := map[string]any{"kind": "catalog", "cwd": "/workspace", "refreshPolicy": "auto"}
	status, value := f.owner.request("POST", path, query)
	expect(t, status, 200, value)
	meta := value["operation"].(map[string]any)["result"].(map[string]any)["catalog"].(map[string]any)
	if meta["activity"] != "awaiting_worker" || s.store.state.Machines[id].CatalogWarmupUntil != nil {
		t.Fatal("implicit warmup", meta)
	}
	if err := s.saveCatalogResult(&s.store.state, id, "codex", "", testCatalog(), 0); err != nil {
		t.Fatal(err)
	}
	status, value = f.owner.request("POST", path, query)
	expect(t, status, 200, value)
	result := value["operation"].(map[string]any)["result"].(map[string]any)
	if result["catalog"].(map[string]any)["modelId"] != "m1" || result["configOptions"].([]any)[0].(map[string]any)["currentValue"] != "deep" {
		t.Fatal(result)
	}
	query["modelId"], query["warmCluster"], query["refreshPolicy"] = "m2", true, "force"
	status, value = f.owner.request("POST", path, query)
	expect(t, status, 200, value)
	result = value["operation"].(map[string]any)["result"].(map[string]any)
	if len(result["models"].([]any)) != 2 || result["catalog"].(map[string]any)["activity"] != "awaiting_worker" {
		t.Fatal(result)
	}
	if s.clusterMachineView(&s.store.state, s.store.state.Machines[id]).ClusterStatus.DesiredReplicas != 1 {
		t.Fatal("missing warmup demand")
	}
	r := httptest.NewRequest(http.MethodPost, "http://controller.example.test"+path, nil)
	r.SetPathValue("id", id)
	r.SetPathValue("harnessId", "codex")
	withActor(r, principal{UserID: f.other.userID})
	raw, _ := json.Marshal(query)
	if _, _, err := s.inspect(&s.store.state, r, raw); err == nil || err.(*apiError).status != 403 {
		t.Fatal("non-owner warmup", err)
	}
}

func TestCatalogArchitectureProbeAndQuota(t *testing.T) {
	f, cluster := clusterFixture(t)
	s := f.f.server
	node := clusterFakeWorker(t, f, cluster, "worker-a")
	clusterFakeWorker(t, f, cluster, "worker-b")
	st := &s.store.state
	const account, pool = "account-fixture", "pool-fixture"
	hash := digest([]byte("fixture payload fingerprint"))
	s.resources.state.Records[account] = personalResource{ID: account, Kind: "subscription_account", OwnerID: f.owner.userID, Version: 1,
		Subscription: &subscriptionAccount{Provider: "codex", HasPayload: true, PayloadHash: hash}}
	s.resources.state.AccountPools[pool] = AccountPool{ID: pool, OwnerID: f.owner.userID, Provider: "codex", AccountIDs: []string{account, "another-account"}, Strategy: "round_robin"}
	st.Machines[cluster].Machine.ClusterConfig.AccountPoolIDs = map[string]string{"codex": pool}
	st.AccountBindings = map[string]*MachineAccountBinding{"worker-a:codex": {MachineID: "worker-a", HarnessID: "codex", Vendor: "codex",
		CloudAccountID: "expired-account", CloudAccountVersion: 1, SyncedPayloadHash: hash, UpdatedAt: f.f.clock}}
	path := "/api/v1/machines/" + cluster + "/harnesses/codex/inspect"
	status, value := f.owner.request("POST", path, map[string]any{"kind": "catalog", "cwd": "/workspace"})
	expect(t, status, 202, value)
	id := value["operation"].(map[string]any)["id"].(string)
	w := st.Machines["worker-a"]
	lease := w.CatalogProbeLease
	if lease == nil || lease.InspectionID != id || lease.Payload == nil || s.resources.state.AccountPools[pool].RoundRobinCursor != 0 {
		t.Fatal("probe did not reserve Worker or advanced the pool cursor")
	}
	pending := &sessionRecord{Session: Session{ID: "waiting-fixture", MachineID: cluster, HarnessID: "codex"}}
	if s.bindClusterWorker(st, pending) && pending.WorkerMachineID == "worker-a" {
		t.Fatal("session took leased Worker")
	}
	if _, _, err := s.accountSyncMachine(st, f.owner.userID, "worker-a", "codex"); err == nil {
		t.Fatal("manual sync took leased Worker")
	}
	f.f.clock = f.f.clock.Add(70 * time.Second)
	now := f.f.clock
	for _, name := range []string{"worker-a", "worker-b"} {
		st.Machines[name].Machine.LastSeen = now
		st.Machines[name].LastActiveAt = now
	}
	st.Machines["worker-a"].LastActiveAt = now.Add(-70 * time.Second)
	if err := s.reconcileCluster(context.Background(), cluster); err != nil {
		t.Fatal(err)
	}
	if st.Machines["worker-a"].CatalogProbeLease == nil || st.Machines["worker-a"].Machine.Revoked {
		t.Fatal("reconcile reclaimed leased Worker")
	}
	accountAck(t, f.f, "worker-a", node, lease.SyncID, AccountSyncResult{Action: "push", Vendor: "codex", Supported: true, Applied: true,
		BackupID: "backup-fixture", AccountID: account, AccountVersion: 1, State: accountState(f.f, "codex", hash)})
	if st.Machines["worker-a"].CatalogProbeLease == nil || st.Machines["worker-a"].CatalogProbeLease.Payload != nil || st.Commands[len(st.Commands)-1].Command.ID != id {
		t.Fatalf("local push ACK did not dispatch inspect: lease=%+v sync=%+v inspect=%+v", st.Machines["worker-a"].CatalogProbeLease, st.AccountSync[lease.SyncID].Operation, st.Operations[id].Operation)
	}
	if code := poolResult(t, f.f, "worker-a", node, id, map[string]any{"ok": true, "data": testCatalog()}); code != 200 {
		t.Fatal(code)
	}
	if st.Machines["worker-a"].CatalogProbeLease != nil {
		t.Fatal("inspection leaked lease")
	}

	h, _ := findHarness(st.Machines[cluster].Machine, "codex")
	if w, live := s.catalogQueryWorker(st, st.Machines[cluster], h, "", ""); w == nil || w.Machine.ID != "worker-a" || live {
		t.Fatal("did not route to ready credentials")
	}
	second := st.Machines["worker-b"]
	if second == nil {
		clusterFakeWorker(t, f, cluster, "worker-b")
		second = st.Machines["worker-b"]
	}
	second.Machine.Revoked, second.Machine.Online, second.Draining = false, true, false
	st.Sessions["session-fixture"] = &sessionRecord{WorkerMachineID: "worker-b", InstanceID: second.Machine.InstanceID,
		Session: Session{MachineID: cluster, HarnessID: "codex", Status: "closed", NativeSessionID: "native"}}
	if w, _ := s.catalogQueryWorker(st, st.Machines[cluster], h, "", "session-fixture"); w == nil || w.Machine.ID != "worker-a" {
		t.Fatal("routed to closed session")
	}
	st.Sessions["session-fixture"].Session.Status = "idle"
	if w, live := s.catalogQueryWorker(st, st.Machines[cluster], h, "", "session-fixture"); w == nil || w.Machine.ID != "worker-b" || !live {
		t.Fatal("live session affinity lost")
	}
	delete(st.Sessions, "session-fixture")

	quotaPath := "/api/v1/machines/worker-a/account-quota"
	input := map[string]any{"harnessId": "codex", "accountId": account, "payloadHash": hash, "bindingGeneration": lease.SyncID, "plan": "Fixture", "checkedAt": now.UTC().Format(time.RFC3339Nano),
		"quotas": []NativeAccountQuota{{ID: "fixture-window", Name: "Example", UsedPercent: 25, ResetsAt: now.Add(time.Hour).UTC().Format(time.RFC3339Nano)}}}
	status, value = f.f.request("POST", quotaPath, node, "", input)
	expect(t, status, 200, value)
	meta := s.resources.state.Records[account].Subscription
	if value["applied"] != true || meta.LastQuota == nil || meta.LastQuota.Quotas[0].UsedPercent != 25 || meta.QuotaCheckedAt == nil || meta.Plan != "Fixture" {
		t.Fatal("quota report did not update account", value)
	}
	// A→B→A has the same account and hash, but a different successful push.
	st.AccountBindings["worker-a:codex"].BindingGeneration = "newer-push"
	input["checkedAt"], input["plan"] = now.Add(time.Second).UTC().Format(time.RFC3339Nano), "Stale"
	status, value = f.f.request("POST", quotaPath, node, "", input)
	expect(t, status, 200, value)
	if value["applied"] != false || s.resources.state.Records[account].Subscription.Plan != "Fixture" {
		t.Fatal("obsolete quota report updated account")
	}
}

func TestCatalogReviewObservationDropDoesNotAffectEventsOrACK(t *testing.T) {
	f := setup(t)
	machine, node, _ := f.machine("linux", 4)
	id, _ := f.open(machine, "/work")
	session := f.server.store.state.Sessions[id]
	for i := 0; i < maxCatalogEventsPerSession; i++ {
		session.EventHashes[fmt.Sprintf("observation-%d", i)] = digest([]byte("fixture receipt"))
	}
	origin := "/api/v1/machines/" + machine + "/sessions/" + id
	status, value := f.request("POST", origin+"/catalog-observed", node, "", IncomingEvent{EventID: "overflow", Type: "catalog_observed"})
	expect(t, status, 200, value)
	if value["dropped"] != true {
		t.Fatal(value)
	}
	f.event(machine, node, id, "old-fifo-observation", "catalog_observed", nil)
	f.event(machine, node, id, "native-ready", "status", map[string]any{"status": "idle"})
	if code := poolResult(t, f, machine, node, session.CatalogOpenID, map[string]any{"ok": true}); code != 200 {
		t.Fatal(code)
	}
	if events := f.server.store.state.Sessions[id].Events; len(events) != 1 || events[0].EventID != "native-ready" {
		t.Fatal(events)
	}
}

func TestCatalogReviewUnknownProbeBindingIsolated(t *testing.T) {
	for _, phase := range []string{"failed", "expired", "cancelled", "inspect-in-flight"} {
		t.Run(phase, func(t *testing.T) {
			s := &Server{now: time.Now}
			st := emptyState()
			now := time.Now()
			w := &machineRecord{Machine: Machine{ID: "worker", InstanceID: "live-instance", Online: true}, HiddenClusterID: "cluster"}
			st.Machines["worker"] = w
			st.Machines["cluster"] = &machineRecord{Machine: Machine{ID: "cluster"}}
			st.Operations["inspection"] = &operationRecord{Operation: Operation{ID: "inspection", Status: "pending", ExpiresAt: now.Add(time.Minute)}}
			hash := digest([]byte("fixture payload"))
			sync := &accountSyncRecord{InstanceID: "live-instance", PayloadHash: hash, Operation: AccountSyncOperation{ID: "push", Status: phase, HarnessID: "codex", AccountID: "acct", AccountVersion: 1}}
			st.AccountSync = map[string]*accountSyncRecord{"push": sync}
			w.CatalogProbeLease = &catalogProbeLease{InspectionID: "inspection", SyncID: "push", InstanceID: "live-instance", ExpiresAt: now.Add(time.Minute), Payload: map[string]any{}}
			if phase == "inspect-in-flight" {
				sync.Operation.Status = "succeeded"
				sync.Operation.Result = &AccountSyncResult{Supported: true, Applied: true, State: &MachineAccountState{LocalPayloadHash: hash}}
				st.AccountBindings = map[string]*MachineAccountBinding{"worker:codex": {CloudAccountID: "acct", CloudAccountVersion: 1, SyncedPayloadHash: hash, BindingGeneration: "push"}}
				w.CatalogProbeLease.Payload = nil
				st.Commands = append(st.Commands, &commandRecord{Command: Command{ID: "inspection", MachineID: "worker"}, InstanceID: "live-instance"})
				s.endCatalogProbe(&st, w, "cancelled", "fixture cancellation")
			} else {
				s.expireCatalogProbes(&st)
			}
			if !w.Draining || !w.Machine.Revoked || w.CatalogProbeLease != nil || st.Operations["inspection"].Operation.Status == "pending" {
				t.Fatal("unconfirmed Worker became schedulable")
			}
		})
	}
}

func TestCatalogReviewOldGenerationAndStickyFailure(t *testing.T) {
	f := setup(t)
	s := f.server
	machine, _, _ := f.machine("linux", 4)
	st := &s.store.state
	harness := "codex"
	key := catalogKey(machine, harness)
	if err := s.saveCatalogResult(st, machine, harness, "", testCatalog(), 0); err != nil {
		t.Fatal(err)
	}
	id, _ := f.open(machine, "/work")
	old := &operationRecord{OwnerID: st.Machines[machine].Machine.OwnerID, Cwd: "/work", Operation: Operation{MachineID: machine, HarnessID: harness, Kind: "catalog"}, CatalogForce: true}
	invalidateCatalog(st, machine, harness)
	if err := s.saveCatalogResult(st, machine, harness, "", testCatalog(), 0); err != nil {
		t.Fatal(err)
	}
	bad := testCatalog()
	bad.Models[0].Name = "Retired result"
	if err := s.publishInspection(st, old, bad); err != nil {
		t.Fatal(err)
	}
	if st.CatalogRecords[key].Snapshot.Models[0].Name != "Model 1" {
		t.Fatal("retired operation wrote after revalidation")
	}
	session := st.Sessions[id]
	input := map[string]any{"openId": session.CatalogOpenID, "harnessKey": bad.HarnessKey, "capabilities": bad.Capabilities, "models": bad.Models, "fetchedAt": f.clock.Format(time.RFC3339Nano)}
	if err := s.observeSessionCatalog(st, session, IncomingEvent{Type: "catalog_observed", EventID: "late", Data: input}); err == nil {
		t.Fatal("retired native session observation accepted")
	}
	failure := &InspectResult{Kind: "catalog", Catalog: &InspectCatalogState{State: "unloaded", ErrorCode: "timeout", Error: "Fixture timeout"}}
	old.CatalogGen = catalogGeneration(st, machine, harness)
	if err := s.publishInspection(st, old, failure); err != nil {
		t.Fatal(err)
	}
	projection := projectCatalog(st.CatalogRecords[key], "", "idle", "")
	if projection.Catalog.State != "stale" || projection.Catalog.Activity != "failed" || projection.Catalog.ErrorCode != "timeout" {
		t.Fatal(projection.Catalog)
	}
	projection = projectCatalog(st.CatalogRecords[key], "", "awaiting_worker", "Fixture unavailable")
	if projection.Catalog.State != "stale" || projection.Catalog.ErrorCode != "timeout" || projection.Catalog.Error == "" {
		t.Fatal(projection.Catalog)
	}
}

func TestCatalogReviewReadinessAvailableToProjectMembers(t *testing.T) {
	f, cluster := clusterFixture(t)
	s := f.f.server
	st := &s.store.state
	view := func() Machine {
		return publicMachine(st, f.other.userID, s.clusterMachineView(st, st.Machines[cluster]))
	}
	revision := func() uint64 {
		machine := view()
		if machine.ClusterStatus != nil {
			t.Fatal("worker metadata leaked to another member")
		}
		h, _ := findHarness(machine, "codex")
		return h.ReadinessRevision
	}
	cold := revision()
	clusterFakeWorker(t, f, cluster, "worker-a")
	online := revision()
	if online == cold {
		t.Fatal("worker online did not change readiness")
	}
	st.AccountBindings = map[string]*MachineAccountBinding{"worker-a:codex": {HarnessID: "codex", MachineID: "worker-a", CloudAccountID: "a", BindingGeneration: "push-a"}}
	first := revision()
	st.AccountBindings["worker-a:codex"].CloudAccountID = "b"
	if online == first || revision() == first {
		t.Fatal("binding identity did not change readiness")
	}
}

func TestCatalogReviewRejectsCorruptPersistedGeneration(t *testing.T) {
	f := setup(t)
	machine, _, _ := f.machine("linux", 4)
	st := f.server.store.state
	st.Operations["inspection"] = &operationRecord{Operation: Operation{ID: "inspection", MachineID: machine, HarnessID: "codex", Kind: "catalog", Status: "pending", CreatedAt: f.clock, ExpiresAt: f.clock.Add(time.Minute)}, OwnerID: st.Machines[machine].Machine.OwnerID, Cwd: "/work", CatalogGen: 7}
	raw, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "corrupt-state.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if store, err := openStore(path, ownerToken); err == nil || !strings.Contains(err.Error(), "persisted catalog inspection metadata") {
		if store != nil {
			_ = store.close()
		}
		t.Fatalf("expected a generation validation error, got %v", err)
	}
}

func TestCatalogReviewConcurrentLiveViewsDoNotRewriteSharedCatalog(t *testing.T) {
	f, cluster := clusterFixture(t)
	s := f.f.server
	st := &s.store.state
	workers := []string{"worker-a", "worker-b"}
	nodes := []string{clusterFakeWorker(t, f, cluster, workers[0]), clusterFakeWorker(t, f, cluster, workers[1])}
	sessions := []string{}
	for i := range workers {
		status, value := f.owner.request("POST", "/api/v1/sessions", map[string]any{"machineId": cluster, "harnessId": "codex", "cwd": "/workspace", "title": "Fixture session"})
		expect(t, status, 201, value)
		id := value["id"].(string)
		sessions = append(sessions, id)
		if st.Sessions[id].WorkerMachineID != workers[i] {
			t.Fatal("fixture expected worker affinity")
		}
		f.f.event(workers[i], nodes[i], id, fmt.Sprintf("native-%d", i), "native_session", map[string]any{"nativeSessionId": "fixture-native"})
		f.f.event(workers[i], nodes[i], id, fmt.Sprintf("idle-%d", i), "status", map[string]any{"status": "idle"})
	}
	path := "/api/v1/machines/" + cluster + "/harnesses/codex/inspect"
	for i := 0; i < 3; i++ {
		for n, id := range sessions {
			status, value := f.owner.request("POST", path, map[string]any{"kind": "catalog", "cwd": "/workspace", "sessionId": id})
			expect(t, status, 202, value)
			op := value["operation"].(map[string]any)["id"].(string)
			data := testCatalog()
			data.Models[0].Name = fmt.Sprintf("Account %d model", n)
			if code := poolResult(t, f.f, workers[n], nodes[n], op, map[string]any{"ok": true, "data": data}); code != 200 {
				t.Fatal(code)
			}
			if st.Operations[op].Operation.Result.Models[0].Name != data.Models[0].Name {
				t.Fatal("live view lost its session-specific result")
			}
		}
	}
	record := st.CatalogRecords[catalogKey(cluster, "codex")]
	if record.Revision != 1 || record.Snapshot.Models[0].Name != "Account 0 model" {
		t.Fatal("different account catalogs rewrote the shared revision")
	}
}

func TestCatalogReviewOnlineCwdLoadsLocalTokensAndKeepsStaleStatus(t *testing.T) {
	f := setup(t)
	s := f.server
	id, node, report := f.machine("linux", 4)
	report["sessionConfig"] = true
	enableV2(f, id, node, report)
	st := &s.store.state
	if err := s.saveCatalogResult(st, id, "codex", "", testCatalog(), 0); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/machines/" + id + "/harnesses/codex/inspect"
	input := map[string]any{"kind": "catalog", "cwd": "/work/local", "refreshPolicy": "auto"}
	status, value := f.request("POST", path, ownerToken, f.key(), input)
	expect(t, status, 202, value)
	op := value["operation"].(map[string]any)["id"].(string)
	data := testCatalog()
	data.Tokens = []InspectToken{{ID: "cwd-token", Name: "Local skill", Kind: "skill", Prefix: "$", InsertText: "$local"}}
	if code := poolResult(t, f, id, node, op, map[string]any{"ok": true, "data": data}); code != 200 {
		t.Fatal(code)
	}
	failed := &InspectResult{Kind: "catalog", Catalog: &InspectCatalogState{State: "unloaded", ErrorCode: "timeout", Error: "Fixture timeout"}}
	if err := s.saveCatalogResult(st, id, "codex", "", failed, 0); err != nil {
		t.Fatal(err)
	}
	status, value = f.request("POST", path, ownerToken, f.key(), input)
	expect(t, status, 200, value)
	inspection := value["operation"].(map[string]any)["result"].(map[string]any)
	if len(inspection["tokens"].([]any)) != 1 || inspection["catalog"].(map[string]any)["state"] != "stale" || inspection["catalog"].(map[string]any)["errorCode"] != "timeout" {
		t.Fatal(inspection)
	}
	input["cwd"] = "/work/another"
	status, value = f.request("POST", path, ownerToken, f.key(), input)
	expect(t, status, 202, value)
}

func TestCatalogReviewCloudVersionChangeAfterProbePushIsolatesWorker(t *testing.T) {
	f, cluster := clusterFixture(t)
	s := f.f.server
	node := clusterFakeWorker(t, f, cluster, "worker-a")
	st := &s.store.state
	hash := digest([]byte("fixture payload"))
	const account, pool = "probe-account", "probe-pool"
	s.resources.state.Records[account] = personalResource{ID: account, Kind: "subscription_account", OwnerID: f.owner.userID, Version: 1,
		Subscription: &subscriptionAccount{Provider: "codex", HasPayload: true, PayloadHash: hash}}
	s.resources.state.AccountPools[pool] = AccountPool{ID: pool, OwnerID: f.owner.userID, Provider: "codex", AccountIDs: []string{account}, Strategy: "round_robin"}
	st.Machines[cluster].Machine.ClusterConfig.AccountPoolIDs = map[string]string{"codex": pool}
	status, value := f.owner.request("POST", "/api/v1/machines/"+cluster+"/harnesses/codex/inspect", map[string]any{"kind": "catalog", "cwd": "/workspace"})
	expect(t, status, 202, value)
	lease := st.Machines["worker-a"].CatalogProbeLease
	changed := s.resources.state.Records[account]
	changed.Version++
	s.resources.state.Records[account] = changed
	accountAck(t, f.f, "worker-a", node, lease.SyncID, AccountSyncResult{Action: "push", Vendor: "codex", Supported: true, Applied: true,
		BackupID: "backup-fixture", AccountID: account, AccountVersion: 1, State: accountState(f.f, "codex", hash)})
	worker := st.Machines["worker-a"]
	if !worker.Draining || !worker.Machine.Revoked || worker.CatalogProbeLease != nil || st.Operations[lease.InspectionID].Operation.Status == "pending" {
		t.Fatal("a successful local write with rejected cloud version released a usable slot")
	}
}

func catalogProbeFixture(t *testing.T) (*remoteFixture, string, string) {
	t.Helper()
	f, cluster := clusterFixture(t)
	token := clusterFakeWorker(t, f, cluster, "worker-a")
	clusterFakeWorker(t, f, cluster, "worker-b")
	pool := newPool(t, f.owner, poolAccounts(t, f.owner, 1))
	f.f.server.store.state.Machines[cluster].Machine.ClusterConfig.AccountPoolIDs = map[string]string{"codex": pool}
	return f, cluster, token
}

func TestCatalogReviewOfflineProbeCanReloadAfterPodDeleteFailure(t *testing.T) {
	f, cluster, token := catalogProbeFixture(t)
	s := f.f.server
	status, value := f.owner.request("POST", "/api/v1/machines/"+cluster+"/harnesses/codex/inspect", map[string]any{"kind": "catalog", "cwd": "/workspace"})
	expect(t, status, 202, value)
	lease := *s.store.state.Machines["worker-a"].CatalogProbeLease
	ackPoolPush(t, f.f, "worker-a", token, lease.SyncID)
	if !verifiedProbeBinding(&s.store.state, s.store.state.Machines["worker-a"], &lease) {
		t.Fatal("fixture did not reach the inspection phase")
	}
	f.f.clock = f.f.clock.Add(2*time.Minute + time.Second)
	s.store.state.Machines["worker-b"].Machine.LastSeen = f.f.clock
	if !f.f.clock.Before(lease.ExpiresAt) {
		t.Fatal("fixture expired the lease before the offline revocation")
	}
	if err := s.reconcileCluster(context.Background(), cluster); err == nil || !strings.Contains(err.Error(), "relay executor is offline") {
		t.Fatal("expected Pod deletion failure from an offline relay", err)
	}
	f.f.restart()
	f.f.server.clusterCancel()
	f.f.server.clusterWG.Wait()
	st := f.f.server.store.state
	w := st.Machines["worker-a"]
	if w == nil || !w.Machine.Revoked || w.PodDeleted || w.CatalogProbeLease != nil ||
		st.Operations[lease.InspectionID].Operation.Status != "failed" || st.AccountBindings["worker-a:codex"] != nil {
		t.Fatal("reloaded state retained a live lease, binding or inspection", w)
	}
	for _, cmd := range st.Commands {
		if cmd.Command.ID == lease.InspectionID && !cmd.Retired {
			t.Fatal("offline Worker still has a deliverable inspect command")
		}
	}
}

func TestCatalogReviewCatalogCapacityDoesNotRejectSyncACKs(t *testing.T) {
	f, cluster, token := catalogProbeFixture(t)
	s := f.f.server
	st := &s.store.state
	st.CatalogRecords = make(map[string]*catalogRecord, maxCatalogRecords)
	for i := 0; i < maxCatalogRecords; i++ {
		st.CatalogRecords[catalogKey(cluster, fmt.Sprintf("fixture-%d", i))] = &catalogRecord{}
	}
	status, value := f.owner.request("POST", "/api/v1/machines/"+cluster+"/harnesses/codex/inspect", map[string]any{"kind": "catalog", "cwd": "/workspace"})
	expect(t, status, 202, value)
	lease := *st.Machines["worker-a"].CatalogProbeLease
	ackPoolPush(t, f.f, "worker-a", token, lease.SyncID)
	if st.AccountSync[lease.SyncID].Operation.Status != "succeeded" || catalogGeneration(st, "worker-a", "codex") != 1 ||
		catalogGeneration(st, cluster, "codex") != 1 {
		t.Fatal("push ACK did not publish both fences at capacity")
	}
	if code := poolResult(t, f.f, "worker-a", token, lease.InspectionID, map[string]any{"ok": true, "data": testCatalog()}); code != 200 {
		t.Fatal("optional snapshot rejected an inspect ACK", code)
	}

	machine, node, report := accountMachine(t, f.owner)
	report["resourceSync"] = true
	status, value = f.f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
	expect(t, status, 200, value)
	syncID := syncStart(t, f.owner, "targets", map[string]any{"machineId": machine, "harnessId": "codex"})
	syncAck(t, f.f, machine, node, syncID, HarnessSyncResult{Action: "targets", Supported: true, Targets: []HarnessSyncTarget{}})
	f.f.restart()
	st = &f.f.server.store.state
	if st.ResourceSync[syncID].Operation.Status != "succeeded" || catalogGeneration(st, machine, "codex") != 1 ||
		catalogGeneration(st, "worker-a", "codex") != 1 || len(st.CatalogRecords) != maxCatalogRecords {
		t.Fatal("sync ACK or generation was not persisted at capacity")
	}
}

func TestCatalogReviewBasePublicationOrderAndScopedRefresh(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 4)
	report["sessionConfig"] = true
	enableV2(f, machine, node, report)
	endpoint := "/api/v1/machines/" + machine + "/harnesses/codex/inspect"
	request := func(cwd, model string) string {
		t.Helper()
		status, value := f.request("POST", endpoint, ownerToken, f.key(), map[string]any{"kind": "catalog", "cwd": cwd, "refreshPolicy": "force", "modelId": model})
		expect(t, status, 202, value)
		return value["operation"].(map[string]any)["id"].(string)
	}
	ack := func(id string, data *InspectResult) {
		t.Helper()
		if code := poolResult(t, f, machine, node, id, map[string]any{"ok": true, "data": data}); code != 200 {
			t.Fatal(code)
		}
	}
	old, recent := request("/work/older", ""), request("/work/newer", "")
	fresh := testCatalog()
	fresh.Models[0].Name = "New base catalog"
	ack(recent, fresh)
	ack(old, testCatalog())
	key := catalogKey(machine, "codex")
	record := func() *catalogRecord { return f.server.store.state.CatalogRecords[key] }
	if r := record(); r.LastBaseSeq != f.server.store.state.Operations[recent].CatalogSeq || r.Snapshot.Models[0].Name != "New base catalog" {
		t.Fatal("late base ACK overwrote the newer snapshot", r)
	}

	failure := &InspectResult{Kind: "catalog", Warnings: []string{"Fixture timeout"}, Catalog: &InspectCatalogState{State: "unloaded", ErrorCode: "timeout", Error: "Fixture timeout"}}
	a, b := request("/work", "m1"), request("/work", "m2")
	fresh.Models[0].ConfigOptions[0].Name = "Fresh option schema"
	ack(a, fresh)
	ack(b, failure)
	project := func(model string) *InspectCatalogState { return projectCatalog(record(), model, "idle", "").Catalog }
	if project("").State != "ready" || project("m1").State != "ready" || project("m2").State != "stale" || project("m2").ErrorCode != "timeout" {
		t.Fatal("a failed model probe contaminated a different scope", project(""), project("m1"), project("m2"))
	}
	ack(request("/work", "m1"), fresh)
	if project("m2").ErrorCode != "timeout" {
		t.Fatal("another model's success erased the failure")
	}

	id, _ := f.open(machine, "/work")
	session := f.server.store.state.Sessions[id]
	baseFailure := request("/work", "")
	ack(baseFailure, failure)
	observed := testCatalog()
	observe := func(receipt string, fetched time.Time) {
		t.Helper()
		path := "/api/v1/machines/" + machine + "/sessions/" + id + "/catalog-observed"
		data := map[string]any{"openId": session.CatalogOpenID, "harnessKey": observed.HarnessKey, "capabilities": observed.Capabilities,
			"models": observed.Models, "defaultModelId": observed.DefaultModelID, "fetchedAt": fetched.Format(time.RFC3339Nano)}
		status, value := f.request("POST", path, node, "", IncomingEvent{Type: "catalog_observed", EventID: receipt, Data: data})
		expect(t, status, 200, value)
		if value["dropped"] != false {
			t.Fatal(value)
		}
	}
	observe("older-observation", f.clock.Add(-time.Second))
	if project("").State != "stale" || record().Snapshot.Models[0].Name != "New base catalog" {
		t.Fatal("a late observation replaced the newer snapshot or masked the failed refresh")
	}
	observe("fresh-observation", f.clock.Add(time.Second))
	if project("").State != "ready" || project("m2").ErrorCode != "timeout" || record().LastBaseSeq != f.server.store.state.Operations[baseFailure].CatalogSeq ||
		record().Snapshot.Models[0].Name != "New base catalog" {
		t.Fatal("a fresh observation did not limit its recovery to the base refresh")
	}
	f.restart()
	loaded := testCatalog()
	loaded.Models[1].ConfigOptions = []InspectConfigOption{}
	ack(request("/work", "m2"), loaded)
	if project("m2").State != "ready" || record().Snapshot.Models[1].ConfigOptions == nil ||
		record().Snapshot.Models[0].ConfigOptions[0].Name != "Fresh option schema" {
		t.Fatal("model-scoped successful refresh lost another schema or failed to clear its own error")
	}
}

func TestCatalogReviewReadinessAndPendingProbeReuse(t *testing.T) {
	f, cluster, _ := catalogProbeFixture(t)
	s := f.f.server
	st := &s.store.state
	readiness := func() uint64 {
		view := s.clusterMachineView(st, st.Machines[cluster])
		h, _ := findHarness(view, "codex")
		return h.ReadinessRevision
	}
	baseline := readiness()
	input := map[string]any{"kind": "catalog", "cwd": "/workspace"}
	path := "/api/v1/machines/" + cluster + "/harnesses/codex/inspect"
	status, value := f.owner.request("POST", path, input)
	expect(t, status, 202, value)
	id := value["operation"].(map[string]any)["id"]
	if readiness() != baseline {
		t.Fatal("starting a probe caused readiness churn")
	}
	for range 3 {
		status, value = f.owner.request("POST", path, input)
		expect(t, status, 202, value)
		if value["operation"].(map[string]any)["id"] != id {
			t.Fatal("pending inspection was not reused")
		}
	}
	if st.Machines["worker-b"].CatalogProbeLease != nil || len(st.AccountSync) != 1 {
		t.Fatal("duplicate polls consumed a second Worker")
	}
	st.AccountSync["manual"] = &accountSyncRecord{Operation: AccountSyncOperation{ID: "manual", Action: "push", MachineID: "worker-b", Status: "pending", ExpiresAt: f.f.clock.Add(time.Minute)}}
	busy := readiness()
	st.AccountSync["manual"].Operation.Status = "succeeded"
	if busy == baseline || readiness() != baseline {
		t.Fatal("manual transfer completion did not restore routing readiness")
	}
}

func TestCatalogReviewModelRefreshBoundAndStoredValidation(t *testing.T) {
	f := setup(t)
	s := f.server
	machine, _, _ := f.machine("linux", 4)
	st := &s.store.state
	if err := s.saveCatalogResult(st, machine, "codex", "", testCatalog(), 0); err != nil {
		t.Fatal(err)
	}
	failure := &InspectResult{Catalog: &InspectCatalogState{State: "unloaded", ErrorCode: "timeout", Error: "Fixture timeout"}}
	for i := 0; i <= maxCatalogModelRefreshes; i++ {
		f.clock = f.clock.Add(time.Second)
		if err := s.saveCatalogResult(st, machine, "codex", fmt.Sprintf("fixture-%d", i), failure, 0); err != nil {
			t.Fatal(err)
		}
	}
	record := st.CatalogRecords[catalogKey(machine, "codex")]
	if len(record.ModelRefresh) != maxCatalogModelRefreshes || record.ModelRefresh["fixture-0"] != nil {
		t.Fatal("model failure history exceeded its bound or lost a newer receipt")
	}
	record.ModelRefresh["fixture-1"].ModelID = "wrong-model"
	raw, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "corrupt-state.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if store, err := openStore(path, ownerToken); err == nil {
		_ = store.close()
		t.Fatal("loaded a model refresh receipt with the wrong model ID")
	} else if !strings.Contains(err.Error(), "invalid model catalog refresh state") {
		t.Fatal(err)
	}
}

func TestCatalogFinalOversizedCompositionSurvivesRestart(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 4)
	report["sessionConfig"] = true
	enableV2(f, machine, node, report)
	path := "/api/v1/machines/" + machine + "/harnesses/codex/inspect"
	request := func(cwd, model, policy string, want int) map[string]any {
		t.Helper()
		status, value := f.request("POST", path, ownerToken, f.key(), map[string]any{"kind": "catalog", "cwd": cwd, "modelId": model, "refreshPolicy": policy})
		expect(t, status, want, value)
		return value["operation"].(map[string]any)
	}
	ack := func(id string, data *InspectResult) {
		t.Helper()
		if err := validateInspection("catalog", data); err != nil {
			t.Fatal("invalid standalone fixture", err)
		}
		if code := poolResult(t, f, machine, node, id, map[string]any{"ok": true, "data": data}); code != 200 {
			t.Fatal("ACK failed for a valid standalone result", code)
		}
	}

	local := testCatalog()
	for i := range 35 {
		local.Tokens = append(local.Tokens, InspectToken{ID: fmt.Sprintf("fixture-%d", i), Name: "Fixture skill", Kind: "skill", Prefix: "$", InsertText: "$skill", Description: strings.Repeat("t", 2100)})
	}
	local.Capabilities.Skills = true
	ack(request("/work", "", "force", 202)["id"].(string), local)

	base := testCatalog()
	for i := range 30 {
		base.Models = append(base.Models, InspectModel{ID: fmt.Sprintf("extra-%d", i), Name: "Fixture model", Description: strings.Repeat("m", 3100)})
	}
	ack(request("/work/other", "", "force", 202)["id"].(string), base)
	key := catalogKey(machine, "codex")
	st := &f.server.store.state
	composite := projectCatalog(st.CatalogRecords[key], "", "idle", "")
	composite.Tokens = local.Tokens
	if err := validateInspection("catalog", composite); err != errInspectionSize {
		t.Fatal("fixture did not overflow the token merge", err)
	}
	cachedID := request("/work", "", "auto", 200)["id"].(string)
	cached := st.Operations[cachedID].Operation.Result
	if len(cached.Tokens) != 0 || cached.Capabilities.Skills || len(cached.Models) != len(base.Models) || len(cached.Warnings) == 0 {
		t.Fatal("cached projection lost its model list or retained oversized tokens")
	}

	settings := func(model string) *InspectResult {
		item := testCatalog()
		item.DefaultModelID = ""
		item.Catalog.ModelID = model
		option := InspectConfigOption{ID: "reasoning_effort", Name: "Thinking", Type: "select", CurrentValue: "choice-0"}
		for i := range 25 {
			option.Options = append(option.Options, InspectConfigChoice{Value: fmt.Sprintf("choice-%d", i), Name: "Fixture", Description: strings.Repeat("o", 950)})
		}
		item.Models = []InspectModel{{ID: model, Name: "Fixture model", ConfigOptions: []InspectConfigOption{option}}}
		return item
	}
	ack(request("/work", "extra-0", "force", 202)["id"].(string), settings("extra-0"))
	ackID := request("/work", "extra-1", "force", 202)["id"].(string)
	ack(ackID, settings("extra-1"))
	previous := st.CatalogRecords[key].Snapshot
	_, loaded0 := catalogModelOptions(previous, "extra-0")
	_, loaded1 := catalogModelOptions(previous, "extra-1")
	if !loaded0 || loaded1 || st.Operations[ackID].Operation.Status != "succeeded" {
		t.Fatal("an oversized merge did not preserve the bounded snapshot and the standalone result")
	}
	f.restart()
	if s := f.server.store.state; validateInspection("catalog", s.Operations[cachedID].Operation.Result) != nil ||
		validateInspection("catalog", s.Operations[ackID].Operation.Result) != nil || s.CatalogRecords[key].Snapshot == nil {
		t.Fatal("bounded operation results did not survive restart")
	}
}

func TestCatalogFinalDispatchOrder(t *testing.T) {
	for _, models := range [][2]string{{"", ""}, {"m1", "m1"}, {"", "m1"}, {"m1", ""}} {
		for _, newerFirst := range []bool{false, true} {
			t.Run(fmt.Sprintf("old-model=%s/new-model=%s/newer-first=%t", models[0], models[1], newerFirst), func(t *testing.T) {
				f := setup(t)
				machine, node, report := f.machine("linux", 4)
				report["sessionConfig"] = true
				enableV2(f, machine, node, report)
				path := "/api/v1/machines/" + machine + "/harnesses/codex/inspect"
				start := func(cwd, model string) string {
					t.Helper()
					status, value := f.request("POST", path, ownerToken, f.key(), map[string]any{"kind": "catalog", "cwd": cwd, "modelId": model, "refreshPolicy": "force"})
					expect(t, status, 202, value)
					return value["operation"].(map[string]any)["id"].(string)
				}
				ack := func(id string, data *InspectResult) {
					t.Helper()
					if code := poolResult(t, f, machine, node, id, map[string]any{"ok": true, "data": data}); code != 200 {
						t.Fatal(code)
					}
				}
				ack(start("/work", ""), testCatalog())
				a, b := start("/work/a", models[0]), start("/work/b", models[1])
				old, fresh := testCatalog(), testCatalog()
				fresh.Models[0].Name = "New base data"
				fresh.Models[0].ConfigOptions[0].Name = "New settings"
				if newerFirst {
					ack(b, fresh)
					ack(a, old)
				} else {
					ack(a, old)
					ack(b, fresh)
				}
				f.restart()
				st := &f.server.store.state
				record := st.CatalogRecords[catalogKey(machine, "codex")]
				if st.Operations[a].CatalogSeq >= st.Operations[b].CatalogSeq ||
					record.LastModelSeq["m1"] != st.Operations[b].CatalogSeq ||
					record.Snapshot.Models[0].ConfigOptions[0].Name != "New settings" ||
					models[1] == "" && (record.LastBaseSeq != st.Operations[b].CatalogSeq || record.Snapshot.Models[0].Name != "New base data") {
					t.Fatal("receipt order displaced the newer dispatch")
				}
			})
		}
	}
}

func TestCatalogFinalPendingReuseChecksGenerationAndPolicy(t *testing.T) {
	f, cluster := clusterFixture(t)
	node := clusterFakeWorker(t, f, cluster, "worker-a")
	st := &f.f.server.store.state
	path := "/api/v1/machines/" + cluster + "/harnesses/codex/inspect"
	start := func(policy string, warm bool) string {
		t.Helper()
		status, value := f.owner.request("POST", path, map[string]any{"kind": "catalog", "cwd": "/workspace", "refreshPolicy": policy, "warmCluster": warm})
		expect(t, status, 202, value)
		return value["operation"].(map[string]any)["id"].(string)
	}
	ack := func(id string) {
		t.Helper()
		if code := poolResult(t, f.f, "worker-a", node, id, map[string]any{"ok": true, "data": testCatalog()}); code != 200 {
			t.Fatal(code)
		}
	}
	auto := start("auto", false)
	force := start("force", false)
	if auto == force || start("force", false) != force {
		t.Fatal("force reused an incompatible policy")
	}
	ack(auto)
	warm := start("force", true)
	if warm == force || start("force", true) != warm {
		t.Fatal("warm reused an operation which did not request warmup")
	}
	ack(force)
	invalidateCatalog(st, cluster, "codex")
	if record := st.CatalogRecords[catalogKey(cluster, "codex")]; record.LastBaseSeq != 0 || len(record.LastModelSeq) != 0 {
		t.Fatal("credential rotation retained dispatch fences from the old environment")
	}
	afterRotation := start("force", true)
	if afterRotation == warm || st.Operations[afterRotation].CatalogGen == st.Operations[warm].CatalogGen || start("force", true) != afterRotation {
		t.Fatal("credential rotation reused an operation from an older generation")
	}
}

func TestCatalogFinalInvalidModelIDCannotPinNodeACK(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 4)
	report["sessionConfig"] = true
	enableV2(f, machine, node, report)
	path := "/api/v1/machines/" + machine + "/harnesses/codex/inspect"
	input := map[string]any{"kind": "catalog", "cwd": "/work", "refreshPolicy": "force"}
	st := &f.server.store.state
	queued := len(st.Commands)
	for _, bad := range []string{"   ", "\u2003", "a\tb", strings.Repeat("界", 86)} {
		input["modelId"] = bad
		status, value := f.request("POST", path, ownerToken, f.key(), input)
		expect(t, status, 400, value)
		if len(st.Commands) != queued {
			t.Fatal("invalid model id reached the Node queue")
		}
	}

	input["modelId"] = "m1"
	status, value := f.request("POST", path, ownerToken, f.key(), input)
	expect(t, status, 202, value)
	id := value["operation"].(map[string]any)["id"].(string)
	st.Operations[id].CatalogModelID = "   " // Queued by a Controller that allowed whitespace.
	for _, cmd := range st.Commands {
		if cmd.Command.ID == id {
			cmd.Command.Payload["modelId"] = "   "
		}
	}
	if err := f.server.saveCatalogResult(st, machine, "codex", "   ", nil, st.CatalogSeq); err != nil ||
		st.CatalogRecords[catalogKey(machine, "codex")] != nil {
		t.Fatal("optional failure storage accepted an invalid model id", err)
	}
	for range 2 {
		if status := poolResult(t, f, machine, node, id, map[string]any{"ok": false, "error": "Invalid model ID"}); status != 200 {
			t.Fatal("legacy failed inspection could not acknowledge its command", status)
		}
	}
	f.restart()
	st = &f.server.store.state
	if st.Operations[id].Operation.Status != "failed" || st.CatalogRecords[catalogKey(machine, "codex")] != nil {
		t.Fatal("legacy operation was not retired cleanly")
	}
}

func TestCatalogLegacyNodeOmitsUnsupportedProbeFields(t *testing.T) {
	f := setup(t)
	legacyID, legacyNode, legacyReport := f.machine("linux", 4)
	legacyReport["sessionConfig"] = true
	// Legacy Node intentionally does not report catalogProbe=true.
	enableV2(f, legacyID, legacyNode, legacyReport)
	f.server.store.mu.Lock()
	f.server.store.state.Machines[legacyID].Machine.SessionConfig = true
	f.server.store.state.Machines[legacyID].Machine.CatalogProbe = false
	f.server.store.mu.Unlock()

	path := "/api/v1/machines/" + legacyID + "/harnesses/codex/inspect"
	status, value := f.request("POST", path, ownerToken, f.key(), map[string]any{"kind": "catalog", "cwd": "/work/local", "refreshPolicy": "auto"})
	expect(t, status, 202, value)
	opID := value["operation"].(map[string]any)["id"].(string)
	var cmd *commandRecord
	for _, c := range f.server.store.state.Commands {
		if c.Command.ID == opID {
			cmd = c
			break
		}
	}
	if cmd == nil {
		t.Fatal("missing queued inspect command for legacy Node")
	}
	if _, hasCold := cmd.Command.Payload["allowColdProbe"]; hasCold {
		t.Fatalf("legacy Node received unsupported allowColdProbe field: %+v", cmd.Command.Payload)
	}
	if _, hasSession := cmd.Command.Payload["sessionId"]; hasSession {
		t.Fatalf("legacy Node received unsupported sessionId field: %+v", cmd.Command.Payload)
	}
	if cmd.Command.Payload["forceRefresh"] != true {
		t.Fatalf("expected uncached legacy Node auto inspect to fall back to forceRefresh=true: %+v", cmd.Command.Payload)
	}

	modernID, modernNode, modernReport := f.machine("linux", 4)
	modernReport["sessionConfig"] = true
	modernReport["catalogProbe"] = true
	enableV2(f, modernID, modernNode, modernReport)
	f.server.store.mu.Lock()
	f.server.store.state.Machines[modernID].Machine.SessionConfig = true
	f.server.store.state.Machines[modernID].Machine.CatalogProbe = true
	if err := f.server.saveCatalogResult(&f.server.store.state, modernID, "codex", "", testCatalog(), 0); err != nil {
		f.server.store.mu.Unlock()
		t.Fatal(err)
	}
	f.server.store.mu.Unlock()

	modernPath := "/api/v1/machines/" + modernID + "/harnesses/codex/inspect"
	status, value = f.request("POST", modernPath, ownerToken, f.key(), map[string]any{"kind": "catalog", "cwd": "/work/local", "refreshPolicy": "auto"})
	expect(t, status, 202, value)
	modernOpID := value["operation"].(map[string]any)["id"].(string)
	var modernCmd *commandRecord
	for _, c := range f.server.store.state.Commands {
		if c.Command.ID == modernOpID {
			modernCmd = c
			break
		}
	}
	if modernCmd == nil || modernCmd.Command.Payload["allowColdProbe"] != true {
		t.Fatalf("modern catalogProbe Node did not receive allowColdProbe=true: %+v", modernCmd)
	}
}
