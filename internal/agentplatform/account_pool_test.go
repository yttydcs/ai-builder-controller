package agentplatform

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

func poolAccounts(t *testing.T, owner *accountClient, count int) []string {
	t.Helper()
	ids := []string{}
	for i := 0; i < count; i++ {
		ids = append(ids, createPrivateProfile(t, owner, "subscription-accounts", "account", map[string]any{"name": fmt.Sprintf("account %d", i), "provider": "codex", "credentialInput": map[string]string{"apiKey": fmt.Sprintf("synthetic-account-key-%d", i)}}))
	}
	return ids
}
func newPool(t *testing.T, owner *accountClient, ids []string) string {
	t.Helper()
	status, value := poolRequest(owner, "POST", "/api/v1/account-pools", map[string]any{"name": "研发账号池", "provider": "codex", "accountIds": ids})
	expect(t, status, 201, value)
	return value["accountPool"].(map[string]any)["id"].(string)
}
func bindPool(t *testing.T, owner *accountClient, machine, pool string) {
	t.Helper()
	status, value := poolRequest(owner, "POST", "/api/v1/account-pools/bind", map[string]any{"machineId": machine, "harnessId": "codex", "poolId": pool})
	expect(t, status, 200, value)
}
func poolResult(t *testing.T, f *fixture, machine, node, command string, value any) int {
	t.Helper()
	status, result := f.request("POST", "/api/v1/machines/"+machine+"/commands/"+command+"/result", node, "", value)
	if status != 200 {
		t.Log(result)
	}
	return status
}
func ackPoolPush(t *testing.T, f *fixture, machine, node, opID string) {
	t.Helper()
	op := f.server.store.state.AccountSync[opID]
	if op == nil {
		t.Fatal("missing account sync")
	}
	account := f.server.resources.state.Records[op.Operation.AccountID]
	accountAck(t, f, machine, node, opID, AccountSyncResult{Action: "push", Vendor: "codex", Supported: true, Applied: true, BackupID: "backup-pool-test", AccountID: account.ID, AccountVersion: account.Version, State: accountState(f, "codex", account.Subscription.PayloadHash)})
}
func poolPendingCommands(f *fixture, session string) []Command {
	commands := []Command{}
	for _, c := range f.server.store.state.Commands {
		if !c.Retired && c.Result == nil && (session == "" || c.Command.SessionID == session) {
			commands = append(commands, c.Command)
		}
	}
	return commands
}
func poolOpenSession(t *testing.T, owner *accountClient, machine string) string {
	t.Helper()
	status, value := poolRequest(owner, "POST", "/api/v1/sessions", map[string]any{"machineId": machine, "harnessId": "codex", "cwd": "/work", "title": "pool session"})
	expect(t, status, 201, value)
	return value["id"].(string)
}
func poolIdleSession(t *testing.T, owner *accountClient, machine, node string) string {
	t.Helper()
	f := owner.f
	id := poolOpenSession(t, owner, machine)
	commands := poolPendingCommands(f, id)
	if len(commands) != 1 || commands[0].Type != "open" {
		t.Fatal(commands)
	}
	if poolResult(t, f, machine, node, commands[0].ID, map[string]any{"ok": true}) != 200 {
		t.Fatal("open ack")
	}
	f.event(machine, node, id, f.key(), "native_session", map[string]any{"nativeSessionId": "native-pool"})
	f.event(machine, node, id, f.key(), "status", map[string]any{"status": "idle"})
	return id
}

func TestAccountPoolCRUDAndHealth(t *testing.T) {
	f, owner, other := personalClients(t)
	ids := poolAccounts(t, owner, 2)
	pool := newPool(t, owner, ids)
	machine, node, _ := accountMachine(t, owner)
	status, value := poolRequest(owner, "GET", "/api/v1/account-pools", nil)
	expect(t, status, 200, value)
	view := value["accountPools"].([]any)[0].(map[string]any)
	if view["strategy"] != "quota_first" || view["cooldownMinutes"] != float64(30) || view["autoFailover"] != true || view["ownerId"] != nil {
		t.Fatal(view)
	}
	status, value = poolRequest(other, "GET", "/api/v1/account-pools", nil)
	expect(t, status, 200, value)
	if len(value["accountPools"].([]any)) != 0 {
		t.Fatal("cross-owner leak")
	}
	status, value = poolRequest(other, "PATCH", "/api/v1/account-pools/"+pool, map[string]any{"expectedVersion": 1, "name": "stolen"})
	expect(t, status, 404, value)
	status, value = poolRequest(owner, "PATCH", "/api/v1/account-pools/"+pool, map[string]any{"expectedVersion": 1, "autoFailover": false, "strategy": "priority"})
	expect(t, status, 200, value)
	status, value = poolRequest(owner, "PATCH", "/api/v1/account-pools/"+pool, map[string]any{"expectedVersion": 1, "name": "stale"})
	expect(t, status, 409, value)
	if value["error"].(map[string]any)["code"] != "RESOURCE_CHANGED" {
		t.Fatal(value)
	}
	claude := createPrivateProfile(t, owner, "subscription-accounts", "account", map[string]any{"name": "Claude", "provider": "claude", "credentialInput": map[string]string{"apiKey": "fake-claude"}})
	for _, accounts := range [][]string{{claude}, {ids[0], ids[0]}} {
		status, value = poolRequest(owner, "POST", "/api/v1/account-pools", map[string]any{"name": "bad", "provider": "codex", "accountIds": accounts})
		expect(t, status, 400, value)
	}
	status, value = poolRequest(owner, "POST", "/api/v1/account-pools/bind", map[string]any{"machineId": machine, "harnessId": "claude", "poolId": pool})
	expect(t, status, 422, value)
	bindPool(t, owner, machine, pool)
	status, value = poolRequest(owner, "POST", "/api/v1/account-pools/bind", map[string]any{"machineId": machine, "harnessId": "codex", "poolId": pool, "syncNow": true})
	expect(t, status, 202, value)
	ackPoolPush(t, f, machine, node, value["operation"].(map[string]any)["id"].(string))
	f.server.resources.state.AccountHealth[ids[0]] = AccountHealthState{Status: "auth_invalid"}
	status, value = poolRequest(owner, "POST", "/api/v1/account-pools/"+pool+"/members/"+ids[0]+"/reset-health", map[string]any{})
	expect(t, status, 200, value)
	if !accountHealthy(f.server.resources.state.AccountHealth[ids[0]], f.clock) {
		t.Fatal("reset did not recover")
	}
	for _, health := range []string{"auth_invalid", "cooldown"} {
		until := f.clock.Add(time.Hour)
		f.server.resources.state.AccountHealth[ids[0]] = AccountHealthState{Status: health, CooldownUntil: &until}
		account := f.server.resources.state.Records[ids[0]]
		status, value = poolRequest(owner, "POST", "/api/v1/subscription-accounts/"+ids[0], map[string]any{"expectedVersion": account.Version, "name": account.Name, "provider": "codex", "credentialInput": map[string]string{"apiKey": "replacement-test-key"}})
		expect(t, status, 200, value)
		if !accountHealthy(f.server.resources.state.AccountHealth[ids[0]], f.clock) {
			t.Fatal("credential upload retained unhealthy state")
		}
	}
	project := owner.project("pool project")
	status, value = poolRequest(owner, "PATCH", "/api/v1/projects/"+project, map[string]any{"accountPoolIds": map[string]string{"codex": pool}})
	expect(t, status, 200, value)
	f.restart()
	if f.server.resources.state.AccountPools[pool].ID != pool || f.server.store.state.Projects[project].Project.AccountPoolIDs["codex"] != pool {
		t.Fatal("pool persistence lost")
	}
	status, value = poolRequest(owner, "POST", "/api/v1/account-pools/"+pool+"/delete", map[string]any{"expectedVersion": 1})
	expect(t, status, 409, value)
	status, value = poolRequest(owner, "POST", "/api/v1/account-pools/"+pool+"/delete", map[string]any{"expectedVersion": 2})
	expect(t, status, 200, value)
	if f.server.store.state.AccountBindings[machine+":codex"].PoolID != "" || len(f.server.store.state.Projects[project].Project.AccountPoolIDs) != 0 {
		t.Fatal("pool deletion retained bindings")
	}
}

func TestAccountPoolDeletionAndCaptureRecovery(t *testing.T) {
	f, owner, _ := personalClients(t)
	ids := poolAccounts(t, owner, 2)
	pool := newPool(t, owner, ids)
	machine, node, _ := accountMachine(t, owner)
	until := f.clock.Add(time.Hour)
	f.server.resources.state.AccountHealth[ids[0]] = AccountHealthState{Status: "cooldown", CooldownUntil: &until}
	payload, hash := accountPayload(t, "fake-pulled-refresh-token")
	op := accountStart(t, owner, "pull", map[string]any{"machineId": machine, "harnessId": "codex", "targetAccountId": ids[0], "expectedAccountVersion": 1})
	accountUpload(t, f, machine, node, op, payload, accountState(f, "codex", hash))
	if !accountHealthy(f.server.resources.state.AccountHealth[ids[0]], f.clock) {
		t.Fatal("capture did not reset health")
	}
	status, value := poolRequest(owner, "POST", "/api/v1/subscription-accounts/"+ids[0]+"/delete", map[string]any{"expectedVersion": 2})
	expect(t, status, 200, value)
	if slices := f.server.resources.state.AccountPools[pool].AccountIDs; !reflect.DeepEqual(slices, ids[1:]) {
		t.Fatal(slices)
	}
	if _, ok := f.server.resources.state.AccountHealth[ids[0]]; ok {
		t.Fatal("deleted account health retained")
	}
	f.restart()
}

func TestSelectPoolAccountStrategiesAndLeases(t *testing.T) {
	now := time.Now().UTC()
	resources := resourceState{Records: map[string]personalResource{}, AccountHealth: map[string]AccountHealthState{}}
	st := emptyState()
	s := &Server{resources: &resourceStore{state: resources}}
	for i, used := range []float64{90, 20, 50} {
		id := fmt.Sprintf("a%d", i)
		resources.Records[id] = personalResource{ID: id, OwnerID: "owner", Kind: "subscription_account", Subscription: &subscriptionAccount{Provider: "codex", HasPayload: true, LastQuota: &AccountQuotaSummary{Quotas: []NativeAccountQuota{{UsedPercent: used, ResetsAt: now.Add(time.Hour).Format(time.RFC3339Nano)}}}}}
	}
	pool := AccountPool{OwnerID: "owner", Provider: "codex", AccountIDs: []string{"a0", "a1", "a2"}, Strategy: "quota_first"}
	pick := func(want string) {
		t.Helper()
		if got := s.selectPoolAccount(&st, "owner", &pool, "self", "codex", nil, now); got.ID != want {
			t.Fatalf("%s: got %s want %s", pool.Strategy, got.ID, want)
		}
	}
	pick("a1")
	pool.Strategy = "priority"
	pick("a0")
	pool.Strategy = "round_robin"
	pick("a0")
	pick("a1")
	pick("a2")
	pick("a0")
	pool.Strategy = "quota_first"
	st.Machines["peer"] = &machineRecord{Machine: Machine{ID: "peer", OwnerID: "owner"}}
	st.AccountBindings = map[string]*MachineAccountBinding{"peer:codex": {MachineID: "peer", HarnessID: "codex", CloudAccountID: "a1"}}
	st.Sessions["busy"] = &sessionRecord{Session: Session{MachineID: "peer", HarnessID: "codex", Status: "running"}}
	pick("a2")
	resources.AccountHealth["a0"] = AccountHealthState{Status: "auth_invalid"}
	resources.AccountHealth["a2"] = AccountHealthState{Status: "auth_invalid"}
	pick("a1")
	until := now.Add(time.Hour)
	resources.AccountHealth["a1"] = AccountHealthState{Status: "cooldown", CooldownUntil: &until}
	pick("")
	until = now.Add(-time.Second)
	pick("a1")
	a := resources.Records["a1"]
	a.Subscription.LastQuota.Quotas[0].UsedPercent = 100
	pick("")
	a.Subscription.LastQuota.Quotas[0].ResetsAt = now.Add(-time.Second).Format(time.RFC3339Nano)
	pick("a1")
	resources.AccountHealth = map[string]AccountHealthState{}
	s.resources.state.AccountHealth = resources.AccountHealth
	st.AccountBindings = nil
	// Unknown quota scores 50; equal scores use the earliest future reset.
	a.Subscription.LastQuota = nil
	pool.Strategy = "quota_first"
	pick("a2")
	a = resources.Records["a2"]
	a.Subscription.LastQuota.Quotas[0].ResetsAt = now.Add(2 * time.Hour).Format(time.RFC3339Nano)
	a = resources.Records["a0"]
	a.Subscription.LastQuota.Quotas[0].UsedPercent = 50
	pick("a0")
}

func TestAccountPoolPreOpenAndPreMessageSequence(t *testing.T) {
	f, owner, _ := personalClients(t)
	ids := poolAccounts(t, owner, 3)
	pool := newPool(t, owner, ids)
	machine, node, _ := accountMachine(t, owner)
	bindPool(t, owner, machine, pool)
	session := poolOpenSession(t, owner, machine)
	record := f.server.store.state.Sessions[session]
	if record.PendingPoolSwitch == nil || len(poolPendingCommands(f, session)) != 0 {
		t.Fatal("open raced account_sync")
	}
	op := record.PendingPoolSwitch.AccountSyncOpID
	f.restart()
	ackPoolPush(t, f, machine, node, op)
	commands := poolPendingCommands(f, session)
	if len(commands) != 1 || commands[0].Type != "open" {
		t.Fatal(commands)
	}
	if poolResult(t, f, machine, node, commands[0].ID, map[string]any{"ok": true}) != 200 {
		t.Fatal("open ack")
	}
	f.event(machine, node, session, f.key(), "native_session", map[string]any{"nativeSessionId": "native-pool"})
	f.event(machine, node, session, f.key(), "status", map[string]any{"status": "idle"})
	bound := f.server.store.state.AccountBindings[machine+":codex"].CloudAccountID
	f.server.resources.state.AccountHealth[bound] = AccountHealthState{Status: "auth_invalid"}
	status, value := poolRequest(owner, "POST", "/api/v1/sessions/"+session+"/messages", map[string]any{"text": "work after preallocation"})
	expect(t, status, 202, value)
	record = f.server.store.state.Sessions[session]
	if record.PendingPoolSwitch == nil || record.PendingPoolSwitch.MessagePayload["text"] != "work after preallocation" || record.PendingPoolSwitch.MessagePayload["controllerMessage"] != true {
		t.Fatal("message not deferred")
	}
	commands = poolPendingCommands(f, session)
	if len(commands) != 1 || commands[0].Type != "close" {
		t.Fatal("message/open dispatched before push", commands)
	}
	pending := ackPoolClose(t, f, machine, node, session)
	op = pending.AccountSyncOpID
	ackPoolPush(t, f, machine, node, op)
	commands = poolPendingCommands(f, session)
	if len(commands) != 2 || commands[0].Type != "open" || commands[1].Type != "message" {
		t.Fatal(commands)
	}
	if commands[0].Payload["resumeSessionId"] != "native-pool" {
		t.Fatal("native resume lost")
	}
	// Late close events from the old process cannot terminate the pending switch.
	f.event(machine, node, session, f.key(), "status", map[string]any{"status": "closed"})
	if f.server.store.state.Sessions[session].Session.Status != "running" {
		t.Fatal("old close terminated switch")
	}
}

func TestAccountPoolFailoverReplayContinuationAndCap(t *testing.T) {
	for _, progress := range []bool{false, true} {
		t.Run(fmt.Sprint(progress), func(t *testing.T) {
			f, owner, _ := personalClients(t)
			ids := poolAccounts(t, owner, 5)
			pool := newPool(t, owner, ids)
			machine, node, report := accountMachine(t, owner)
			// Enable the existing reference contract using a deterministic Node report.
			h := report["harnesses"].([]Harness)
			h[0].Capabilities.Inspect = true
			report["harnesses"] = h
			report["aibRuntime"], report["controllerUrl"], report["sessionConfig"] = true, "http://controller.test", true
			status, value := f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
			expect(t, status, 200, value)
			session := poolIdleSession(t, owner, machine, node)
			bindPool(t, owner, machine, pool)
			b := f.server.accountBinding(&f.server.store.state, machine, "codex", "codex")
			a := f.server.resources.state.Records[ids[0]]
			b.CloudAccountID, b.CloudAccountVersion, b.SyncedPayloadHash = a.ID, a.Version, a.Subscription.PayloadHash
			asset := uploadMessageAsset(t, owner, session, "note.txt", []byte("synthetic attachment"))
			status, value = poolRequest(owner, "POST", "/api/v1/sessions/"+session+"/messages", map[string]any{"text": "perform task once", "attachments": []MessageAttachment{{AssetID: asset}}, "references": []ResourceReference{{Kind: "file", ID: "src/main.go"}}, "autoApprove": true})
			expect(t, status, 202, value)
			commandID := value["commandId"].(string)
			original := clonePromptPayload(poolPendingCommands(f, session)[0].Payload)
			for attempt := 1; attempt <= 4; attempt++ {
				failure := AccountFailureInfo{Kind: "quota_exhausted", Code: "usage_limit_reached", Message: "http 429", TurnHadProgress: progress && attempt == 1, RetryAfterSeconds: 120}
				if attempt == 2 {
					failure.Kind = "auth_required"
					failure.Message = "UNAUTHENTICATED"
				}
				input := map[string]any{"ok": false, "error": "upstream rejected", "accountFailure": failure}
				if poolResult(t, f, machine, node, commandID, input) != 200 {
					t.Fatal("failover rejected")
				}
				record := f.server.store.state.Sessions[session]
				if attempt == 4 {
					if record.PendingPoolSwitch != nil || record.Session.Status != "error" || !strings.Contains(record.Session.Error, "账号池") {
						t.Fatal("attempt limit failed", record.Session)
					}
					break
				}
				if record.PendingPoolSwitch == nil || record.FailoverAttemptsInTurn != attempt || record.Session.Error != "" || record.Session.Status != "running" {
					t.Fatal("failover terminated turn", record.Session)
				}
				if poolResult(t, f, machine, node, commandID, input) != 200 {
					t.Fatal("receipt replay failed")
				}
				changed := failure
				changed.TurnHadProgress = !failure.TurnHadProgress
				if poolResult(t, f, machine, node, commandID, map[string]any{"ok": false, "error": "upstream rejected", "accountFailure": changed}) != 409 {
					t.Fatal("failure not included in receipt hash")
				}
				pending := record.PendingPoolSwitch
				if progress {
					if pending.ContinuationMode != "continue" || pending.MessagePayload["text"] != accountContinuationPrompt || pending.MessagePayload["attachments"] != nil {
						t.Fatal("side effects would be replayed", pending)
					}
				} else {
					if pending.ContinuationMode != "replay" || !reflect.DeepEqual(clonePromptPayload(pending.MessagePayload)["attachments"], original["attachments"]) || !reflect.DeepEqual(clonePromptPayload(pending.MessagePayload)["fileReferences"], original["fileReferences"]) {
						t.Fatal("replay lost attachment/reference", pending.MessagePayload)
					}
				}
				for _, e := range record.Events {
					if e.Type == "error" {
						t.Fatal("premature terminal event")
					}
				}
				if len(poolPendingCommands(f, session)) != 1 {
					t.Fatal("runtime open queued before account sync")
				}
				pending = ackPoolClose(t, f, machine, node, session)
				ackPoolPush(t, f, machine, node, pending.AccountSyncOpID)
				commands := poolPendingCommands(f, session)
				if len(commands) != 2 || commands[0].Type != "open" || commands[1].Type != "message" {
					t.Fatal(commands)
				}
				if poolResult(t, f, machine, node, commands[0].ID, map[string]any{"ok": true}) != 200 {
					t.Fatal("resume ack")
				}
				commandID = commands[1].ID
			}
		})
	}
}

func TestAccountPoolProjectOverrideAndOwnerOnly(t *testing.T) {
	f, owner, other := personalClients(t)
	ids := poolAccounts(t, owner, 2)
	machine, node, report := accountMachine(t, owner)
	h := report["harnesses"].([]Harness)
	h[0].Capabilities.Inspect = true
	report["harnesses"] = h
	status, value := f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
	expect(t, status, 200, value)
	machinePool := newPool(t, owner, ids[:1])
	projectPool := newPool(t, owner, ids[1:])
	bindPool(t, owner, machine, machinePool)
	project := owner.project("override")
	status, value = poolRequest(owner, "PATCH", "/api/v1/projects/"+project, map[string]any{"accountPoolIds": map[string]string{"codex": projectPool}})
	expect(t, status, 200, value)
	status, value = poolRequest(owner, "PATCH", "/api/v1/projects/"+project, map[string]any{"accountPoolIds": map[string]string{"claude": projectPool}})
	expect(t, status, 400, value)
	otherPool := newPool(t, other, poolAccounts(t, other, 1))
	status, value = poolRequest(owner, "PATCH", "/api/v1/projects/"+project, map[string]any{"accountPoolIds": map[string]string{"codex": otherPool}})
	expect(t, status, 400, value)
	invite := owner.invite(project, "editor", "")
	editor := newAccount(f, "pool-editor@example.test", "register", invite)
	status, value = poolRequest(editor, "PATCH", "/api/v1/projects/"+project, map[string]any{"accountPoolIds": map[string]string{}})
	expect(t, status, 403, value)
	status, value = poolRequest(owner, "POST", "/api/v1/projects/"+project+"/locations", map[string]any{"machineId": machine, "cwd": "/work"})
	expect(t, status, 201, value)
	status, value = poolRequest(owner, "POST", "/api/v1/sessions", map[string]any{"machineId": machine, "harnessId": "codex", "projectId": project, "cwd": "/work", "title": "project override"})
	expect(t, status, 201, value)
	record := f.server.store.state.Sessions[value["id"].(string)]
	if record.PendingPoolSwitch == nil || record.PendingPoolSwitch.TargetAccountID != ids[1] {
		t.Fatal("machine binding overrode project")
	}
	status, value = poolRequest(owner, "PATCH", "/api/v1/projects/"+project, map[string]any{"accountPoolIds": map[string]string{"codex": ""}})
	expect(t, status, 200, value)
	if len(f.server.store.state.Projects[project].Project.AccountPoolIDs) != 0 {
		t.Fatal("provider override not removed")
	}
	status, value = poolRequest(owner, "PATCH", "/api/v1/projects/"+project, map[string]any{"accountPoolIds": map[string]string{}})
	expect(t, status, 200, value)
}

func TestAccountPoolResourceCloneIsolation(t *testing.T) {
	if err := validateAccountFailure(&AccountFailureInfo{Kind: "quota_exhausted", Message: "Harness process exited\nhttp 429"}); err != nil {
		t.Fatal("valid multiline Node diagnostic rejected", err)
	}
	now := time.Now()
	original := resourceState{AccountPools: map[string]AccountPool{"p": {AccountIDs: []string{"a"}}}, AccountHealth: map[string]AccountHealthState{"a": {CooldownUntil: &now, LastFailedAt: &now}}}
	cloned := cloneAccountResources(original)
	pool := cloned.AccountPools["p"]
	pool.AccountIDs[0] = "changed"
	health := cloned.AccountHealth["a"]
	*health.CooldownUntil = now.Add(time.Hour)
	if original.AccountPools["p"].AccountIDs[0] != "a" || !original.AccountHealth["a"].CooldownUntil.Equal(now) {
		t.Fatal("resource clone aliases mutable pool/health fields")
	}
	raw, _ := json.Marshal(original)
	if len(raw) == 0 {
		t.Fatal("marshal")
	}
}

func poolRequest(c *accountClient, method, path string, value any) (int, map[string]any) {
	key := ""
	if method != "GET" {
		key = c.f.key()
	}
	return c.withKey(method, path, value, key)
}

func clonePromptPayload(payload map[string]any) map[string]any {
	raw, _ := json.Marshal(payload)
	var result map[string]any
	_ = json.Unmarshal(raw, &result)
	return result
}

func TestAccountPoolSyncFailureExhaustionAndUnbind(t *testing.T) {
	f, owner, _ := personalClients(t)
	ids := poolAccounts(t, owner, 4)
	pool := newPool(t, owner, ids)
	machine, node, report := accountMachine(t, owner)
	bindPool(t, owner, machine, pool)
	session := poolOpenSession(t, owner, machine)
	for attempt := 1; attempt <= 3; attempt++ {
		p := f.server.store.state.Sessions[session].PendingPoolSwitch
		if p == nil || p.Attempt != attempt {
			t.Fatal("sync retry lost", p)
		}
		if poolResult(t, f, machine, node, p.AccountSyncOpID, map[string]any{"ok": false, "error": "fake local file failure"}) != 200 {
			t.Fatal("sync failure receipt")
		}
	}
	r := f.server.store.state.Sessions[session]
	if r.PendingPoolSwitch != nil || r.Session.Status != "error" || len(poolPendingCommands(f, session)) != 0 {
		t.Fatal("failed sync dispatched runtime command")
	}
	if len(f.server.resources.state.AccountHealth) != 0 {
		t.Fatal("local I/O failure poisoned shared upstream health")
	}
	// Explicit unbinding cancels a standalone bind(syncNow) push, too.
	status, value := poolRequest(owner, "POST", "/api/v1/account-pools/bind", map[string]any{"machineId": machine, "harnessId": "codex", "poolId": pool, "syncNow": true})
	expect(t, status, 202, value)
	op := value["operation"].(map[string]any)["id"].(string)
	bindPool(t, owner, machine, "")
	if f.server.store.state.AccountSync[op].Operation.Status != "failed" {
		t.Fatal("unbinding left pending push")
	}
	// Expired transfers retry through heartbeat instead of hanging indefinitely.
	bindPool(t, owner, machine, pool)
	session = poolOpenSession(t, owner, machine)
	previous := f.server.store.state.Sessions[session].PendingPoolSwitch.AccountSyncOpID
	f.clock = f.clock.Add(11 * time.Minute)
	status, value = f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
	expect(t, status, 200, value)
	p := f.server.store.state.Sessions[session].PendingPoolSwitch
	if p == nil || p.AccountSyncOpID == previous || p.Attempt != 2 {
		t.Fatal("expired transfer not retried", p)
	}
}

func TestAccountPoolFreshOpenFailureAndWholePoolExhaustion(t *testing.T) {
	f, owner, _ := personalClients(t)
	ids := poolAccounts(t, owner, 2)
	pool := newPool(t, owner, ids)
	machine, node, report := accountMachine(t, owner)
	h := report["harnesses"].([]Harness)
	h[0].Capabilities.Resume = false
	report["harnesses"] = h
	status, value := f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
	expect(t, status, 200, value)
	bindPool(t, owner, machine, pool)
	b := f.server.accountBinding(&f.server.store.state, machine, "codex", "codex")
	a := f.server.resources.state.Records[ids[0]]
	b.CloudAccountID, b.CloudAccountVersion, b.SyncedPayloadHash = a.ID, a.Version, a.Subscription.PayloadHash
	session := poolOpenSession(t, owner, machine)
	command := poolPendingCommands(f, session)[0]
	// Old Nodes may send plain error text; a fresh open does not need Resume.
	if poolResult(t, f, machine, node, command.ID, map[string]any{"ok": false, "error": "usage_limit_reached"}) != 200 {
		t.Fatal("fallback classification")
	}
	p := f.server.store.state.Sessions[session].PendingPoolSwitch
	if p == nil || p.ContinuationMode != "open_only" || p.ResumeID != "" {
		t.Fatal("fresh open failover missing", p)
	}
	p = ackPoolClose(t, f, machine, node, session)
	ackPoolPush(t, f, machine, node, p.AccountSyncOpID)
	commands := poolPendingCommands(f, session)
	if len(commands) != 1 || commands[0].Type != "open" {
		t.Fatal("open-only resumed a prompt", commands)
	}
	if poolResult(t, f, machine, node, commands[0].ID, map[string]any{"ok": false, "error": "UNAUTHENTICATED"}) != 200 {
		t.Fatal("second open failover")
	}
	ackPoolClose(t, f, machine, node, session)
	r := f.server.store.state.Sessions[session]
	if r.PendingPoolSwitch != nil || r.Session.Status != "error" || !strings.Contains(r.Session.Error, "已无可用健康账号") {
		t.Fatal(r.Session)
	}
	if f.server.resources.state.AccountHealth[ids[1]].Status != "auth_invalid" {
		t.Fatal("auth ledger missing")
	}
}

func TestAccountPoolHealthCooldownAndCloudRefresh(t *testing.T) {
	f, owner, _ := personalClients(t)
	ids := poolAccounts(t, owner, 1)
	poolID := newPool(t, owner, ids)
	pool := f.server.resources.state.AccountPools[poolID]
	account := f.server.resources.state.Records[ids[0]]
	reset := f.clock.Add(2 * time.Hour)
	account.Subscription.LastQuota = &AccountQuotaSummary{Quotas: []NativeAccountQuota{{UsedPercent: 96, ResetsAt: reset.Format(time.RFC3339Nano)}}}
	if err := f.server.recordAccountFailure(&pool, account.ID, &AccountFailureInfo{Kind: "quota_exhausted", Message: "upstream with secret-token"}); err != nil {
		t.Fatal(err)
	}
	health := f.server.resources.state.AccountHealth[account.ID]
	if health.CooldownUntil == nil || !health.CooldownUntil.Equal(reset) || strings.Contains(health.LastFailureError, "secret-token") {
		t.Fatal(health)
	}
	if err := f.server.recordAccountFailure(&pool, account.ID, &AccountFailureInfo{Kind: "quota_exhausted", RetryAfterSeconds: 60}); err != nil {
		t.Fatal(err)
	}
	if !f.server.resources.state.AccountHealth[account.ID].CooldownUntil.Equal(f.clock.Add(time.Minute)) {
		t.Fatal("retryAfterSeconds ignored")
	}
	started, release := make(chan struct{}, 1), make(chan struct{})
	upstreamReset := f.clock.Add(45 * time.Minute)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started <- struct{}{}
		<-release
		_ = json.NewEncoder(w).Encode(map[string]any{"rate_limit": map[string]any{"primary_window": map[string]any{"used_percent": 100, "limit_window_seconds": 3600, "reset_at": upstreamReset.Unix()}}})
	}))
	defer upstream.Close()
	f.server.codexUsageURL = upstream.URL
	credential := &AccountPayloadEnvelope{Version: 1, Vendor: "codex", AuthKind: "oauth_session", Format: "codex_auth_json_v1", RawJSON: json.RawMessage(`{"tokens":{"access_token":"synthetic-access-token"}}`)}
	status, value := poolRequest(owner, "POST", "/api/v1/subscription-accounts/"+account.ID, map[string]any{"name": account.Name, "provider": "codex", "expectedVersion": 1, "accountPayload": credential})
	expect(t, status, 200, value)
	if err := f.server.recordAccountFailure(&pool, account.ID, &AccountFailureInfo{Kind: "quota_exhausted"}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("cloud quota refresh not started")
	}
	close(release)
	f.server.poolQuotaWG.Wait()
	health = f.server.resources.state.AccountHealth[account.ID]
	if health.CooldownUntil == nil || !health.CooldownUntil.Equal(upstreamReset) {
		t.Fatal("upstream reset not adopted", health)
	}
}

func TestAccountPoolIdempotentResourceCommitRecovery(t *testing.T) {
	f, owner, _ := personalClients(t)
	ids := poolAccounts(t, owner, 1)
	key := f.key()
	input := map[string]any{"name": "retry pool", "provider": "codex", "accountIds": ids}
	status, value := owner.withKey("POST", "/api/v1/account-pools", input, key)
	expect(t, status, 201, value)
	id := value["accountPool"].(map[string]any)["id"]
	// Simulate losing the main-state receipt after the resource manifest committed.
	delete(f.server.store.state.Replays, owner.userID+":"+key)
	status, value = owner.withKey("POST", "/api/v1/account-pools", input, key)
	expect(t, status, 201, value)
	if value["accountPool"].(map[string]any)["id"] != id || len(f.server.resources.state.AccountPools) != 1 {
		t.Fatal("manifest retry duplicated pool")
	}
}

func TestAccountPoolTurnResetAndExistingWorktree(t *testing.T) {
	f, owner, _ := personalClients(t)
	machine, node, _ := accountMachine(t, owner)
	session := poolIdleSession(t, owner, machine, node)
	r := f.server.store.state.Sessions[session]
	r.FailoverAttemptsInTurn = 3
	r.TurnTriedAccounts = []string{"previous-account"}
	status, value := poolRequest(owner, "POST", "/api/v1/sessions/"+session+"/messages", map[string]any{"text": "a new turn"})
	expect(t, status, 202, value)
	r = f.server.store.state.Sessions[session]
	if r.FailoverAttemptsInTurn != 0 || len(r.TurnTriedAccounts) != 0 {
		t.Fatal("new user turn retained retry budget")
	}
	r.FailoverAttemptsInTurn = 2
	r.TurnTriedAccounts = []string{"retry-account"}
	if poolResult(t, f, machine, node, value["commandId"].(string), map[string]any{"ok": true}) != 200 {
		t.Fatal("successful message receipt")
	}
	r = f.server.store.state.Sessions[session]
	if r.FailoverAttemptsInTurn != 0 || len(r.TurnTriedAccounts) != 0 {
		t.Fatal("successful turn retained retry budget")
	}
	// Credentials can fail after worktree_ready but before a native thread ID.
	// A fresh provider process must reuse that worktree instead of creating it again.
	r.Session.NativeSessionID = ""
	r.Session.Worktree = true
	r.Session.WorktreeBranch = "aib/" + session
	r.Session.Cwd = "/work/.aib-worktrees/" + session
	command, err := f.server.queueRuntimeOpen(&f.server.store.state, r, "")
	if err != nil {
		t.Fatal(err)
	}
	if command.Payload["worktree"] != nil || command.Payload["cwd"] != r.Session.Cwd {
		t.Fatal("retry would recreate worktree", command.Payload)
	}
}

func ackPoolClose(t *testing.T, f *fixture, machine, node, session string) *pendingPoolSwitch {
	t.Helper()
	p := f.server.store.state.Sessions[session].PendingPoolSwitch
	if p == nil || p.CloseCommandID == "" || p.AccountSyncOpID != "" {
		t.Fatal("close completion barrier missing", p)
	}
	if poolResult(t, f, machine, node, p.CloseCommandID, map[string]any{"ok": true}) != 200 {
		t.Fatal("pool close receipt")
	}
	return f.server.store.state.Sessions[session].PendingPoolSwitch
}
