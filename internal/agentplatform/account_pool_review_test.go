package agentplatform

import (
	"reflect"
	"testing"
)

func livePoolReviewFixture(t *testing.T) (*fixture, *accountClient, string, string, map[string]any, []string, string, string) {
	t.Helper()
	f, owner, _ := personalClients(t)
	machine, node, report := accountMachine(t, owner)
	session := poolIdleSession(t, owner, machine, node)
	ids := poolAccounts(t, owner, 3)
	pool := newPool(t, owner, ids)
	bindPool(t, owner, machine, pool)
	b := f.server.accountBinding(&f.server.store.state, machine, "codex", "codex")
	a := f.server.resources.state.Records[ids[0]]
	b.CloudAccountID, b.CloudAccountVersion, b.SyncedPayloadHash = a.ID, a.Version, a.Subscription.PayloadHash
	return f, owner, machine, node, report, ids, pool, session
}
func submitPoolReviewMessage(t *testing.T, owner *accountClient, session string) string {
	t.Helper()
	status, value := poolRequest(owner, "POST", "/api/v1/sessions/"+session+"/messages", map[string]any{"text": "do this task once"})
	expect(t, status, 202, value)
	return value["commandId"].(string)
}
func pendingPoolPushes(f *fixture) int {
	count := 0
	for _, c := range poolPendingCommands(f, "") {
		if c.Type == "account_sync" {
			count++
		}
	}
	return count
}

func TestAccountPoolReviewOpeningAndCloseCompletionBarrier(t *testing.T) {
	t.Run("pre_open_status", func(t *testing.T) {
		f, owner, _ := personalClients(t)
		machine, node, _ := accountMachine(t, owner)
		pool := newPool(t, owner, poolAccounts(t, owner, 1))
		bindPool(t, owner, machine, pool)
		session := poolOpenSession(t, owner, machine)
		r := f.server.store.state.Sessions[session]
		if r.Session.Status != "opening" || !validStatus(r.Session.Status) || validStatus("starting") {
			t.Fatal("startup status escaped documented enum", r.Session.Status)
		}
		ackPoolPush(t, f, machine, node, r.PendingPoolSwitch.AccountSyncOpID)
		open := poolPendingCommands(f, session)[0]
		if poolResult(t, f, machine, node, open.ID, map[string]any{"ok": false, "error": "http 429"}) != 200 {
			t.Fatal("open failover")
		}
		r = f.server.store.state.Sessions[session]
		if r.Session.Status != "opening" || r.PendingPoolSwitch.CloseCommandID == "" || pendingPoolPushes(f) != 0 {
			t.Fatal("re-open did not wait for close", r.PendingPoolSwitch)
		}
	})
	for _, ok := range []bool{true, false} {
		t.Run(map[bool]string{true: "close_success", false: "close_failure"}[ok], func(t *testing.T) {
			f, owner, machine, node, _, ids, _, session := livePoolReviewFixture(t)
			f.server.resources.state.AccountHealth[ids[0]] = AccountHealthState{Status: "auth_invalid"}
			submitPoolReviewMessage(t, owner, session)
			r := f.server.store.state.Sessions[session]
			p := r.PendingPoolSwitch
			if r.Session.Status != "running" || p.CloseCommandID == "" || p.AccountSyncOpID != "" || pendingPoolPushes(f) != 0 {
				t.Fatal("credentials raced close", p)
			}
			closeID := p.CloseCommandID
			if err := f.server.resources.save(cloneAccountResources(f.server.resources.state)); err != nil {
				t.Fatal(err)
			}
			// The completion barrier survives a Controller restart, too.
			f.restart()
			if pendingPoolPushes(f) != 0 {
				t.Fatal("restart bypassed close barrier")
			}
			result := map[string]any{"ok": ok}
			if !ok {
				result["error"] = "fake subprocess close failure"
			}
			if poolResult(t, f, machine, node, closeID, result) != 200 {
				t.Fatal("close receipt")
			}
			r = f.server.store.state.Sessions[session]
			if ok {
				if r.PendingPoolSwitch.AccountSyncOpID == "" || pendingPoolPushes(f) != 1 || len(poolPendingCommands(f, session)) != 0 {
					t.Fatal("close did not advance to sync only")
				}
			} else if r.PendingPoolSwitch != nil || r.Session.Status != "error" || pendingPoolPushes(f) != 0 {
				t.Fatal("failed close wrote credentials")
			}
		})
	}
}

func TestAccountPoolReviewSlotSerializesThroughOpenReceipt(t *testing.T) {
	f, owner, machine, node, _, ids, _, first := livePoolReviewFixture(t)
	second := poolIdleSession(t, owner, machine, node)
	f.server.resources.state.AccountHealth[ids[0]] = AccountHealthState{Status: "auth_invalid"}
	submitPoolReviewMessage(t, owner, first)
	submitPoolReviewMessage(t, owner, second)
	p := f.server.store.state.Sessions[second].PendingPoolSwitch
	if !p.WaitingForSlot || len(poolPendingCommands(f, second)) != 0 || pendingPoolPushes(f) != 0 {
		t.Fatal("second switch interleaved close/sync", p)
	}
	p = ackPoolClose(t, f, machine, node, first)
	f.restart()
	ackPoolPush(t, f, machine, node, p.AccountSyncOpID)
	if !f.server.store.state.Sessions[second].PendingPoolSwitch.WaitingForSlot {
		t.Fatal("sync receipt released slot before open")
	}
	commands := poolPendingCommands(f, first)
	if len(commands) != 2 || commands[0].Type != "open" {
		t.Fatal(commands)
	}
	if poolResult(t, f, machine, node, commands[0].ID, map[string]any{"ok": true}) != 200 {
		t.Fatal("deferred open")
	}
	p = f.server.store.state.Sessions[second].PendingPoolSwitch
	if p.WaitingForSlot || p.CloseCommandID == "" || pendingPoolPushes(f) != 0 {
		t.Fatal("waiting live subprocess did not close first", p)
	}
	p = ackPoolClose(t, f, machine, node, second)
	if p.AccountSyncOpID != "" || p.OpenCommandID == "" || p.TargetAccountID != f.server.store.state.AccountBindings[machine+":codex"].CloudAccountID || pendingPoolPushes(f) != 0 {
		t.Fatal("compatible landed account was not reused", p)
	}
}

func TestAccountPoolReviewCancelledSwitchKeepsOutstandingCloseBarrier(t *testing.T) {
	f, owner, machine, node, _, ids, _, first := livePoolReviewFixture(t)
	f.server.resources.state.AccountHealth[ids[0]] = AccountHealthState{Status: "auth_invalid"}
	submitPoolReviewMessage(t, owner, first)
	firstClose := f.server.store.state.Sessions[first].PendingPoolSwitch.CloseCommandID
	second := poolOpenSession(t, owner, machine)
	status, value := poolRequest(owner, "POST", "/api/v1/sessions/"+first+"/close", map[string]any{})
	expect(t, status, 202, value)
	finalClose := value["commandId"].(string)
	p := f.server.store.state.Sessions[second].PendingPoolSwitch
	if p.WaitingForSlot || p.CloseCommandID != firstClose || pendingPoolPushes(f) != 0 {
		t.Fatal("cancellation bypassed in-flight close", p)
	}
	if poolResult(t, f, machine, node, firstClose, map[string]any{"ok": true}) != 200 {
		t.Fatal("first close")
	}
	p = f.server.store.state.Sessions[second].PendingPoolSwitch
	if p.CloseCommandID != finalClose || pendingPoolPushes(f) != 0 {
		t.Fatal("second outstanding close was bypassed", p)
	}
	if poolResult(t, f, machine, node, finalClose, map[string]any{"ok": true}) != 200 {
		t.Fatal("final close")
	}
	if pendingPoolPushes(f) != 1 {
		t.Fatal("cancelled slot did not resume after all close receipts")
	}
}

func TestAccountPoolReviewSlotWaiterReevaluatesProjectPool(t *testing.T) {
	f, owner, machine, node, report, ids, _, first := livePoolReviewFixture(t)
	h := report["harnesses"].([]Harness)
	h[0].Capabilities.Inspect = true
	report["harnesses"] = h
	status, value := f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
	expect(t, status, 200, value)
	project := owner.project("waiting pool override")
	status, value = poolRequest(owner, "POST", "/api/v1/projects/"+project+"/locations", map[string]any{"machineId": machine, "cwd": "/work"})
	expect(t, status, 201, value)
	f.server.resources.state.AccountHealth[ids[0]] = AccountHealthState{Status: "auth_invalid"}
	submitPoolReviewMessage(t, owner, first)
	status, value = poolRequest(owner, "POST", "/api/v1/sessions", map[string]any{"machineId": machine, "harnessId": "codex", "cwd": "/work", "title": "waiter", "projectId": project})
	expect(t, status, 201, value)
	second := value["id"].(string)
	newAccount := poolAccounts(t, owner, 1)[0]
	newProjectPool := newPool(t, owner, []string{newAccount})
	status, value = poolRequest(owner, "PATCH", "/api/v1/projects/"+project, map[string]any{"accountPoolIds": map[string]string{"codex": newProjectPool}})
	expect(t, status, 200, value)
	p := ackPoolClose(t, f, machine, node, first)
	ackPoolPush(t, f, machine, node, p.AccountSyncOpID)
	open := poolPendingCommands(f, first)[0]
	if poolResult(t, f, machine, node, open.ID, map[string]any{"ok": true}) != 200 {
		t.Fatal("first open")
	}
	p = f.server.store.state.Sessions[second].PendingPoolSwitch
	if p.WaitingForSlot || p.PoolID != newProjectPool || p.TargetAccountID != newAccount || p.AccountSyncOpID == "" || p.OpenCommandID != "" {
		t.Fatal("waiter used stale pool/binding", p)
	}
}

func TestAccountPoolReviewControllerProgressPreventsFallbackReplay(t *testing.T) {
	for _, kind := range []string{"tool_call", "tool_result", "assistant_delta", "assistant_message"} {
		t.Run(kind, func(t *testing.T) {
			f, owner, machine, node, _, _, _, session := livePoolReviewFixture(t)
			f.server.store.state.Sessions[session].TurnHadProgress = true
			commandID := submitPoolReviewMessage(t, owner, session)
			if f.server.store.state.Sessions[session].TurnHadProgress {
				t.Fatal("new turn retained previous progress")
			}
			f.event(machine, node, session, f.key(), kind, nil)
			if !f.server.store.state.Sessions[session].TurnHadProgress {
				t.Fatal("Controller did not track progress")
			}
			// No accountFailure object: the Controller must use its own ledger.
			if poolResult(t, f, machine, node, commandID, map[string]any{"ok": false, "error": "RPC error 401: expired session"}) != 200 {
				t.Fatal("fallback failure")
			}
			p := f.server.store.state.Sessions[session].PendingPoolSwitch
			if p.ContinuationMode != "continue" || p.MessagePayload["text"] != accountContinuationPrompt {
				t.Fatal("completed side effects would be replayed", p)
			}
			p = ackPoolClose(t, f, machine, node, session)
			ackPoolPush(t, f, machine, node, p.AccountSyncOpID)
			if f.server.store.state.Sessions[session].TurnHadProgress {
				t.Fatal("resumed prompt retained stale per-prompt progress")
			}
		})
	}
}

func TestAccountPoolReviewProgressFlushedDuringCloseUsesContinuation(t *testing.T) {
	f, owner, machine, node, _, _, _, session := livePoolReviewFixture(t)
	command := submitPoolReviewMessage(t, owner, session)
	if poolResult(t, f, machine, node, command, map[string]any{"ok": false, "error": "http 429"}) != 200 {
		t.Fatal("fallback failure")
	}
	if f.server.store.state.Sessions[session].PendingPoolSwitch.ContinuationMode != "replay" {
		t.Fatal("unexpected initial progress")
	}
	f.event(machine, node, session, f.key(), "tool_result", nil)
	p := ackPoolClose(t, f, machine, node, session)
	ackPoolPush(t, f, machine, node, p.AccountSyncOpID)
	p = f.server.store.state.Sessions[session].PendingPoolSwitch
	if p.ContinuationMode != "continue" || p.MessagePayload["text"] != accountContinuationPrompt {
		t.Fatal("flushed side effects would be replayed", p)
	}
}

func TestAccountPoolReviewReuploadedCredentialsAndMissingHash(t *testing.T) {
	for _, reupload := range []bool{true, false} {
		t.Run(map[bool]string{true: "reuploaded", false: "unknown_synced_hash"}[reupload], func(t *testing.T) {
			f, owner, machine, node, _, ids, _, session := livePoolReviewFixture(t)
			if reupload {
				f.server.resources.state.AccountHealth[ids[0]] = AccountHealthState{Status: "auth_invalid"}
				status, value := poolRequest(owner, "POST", "/api/v1/subscription-accounts/"+ids[0], map[string]any{"name": "fresh credentials", "provider": "codex", "expectedVersion": 1, "credentialInput": map[string]string{"apiKey": "new-synthetic-token"}})
				expect(t, status, 200, value)
			} else {
				f.server.store.state.AccountBindings[machine+":codex"].SyncedPayloadHash = ""
			}
			submitPoolReviewMessage(t, owner, session)
			p := ackPoolClose(t, f, machine, node, session)
			op := f.server.store.state.AccountSync[p.AccountSyncOpID]
			account := f.server.resources.state.Records[ids[0]]
			if p.TargetAccountID != ids[0] || op.PayloadHash != account.Subscription.PayloadHash || op.Operation.AccountVersion != account.Version {
				t.Fatal("fresh payload not pushed", p, op)
			}
		})
	}
}

func TestAccountPoolReviewOpenFailureReleasesSlotAndRestartClearsTerminal(t *testing.T) {
	f, owner, machine, node, report, ids, _, first := livePoolReviewFixture(t)
	f.server.resources.state.AccountHealth[ids[0]] = AccountHealthState{Status: "auth_invalid"}
	submitPoolReviewMessage(t, owner, first)
	second := poolOpenSession(t, owner, machine)
	p := ackPoolClose(t, f, machine, node, first)
	ackPoolPush(t, f, machine, node, p.AccountSyncOpID)
	commands := poolPendingCommands(f, first)
	oldPending := *f.server.store.state.Sessions[first].PendingPoolSwitch
	if poolResult(t, f, machine, node, commands[0].ID, map[string]any{"ok": false, "error": "ordinary fake startup failure"}) != 200 {
		t.Fatal("startup failure")
	}
	r := f.server.store.state.Sessions[first]
	if r.PendingPoolSwitch != nil || r.Session.Status != "error" || len(poolPendingCommands(f, first)) != 0 {
		t.Fatal("terminal open leaked switch/deferred message")
	}
	p = f.server.store.state.Sessions[second].PendingPoolSwitch
	if p.WaitingForSlot || p.OpenCommandID == "" {
		t.Fatal("terminal open did not release waiting slot", p)
	}
	// Also clean old persisted terminal records from before this fix.
	r.PendingPoolSwitch = &oldPending
	report["instanceId"] = "pool-review-new-node-instance"
	status, value := f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
	expect(t, status, 200, value)
	for _, id := range []string{first, second} {
		if f.server.store.state.Sessions[id].PendingPoolSwitch != nil {
			t.Fatal("Node restart retained pending switch", id)
		}
	}
	for _, c := range f.server.store.state.Commands {
		if c.Command.MachineID == machine && c.Result == nil && !c.Retired {
			t.Fatal("Node restart left active old-instance command", c.Command.ID)
		}
	}
}

func TestAccountPoolReviewProjectPoolMapReplacement(t *testing.T) {
	_, owner, _ := personalClients(t)
	codexPool := newPool(t, owner, poolAccounts(t, owner, 1))
	account := createPrivateProfile(t, owner, "subscription-accounts", "account", map[string]any{"name": "fake Claude", "provider": "claude", "credentialInput": map[string]string{"apiKey": "synthetic-claude-token"}})
	status, value := poolRequest(owner, "POST", "/api/v1/account-pools", map[string]any{"name": "Claude pool", "provider": "claude", "accountIds": []string{account}})
	expect(t, status, 201, value)
	claudePool := value["accountPool"].(map[string]any)["id"].(string)
	project := owner.project("authoritative overrides")
	for _, desired := range []map[string]string{{"codex": codexPool, "claude": claudePool}, {"claude": claudePool}, {"codex": "", "claude": claudePool}, {}} {
		status, value = poolRequest(owner, "PATCH", "/api/v1/projects/"+project, map[string]any{"accountPoolIds": desired})
		expect(t, status, 200, value)
		want := map[string]string{}
		for provider, id := range desired {
			if id != "" {
				want[provider] = id
			}
		}
		if got := owner.f.server.store.state.Projects[project].Project.AccountPoolIDs; !reflect.DeepEqual(got, want) && !(len(got) == 0 && len(want) == 0) {
			t.Fatal("removed provider survived map replacement", got, want)
		}
	}
}

func TestAccountPoolReviewNumericRPCFailureCodes(t *testing.T) {
	for _, tc := range []struct{ text, kind string }{
		{`{"code":401,"message":"rejected"}`, "auth_required"}, {`{"code": 401}`, "auth_required"}, {`{"code":"401"}`, "auth_required"}, {"code: 401", "auth_required"}, {"RPC error 401: rejected", "auth_required"},
		{`{"code":"429"}`, "quota_exhausted"}, {"RPC error 429: rejected", "quota_exhausted"}, {`{"code":4010}`, ""}, {"RPC error 401.go failed", ""}, {`{"code":401.5}`, ""}, {"rpc_error_401_test.go failed", ""},
	} {
		t.Run(tc.text, func(t *testing.T) {
			got := classifyAccountFailureText(tc.text)
			if tc.kind == "" {
				if got != nil {
					t.Fatal("false positive", got)
				}
			} else if got == nil || got.Kind != tc.kind {
				t.Fatal("RPC classification mismatch", got)
			}
		})
	}
}
