package agentplatform

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func accountMachine(t *testing.T, owner *accountClient) (string, string, map[string]any) {
	t.Helper()
	f := owner.f
	status, result := owner.request("POST", "/api/v1/enrollment-tokens", map[string]any{"name": "Account machine"})
	expect(t, status, 201, result)
	report := f.report("linux", "account-instance", 4)
	delete(report, "activeSessionIds")
	report["name"], report["accountSync"] = "Account machine", true
	harnesses := report["harnesses"].([]Harness)
	for _, id := range []string{"pi", "opencode", "claude", "qwen", "copilot", "antigravity"} {
		protocol := "acp"
		if id == "pi" {
			protocol = "pi-rpc"
		}
		harnesses = append(harnesses, Harness{ID: id, Name: id, Protocol: protocol, Available: true, Capabilities: Capabilities{Prompt: true}})
	}
	report["harnesses"] = harnesses
	status, result = f.request("POST", "/api/v1/machines/enroll", result["enrollmentToken"].(string), "", report)
	expect(t, status, 201, result)
	delete(report, "name")
	report["activeSessionIds"] = []string{}
	return result["machineId"].(string), result["nodeToken"].(string), report
}
func accountStart(t *testing.T, owner *accountClient, action string, input any) string {
	t.Helper()
	status, result := owner.request("POST", "/api/v1/account-sync/"+action, input)
	expect(t, status, 202, result)
	return result["operation"].(map[string]any)["id"].(string)
}
func accountState(f *fixture, vendor, hash string) *MachineAccountState {
	return &MachineAccountState{Vendor: vendor, Status: "authenticated", AuthKind: "oauth_session", StorageMode: "file", Email: "sync@example.test", AccountID: "acct_external", Plan: "Pro (annual) / enterprise", LocalPayloadHash: hash, QuotaStatus: "unavailable", Quotas: []NativeAccountQuota{}, Capabilities: AccountSyncCapabilities{Vendor: vendor, Strategy: accountPayloadStrategy(vendor), CanInspect: true, CanPull: true, CanPush: true}, CheckedAt: f.clock.Format(time.RFC3339Nano)}
}
func accountPayload(t *testing.T, token string) (*AccountPayloadEnvelope, string) {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{"tokens": map[string]string{"refresh_token": token}, "extra": map[string]any{"future": true}})
	p := &AccountPayloadEnvelope{Version: 1, Vendor: "codex", AuthKind: "oauth_session", Format: "codex_auth_json_v1", RawJSON: raw}
	hash, err := normalizeAccountPayload(p)
	if err != nil {
		t.Fatal(err)
	}
	return p, hash
}
func accountUpload(t *testing.T, f *fixture, machine, node, op string, p *AccountPayloadEnvelope, state *MachineAccountState) map[string]any {
	t.Helper()
	status, result := f.request("POST", "/api/v1/machines/"+machine+"/account-sync/"+op+"/payload", node, "", map[string]any{"payload": p, "state": state})
	expect(t, status, 200, result)
	return result
}
func accountAck(t *testing.T, f *fixture, machine, node, op string, result AccountSyncResult) {
	t.Helper()
	status, value := f.request("POST", "/api/v1/machines/"+machine+"/commands/"+op+"/result", node, "", map[string]any{"ok": true, "accountSyncResult": result})
	expect(t, status, 200, value)
}
func accountPush(t *testing.T, owner *accountClient, id string, version int, targets []accountPushTarget, sources []accountMigration) map[string]any {
	t.Helper()
	status, result := owner.request("POST", "/api/v1/account-sync/push", map[string]any{"accountId": id, "expectedAccountVersion": version, "targets": targets, "migrateFrom": sources})
	expect(t, status, 202, result)
	return result
}
func accountOperationID(result map[string]any, index int) string {
	return result["operations"].([]any)[index].(map[string]any)["id"].(string)
}
func accountPublicSafe(t *testing.T, value any, secrets ...string) {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range secrets {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatal("credential secret appeared in public response")
		}
	}
	for _, field := range []string{`"accountPayload"`, `"credentialInput"`, `"rawJson"`, `"token"`, `"providerKeys"`} {
		if bytes.Contains(raw, []byte(field)) {
			t.Fatal("credential field appeared in public response", field)
		}
	}
}
func accountDiskSafe(t *testing.T, f *fixture, secrets ...string) {
	t.Helper()
	err := filepath.Walk(filepath.Dir(f.path), func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() || strings.HasSuffix(path, ".lock") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, secret := range secrets {
			if bytes.Contains(raw, []byte(secret)) {
				t.Fatal("plaintext credential on disk", path)
			}
		}
		if path == f.path && bytes.Contains(raw, []byte(`"accountPayload"`)) {
			t.Fatal("accountPayload persisted in main state")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
func accountProjection(t *testing.T, owner *accountClient, machine, harness string) string {
	t.Helper()
	status, result := owner.request("GET", "/api/v1/account-sync/bindings", nil)
	expect(t, status, 200, result)
	for _, entry := range result["bindings"].([]any) {
		b := entry.(map[string]any)
		if b["machineId"] == machine && b["harnessId"] == harness {
			return b["syncState"].(string)
		}
	}
	t.Fatal("binding projection is absent")
	return ""
}

func TestAccountSyncManualVaultLifecycle(t *testing.T) {
	f, owner, other := personalClients(t)
	const secret = "MANUAL_ACCOUNT_SECRET_8b7f"
	cases := []struct {
		vendor, format, kind string
		input                accountCredentialInput
	}{
		{"codex", "codex_api_key_v1", "api_key", accountCredentialInput{APIKey: secret}},
		{"claude", "claude_api_key_v1", "api_key", accountCredentialInput{APIKey: secret}},
		{"qwen", "qwen_api_key_v1", "api_key", accountCredentialInput{APIKey: secret}},
		{"copilot", "copilot_token_v1", "api_key", accountCredentialInput{APIKey: secret}},
		{"pi", "pi_auth_providers_v1", "provider_bundle", accountCredentialInput{ProviderKeys: map[string]string{"openai": secret, "anthropic": secret}}},
		{"opencode", "opencode_auth_providers_v1", "provider_bundle", accountCredentialInput{ProviderKeys: map[string]string{"openai": secret, "anthropic": secret}}},
		{"antigravity", "antigravity_adc_v1", "service_credentials", accountCredentialInput{ADCJSON: `{"type":"authorized_user","refresh_token":"` + secret + `","unknown":{"future":12345678901234567890}}`}},
		{"antigravity", "antigravity_oauth_token_v1", "oauth_session", accountCredentialInput{HeadlessToken: secret}},
	}
	for _, tc := range cases {
		t.Run(tc.format, func(t *testing.T) {
			input := map[string]any{"name": tc.format, "provider": tc.vendor, "plan": "Custom / Pro (annual)", "pool": "default", "tags": []string{"primary"}, "credentialInput": tc.input}
			key := f.key()
			status, result := owner.withKey("POST", "/api/v1/subscription-accounts", input, key)
			expect(t, status, 201, result)
			accountPublicSafe(t, result, secret)
			entry := result["account"].(map[string]any)
			id := entry["id"].(string)
			if entry["status"] != "managed" || entry["authKind"] != tc.kind || entry["hasPayload"] != true || entry["payloadVersion"] != float64(1) {
				t.Fatal(entry)
			}
			if tc.kind == "provider_bundle" && !reflect.DeepEqual(entry["subProviders"], []any{"anthropic", "openai"}) {
				t.Fatal("provider names are not sorted", entry)
			}
			status, result = owner.withKey("POST", "/api/v1/subscription-accounts", input, key)
			expect(t, status, 201, result)
			if result["account"].(map[string]any)["id"] != id {
				t.Fatal("manual retry duplicated an account")
			}
			accountDiskSafe(t, f, secret)
			record := f.server.resources.state.Records[id]
			content, err := f.server.readInventoryContent(record)
			if err != nil || content.AccountPayload.Format != tc.format {
				t.Fatal("incorrect encrypted envelope", err)
			}
			for _, path := range []string{"/api/v1/subscription-accounts", "/api/v1/subscription-accounts/" + id} {
				status, result = owner.request("GET", path, nil)
				expect(t, status, 200, result)
				accountPublicSafe(t, result, secret)
			}
			status, result = other.request("GET", "/api/v1/subscription-accounts/"+id, nil)
			expect(t, status, 404, result)
			status, result = owner.request("POST", "/api/v1/subscription-accounts/"+id, map[string]any{"name": "Metadata edit", "provider": tc.vendor, "notes": "Updated notes", "expectedVersion": 1})
			expect(t, status, 200, result)
			updated := f.server.resources.state.Records[id]
			preserved, err := f.server.readInventoryContent(updated)
			if err != nil || !reflect.DeepEqual(content.AccountPayload, preserved.AccountPayload) || updated.Subscription.PayloadHash != record.Subscription.PayloadHash || preserved.Notes != "Updated notes" {
				t.Fatal("metadata edit changed credentials", err)
			}
			status, result = owner.request("POST", "/api/v1/subscription-accounts/"+id, map[string]any{"name": "Rotated", "provider": tc.vendor, "credentialInput": tc.input, "expectedVersion": 2})
			expect(t, status, 200, result)
			status, result = owner.request("POST", "/api/v1/subscription-accounts/"+id, map[string]any{"name": "Cleared", "provider": tc.vendor, "clearCredential": true, "expectedVersion": 3})
			expect(t, status, 200, result)
			entry = result["account"].(map[string]any)
			if entry["status"] != "unverified" || entry["authKind"] != "metadata_only" || entry["hasPayload"] != false || entry["payloadHash"] != nil {
				t.Fatal("clear left managed metadata", entry)
			}
			cleared, err := f.server.readInventoryContent(f.server.resources.state.Records[id])
			if err != nil || cleared.AccountPayload != nil {
				t.Fatal("credential was not cleared", err)
			}
		})
	}
	for _, input := range []map[string]any{
		{"provider": "pi", "credentialInput": accountCredentialInput{ProviderKeys: map[string]string{"openai": "!echo " + secret}}},
		{"provider": "pi", "credentialInput": accountCredentialInput{ProviderKeys: map[string]string{"": secret}}},
		{"provider": "antigravity", "credentialInput": accountCredentialInput{ADCJSON: `[]`}},
		{"provider": "gemini", "credentialInput": accountCredentialInput{APIKey: secret}},
		{"provider": "codex", "credentialInput": accountCredentialInput{APIKey: strings.Repeat(secret, 10000)}},
		{"provider": "codex", "credentialInput": accountCredentialInput{APIKey: secret, HeadlessToken: secret}},
		{"provider": "codex", "credentialInput": map[string]any{secret: "unknown"}},
	} {
		input["name"] = "Invalid"
		status, result := owner.request("POST", "/api/v1/subscription-accounts", input)
		if status != 400 && status != 413 {
			t.Fatal("invalid credential accepted", status)
		}
		accountPublicSafe(t, result, secret)
	}
	accountDiskSafe(t, f, secret)
	f.restart()
	accountDiskSafe(t, f, secret)
}

func TestAccountSyncInspectPullCASPushAndPersistence(t *testing.T) {
	f, owner, _ := personalClients(t)
	machine, node, report := accountMachine(t, owner)
	if !f.server.store.state.Machines[machine].Machine.AccountSync {
		t.Fatal("enrollment lost accountSync")
	}
	// Turning the capability off and back on must bypass the unchanged heartbeat path.
	report["accountSync"] = false
	status, result := f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
	expect(t, status, 200, result)
	if f.server.store.state.Machines[machine].Machine.AccountSync {
		t.Fatal("heartbeat did not update accountSync")
	}
	report["accountSync"] = true
	status, result = f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
	expect(t, status, 200, result)
	const secret = "PULLED_ACCOUNT_SECRET_968d"
	p, hash := accountPayload(t, secret)
	state := accountState(f, "codex", hash)
	input := map[string]any{"machineId": machine, "harnessId": "codex"}
	key := f.key()
	status, result = owner.withKey("POST", "/api/v1/account-sync/inspect", input, key)
	expect(t, status, 202, result)
	inspect := result["operation"].(map[string]any)["id"].(string)
	status, result = owner.withKey("POST", "/api/v1/account-sync/inspect", input, key)
	expect(t, status, 202, result)
	if result["operation"].(map[string]any)["id"] != inspect {
		t.Fatal("inspect replay duplicated command")
	}
	accountAck(t, f, machine, node, inspect, AccountSyncResult{Action: "inspect", Vendor: "codex", Supported: true, State: state})
	if got := accountProjection(t, owner, machine, "codex"); got != "unlinked" {
		t.Fatal(got)
	}
	pull := accountStart(t, owner, "pull", input)
	status, result = f.request("POST", "/api/v1/machines/"+machine+"/commands/"+pull+"/result", node, "", map[string]any{"ok": true, "accountSyncResult": AccountSyncResult{Action: "pull", Vendor: "codex", Supported: true, State: state}})
	expect(t, status, 409, result)
	receipt := accountUpload(t, f, machine, node, pull, p, state)
	id := receipt["accountId"].(string)
	if receipt["accountVersion"] != float64(1) || receipt["payloadHash"] != hash {
		t.Fatal(receipt)
	}
	repeated := accountUpload(t, f, machine, node, pull, p, state)
	if !reflect.DeepEqual(receipt, repeated) {
		t.Fatal("pull upload retry changed receipt")
	}
	accountAck(t, f, machine, node, pull, AccountSyncResult{Action: "pull", Vendor: "codex", Supported: true, AccountID: id, AccountVersion: 1, State: state})
	if got := accountProjection(t, owner, machine, "codex"); got != "synced" {
		t.Fatal(got)
	}
	status, result = owner.request("GET", "/api/v1/subscription-accounts/"+id, nil)
	expect(t, status, 200, result)
	entry := result["account"].(map[string]any)
	if entry["name"] != "Codex (sync@example.test)" || entry["sourceKind"] != "pulled" || entry["sourceMachineId"] != machine || entry["accountId"] != "acct_external" {
		t.Fatal(entry)
	}
	accountPublicSafe(t, result, secret)
	// A pull must check CAS when queued and again at payload commit.
	status, result = owner.request("POST", "/api/v1/account-sync/pull", map[string]any{"machineId": machine, "harnessId": "codex", "targetAccountId": id, "expectedAccountVersion": 2})
	expect(t, status, 409, result)
	update := accountStart(t, owner, "pull", map[string]any{"machineId": machine, "harnessId": "codex", "targetAccountId": id, "expectedAccountVersion": 1})
	status, result = owner.request("POST", "/api/v1/subscription-accounts/"+id, map[string]any{"name": "Concurrent edit", "provider": "codex", "expectedVersion": 1})
	expect(t, status, 200, result)
	status, result = f.request("POST", "/api/v1/machines/"+machine+"/account-sync/"+update+"/payload", node, "", map[string]any{"payload": p, "state": state})
	expect(t, status, 409, result)
	update = accountStart(t, owner, "pull", map[string]any{"machineId": machine, "harnessId": "codex", "targetAccountId": id, "expectedAccountVersion": 2})
	p, hash = accountPayload(t, secret+"_rotated")
	state = accountState(f, "codex", hash)
	receipt = accountUpload(t, f, machine, node, update, p, state)
	if receipt["accountId"] != id || receipt["accountVersion"] != float64(3) {
		t.Fatal("target pull did not update existing account", receipt)
	}
	accountAck(t, f, machine, node, update, AccountSyncResult{Action: "pull", Vendor: "codex", Supported: true, AccountID: id, AccountVersion: 3, State: state})
	pushResult := accountPush(t, owner, id, 3, []accountPushTarget{{MachineID: machine, HarnessID: "codex"}}, nil)
	push := accountOperationID(pushResult, 0)
	if len(pushResult["warnings"].([]any)) != 0 {
		t.Fatal("single-machine push warned about rotation")
	}
	path := "/api/v1/machines/" + machine + "/account-sync/" + push + "/payload"
	request := httptest.NewRequest("GET", "http://controller"+path, nil)
	request.Header.Set("Authorization", "Bearer "+node)
	w := httptest.NewRecorder()
	f.server.ServeHTTP(w, request)
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || !bytes.Contains(w.Body.Bytes(), []byte(secret)) {
		t.Fatal("Node payload response missing or cacheable", w.Code)
	}
	status, result = f.request("GET", "/api/v1/machines/"+machine+"/commands", node, "", nil)
	expect(t, status, 200, result)
	accountPublicSafe(t, result, secret)
	for _, command := range result["commands"].([]any) {
		c := command.(map[string]any)
		if c["id"] == push {
			payload := c["payload"].(map[string]any)
			if payload["action"] != "push" || payload["harnessId"] != "codex" {
				t.Fatal(c)
			}
		}
	}
	state.QuotaStatus = "available"
	state.Quotas = []NativeAccountQuota{{ID: "codex:primary", Name: "Codex", UsedPercent: 24, WindowMinutes: 300, ResetsAt: f.clock.Add(time.Hour).Format(time.RFC3339Nano)}}
	ack := AccountSyncResult{Action: "push", Vendor: "codex", Supported: true, Applied: true, AccountID: id, AccountVersion: 3, BackupID: "acctbak_first", State: state}
	accountAck(t, f, machine, node, push, ack)
	accountAck(t, f, machine, node, push, ack)
	status, result = f.request("GET", path, node, "", nil)
	expect(t, status, 409, result)
	status, result = owner.request("GET", "/api/v1/account-sync/operations/"+push, nil)
	expect(t, status, 200, result)
	accountPublicSafe(t, result, secret)
	if result["operation"].(map[string]any)["status"] != "succeeded" {
		t.Fatal(result)
	}
	account := f.server.resources.state.Records[id]
	if account.Version != 3 || account.Subscription.LastQuota == nil || account.Subscription.LastQuota.Quotas[0].UsedPercent != 24 {
		t.Fatal("quota observation changed CAS version or was not stored")
	}
	accountDiskSafe(t, f, secret)
	f.restart() // NewServer explicitly reopens both openStore and openResourceStore.
	binding := f.server.store.state.AccountBindings[machine+":codex"]
	if f.server.store.state.Version != 3 || f.server.resources.state.Version != 1 || binding.CloudAccountID != id || binding.LastBackupID != "acctbak_first" || f.server.store.state.AccountSync[push].Operation.Status != "succeeded" {
		t.Fatal("account sync state did not survive reopening")
	}
	content, err := f.server.readInventoryContent(f.server.resources.state.Records[id])
	if err != nil || content.AccountPayload == nil || content.AccountPayload.RawJSON == nil {
		t.Fatal("encrypted payload did not survive reopening", err)
	}
	accountDiskSafe(t, f, secret)
}

func TestAccountSyncBatchMigrationRollbackClearAndDelete(t *testing.T) {
	f, owner, _ := personalClients(t)
	m1, n1, _ := accountMachine(t, owner)
	m2, n2, _ := accountMachine(t, owner)
	m3, n3, _ := accountMachine(t, owner)
	p, hash := accountPayload(t, "BATCH_OAUTH_SECRET_93d")
	state := accountState(f, "codex", hash)
	pull := accountStart(t, owner, "pull", map[string]any{"machineId": m1, "harnessId": "codex"})
	receipt := accountUpload(t, f, m1, n1, pull, p, state)
	id := receipt["accountId"].(string)
	accountAck(t, f, m1, n1, pull, AccountSyncResult{Action: "pull", Vendor: "codex", Supported: true, AccountID: id, AccountVersion: 1, State: state})
	batch := accountPush(t, owner, id, 1, []accountPushTarget{{MachineID: m1, HarnessID: "codex"}, {MachineID: m2, HarnessID: "codex"}}, nil)
	if len(batch["operations"].([]any)) != 2 || len(batch["warnings"].([]any)) != 1 || !strings.Contains(batch["warnings"].([]any)[0].(string), "Refresh Token") {
		t.Fatal("batch OAuth warning missing", batch)
	}
	for i, pair := range [][2]string{{m1, n1}, {m2, n2}} {
		accountAck(t, f, pair[0], pair[1], accountOperationID(batch, i), AccountSyncResult{Action: "push", Vendor: "codex", Supported: true, Applied: true, BackupID: "acctbak_batch", AccountID: id, AccountVersion: 1, State: state})
	}
	migrated := accountPush(t, owner, id, 1, []accountPushTarget{{MachineID: m3, HarnessID: "codex"}}, []accountMigration{{MachineID: m1, HarnessID: "codex"}, {MachineID: m2, HarnessID: "codex", ClearLocal: true}})
	if len(migrated["operations"].([]any)) != 2 || len(migrated["warnings"].([]any)) != 0 {
		t.Fatal("migration queued wrong operations", migrated)
	}
	for _, machine := range []string{m1, m2} {
		if got := accountProjection(t, owner, machine, "codex"); got != "unlinked" {
			t.Fatal("migration did not synchronously unbind source", got)
		}
	}
	accountAck(t, f, m2, n2, accountOperationID(migrated, 1), AccountSyncResult{Action: "clear", Vendor: "codex", Supported: true, Cleared: true, BackupID: "acctbak_migration", State: state})
	accountAck(t, f, m3, n3, accountOperationID(migrated, 0), AccountSyncResult{Action: "push", Vendor: "codex", Supported: true, Applied: true, BackupID: "acctbak_new", State: state})
	rollback := accountStart(t, owner, "rollback", map[string]any{"machineId": m3, "harnessId": "codex"})
	status, result := f.request("GET", "/api/v1/machines/"+m3+"/commands", n3, "", nil)
	expect(t, status, 200, result)
	found := false
	for _, item := range result["commands"].([]any) {
		c := item.(map[string]any)
		if c["id"] == rollback {
			found = true
			if c["payload"].(map[string]any)["backupId"] != "acctbak_new" {
				t.Fatal("rollback did not use latest backup")
			}
		}
	}
	if !found {
		t.Fatal("rollback was not delivered")
	}
	accountAck(t, f, m3, n3, rollback, AccountSyncResult{Action: "rollback", Vendor: "codex", Supported: true, RolledBack: true, State: state})
	if got := accountProjection(t, owner, m3, "codex"); got != "unlinked" {
		t.Fatal("rollback still claimed old cloud linkage", got)
	}
	rollback = accountStart(t, owner, "rollback", map[string]any{"machineId": m3, "harnessId": "codex", "backupId": "acctbak_explicit"})
	if f.server.store.state.AccountSync[rollback].BackupID != "acctbak_explicit" {
		t.Fatal("explicit backup was ignored")
	}
	clear := accountStart(t, owner, "clear", map[string]any{"machineId": m3, "harnessId": "codex"})
	accountAck(t, f, m3, n3, clear, AccountSyncResult{Action: "clear", Vendor: "codex", Supported: true, Cleared: true, BackupID: "acctbak_clear", State: state})
	// Unbind-only also works while the machine is offline and creates no Node command.
	f.server.store.state.Machines[m3].Machine.LastSeen = f.clock.Add(-time.Hour)
	count := len(f.server.store.state.Commands)
	status, result = owner.request("POST", "/api/v1/account-sync/clear", map[string]any{"machineId": m3, "harnessId": "codex", "unbindOnly": true})
	expect(t, status, 200, result)
	if len(f.server.store.state.Commands) != count {
		t.Fatal("unbind-only queued a Node command")
	}
	// Account deletion unbinds every reference and retires in-flight operations.
	fresh := accountPush(t, owner, id, 1, []accountPushTarget{{MachineID: m1, HarnessID: "codex"}}, nil)
	freshID := accountOperationID(fresh, 0)
	accountAck(t, f, m1, n1, freshID, AccountSyncResult{Action: "push", Vendor: "codex", Supported: true, Applied: true, BackupID: "acctbak_delete", State: state})
	pending := accountPush(t, owner, id, 1, []accountPushTarget{{MachineID: m2, HarnessID: "codex"}}, nil)
	pendingID := accountOperationID(pending, 0)
	key := f.key()
	status, result = owner.withKey("POST", "/api/v1/subscription-accounts/"+id+"/delete", map[string]any{"expectedVersion": 1}, key)
	expect(t, status, 200, result)
	status, result = owner.withKey("POST", "/api/v1/subscription-accounts/"+id+"/delete", map[string]any{"expectedVersion": 1}, key)
	expect(t, status, 200, result)
	if got := accountProjection(t, owner, m1, "codex"); got != "unlinked" {
		t.Fatal(got)
	}
	if f.server.store.state.AccountSync[pendingID].Operation.Status != "failed" {
		t.Fatal("deleted account still has a pending push")
	}
	f.restart()
}

func TestAccountSyncBindingsDriftProjection(t *testing.T) {
	f, owner, other := personalClients(t)
	machine, node, _ := accountMachine(t, owner)
	p, hash := accountPayload(t, "DRIFT_OAUTH_SECRET")
	state := accountState(f, "codex", hash)
	pull := accountStart(t, owner, "pull", map[string]any{"machineId": machine, "harnessId": "codex"})
	receipt := accountUpload(t, f, machine, node, pull, p, state)
	id := receipt["accountId"].(string)
	accountAck(t, f, machine, node, pull, AccountSyncResult{Action: "pull", Vendor: "codex", Supported: true, State: state})
	if got := accountProjection(t, owner, machine, "codex"); got != "synced" {
		t.Fatal(got)
	}
	observe := func(hash string, env []string) {
		state = accountState(f, "codex", hash)
		state.EnvOverrides = env
		op := accountStart(t, owner, "inspect", map[string]any{"machineId": machine, "harnessId": "codex"})
		accountAck(t, f, machine, node, op, AccountSyncResult{Action: "inspect", Vendor: "codex", Supported: true, State: state})
	}
	observe(digest([]byte("local change")), nil)
	if got := accountProjection(t, owner, machine, "codex"); got != "local_drifted" {
		t.Fatal(got)
	}
	observe(hash, []string{"OPENAI_API_KEY"})
	if got := accountProjection(t, owner, machine, "codex"); got != "env_overridden" {
		t.Fatal(got)
	}
	observe(hash, nil)
	status, result := owner.request("POST", "/api/v1/subscription-accounts/"+id, map[string]any{"name": "Rotated cloud", "provider": "codex", "credentialInput": accountCredentialInput{APIKey: "CLOUD_ROTATED_KEY"}, "expectedVersion": 1})
	expect(t, status, 200, result)
	if got := accountProjection(t, owner, machine, "codex"); got != "cloud_outdated" {
		t.Fatal(got)
	}
	// Even matching observed bytes cannot confirm a new cloud sync revision by itself.
	observe(f.server.resources.state.Records[id].Subscription.PayloadHash, nil)
	if got := accountProjection(t, owner, machine, "codex"); got != "cloud_outdated" {
		t.Fatal(got)
	}
	status, result = other.request("GET", "/api/v1/account-sync/bindings", nil)
	expect(t, status, 200, result)
	if len(result["bindings"].([]any)) != 0 {
		t.Fatal("collaborator listed another owner's bindings")
	}
	status, result = owner.request("POST", "/api/v1/account-sync/clear", map[string]any{"machineId": machine, "harnessId": "codex", "unbindOnly": true})
	expect(t, status, 200, result)
	if got := accountProjection(t, owner, machine, "codex"); got != "unlinked" {
		t.Fatal(got)
	}
	f.restart()
}

func TestAccountSyncAuthorizationExpiryAndNodeRestart(t *testing.T) {
	f, owner, other := personalClients(t)
	machine, node, report := accountMachine(t, owner)
	second, secondNode, _ := accountMachine(t, owner)
	foreign, _, _ := accountMachine(t, other)
	input := map[string]any{"machineId": machine, "harnessId": "codex"}
	for _, action := range []string{"inspect", "pull", "rollback", "clear"} {
		status, result := other.request("POST", "/api/v1/account-sync/"+action, input)
		expect(t, status, 404, result)
		status, result = f.request("POST", "/api/v1/account-sync/"+action, ownerToken, f.key(), input)
		expect(t, status, 403, result)
	}
	status, result := f.request("GET", "/api/v1/account-sync/bindings", ownerToken, "", nil)
	expect(t, status, 403, result)
	status, result, _ = accountRequest(f, "POST", "/api/v1/account-sync/inspect", input, owner.cookie, "", f.key(), "", "http://localhost:5173")
	expect(t, status, 403, result)
	status, result, _ = accountRequest(f, "POST", "/api/v1/account-sync/inspect", input, owner.cookie, owner.csrf, "", "", "http://localhost:5173")
	expect(t, status, 400, result)
	status, result, _ = accountRequest(f, "POST", "/api/v1/account-sync/inspect", input, owner.cookie, owner.csrf, f.key(), "", "https://evil.example")
	expect(t, status, 403, result)
	key := f.key()
	status, result = owner.withKey("POST", "/api/v1/account-sync/inspect", input, key)
	expect(t, status, 202, result)
	inspect := result["operation"].(map[string]any)["id"].(string)
	status, result = other.request("GET", "/api/v1/account-sync/operations/"+inspect, nil)
	expect(t, status, 404, result)
	pull := accountStart(t, owner, "pull", input)
	path := "/api/v1/machines/" + machine + "/account-sync/" + pull + "/payload"
	p, hash := accountPayload(t, "AUTHORIZATION_PAYLOAD_SECRET")
	state := accountState(f, "codex", hash)
	capture := map[string]any{"payload": p, "state": state}
	status, result = f.request("POST", path, secondNode, "", capture)
	expect(t, status, 403, result)
	status, result = f.request("POST", "/api/v1/machines/"+second+"/account-sync/"+pull+"/payload", secondNode, "", capture)
	expect(t, status, 404, result)
	status, result = owner.request("POST", path, capture)
	expect(t, status, 401, result)
	status, result = f.request("POST", path, ownerToken, "", capture)
	expect(t, status, 403, result)
	// A capture endpoint cannot serve a push or inspect, even with the right bearer.
	status, result = f.request("GET", path, node, "", nil)
	expect(t, status, 409, result)
	status, result = f.request("POST", "/api/v1/machines/"+machine+"/account-sync/"+inspect+"/payload", node, "", capture)
	expect(t, status, 409, result)
	// Unknown secret-bearing result fields must fail without echoing their values or keys.
	status, result = f.request("POST", "/api/v1/machines/"+machine+"/commands/"+inspect+"/result", node, "", map[string]any{"ok": true, "accountSyncResult": map[string]any{"action": "inspect", "AUTHORIZATION_PAYLOAD_SECRET": "bad"}})
	expect(t, status, 400, result)
	accountPublicSafe(t, result, "AUTHORIZATION_PAYLOAD_SECRET")
	receipt := accountUpload(t, f, machine, node, pull, p, state)
	id := receipt["accountId"].(string)
	accountAck(t, f, machine, node, pull, AccountSyncResult{Action: "pull", Vendor: "codex", Supported: true, State: state})
	for _, targets := range [][]accountPushTarget{
		{{MachineID: machine, HarnessID: "claude"}},
		{{MachineID: machine, HarnessID: "codex"}, {MachineID: foreign, HarnessID: "codex"}},
		{{MachineID: machine, HarnessID: "codex"}, {MachineID: machine, HarnessID: "codex"}},
	} {
		before := len(f.server.store.state.AccountSync)
		status, result = owner.request("POST", "/api/v1/account-sync/push", map[string]any{"accountId": id, "expectedAccountVersion": 1, "targets": targets})
		if status != 400 && status != 404 {
			t.Fatal("invalid batch accepted", status, result)
		}
		if len(f.server.store.state.AccountSync) != before {
			t.Fatal("invalid batch partially queued operations")
		}
	}
	status, result = other.request("POST", "/api/v1/account-sync/push", map[string]any{"accountId": id, "expectedAccountVersion": 1, "targets": []accountPushTarget{{MachineID: foreign, HarnessID: "codex"}}})
	expect(t, status, 404, result)
	// No credential payload is delivered for metadata-only cloud accounts.
	metadata := createPrivateProfile(t, owner, "subscription-accounts", "account", map[string]any{"name": "Metadata", "provider": "codex"})
	status, result = owner.request("POST", "/api/v1/account-sync/push", map[string]any{"accountId": metadata, "expectedAccountVersion": 1, "targets": []accountPushTarget{{MachineID: machine, HarnessID: "codex"}}})
	expect(t, status, 409, result)
	push := accountOperationID(accountPush(t, owner, id, 1, []accountPushTarget{{MachineID: machine, HarnessID: "codex"}}, nil), 0)
	f.clock = f.clock.Add(11 * time.Minute)
	status, result = f.request("GET", "/api/v1/machines/"+machine+"/account-sync/"+push+"/payload", node, "", nil)
	expect(t, status, 409, result)
	status, result = owner.request("GET", "/api/v1/account-sync/operations/"+push, nil)
	expect(t, status, 200, result)
	if result["operation"].(map[string]any)["status"] != "expired" {
		t.Fatal(result)
	}
	status, result = f.request("GET", "/api/v1/machines/"+machine+"/commands", node, "", nil)
	expect(t, status, 200, result)
	if len(result["commands"].([]any)) != 0 {
		t.Fatal("expired operation was delivered")
	}
	report["instanceId"] = "restarted-instance"
	status, result = f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
	expect(t, status, 200, result)
	if f.server.store.state.AccountSync[inspect].Operation.Status != "failed" {
		t.Fatal("Node restart did not retire pending account operation")
	}
	// Late ACKs are receipts only and cannot publish stale state or revive a binding.
	accountAck(t, f, machine, node, inspect, AccountSyncResult{Action: "inspect", Vendor: "codex", Supported: true, State: accountState(f, "codex", digest([]byte("late")))})
	if f.server.store.state.AccountBindings[machine+":codex"].LastObserved.LocalPayloadHash != hash {
		t.Fatal("retired result updated binding")
	}
	fresh := accountStart(t, owner, "inspect", input)
	status, result = owner.request("POST", "/api/v1/machines/"+machine+"/revoke", map[string]any{})
	expect(t, status, 200, result)
	if f.server.store.state.AccountSync[fresh].Operation.Status != "failed" {
		t.Fatal("revocation did not retire account operation")
	}
	status, result = owner.withKey("POST", "/api/v1/account-sync/inspect", input, key)
	expect(t, status, 404, result)
	status, result = owner.request("GET", "/api/v1/account-sync/operations/"+fresh, nil)
	expect(t, status, 404, result)
	status, result = f.request("GET", "/api/v1/machines/"+machine+"/account-sync/"+fresh+"/payload", node, "", nil)
	expect(t, status, 403, result)
	status, result = owner.request("POST", "/api/v1/account-sync/inspect", input)
	expect(t, status, 404, result)
	f.restart()
	accountDiskSafe(t, f, "AUTHORIZATION_PAYLOAD_SECRET")
}

func TestAccountSyncPayloadCanonicalizationAndLimits(t *testing.T) {
	p := &AccountPayloadEnvelope{Version: 1, Vendor: "codex", AuthKind: "oauth_session", Format: "codex_auth_json_v1", RawJSON: json.RawMessage(`{ "z": 12345678901234567890, "a": { "token":"same", "new": true } }`)}
	q := *p
	q.RawJSON = json.RawMessage(`{"a":{"new":true,"token":"same"},"z":12345678901234567890}`)
	h1, err := normalizeAccountPayload(p)
	if err != nil {
		t.Fatal(err)
	}
	h2, err := normalizeAccountPayload(&q)
	if err != nil || h1 != h2 {
		t.Fatal("canonical rawJson hash differs", err)
	}
	pi := &AccountPayloadEnvelope{Version: 1, Vendor: "pi", AuthKind: "provider_bundle", Format: "pi_auth_providers_v1", Providers: map[string]json.RawMessage{"custom": json.RawMessage(`{ "extra": {"b":2,"a":1}, "type":"oauth", "refresh":"secret" }`)}}
	pi2 := *pi
	pi2.Providers = map[string]json.RawMessage{"custom": json.RawMessage(`{"refresh":"secret","type":"oauth","extra":{"a":1,"b":2}}`)}
	h1, err = normalizeAccountPayload(pi)
	if err != nil {
		t.Fatal(err)
	}
	h2, err = normalizeAccountPayload(&pi2)
	if err != nil || h1 != h2 {
		t.Fatal("canonical provider hash differs", err)
	}
	pi.Providers["custom"] = json.RawMessage(`{"type":"api_key","key":"valid","note":"!preserve unknown metadata","future":1e1000}`)
	if _, err := normalizeAccountPayload(pi); err != nil {
		t.Fatal("unknown provider metadata was rejected", err)
	}
	pi.Providers["custom"] = json.RawMessage(`{"type":"api_key","key":"!run unsafe-command"}`)
	if _, err := normalizeAccountPayload(pi); err == nil {
		t.Fatal("captured Pi executable entry accepted")
	}
	large := &AccountPayloadEnvelope{Version: 1, Vendor: "codex", AuthKind: "api_key", Format: "codex_api_key_v1", Token: "x"}
	base, _ := json.Marshal(large)
	large.Token = strings.Repeat("x", maximumAccountPayload-len(base)+1)
	if _, err := normalizeAccountPayload(large); err != nil {
		t.Fatal("exact 128 KiB envelope rejected", err)
	}
	large.Token += "x"
	if _, err := normalizeAccountPayload(large); err == nil {
		t.Fatal("oversized envelope accepted")
	}
}

func TestAccountSyncPullCommitRecoveryAndCaptureValidation(t *testing.T) {
	f, owner, _ := personalClients(t)
	machine, node, _ := accountMachine(t, owner)
	input := map[string]any{"machineId": machine, "harnessId": "codex"}
	pull := accountStart(t, owner, "pull", input)
	path := "/api/v1/machines/" + machine + "/account-sync/" + pull + "/payload"
	p, hash := accountPayload(t, "RECOVERY_CAPTURE_SECRET")
	state := accountState(f, "codex", hash)
	snapshot, err := cloneState(f.server.store.state)
	if err != nil {
		t.Fatal(err)
	}
	first := accountUpload(t, f, machine, node, pull, p, state)
	// Simulate main state still being at its pre-upload revision after a crash.
	encoded, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.server.store.save(snapshot, encoded); err != nil {
		t.Fatal(err)
	}
	f.restart()
	second := accountUpload(t, f, machine, node, pull, p, state)
	if !reflect.DeepEqual(first, second) || len(f.server.resources.state.Records) != 1 {
		t.Fatal("capture recovery duplicated the cloud account")
	}
	changed, _ := accountPayload(t, "DIFFERENT_CAPTURE_SECRET")
	status, result := f.request("POST", path, node, "", map[string]any{"payload": changed, "state": state})
	expect(t, status, 409, result)
	status, result = f.raw("POST", path, node, "", []byte(`{"payload":{"RECOVERY_CAPTURE_SECRET":"wrong"},"state":{}}`))
	expect(t, status, 400, result)
	accountPublicSafe(t, result, "RECOVERY_CAPTURE_SECRET")
	status, result = f.raw("POST", path, node, "", bytes.Repeat([]byte(" "), (256<<10)+1))
	expect(t, status, 413, result)
	invalid := *p
	invalid.Vendor = "claude"
	status, result = f.request("POST", path, node, "", map[string]any{"payload": invalid, "state": state})
	expect(t, status, 400, result)
	inspect := accountStart(t, owner, "inspect", input)
	status, result = f.request("POST", "/api/v1/machines/"+machine+"/commands/"+inspect+"/result", node, "", map[string]any{"ok": false, "error": "RECOVERY_CAPTURE_SECRET"})
	expect(t, status, 200, result)
	status, result = owner.request("GET", "/api/v1/account-sync/operations/"+inspect, nil)
	expect(t, status, 200, result)
	accountPublicSafe(t, result, "RECOVERY_CAPTURE_SECRET")
	accountDiskSafe(t, f, "RECOVERY_CAPTURE_SECRET", "DIFFERENT_CAPTURE_SECRET")
}

func TestAccountSyncProviderSubsetClearAndUnbindCancelsTransfer(t *testing.T) {
	f, owner, _ := personalClients(t)
	machine, node, _ := accountMachine(t, owner)
	id := createPrivateProfile(t, owner, "subscription-accounts", "account", map[string]any{"name": "Pi providers", "provider": "pi", "credentialInput": accountCredentialInput{ProviderKeys: map[string]string{"anthropic": "PI_PROVIDER_SECRET", "openai": "OTHER_PI_SECRET"}}})
	// Create an unlinked binding before the first successful transfer.
	status, result := owner.request("POST", "/api/v1/account-sync/clear", map[string]any{"machineId": machine, "harnessId": "pi", "unbindOnly": true})
	expect(t, status, 200, result)
	push := accountOperationID(accountPush(t, owner, id, 1, []accountPushTarget{{MachineID: machine, HarnessID: "pi", SelectedProviders: []string{"anthropic"}}}, nil), 0)
	hash := f.server.resources.state.Records[id].Subscription.PayloadHash
	state := accountState(f, "pi", hash)
	state.AuthKind = "provider_bundle"
	accountAck(t, f, machine, node, push, AccountSyncResult{Action: "push", Vendor: "pi", Supported: true, Applied: true, BackupID: "acctbak_pi", State: state})
	if f.server.store.state.AccountBindings[machine+":pi"].Vendor != "pi" {
		t.Fatal("previously unlinked binding did not adopt its vendor")
	}
	inspect := accountStart(t, owner, "inspect", map[string]any{"machineId": machine, "harnessId": "pi"})
	accountAck(t, f, machine, node, inspect, AccountSyncResult{Action: "inspect", Vendor: "pi", Supported: true, State: state})
	// Rotate and extend the cloud bundle after the partial push. A local clear
	// must use the confirmed original subset, not every current cloud provider.
	status, result = owner.request("POST", "/api/v1/subscription-accounts/"+id, map[string]any{"name": "New bundle", "provider": "pi", "expectedVersion": 1, "credentialInput": accountCredentialInput{ProviderKeys: map[string]string{"anthropic": "PI_PROVIDER_SECRET", "openai": "OTHER_PI_SECRET", "google": "NEW_PI_SECRET"}}})
	expect(t, status, 200, result)
	clear := accountStart(t, owner, "clear", map[string]any{"machineId": machine, "harnessId": "pi"})
	if got := f.server.store.state.AccountSync[clear].SelectedProviders; !reflect.DeepEqual(got, []string{"anthropic"}) {
		t.Fatal("clear could remove unrelated provider keys", got)
	}
	accountAck(t, f, machine, node, clear, AccountSyncResult{Action: "clear", Vendor: "pi", Supported: true, Cleared: true, BackupID: "acctbak_pi_clear", State: state})
	pending := accountOperationID(accountPush(t, owner, id, 2, []accountPushTarget{{MachineID: machine, HarnessID: "pi"}}, nil), 0)
	status, result = owner.request("POST", "/api/v1/account-sync/clear", map[string]any{"machineId": machine, "harnessId": "pi", "unbindOnly": true})
	expect(t, status, 200, result)
	accountAck(t, f, machine, node, pending, AccountSyncResult{Action: "push", Vendor: "pi", Supported: true, Applied: true, BackupID: "acctbak_pi_late", State: state})
	if got := accountProjection(t, owner, machine, "pi"); got != "unlinked" {
		t.Fatal("late pending push relinked an explicitly removed binding", got)
	}
	// Offline migration sources are unbound and reported without claiming a local clear.
	first := accountOperationID(accountPush(t, owner, id, 2, []accountPushTarget{{MachineID: machine, HarnessID: "pi"}}, nil), 0)
	accountAck(t, f, machine, node, first, AccountSyncResult{Action: "push", Vendor: "pi", Supported: true, Applied: true, BackupID: "acctbak_pi_offline", State: state})
	second, _, _ := accountMachine(t, owner)
	f.server.store.state.Machines[machine].Machine.LastSeen = f.clock.Add(-time.Hour)
	migrated := accountPush(t, owner, id, 2, []accountPushTarget{{MachineID: second, HarnessID: "pi"}}, []accountMigration{{MachineID: machine, HarnessID: "pi", ClearLocal: true}})
	if len(migrated["operations"].([]any)) != 1 || len(migrated["warnings"].([]any)) != 1 {
		t.Fatal("offline migration claimed a local clear", migrated)
	}
	if f.server.store.state.AccountBindings[machine+":pi"].CloudAccountID != "" {
		t.Fatal("offline source was not unbound")
	}
	f.restart()
	accountDiskSafe(t, f, "PI_PROVIDER_SECRET", "OTHER_PI_SECRET", "NEW_PI_SECRET")
}

func TestAccountSyncStateValidationAndPushRevisionChange(t *testing.T) {
	f, owner, _ := personalClients(t)
	machine, node, _ := accountMachine(t, owner)
	id := createPrivateProfile(t, owner, "subscription-accounts", "account", map[string]any{"name": "CAS account", "provider": "codex", "credentialInput": accountCredentialInput{APIKey: "PUSH_REVISION_SECRET"}})
	push := accountOperationID(accountPush(t, owner, id, 1, []accountPushTarget{{MachineID: machine, HarnessID: "codex"}}, nil), 0)
	// A metadata edit advances the same resource CAS revision as credential edits.
	status, result := owner.request("POST", "/api/v1/subscription-accounts/"+id, map[string]any{"name": "Changed", "provider": "codex", "expectedVersion": 1})
	expect(t, status, 200, result)
	status, result = f.request("GET", "/api/v1/machines/"+machine+"/account-sync/"+push+"/payload", node, "", nil)
	expect(t, status, 409, result)
	accountAck(t, f, machine, node, push, AccountSyncResult{Action: "push", Vendor: "codex", Supported: true, Applied: true, BackupID: "acctbak_stale", State: accountState(f, "codex", f.server.resources.state.Records[id].Subscription.PayloadHash)})
	if f.server.store.state.AccountSync[push].Operation.Status != "failed" || f.server.store.state.AccountBindings[machine+":codex"] != nil {
		t.Fatal("stale push confirmed a changed resource")
	}
	inspect := accountStart(t, owner, "inspect", map[string]any{"machineId": machine, "harnessId": "codex"})
	accountAck(t, f, machine, node, inspect, AccountSyncResult{Action: "inspect", Vendor: "codex", Supported: true, State: accountState(f, "codex", "")})
	if err := validateState(f.server.store.state); err != nil {
		t.Fatal("valid account state rejected", err)
	}
	mutations := []func(*state){
		func(st *state) { st.AccountSync[push] = nil },
		func(st *state) { st.AccountSync[push].Operation.Status = "unknown" },
		func(st *state) { st.AccountSync[push].InstanceID = "../bad" },
		func(st *state) { st.AccountSync[push].OwnerID = "foreign-owner" },
		func(st *state) { st.AccountSync[push].PayloadHash = "bad" },
		func(st *state) {
			st.AccountBindings[machine+":codex"].CloudAccountID = "resource_bad"
			st.AccountBindings[machine+":codex"].CloudAccountVersion = 0
		},
		func(st *state) { st.AccountBindings[machine+":codex"].HarnessID = "different" },
		func(st *state) {
			for _, c := range st.Commands {
				if c.Command.ID == push {
					c.Command.Payload["token"] = "PUSH_REVISION_SECRET"
					break
				}
			}
		},
	}
	for i, mutate := range mutations {
		st, err := cloneState(f.server.store.state)
		if err != nil {
			t.Fatal(err)
		}
		mutate(&st)
		if validateState(st) == nil {
			t.Fatal("invalid persisted account state accepted", i)
		}
	}
	f.restart()
	accountDiskSafe(t, f, "PUSH_REVISION_SECRET")
}

func TestAccountSyncPullRedeliveryBodyImmutable(t *testing.T) {
	f, owner, _ := personalClients(t)
	machine, node, _ := accountMachine(t, owner)
	pull := accountStart(t, owner, "pull", map[string]any{"machineId": machine, "harnessId": "pi", "name": "Pi Pool"})
	status, before := f.request("GET", "/api/v1/machines/"+machine+"/commands", node, "", nil)
	expect(t, status, 200, before)
	raw, _ := json.Marshal(map[string]string{"type": "api_key", "key": "PULL_REDELIVERY_SECRET"})
	p := &AccountPayloadEnvelope{Version: 1, Vendor: "pi", AuthKind: "provider_bundle", Format: "pi_auth_providers_v1", Providers: map[string]json.RawMessage{"anthropic": raw}}
	hash, err := normalizeAccountPayload(p)
	if err != nil {
		t.Fatal(err)
	}
	state := accountState(f, "pi", hash)
	state.AuthKind = "provider_bundle"
	accountUpload(t, f, machine, node, pull, p, state)
	// Redelivering the pending pull command before ACK arrives must produce the
	// exact same command body so Node idempotency does not reject the redelivery.
	status, after := f.request("GET", "/api/v1/machines/"+machine+"/commands", node, "", nil)
	expect(t, status, 200, after)
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("pull command redelivery body mutated after payload upload:\nbefore=%v\nafter=%v", before, after)
	}
	accountDiskSafe(t, f, "PULL_REDELIVERY_SECRET")
}

func TestAccountSyncAntigravityCockpitTokenNormalization(t *testing.T) {
	p, err := manualAccountPayload("antigravity", accountCredentialInput{
		HeadlessToken: "[\n  {\"email\":\"alice@example.test\",\"refresh_token\":\"1//cockpit-refresh-secret\"}\n]",
	})
	if err != nil {
		t.Fatalf("cockpit short JSON array rejected: %v", err)
	}
	if p.Format != "antigravity_oauth_token_v1" || strings.ContainsAny(p.Token, "\r\n") || !strings.Contains(p.Token, `"id_token_email":"alice@example.test"`) || !strings.Contains(p.Token, `"refresh_token":"1//cockpit-refresh-secret"`) {
		t.Fatalf("unexpected normalized cockpit token: %+v", p)
	}
	raw, err := manualAccountPayload("antigravity", accountCredentialInput{
		HeadlessToken: "  1//bare-refresh-secret  ",
	})
	if err != nil || !strings.Contains(raw.Token, `"refresh_token":"1//bare-refresh-secret"`) {
		t.Fatalf("bare refresh_token normalization failed: %+v, %v", raw, err)
	}
}

func TestAccountSyncCloudDirectQuotaRefresh(t *testing.T) {
	f, owner, other := personalClients(t)

	agySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "ya29.cloud-refreshed-secret",
				"expires_in":   3600,
			})
			return
		}
		if r.Header.Get("User-Agent") != cloudAntigravityUserAgent {
			http.Error(w, "bad ua", http.StatusBadRequest)
			return
		}
		if r.Header.Get("Authorization") != "Bearer ya29.cloud-access-secret" && r.Header.Get("Authorization") != "Bearer ya29.cloud-refreshed-secret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v1internal:loadCodeAssist":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"cloudaicompanionProject": "proj-cloud",
				"paidTier":                map[string]string{"name": "Google AI Pro"},
			})
		case "/v1internal:retrieveUserQuotaSummary":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"groups": []map[string]any{
					{
						"displayName": "Gemini Models",
						"buckets": []map[string]any{
							{"bucketId": "gemini-weekly", "window": "weekly", "remainingFraction": 0.287, "resetTime": "2026-12-07T03:07:28Z"},
							{"bucketId": "gemini-5h", "window": "5h", "remainingFraction": 1.0, "resetTime": "2026-12-01T07:00:00Z"},
						},
					},
					{
						"displayName": "Claude and GPT models",
						"buckets": []map[string]any{
							{"bucketId": "3p-weekly", "window": "weekly", "remainingFraction": 1.0},
							{"bucketId": "3p-5h", "window": "5h", "remainingFraction": 0.9},
						},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer agySrv.Close()

	codexSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer codex-cloud-access-secret" || r.Header.Get("ChatGPT-Account-Id") != "acct-1" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"plan_type": "pro",
			"rate_limit": map[string]any{
				"primary_window":   map[string]any{"used_percent": 18.5, "limit_window_seconds": 18000, "reset_at": f.clock.Add(3 * time.Hour).Unix()},
				"secondary_window": map[string]any{"used_percent": 42, "limit_window_seconds": 604800, "reset_at": f.clock.Add(5 * 24 * time.Hour).Unix()},
			},
		})
	}))
	defer codexSrv.Close()

	f.server.quotaHTTP = agySrv.Client()
	f.server.antigravityQuotaURL = agySrv.URL
	f.server.antigravityTokenURL = agySrv.URL + "/token"
	f.server.codexUsageURL = codexSrv.URL

	// 1. Unbound Antigravity account with access_token refreshes directly in cloud with all 4 bars.
	agyID := createPrivateProfile(t, owner, "subscription-accounts", "account", map[string]any{
		"name":     "Cloud AGY",
		"provider": "antigravity",
		"credentialInput": accountCredentialInput{
			HeadlessToken: `{"token":{"access_token":"ya29.cloud-access-secret","refresh_token":"1//cloud-refresh-secret","token_type":"Bearer","expiry":"2099-01-01T00:00:00Z"},"id_token_email":"cloud@example.test"}`,
		},
	})
	status, res := other.request("POST", "/api/v1/subscription-accounts/"+agyID+"/refresh-quota", map[string]any{})
	expect(t, status, 404, res)
	status, res = owner.request("POST", "/api/v1/subscription-accounts/"+agyID+"/refresh-quota", map[string]any{})
	expect(t, status, 200, res)
	accountPublicSafe(t, res, "ya29.cloud-access-secret", "1//cloud-refresh-secret")
	acct := res["account"].(map[string]any)
	if acct["plan"] != "Google AI Pro" {
		t.Fatalf("expected Google AI Pro plan, got %v", acct["plan"])
	}
	lq := acct["lastQuota"].(map[string]any)
	quotas := lq["quotas"].([]any)
	if len(quotas) != 4 || lq["machineId"] != "cloud" {
		t.Fatalf("expected 4 cloud quotas, got %+v", lq)
	}

	// 2. Unbound Cockpit-Tools refresh_token-only account without client_id returns 422 QUOTA_TOKEN_REFRESH_REQUIRED.
	origDefaultID, origDefaultSecret := defaultAntigravityOAuthClientID, defaultAntigravityOAuthClientSecret
	t.Cleanup(func() {
		defaultAntigravityOAuthClientID, defaultAntigravityOAuthClientSecret = origDefaultID, origDefaultSecret
	})
	defaultAntigravityOAuthClientID, defaultAntigravityOAuthClientSecret = "", ""
	t.Setenv("AI_BUILDER_ANTIGRAVITY_OAUTH_CLIENT_ID", "")
	t.Setenv("AI_BUILDER_ANTIGRAVITY_OAUTH_CLIENT_SECRET", "")
	bareID := createPrivateProfile(t, owner, "subscription-accounts", "account", map[string]any{
		"name":     "Bare AGY",
		"provider": "antigravity",
		"credentialInput": accountCredentialInput{
			HeadlessToken: `[{"email":"bare@example.test","refresh_token":"1//bare-refresh-secret"}]`,
		},
	})
	status, res = owner.request("POST", "/api/v1/subscription-accounts/"+bareID+"/refresh-quota", map[string]any{})
	expect(t, status, 422, res)
	if res["error"].(map[string]any)["code"] != "QUOTA_TOKEN_REFRESH_REQUIRED" {
		t.Fatalf("expected QUOTA_TOKEN_REFRESH_REQUIRED, got %+v", res)
	}

	// 3. With OAuth client stored in owner's encrypted configurationVariables ("配置 -> 变量"), the refresh_token-only account refreshes directly in cloud!
	putConfigurationVariables(t, owner, 0,
		map[string]any{"name": "antigravity_oauth_client_id", "value": "test-var-client-id"},
		map[string]any{"name": "antigravity_oauth_client_secret", "secret": true, "value": "test-var-client-secret"},
	)
	status, res = owner.request("POST", "/api/v1/subscription-accounts/"+bareID+"/refresh-quota", map[string]any{})
	expect(t, status, 200, res)
	accountPublicSafe(t, res, "ya29.cloud-refreshed-secret", "1//bare-refresh-secret", "test-var-client-secret")
	if len(res["account"].(map[string]any)["lastQuota"].(map[string]any)["quotas"].([]any)) != 4 {
		t.Fatalf("expected 4 refreshed cloud quotas via configurationVariables, got %+v", res)
	}

	// 4. Pushing the quota-refreshed Antigravity account succeeds without PayloadHash 409 conflict.
	machine, node, _ := accountMachine(t, owner)
	status, pushRes := owner.request("POST", "/api/v1/account-sync/push", map[string]any{
		"accountId":              bareID,
		"expectedAccountVersion": 1,
		"targets":                []map[string]any{{"machineId": machine, "harnessId": "antigravity"}},
	})
	expect(t, status, 202, pushRes)
	pushOpID := pushRes["operations"].([]any)[0].(map[string]any)["id"].(string)
	status, payloadRes := f.request("GET", "/api/v1/machines/"+machine+"/account-sync/"+pushOpID+"/payload", node, "", nil)
	expect(t, status, 200, payloadRes)

	// 5. Pulled Codex OAuth account refreshes directly in cloud (even when machine goes offline).
	pullID := accountStart(t, owner, "pull", map[string]any{"machineId": machine, "harnessId": "codex", "name": "Cloud Codex"})
	codexPayload := &AccountPayloadEnvelope{
		Version:  1,
		Vendor:   "codex",
		AuthKind: "oauth_session",
		Format:   "codex_auth_json_v1",
		RawJSON:  json.RawMessage(`{"auth_mode":"chatgpt","tokens":{"access_token":"codex-cloud-access-secret","account_id":"acct-1"}}`),
	}
	codexHash, err := normalizeAccountPayload(codexPayload)
	if err != nil {
		t.Fatal(err)
	}
	codexState := accountState(f, "codex", codexHash)
	receipt := accountUpload(t, f, machine, node, pullID, codexPayload, codexState)
	codexID := receipt["accountId"].(string)
	accountAck(t, f, machine, node, pullID, AccountSyncResult{Action: "pull", Vendor: "codex", Supported: true, State: codexState})
	status, res = owner.request("POST", "/api/v1/subscription-accounts/"+codexID+"/refresh-quota", map[string]any{})
	expect(t, status, 200, res)
	accountPublicSafe(t, res, "codex-cloud-access-secret")
	cAcct := res["account"].(map[string]any)
	if len(cAcct["lastQuota"].(map[string]any)["quotas"].([]any)) != 2 {
		t.Fatalf("unexpected codex cloud quota: %+v", cAcct)
	}
	accountDiskSafe(t, f, "ya29.cloud-access-secret", "ya29.cloud-refreshed-secret", "1//cloud-refresh-secret", "1//bare-refresh-secret", "codex-cloud-access-secret")
}

func TestResolveAntigravityOAuthClientPrecedence(t *testing.T) {
	origID, origSecret := defaultAntigravityOAuthClientID, defaultAntigravityOAuthClientSecret
	t.Cleanup(func() {
		defaultAntigravityOAuthClientID, defaultAntigravityOAuthClientSecret = origID, origSecret
	})

	// Empty everywhere yields empty credentials.
	defaultAntigravityOAuthClientID, defaultAntigravityOAuthClientSecret = "", ""
	t.Setenv("AI_BUILDER_ANTIGRAVITY_OAUTH_CLIENT_ID", "")
	t.Setenv("AI_BUILDER_ANTIGRAVITY_OAUTH_CLIENT_SECRET", "")
	if id, sec := resolveAntigravityOAuthClient("", "", "", ""); id != "" || sec != "" {
		t.Fatalf("expected empty credentials, got (%q, %q)", id, sec)
	}

	// Tier 4: build-time (-ldflags) default fallback works out of the box.
	defaultAntigravityOAuthClientID = "builtin-client-id"
	defaultAntigravityOAuthClientSecret = "builtin-client-secret"
	if id, sec := resolveAntigravityOAuthClient("", "", "", ""); id != "builtin-client-id" || sec != "builtin-client-secret" {
		t.Fatalf("expected build-time default, got (%q, %q)", id, sec)
	}

	// Tier 3: environment variables override build-time defaults.
	t.Setenv("AI_BUILDER_ANTIGRAVITY_OAUTH_CLIENT_ID", "env-client-id")
	t.Setenv("AI_BUILDER_ANTIGRAVITY_OAUTH_CLIENT_SECRET", "env-client-secret")
	if id, sec := resolveAntigravityOAuthClient("", "", "", ""); id != "env-client-id" || sec != "env-client-secret" {
		t.Fatalf("expected env override, got (%q, %q)", id, sec)
	}

	// Tier 2: user configurationVariables override env and build-time defaults.
	if id, sec := resolveAntigravityOAuthClient("", "", "var-client-id", "var-client-secret"); id != "var-client-id" || sec != "var-client-secret" {
		t.Fatalf("expected user variable override, got (%q, %q)", id, sec)
	}

	// Custom client_id without a secret must NOT inherit a different tier's secret.
	if id, sec := resolveAntigravityOAuthClient("", "", "custom-secretless-id", ""); id != "custom-secretless-id" || sec != "" {
		t.Fatalf("custom client_id leaked lower-tier secret: (%q, %q)", id, sec)
	}

	// Same client_id in a higher tier may inherit the matching secret from a lower tier.
	if id, sec := resolveAntigravityOAuthClient("", "", "builtin-client-id", ""); id != "builtin-client-id" || sec != "builtin-client-secret" {
		t.Fatalf("expected matching client_id secret inheritance, got (%q, %q)", id, sec)
	}

	// Tier 1: per-account JSON credentials take highest precedence.
	if id, sec := resolveAntigravityOAuthClient("json-client-id", "json-client-secret", "var-client-id", "var-client-secret"); id != "json-client-id" || sec != "json-client-secret" {
		t.Fatalf("expected account JSON override, got (%q, %q)", id, sec)
	}
}

func TestAccountSyncCloudRefreshBuildDefaultAndOverrides(t *testing.T) {
	origID, origSecret := defaultAntigravityOAuthClientID, defaultAntigravityOAuthClientSecret
	t.Cleanup(func() {
		defaultAntigravityOAuthClientID, defaultAntigravityOAuthClientSecret = origID, origSecret
	})

	var lastClientID, lastClientSecret string
	agySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			_ = r.ParseForm()
			lastClientID = r.FormValue("client_id")
			lastClientSecret = r.FormValue("client_secret")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "ya29.override-refreshed-secret",
				"expires_in":   3600,
			})
		case "/v1internal:loadCodeAssist":
			_ = json.NewEncoder(w).Encode(map[string]any{"cloudaicompanionProject": "proj-override"})
		case "/v1internal:retrieveUserQuotaSummary":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"groups": []map[string]any{
					{
						"displayName": "Gemini Models",
						"buckets":     []map[string]any{{"bucketId": "gemini-5h", "window": "5h", "remainingFraction": 0.9}},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer agySrv.Close()

	f, owner, _ := personalClients(t)
	f.server.quotaHTTP = agySrv.Client()
	f.server.antigravityQuotaURL = agySrv.URL
	f.server.antigravityTokenURL = agySrv.URL + "/token"

	t.Setenv("AI_BUILDER_ANTIGRAVITY_OAUTH_CLIENT_ID", "")
	t.Setenv("AI_BUILDER_ANTIGRAVITY_OAUTH_CLIENT_SECRET", "")
	defaultAntigravityOAuthClientID = "ldflags-default-id"
	defaultAntigravityOAuthClientSecret = "ldflags-default-secret"

	// 1. Bare refresh_token account works out of the box using build-time default.
	bare1 := createPrivateProfile(t, owner, "subscription-accounts", "account", map[string]any{
		"name":     "Default Builtin AGY",
		"provider": "antigravity",
		"credentialInput": accountCredentialInput{
			HeadlessToken: `[{"email":"builtin@example.test","refresh_token":"1//builtin-refresh-secret"}]`,
		},
	})
	status, res := owner.request("POST", "/api/v1/subscription-accounts/"+bare1+"/refresh-quota", map[string]any{})
	expect(t, status, 200, res)
	if lastClientID != "ldflags-default-id" || lastClientSecret != "ldflags-default-secret" {
		t.Fatalf("expected build-time default credentials, got (%q, %q)", lastClientID, lastClientSecret)
	}

	// 2. Environment variables override the build-time default.
	t.Setenv("AI_BUILDER_ANTIGRAVITY_OAUTH_CLIENT_ID", "env-override-id")
	t.Setenv("AI_BUILDER_ANTIGRAVITY_OAUTH_CLIENT_SECRET", "env-override-secret")
	bare2 := createPrivateProfile(t, owner, "subscription-accounts", "account", map[string]any{
		"name":     "Env Override AGY",
		"provider": "antigravity",
		"credentialInput": accountCredentialInput{
			HeadlessToken: `[{"email":"env@example.test","refresh_token":"1//env-refresh-secret"}]`,
		},
	})
	status, res = owner.request("POST", "/api/v1/subscription-accounts/"+bare2+"/refresh-quota", map[string]any{})
	expect(t, status, 200, res)
	if lastClientID != "env-override-id" || lastClientSecret != "env-override-secret" {
		t.Fatalf("expected env override credentials, got (%q, %q)", lastClientID, lastClientSecret)
	}

	// 3. User configurationVariables ("配置 -> 变量") override env and build-time default without restart.
	putConfigurationVariables(t, owner, 0,
		map[string]any{"name": "antigravity_oauth_client_id", "value": "ui-var-override-id"},
		map[string]any{"name": "antigravity_oauth_client_secret", "secret": true, "value": "ui-var-override-secret"},
	)
	bare3 := createPrivateProfile(t, owner, "subscription-accounts", "account", map[string]any{
		"name":     "Var Override AGY",
		"provider": "antigravity",
		"credentialInput": accountCredentialInput{
			HeadlessToken: `[{"email":"var@example.test","refresh_token":"1//var-refresh-secret"}]`,
		},
	})
	status, res = owner.request("POST", "/api/v1/subscription-accounts/"+bare3+"/refresh-quota", map[string]any{})
	expect(t, status, 200, res)
	if lastClientID != "ui-var-override-id" || lastClientSecret != "ui-var-override-secret" {
		t.Fatalf("expected UI variable override credentials, got (%q, %q)", lastClientID, lastClientSecret)
	}
	accountPublicSafe(t, res, "ya29.override-refreshed-secret", "ldflags-default-secret", "env-override-secret", "ui-var-override-secret")
	accountDiskSafe(t, f, "ya29.override-refreshed-secret", "ldflags-default-secret", "env-override-secret", "ui-var-override-secret")
}
