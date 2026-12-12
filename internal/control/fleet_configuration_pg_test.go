package control_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/ai-builder/controller/internal/control/fleet"
	"github.com/jackc/pgx/v5"
)

func TestFleetPGConfigurationPolicyAndNativeIntent(t *testing.T) {
	pool := fresh(t)
	r := fleetFor(t, pool)
	ctx := t.Context()
	n := enroll(t, r, "owner", "configuration", fleetReport("native-1"))
	authorize := func(_ context.Context, _ pgx.Tx, owner, resource string) error {
		if owner != "owner" || resource != "rule" {
			t.Errorf("unscoped policy update %q %q", owner, resource)
		}
		return nil
	}
	policy, _, err := r.SetConfigurationPolicy(ctx, "owner", fleet.ConfigurationPolicy{ResourceID: "rule", AutoSync: true,
		Scope: "harnesses", Harnesses: []fleet.ConfigurationHarness{{MachineID: n.MachineID, HarnessID: "codex"}}}, authorize, now)
	must(t, err)
	key := fleet.SyncKey{Domain: fleet.ConfigurationSync, MachineID: n.MachineID, HarnessID: "codex", Purpose: "configuration", ResourceID: "rule"}
	raw := []byte("test-only sensitive config")
	hash := sha256.Sum256(raw)
	digest := hex.EncodeToString(hash[:])
	spec := fleet.ResourceIntent{TargetID: "rule-target", Scope: "user", ContentHash: digest, ResourceName: "rule", Filename: "rule.json", ExpectedResultHash: digest}
	desired, err := json.Marshal(spec)
	must(t, err)
	req := fleet.SyncRequest{Key: key, InstanceID: n.InstanceID, Action: "apply", Desired: desired, Secret: raw, PolicyVersion: &policy.Version, ExpiresAt: now.Add(time.Minute)}
	queued, cmd, _, err := r.QueueSync(ctx, "owner", req, now)
	must(t, err)
	if cmd.Payload["content"] != nil || cmd.Payload["action"] != "apply" {
		t.Fatalf("durable command payload %#v", cmd.Payload)
	}
	delivered, err := r.ResourceCommand(ctx, n, cmd, now)
	must(t, err)
	if delivered.Payload["content"] != string(raw) {
		t.Fatal("trusted Node did not receive content")
	}
	result := fleet.ResourceResult{Action: "apply", Supported: true, TargetID: spec.TargetID, Scope: "user", AppliedHash: "absent"}
	encoded, err := json.Marshal(result)
	must(t, err)
	ack := fleet.SyncACK{CommandID: queued.ID, Version: queued.Version, Outcome: fleet.CommandResult{OK: true}, Result: encoded}
	_, _, err = r.AcknowledgeSync(ctx, n, ack, now)
	status(t, err, "INVALID_REQUEST")
	result.AppliedHash = digest
	ack.Result, err = json.Marshal(result)
	must(t, err)
	_, _, err = r.AcknowledgeSync(ctx, n, ack, now)
	must(t, err)
	if !pgValue[bool](t, pool, "SELECT result IS NULL AND result_cipher IS NOT NULL FROM aib_cp_fleet_sync_intents WHERE id=$1", queued.ID) {
		t.Fatal("resource result was stored as plaintext")
	}
	operation, err := r.SyncOperation(ctx, "owner", queued.ID)
	must(t, err)
	if string(operation.Result) != string(ack.Result) {
		t.Fatal("authorized receipt could not read the sealed result")
	}
	req.ExpectedVersion = queued.Version
	pending, _, _, err := r.QueueSync(ctx, "owner", req, now)
	must(t, err)
	policy.AutoSync = false
	_, _, err = r.SetConfigurationPolicy(ctx, "owner", policy, authorize, now)
	must(t, err)
	ack.CommandID, ack.Version = pending.ID, pending.Version
	_, _, err = r.AcknowledgeSync(ctx, n, ack, now)
	status(t, err, "ACK_STALE")

	exec(t, pool, `INSERT INTO aib_cp_sessions(id,owner_id,machine_id,instance_id,status,meta)
        VALUES('session','owner',$1,$2,'idle','{}')`, n.MachineID, n.InstanceID)
	native := fleet.NativeConfigRequest{MachineID: n.MachineID, InstanceID: n.InstanceID, SessionID: "session", HarnessID: "codex",
		Choices: fleet.NativeChoices{ModelID: "model-new", ConfigOptions: map[string]string{"effort": "high"}}, ExpiresAt: now.Add(time.Minute)}
	queue := func(ctx context.Context, tx pgx.Tx, node fleet.Instance, c fleet.NativeChoices) (fleet.Command, error) {
		id := "native-command-" + c.ModelID
		cmd := fleet.Command{ID: id, MachineID: node.MachineID, SessionID: "session", Type: "message",
			Payload: map[string]any{"modelId": c.ModelID, "configOptions": c.ConfigOptions}, CreatedAt: now}
		_, err := tx.Exec(ctx, `INSERT INTO aib_cp_commands(id,machine_id,instance_id,session_id,kind,record)
            VALUES($1,$2,$3,'session','message',jsonb_build_object('command',$4::jsonb))`, id, node.MachineID, node.InstanceID, cmd)
		return cmd, err
	}
	first, _, _, err := r.QueueNativeConfig(ctx, "owner", native, queue, now)
	must(t, err)
	native.ExpectedVersion, native.Choices.ModelID = first.Version, "model-newer"
	second, _, _, err := r.QueueNativeConfig(ctx, "owner", native, queue, now)
	must(t, err)
	confirm := func(id, model string) error {
		return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			_, err := r.SettleNativeConfig(ctx, tx, n, id, fleet.NativeConfigResult{State: "confirmed",
				NativeChoices: fleet.NativeChoices{ModelID: model, ConfigOptions: map[string]string{"effort": "high"}}}, true, now)
			return err
		})
	}
	status(t, confirm(first.ID, "model-new"), "ACK_STALE")
	status(t, confirm(second.ID, "model-new"), "INVALID_REQUEST")
	must(t, confirm(second.ID, "model-newer"))
	if pgValue[bool](t, pool, "SELECT retired FROM aib_cp_commands WHERE id=$1", first.ID) {
		t.Fatal("native option supersession retired its session message")
	}
	target, err := r.SyncState(ctx, "owner", second.SyncKey)
	must(t, err)
	if target.AppliedVersion != second.Version || target.PendingCommandID != "" {
		t.Fatalf("native sync target %#v", target)
	}
}

func TestFleetPGAccountCaptureOnce(t *testing.T) {
	pool := fresh(t)
	r := fleetFor(t, pool)
	ctx := t.Context()
	n := enroll(t, r, "owner", "capture", fleetReport("pull-1"))
	req := fleet.AccountRequest{MachineID: n.MachineID, InstanceID: n.InstanceID, HarnessID: "codex", Purpose: "default",
		Action: "pull", Vendor: "codex", ExpiresAt: now.Add(time.Minute)}
	intent, _, _, err := r.QueueAccount(ctx, "owner", req, now)
	must(t, err)
	ack := fleet.SyncACK{CommandID: intent.ID, Version: intent.Version, Outcome: fleet.CommandResult{OK: true},
		Result: json.RawMessage(`{"action":"pull","vendor":"codex","supported":true}`)}
	_, _, err = r.AcknowledgeSync(ctx, n, ack, now)
	status(t, err, "ACK_STALE")
	exec(t, pool, "CREATE TABLE test_account_capture (account text PRIMARY KEY)")
	store := func(ctx context.Context, tx pgx.Tx, machine fleet.Machine, harness, vendor string, _ fleet.CaptureTarget) (fleet.AccountSelection, error) {
		if machine.OwnerID != "owner" || harness != "codex" || vendor != "codex" {
			t.Errorf("unscoped account capture %q %q %q", machine.OwnerID, harness, vendor)
		}
		hash := sha256.Sum256([]byte("fixture credential"))
		_, err := tx.Exec(ctx, "INSERT INTO test_account_capture VALUES('captured')")
		return fleet.AccountSelection{AccountID: "captured", AccountVersion: 7, PayloadHash: hex.EncodeToString(hash[:])}, err
	}
	a, err := r.CaptureAccount(ctx, n, intent.ID, []byte("fixture credential"), store, now)
	must(t, err)
	b, err := r.CaptureAccount(ctx, n, intent.ID, []byte("fixture credential"), store, now)
	must(t, err)
	if a.AccountID != b.AccountID || b.AccountVersion != 7 || len(a.Secret) != 0 {
		t.Fatal("account replay changed capture")
	}
	_, err = r.CaptureAccount(ctx, n, intent.ID, []byte("different credential"), store, now)
	status(t, err, "ACCOUNT_SNAPSHOT_CONFLICT")
	_, _, err = r.AcknowledgeSync(ctx, n, ack, now)
	must(t, err)
	binding, err := r.Binding(ctx, "owner", n.MachineID, "codex", "default")
	must(t, err)
	if binding.AccountID != "captured" || binding.AccountVersion != 7 {
		t.Fatalf("captured binding %#v", binding)
	}
}
