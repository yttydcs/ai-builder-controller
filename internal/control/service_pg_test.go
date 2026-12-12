package control_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ai-builder/controller/internal/control"
	"github.com/ai-builder/controller/internal/control/fleet"
	"github.com/ai-builder/controller/internal/control/identity"
	"github.com/ai-builder/controller/internal/control/remote"
	"github.com/ai-builder/controller/internal/control/sessions"
	"github.com/ai-builder/controller/internal/control/workspaces"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func controlFor(t *testing.T, pool *pgxpool.Pool, relay control.RemoteExecution) *control.Service {
	t.Helper()
	s := control.New(pool, identity.New(pool), fleetFor(t, pool), sessionsFor(t, pool), workspaces.New(pool), relay, func() time.Time { return now })
	t.Cleanup(s.Stream.Close)
	return s
}

type interruptedRemote struct {
	remote *remote.Repository
	broken atomic.Bool
}

func (f *interruptedRemote) RetireInstance(ctx context.Context, machine, instance string, stamp time.Time) error {
	if !f.broken.Swap(true) {
		return errors.New("fixture remote recovery failure")
	}
	return f.remote.RetireInstance(ctx, machine, instance, stamp)
}

func TestControlPGDurableInstanceRecoveryAndTargetedWake(t *testing.T) {
	pool := fresh(t)
	ctx := t.Context()
	relay := &interruptedRemote{remote: remote.New(pool)}
	svc := controlFor(t, pool, relay)
	node := enroll(t, svc.Fleet, "owner", "old", fleetReport("old-instance"))
	idle := enroll(t, svc.Fleet, "owner", "idle", fleetReport("idle-instance"))
	s := startSession(t, pool, svc.Sessions, sessionNode(node), "active", "owner", "")
	record, err := svc.Workspaces.Create(ctx, workspaces.Record{OwnerID: "owner", Workspace: workspaces.Workspace{
		ID: "recover-workspace", MachineID: node.MachineID, Name: "recover", Kind: "main", Path: "/workspace/project",
	}}, allowWorkspace, now)
	must(t, err)
	cmd, err := svc.Workspaces.Queue(ctx, workspaces.Request{WorkspaceID: record.ID, Version: record.Version,
		Target: workspaces.Node{MachineID: node.MachineID, InstanceID: node.InstanceID}, Kind: workspaces.Prepare}, allowWorkspace, now)
	must(t, err)
	wake, release := svc.Runtime.Watch(control.WakeKey{Kind: "session", ID: s.ID})
	defer release()
	unrelated, end := svc.Runtime.Watch(control.WakeKey{Kind: "machine", ID: idle.MachineID})
	defer end()
	hb, err := svc.Heartbeat(ctx, node.MachineID, node.Token, fleetReport("new-instance"), now.Add(time.Second))
	if err == nil || hb.Retired == nil {
		t.Fatalf("first recovery did not report its retryable failure: %#v %v", hb, err)
	}
	select {
	case <-wake:
	default:
		t.Fatal("session waiter missed the committed interruption")
	}
	select {
	case <-unrelated:
		t.Fatal("unrelated Node waiter was woken")
	default:
	}
	if pgValue[bool](t, pool, "SELECT recovered_at IS NOT NULL FROM aib_cp_instance_recovery WHERE machine_id=$1", node.MachineID) {
		t.Fatal("failed recovery was acknowledged")
	}
	hb, err = svc.Heartbeat(ctx, node.MachineID, node.Token, fleetReport("new-instance"), now.Add(2*time.Second))
	must(t, err)
	if hb.Retired != nil || !pgValue[bool](t, pool, "SELECT recovered_at IS NOT NULL FROM aib_cp_instance_recovery WHERE machine_id=$1", node.MachineID) {
		t.Fatal("same-instance heartbeat failed to retry durable recovery")
	}
	if pgValue[string](t, pool, "SELECT status FROM aib_cp_sessions WHERE id=$1", s.ID) != "interrupted" ||
		!pgValue[bool](t, pool, "SELECT retired FROM aib_cp_commands WHERE id=$1", cmd.ID) ||
		pgValue[int](t, pool, "SELECT count(*) FROM aib_cp_session_events WHERE session_id=$1", s.ID) != 1 {
		t.Fatal("recovery did not fence old sessions and workspace commands exactly once")
	}
}

func TestControlPGSessionACKNativeConfigurationAndAccountSwitch(t *testing.T) {
	pool := fresh(t)
	ctx := t.Context()
	svc := controlFor(t, pool, remote.New(pool))
	n := enroll(t, svc.Fleet, "owner", "native", fleetReport("native"))
	s := startSession(t, pool, svc.Sessions, sessionNode(n), "s", "owner", "")
	var cmd sessions.Command
	must(t, pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		var err error
		cmd, _, err = svc.Sessions.QueueTx(ctx, tx, sessionNode(n).Instance, sessions.Command{Type: "open", SessionID: s.ID}, now)
		return err
	}))
	_, err := svc.AcknowledgeSession(ctx, n, control.SessionACK{ACK: sessions.ACK{CommandID: cmd.ID, CommandResult: sessions.CommandResult{OK: true}}}, now)
	must(t, err)
	choices := fleet.NativeChoices{ModelID: "model", ConfigOptions: map[string]string{"effort": "high"}}
	native, _, _, err := svc.Fleet.QueueNativeConfig(ctx, "owner", fleet.NativeConfigRequest{MachineID: n.MachineID, InstanceID: n.InstanceID,
		SessionID: s.ID, HarnessID: "codex", Choices: choices, ExpiresAt: now.Add(time.Minute)},
		func(ctx context.Context, tx pgx.Tx, i fleet.Instance, c fleet.NativeChoices) (fleet.Command, error) {
			command, _, err := svc.Sessions.QueueTx(ctx, tx, sessions.Instance{MachineID: i.MachineID, InstanceID: i.InstanceID},
				sessions.Command{SessionID: s.ID, Type: "message", Payload: map[string]any{"modelId": c.ModelID, "configOptions": c.ConfigOptions}}, now)
			return fleet.Command{ID: command.ID, MachineID: command.MachineID, SessionID: command.SessionID, Type: command.Type,
				Payload: command.Payload, CreatedAt: command.CreatedAt}, err
		}, now)
	must(t, err)
	_, err = svc.AcknowledgeSession(ctx, n, control.SessionACK{ACK: sessions.ACK{CommandID: native.ID, CommandResult: sessions.CommandResult{OK: true}},
		NativeConfig: &fleet.NativeConfigResult{State: "confirmed", NativeChoices: choices}}, now)
	must(t, err)
	if pgValue[string](t, pool, "SELECT meta#>>'{session,modelId}' FROM aib_cp_sessions WHERE id=$1", s.ID) != "model" {
		t.Fatal("native configuration did not settle with session command")
	}

	secret := []byte("fixture subscription envelope")
	hash := sha256.Sum256(secret)
	account, err := svc.QueueAccountSwitch(ctx, "owner", fleet.AccountRequest{MachineID: n.MachineID, InstanceID: n.InstanceID, HarnessID: "codex",
		Action: "push", Purpose: "default", Vendor: "codex", PoolID: "pool", ExpiresAt: now.Add(time.Minute)},
		sessions.AccountSwitch{SessionID: s.ID, ExpectedEpoch: 1, ResumePayload: map[string]any{"resumeSessionId": "native"}},
		func(context.Context, pgx.Tx, fleet.PoolRequest) (fleet.AccountSelection, error) {
			return fleet.AccountSelection{AccountID: "account", AccountVersion: 1, Vendor: "codex", PayloadHash: hex.EncodeToString(hash[:]), Secret: secret}, nil
		}, now)
	must(t, err)
	_, err = svc.AcknowledgeSync(ctx, n, fleet.SyncACK{CommandID: account.ID, Version: account.Version, Outcome: fleet.CommandResult{OK: true},
		Result: json.RawMessage(`{"action":"push","vendor":"codex","applied":true,"accountId":"account","accountVersion":1}`)}, now)
	must(t, err)
	pending, err := svc.PendingCommands(ctx, n, 10, now)
	must(t, err)
	if len(pending) != 1 || pending[0].SessionID != s.ID || pending[0].Type != "open" ||
		pgValue[int](t, pool, "SELECT execution_epoch FROM aib_cp_sessions WHERE id=$1", s.ID) != 2 {
		t.Fatalf("account ACK did not enqueue exactly one new execution: %#v", pending)
	}
}
