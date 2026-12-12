package control_test

import (
	"testing"
	"time"

	"github.com/ai-builder/controller/internal/control/remote"
)

func TestControlRemotePGEpochTombstoneAndRecovery(t *testing.T) {
	pool := fresh(t)
	ctx := t.Context()
	machine(t, pool, "node", "owner", "instance")
	r := remote.New(pool)
	b, err := remote.StartBroker(ctx, r, now)
	must(t, err)
	defer b.Close()
	relay, lease, err := b.RegisterRelay(ctx, "owner", "node", "instance", now)
	must(t, err)
	settings, err := r.UpdateSettings(ctx, "owner", remote.Settings{DeviceID: "device", ExecutorMachineID: "node"})
	must(t, err)
	_, err = r.UpdateSettings(ctx, "owner", remote.Settings{DeviceID: "device", ExecutorMachineID: "node"})
	status(t, err, "RESOURCE_CHANGED")
	_, err = r.Settings(ctx, "other", "device")
	status(t, err, "NOT_FOUND")
	snapshot := remote.Snapshot{OwnerID: "owner", DeviceID: "device", MachineID: relay.MachineID,
		InstanceID: relay.InstanceID, RelayGeneration: relay.Generation, DeviceVersion: 3, CredentialVersion: 2}
	details := remote.SessionDetails{Kind: "ssh", Title: "Example"}
	s, err := b.OpenSession(ctx, "r1", snapshot, settings.Version, details, now, now.Add(time.Hour))
	must(t, err)
	stream, err := b.Attach(ctx, relay, "owner", s.ID, s.Epoch, now)
	must(t, err)
	_, err = b.Attach(ctx, relay, "other", s.ID, s.Epoch, now)
	status(t, err, "NOT_FOUND")
	_, err = b.Attach(ctx, relay, "owner", s.ID, s.Epoch+1, now)
	status(t, err, "EPOCH_CHANGED")
	change := remote.SessionUpdate{ID: s.ID, OwnerID: "owner", Relay: relay, Epoch: s.Epoch, Version: s.Version, Status: "active"}
	active, err := b.AdvanceSession(ctx, change, now)
	must(t, err)
	_, err = b.AdvanceSession(ctx, change, now)
	status(t, err, "EPOCH_CHANGED")
	change.Version, change.Status = active.Version, "closed"
	_, err = b.AdvanceSession(ctx, change, now)
	must(t, err)
	select {
	case <-stream.Done():
	default:
		t.Fatal("closed session retained its stream")
	}
	_, err = r.DeleteSession(ctx, "owner", s.ID, s.Epoch+1, now)
	status(t, err, "EPOCH_CHANGED")
	tombstone, err := r.DeleteSession(ctx, "owner", s.ID, s.Epoch, now)
	must(t, err)
	if tombstone.ID != s.ID || tombstone.Epoch != s.Epoch {
		t.Fatalf("tombstone %#v", tombstone)
	}
	_, err = r.Session(ctx, "owner", s.ID, now)
	status(t, err, "REMOTE_SESSION_DELETED")
	_, err = r.Session(ctx, "other", s.ID, now)
	status(t, err, "NOT_FOUND")

	live, err := b.OpenSession(ctx, "r2", snapshot, settings.Version, details, now, now.Add(time.Hour))
	must(t, err)
	stream, err = b.Attach(ctx, relay, "owner", live.ID, live.Epoch, now)
	must(t, err)
	replaced, newLease, err := b.RegisterRelay(ctx, "owner", "node", "instance", now)
	must(t, err)
	select {
	case <-lease.Done():
	default:
		t.Fatal("outdated relay stayed open")
	}
	select {
	case <-stream.Done():
	default:
		t.Fatal("outdated relay retained its stream")
	}
	lost, err := r.Session(ctx, "owner", live.ID, now)
	must(t, err)
	if lost.Status != "lost" || lost.Epoch != live.Epoch+1 {
		t.Fatalf("disconnect persisted %#v", lost)
	}
	_, err = b.Attach(ctx, relay, "owner", live.ID, live.Epoch, now)
	status(t, err, "SESSION_UNAVAILABLE")
	_, err = b.OpenSession(ctx, "orphan", snapshot, settings.Version, details, now, now.Add(time.Hour))
	status(t, err, "SESSION_UNAVAILABLE")

	snapshot.RelayGeneration = replaced.Generation
	live, err = b.OpenSession(ctx, "r3", snapshot, settings.Version, details, now, now.Add(time.Hour))
	must(t, err)
	pending, err := b.OpenOperation(ctx, "mutation", snapshot, settings.Version, remote.OperationInput{Kind: "scale"}, now, now.Add(time.Minute))
	must(t, err)
	query, err := b.OpenOperation(ctx, "query", snapshot, settings.Version, remote.OperationInput{Kind: "pods"}, now, now.Add(time.Minute))
	must(t, err)
	_, err = b.FinishOperation(ctx, remote.OperationUpdate{ID: query.ID, OwnerID: "owner", Relay: replaced,
		Epoch: query.Epoch, Version: query.Version, Status: "succeeded"}, now)
	must(t, err)
	b.Close()
	select {
	case <-newLease.Done():
	default:
		t.Fatal("shutdown retained the relay lease")
	}
	next, err := remote.StartBroker(ctx, r, now.Add(time.Minute))
	must(t, err)
	defer next.Close()
	lost, err = r.Session(ctx, "owner", live.ID, now.Add(time.Minute))
	must(t, err)
	unknown, err := r.Operation(ctx, "owner", pending.ID, now.Add(time.Minute))
	must(t, err)
	expired, err := r.Operation(ctx, "owner", query.ID, now.Add(time.Minute))
	must(t, err)
	if lost.Status != "lost" || lost.Epoch != live.Epoch+1 || lost.ErrorCode != "CONTROLLER_RESTARTED" ||
		unknown.Status != "unknown" || unknown.Epoch != pending.Epoch+1 || expired.Status != "expired" {
		t.Fatalf("recovery session=%#v operation=%#v query=%#v", lost, unknown, expired)
	}
	_, err = r.AdvanceSession(ctx, remote.SessionUpdate{ID: live.ID, OwnerID: "owner", Relay: replaced,
		Epoch: live.Epoch, Version: live.Version, Status: "active"}, now.Add(time.Minute))
	status(t, err, "EPOCH_CHANGED")
	must(t, r.Recover(ctx, now.Add(2*time.Minute)))
	again, err := r.Session(ctx, "owner", live.ID, now.Add(2*time.Minute))
	must(t, err)
	if again.Epoch != lost.Epoch {
		t.Fatal("recovery was not idempotent")
	}
	must(t, r.Prune(ctx, now.Add(8*24*time.Hour)))
	_, err = r.Session(ctx, "owner", s.ID, now.Add(8*24*time.Hour))
	status(t, err, "NOT_FOUND")
}
