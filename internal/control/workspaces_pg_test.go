package control_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/ai-builder/controller/internal/control/workspaces"
)

func TestControlWorkspacePGCommandCASAndIsolation(t *testing.T) {
	pool := fresh(t)
	ctx := t.Context()
	machine(t, pool, "node", "user", "instance-1")
	machine(t, pool, "cluster", "user", "cluster-instance")
	exec(t, pool, `UPDATE aib_cp_machines SET record=record || '{"machine":{"os":"linux","clusterConfig":{"workspaceStorage":"emptyDir"}}}' WHERE id='cluster'`)
	exec(t, pool, `UPDATE aib_cp_machines SET cluster_id='cluster' WHERE id='node'`)
	r := workspaces.New(pool)
	create := func(id, project, machineID, cwd string, isDefault bool) (workspaces.Record, error) {
		return r.Create(ctx, workspaces.Record{OwnerID: "user", Workspace: workspaces.Workspace{
			ID: id, Name: id, ProjectID: project, MachineID: machineID, Kind: "main", Path: cwd, IsDefault: isDefault,
		}}, allowWorkspace, now)
	}
	a, err := create("first", "project-a", "cluster", "/work/a", false)
	must(t, err)
	b, err := create("second", "project-b", "cluster", "/work/b", false)
	must(t, err)
	node := workspaces.Node{MachineID: "node", InstanceID: "instance-1"}
	req := workspaces.Request{WorkspaceID: a.ID, Target: node, Kind: workspaces.Prepare, Version: a.Version}
	cmd, err := r.Queue(ctx, req, allowWorkspace, now)
	must(t, err)
	pending, err := r.Pending(ctx, node, 10)
	must(t, err)
	if len(pending) != 1 || pending[0].ID != cmd.ID || pending[0].Type != "workspace_prepare" {
		t.Fatalf("queue %#v", pending)
	}
	result := workspaces.Result{OK: true, Value: json.RawMessage(`{"id":"first","kind":"main","path":"/work/a","repos":[],"hasGit":false}`)}
	_, err = r.Settle(ctx, node, "wrong-command", result, now)
	status(t, err, "WORKSPACE_OPERATION_INTERRUPTED")
	wrong := result
	wrong.Value = json.RawMessage(`{"id":"first","kind":"main","path":"/work/a/../a","repos":[],"hasGit":false}`)
	_, err = r.Settle(ctx, node, cmd.ID, wrong, now)
	status(t, err, "INVALID_REQUEST")
	tx, err := pool.Begin(ctx)
	must(t, err)
	defer tx.Rollback(ctx)
	_, err = tx.Exec(ctx, "UPDATE aib_cp_workspaces SET version=version WHERE id=$1", a.ID)
	must(t, err)
	blocked := make(chan error, 1)
	go func() { _, err := r.Settle(ctx, node, cmd.ID, result, now); blocked <- err }()
	deadline, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	independent, err := r.Queue(deadline, workspaces.Request{WorkspaceID: b.ID, Target: node, Kind: workspaces.Prepare, Version: b.Version}, allowWorkspace, now)
	must(t, err)
	if independent.ID == "" {
		t.Fatal("independent workspace was not queued")
	}
	select {
	case err := <-blocked:
		t.Fatalf("settlement bypassed workspace transaction: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	must(t, tx.Commit(ctx))
	must(t, <-blocked)
	_, err = r.Settle(ctx, node, cmd.ID, result, now)
	status(t, err, "WORKSPACE_OPERATION_INTERRUPTED")
	a, err = r.Get(ctx, a.ID, allowWorkspace)
	must(t, err)
	if a.Status != "ready" || a.PendingCommandID != "" || a.Version != 3 || a.WorkerMachineID != "node" || a.WorkerInstanceID != "instance-1" {
		t.Fatalf("settled %#v", a)
	}
	_, err = r.Queue(ctx, workspaces.Request{WorkspaceID: a.ID, Target: node, Kind: workspaces.Probe, Version: a.Version, Payload: map[string]any{"cwd": "/work/ab"}}, allowWorkspace, now)
	status(t, err, "PROJECT_DIRECTORY_DENIED")
	probe, err := r.Queue(ctx, workspaces.Request{WorkspaceID: a.ID, Target: node, Kind: workspaces.Probe, Version: a.Version, Payload: map[string]any{"cwd": "/work/a/sub"}}, allowWorkspace, now)
	must(t, err)
	if probe.Payload["cwd"] != "/work/a/sub" || probe.Payload["scopeCwd"] != "/work/a" {
		t.Fatalf("probe %#v", probe.Payload)
	}
	exec(t, pool, `UPDATE aib_cp_machines SET instance_id='instance-2' WHERE id='node'`)
	_, err = r.Settle(ctx, node, probe.ID, workspaces.Result{OK: true, Value: json.RawMessage(`{}`)}, now)
	status(t, err, "WORKSPACE_OPERATION_INTERRUPTED")
	must(t, r.ReconcileNode(ctx, node, now))
	a, err = r.Get(ctx, a.ID, allowWorkspace)
	must(t, err)
	if !a.NeedsRebuild || a.WorkerMachineID != "" || a.PendingCommandID != "" {
		t.Fatalf("worker recovery %#v", a)
	}
	_, err = r.Outcome(ctx, probe.ID, allowWorkspace)
	status(t, err, "WORKSPACE_OPERATION_INTERRUPTED")

	exec(t, pool, `INSERT INTO aib_cp_sessions(id,workspace_id,project_id,machine_id,status,meta) VALUES
        ('archive','first','project-a','cluster','closed','{"session":{"cwd":"/work/a","archiveUpdatedAt":"2026-01-02T00:00:00Z"}}')`)
	exec(t, pool, `INSERT INTO aib_cp_session_archives VALUES('archive',decode(repeat('00',30),'hex'))`)
	replacement := workspaces.Node{MachineID: "node", InstanceID: "instance-2"}
	rebuild, err := r.Queue(ctx, workspaces.Request{WorkspaceID: a.ID, Target: replacement, Kind: workspaces.Prepare, Version: a.Version}, allowWorkspace, now)
	must(t, err)
	if rebuild.Payload["rebuild"] != true || rebuild.Payload["workspaceArchiveSessionId"] != "archive" {
		t.Fatalf("rebuild %#v", rebuild.Payload)
	}
	built, err := r.Settle(ctx, replacement, rebuild.ID, result, now)
	must(t, err)
	must(t, r.ReconcileNode(ctx, node, now))
	a, err = r.Get(ctx, a.ID, allowWorkspace)
	must(t, err)
	if a.NeedsRebuild || a.WorkerInstanceID != "instance-2" || a.Version != built.Version {
		t.Fatalf("recovery retried on fresh binding %#v", a)
	}

	type created struct {
		w   workspaces.Record
		err error
	}
	defaults := make(chan created, 2)
	for _, id := range []string{"personal-1", "personal-2"} {
		go func() { w, err := create(id, "", "cluster", "/personal/default", true); defaults <- created{w, err} }()
	}
	x, y := <-defaults, <-defaults
	must(t, x.err)
	must(t, y.err)
	if x.w.ID != y.w.ID || !x.w.IsPersonal || !x.w.IsDefault {
		t.Fatalf("personal defaults %q and %q", x.w.ID, y.w.ID)
	}
}
