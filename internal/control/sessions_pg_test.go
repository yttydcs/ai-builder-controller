package control_test

import (
	"bytes"
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control/fleet"
	"github.com/ai-builder/controller/internal/control/sessions"
	"github.com/ai-builder/controller/internal/crypto"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func sessionsFor(t *testing.T, pool *pgxpool.Pool) *sessions.Repository {
	t.Helper()
	ring, err := crypto.OpenMasterKeyring(t.Context(), pool, "test-only-fleet-envelope-key", "", now)
	must(t, err)
	archive, err := ring.DomainAEAD("session-test-domain")
	must(t, err)
	return sessions.New(pool, archive)
}

func sessionNode(n fleet.Node) sessions.Node {
	return sessions.Node{Instance: sessions.Instance{MachineID: n.MachineID, InstanceID: n.InstanceID}, Token: n.Token}
}

func startSession(t *testing.T, pool *pgxpool.Pool, r *sessions.Repository, n sessions.Node, id, owner, project string) sessions.Session {
	t.Helper()
	var session sessions.Session
	err := pgx.BeginFunc(t.Context(), pool, func(tx pgx.Tx) error {
		var err error
		session, _, err = r.StartTx(t.Context(), tx, sessions.Start{ID: id, OwnerID: owner, ProjectID: project, MachineID: n.MachineID,
			Target: n.Instance, HarnessID: "codex", Details: sessions.Details{Title: id, Cwd: "/workspace"}}, now)
		return err
	})
	must(t, err)
	return session
}

func verifyAs(user string) sessions.VerifyViewer {
	return func(context.Context, pgx.Tx) (sessions.Viewer, error) { return sessions.Viewer{UserID: user}, nil }
}

func appendText(ctx context.Context, r *sessions.Repository, n sessions.Node, id, event, kind, value string, expected *int64) (sessions.AppendResult, error) {
	return r.Append(ctx, n, id, sessions.Ingest{ExpectedSequence: expected, Events: []contract.IncomingEvent{{EventID: event, Type: kind, Text: value}}}, now)
}

func TestSessionsPGWorktreeCleanupTarget(t *testing.T) {
	pool := fresh(t)
	r := sessionsFor(t, pool)
	n := sessionNode(enroll(t, fleetFor(t, pool), "owner", "node", fleetReport("instance")))
	s := startSession(t, pool, r, n, "cleanup", "owner", "")
	_, err := pool.Exec(t.Context(), `UPDATE aib_cp_sessions SET status='closed',
		meta=jsonb_set(meta,'{session}',meta->'session' || '{"worktree":true,"worktreeBranch":"aib/cleanup"}'::jsonb) WHERE id=$1`, s.ID)
	must(t, err)
	_, cmd, _, err := r.QueueWorktreeCleanup(t.Context(), "owner", s.ID, false, now)
	must(t, err)
	if cmd.SessionID != "" || cmd.Payload["targetSessionId"] != s.ID {
		t.Fatal(cmd)
	}
}

func TestSessionsPGCloseHibernated(t *testing.T) {
	pool := fresh(t)
	ctx := t.Context()
	r := sessionsFor(t, pool)
	n := sessionNode(enroll(t, fleetFor(t, pool), "owner", "sleep", fleetReport("sleep-1")))
	for _, instance := range []string{n.InstanceID, ""} {
		startSession(t, pool, r, n, "sleeping", "owner", "")
		_, err := pool.Exec(ctx, `UPDATE aib_cp_sessions SET status='idle',instance_id=$1,
			meta=meta || '{"hibernated":true}'::jsonb WHERE id='sleeping'`, instance)
		must(t, err)
		s, cmd, changes, err := r.RequestCommand(ctx, "owner", "sleeping", "close", nil, now)
		must(t, err)
		if s.Status != "closed" || s.Hibernated || cmd.ID != "" || len(changes) != 1 || changes[0].Kind != "session" {
			t.Fatalf("unexpected local close: %#v %#v %#v", s, cmd, changes)
		}
		_, err = r.Delete(ctx, "owner", s.ID)
		must(t, err)
	}
}

func TestSessionsPGRowSequenceReplayAndIsolation(t *testing.T) {
	pool := fresh(t)
	ctx := t.Context()
	fl := fleetFor(t, pool)
	r := sessionsFor(t, pool)
	a := sessionNode(enroll(t, fl, "owner", "node-a", fleetReport("instance-a")))
	b := sessionNode(enroll(t, fl, "owner", "node-b", fleetReport("instance-b")))
	for _, v := range []struct {
		id string
		n  sessions.Node
	}{{"first", a}, {"second", a}, {"other", b}} {
		startSession(t, pool, r, v.n, v.id, "owner", "")
	}
	held, err := pool.Begin(ctx)
	must(t, err)
	defer held.Rollback(ctx)
	_, err = held.Exec(ctx, `UPDATE aib_cp_sessions SET version=version WHERE id='first'`)
	must(t, err)
	zero := int64(0)
	type output struct {
		attempt string
		result  sessions.AppendResult
		err     error
	}
	outcomes := make(chan output, 2)
	for _, attempt := range []string{"race-a", "race-b"} {
		go func() {
			result, err := appendText(ctx, r, a, "first", attempt, "assistant_delta", attempt, &zero)
			outcomes <- output{attempt, result, err}
		}()
	}
	parallel, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	_, err = appendText(parallel, r, a, "second", "same-node", "assistant_message", "free session on same Node", nil)
	must(t, err)
	_, err = appendText(parallel, r, b, "other", "other-node", "notice", "independent Node", nil)
	must(t, err)
	select {
	case result := <-outcomes:
		t.Fatalf("session write bypassed its row lock: %#v", result)
	case <-time.After(80 * time.Millisecond):
	}
	must(t, held.Commit(ctx))
	x, y := <-outcomes, <-outcomes
	if x.err != nil {
		x, y = y, x
	}
	must(t, x.err)
	status(t, y.err, "SEQUENCE_CONFLICT")
	if x.result.LastSeq != 1 || x.result.LastResultSeq != 1 || len(x.result.Changes) != 1 ||
		x.result.Changes[0].Kind != "session_events" || x.result.Changes[0].FirstSequence != 1 {
		t.Fatalf("delta commit %#v", x.result)
	}
	replay, err := appendText(ctx, r, a, "first", x.attempt, "assistant_delta", x.attempt, &zero)
	must(t, err)
	if replay.LastSeq != 1 || len(replay.Changes) != 0 {
		t.Fatalf("event replay advanced history %#v", replay)
	}
	_, err = appendText(ctx, r, a, "first", x.attempt, "assistant_delta", "mutated", &zero)
	status(t, err, "EVENT_CONFLICT")

	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	read := make(chan error, 1)
	go func() {
		_, err := r.Events(ctx, func(ctx context.Context, tx pgx.Tx) (sessions.Viewer, error) {
			if _, err := tx.Exec(ctx, "SELECT 1"); err != nil {
				return sessions.Viewer{}, err
			}
			close(entered)
			<-release
			return sessions.Viewer{UserID: "owner"}, nil
		}, "first", 0, 200, now)
		read <- err
	}()
	select {
	case <-entered:
	case <-time.After(4 * time.Second):
		t.Fatal("slow snapshot did not start")
	}
	_, err = appendText(parallel, r, b, "other", "still-free", "notice", "writes run during a slow history read", nil)
	must(t, err)
	unblock()
	must(t, <-read)
}

func TestSessionsPGShareSnapshotArchiveAndCurrentACL(t *testing.T) {
	pool := fresh(t)
	ctx := t.Context()
	fl := fleetFor(t, pool)
	r := sessionsFor(t, pool)
	n := sessionNode(enroll(t, fl, "owner", "history", fleetReport("history-1")))
	exec(t, pool, `INSERT INTO aib_cp_projects(id,owner_id,created_at,record) VALUES('p','owner',now(),'{}')`)
	exec(t, pool, `INSERT INTO aib_cp_project_members(project_id,user_id,role,joined_at) VALUES
        ('p','owner','owner',now()),('p','viewer','viewer',now())`)
	startSession(t, pool, r, n, "history", "owner", "p")
	for _, event := range []string{"first", "second"} {
		_, err := appendText(ctx, r, n, "history", event, "assistant_message", event, nil)
		must(t, err)
	}
	share, _, err := r.CreateShare(ctx, "owner", "history", sessions.Share{Scope: "project", Audience: "all", Permission: "read", ContentMode: "snapshot"}, now)
	must(t, err)
	_, err = appendText(ctx, r, n, "history", "private-after-cutoff", "assistant_message", "private", nil)
	must(t, err)
	first, err := r.Events(ctx, verifyAs("viewer"), "history", 0, 1, now)
	must(t, err)
	second, err := r.Events(ctx, verifyAs("viewer"), "history", first.NextSequence, 2, now)
	must(t, err)
	owner, err := r.Events(ctx, verifyAs("owner"), "history", 0, 500, now)
	must(t, err)
	if share.UpToSequence != 2 || first.HighWater != 2 || first.NextSequence != 1 || len(second.Events) != 1 ||
		second.Events[0].Text != "second" || len(owner.Events) != 3 {
		t.Fatal("share pagination exceeded its snapshot cutoff")
	}
	public, _, err := r.CreateShare(ctx, "owner", "history", sessions.Share{Scope: "public", Permission: "read", ContentMode: "snapshot", MaxViews: 1}, now)
	must(t, err)
	opened, err := r.OpenPublicShare(ctx, public.ShareToken, "", now)
	must(t, err)
	_, err = r.OpenPublicShare(ctx, public.ShareToken, "", now)
	status(t, err, "SHARE_EXPIRED")
	anon, err := r.Events(ctx, func(context.Context, pgx.Tx) (sessions.Viewer, error) {
		return sessions.Viewer{ViewToken: opened.ViewToken}, nil
	}, "history", 0, 10, now)
	must(t, err)
	if len(anon.Events) != 3 {
		t.Fatal("authorized public snapshot did not load")
	}
	exec(t, pool, "DELETE FROM aib_cp_project_members WHERE project_id='p' AND user_id='viewer'")
	_, err = r.Events(ctx, verifyAs("viewer"), "history", 0, 10, now)
	status(t, err, "NOT_FOUND")

	raw := []byte{0x1f, 0x8b, 0x08, 0x11, 0x12}
	_, err = r.PutArchive(ctx, n, "history", raw, now)
	must(t, err)
	sealed := pgValue[[]byte](t, pool, "SELECT ciphertext FROM aib_cp_session_archives WHERE session_id='history'")
	if bytes.Equal(sealed, raw) || !pgValue[bool](t, pool, "SELECT archive_updated_at IS NOT NULL FROM aib_cp_sessions WHERE id='history'") {
		t.Fatal("archive blob and marker were not committed together")
	}
	restored, err := r.Archive(ctx, n, "history")
	must(t, err)
	if !bytes.Equal(raw, restored) {
		t.Fatal("archive recovery did not preserve gzip bytes")
	}
	exec(t, pool, "UPDATE aib_cp_session_archives SET ciphertext=set_byte(ciphertext,0,get_byte(ciphertext,0) # 1) WHERE session_id='history'")
	_, err = r.Archive(ctx, n, "history")
	status(t, err, "ARCHIVE_UNAVAILABLE")
}

func noACK(context.Context, pgx.Tx, sessions.Command, *sessions.Session, sessions.ACK) (contract.CommittedChanges, error) {
	return nil, nil
}

func TestSessionsPGMachineCommandScopeAndACK(t *testing.T) {
	pool := fresh(t)
	ctx := t.Context()
	fl := fleetFor(t, pool)
	r := sessionsFor(t, pool)
	n := sessionNode(enroll(t, fl, "owner", "commands", fleetReport("command-1")))
	startSession(t, pool, r, n, "s", "owner", "")
	var c sessions.Command
	var op sessions.Operation
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		_, _, err := r.QueueTx(ctx, tx, n.Instance, sessions.Command{Type: "repo_sync", SessionID: "s"}, now)
		status(t, err, "INVALID_REQUEST")
		_, _, err = r.QueueTx(ctx, tx, n.Instance, sessions.Command{Type: "message"}, now)
		status(t, err, "INVALID_REQUEST")
		c, _, err = r.QueueTx(ctx, tx, n.Instance, sessions.Command{Type: "repo_sync"}, now)
		if err != nil {
			return err
		}
		op, _, err = r.BindOperationTx(ctx, tx, n.Instance, c, sessions.Operation{OwnerID: "owner", Kind: "sync", ExpiresAt: now.Add(time.Minute)}, now)
		return err
	})
	must(t, err)
	pending, err := r.Pending(ctx, n, 10, now)
	must(t, err)
	if len(pending) != 1 || pending[0].SessionID != "" ||
		!pgValue[bool](t, pool, "SELECT record#>>'{command,sessionId}'='' FROM aib_cp_commands WHERE id=$1", c.ID) {
		t.Fatalf("machine-level wire command %#v", pending)
	}
	ack := sessions.ACK{CommandID: c.ID, CommandResult: sessions.CommandResult{OK: true}, Data: json.RawMessage(`{"ok":true}`)}
	result, err := r.Acknowledge(ctx, n, ack, noACK, now)
	must(t, err)
	if len(result.Changes) != 2 || result.Changes[0].Kind != "operation" || string(result.Changes[0].ID) != op.ID {
		t.Fatalf("operation result %#v", result)
	}
	op, err = r.Operation(ctx, "owner", op.ID)
	must(t, err)
	if op.Status != "succeeded" {
		t.Fatalf("operation %#v", op)
	}
	result, err = r.Acknowledge(ctx, n, ack, noACK, now)
	must(t, err)
	if !result.Replayed || len(result.Changes) != 0 {
		t.Fatal("command ACK replay emitted a new change")
	}
	ack.Data = json.RawMessage(`{"ok":false}`)
	_, err = r.Acknowledge(ctx, n, ack, noACK, now)
	status(t, err, "COMMAND_RESULT_CONFLICT")
	_, err = fl.Heartbeat(ctx, n.MachineID, n.Token, fleetReport("command-2"), now.Add(time.Second))
	must(t, err)
	_, err = r.Acknowledge(ctx, n, ack, noACK, now.Add(time.Second))
	status(t, err, "INSTANCE_CHANGED")
}

func TestSessionsPGResidentRolloverAndOutbox(t *testing.T) {
	pool := fresh(t)
	ctx := t.Context()
	fl := fleetFor(t, pool)
	r := sessionsFor(t, pool)
	n := sessionNode(enroll(t, fl, "owner", "resident", fleetReport("resident-1")))
	var agent sessions.Resident
	must(t, pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		var err error
		agent, _, err = r.CreateResidentTx(ctx, tx, sessions.Resident{Scope: "personal", OwnerID: "owner", MachineID: n.MachineID,
			Details: sessions.ResidentDetails{Name: "Resident", HarnessID: "codex", Cwd: "/workspace", Enabled: true}}, now)
		return err
	}))
	first, err := r.Rollover(ctx, sessions.Rollover{AgentID: agent.ID, OwnerID: "owner", Target: n.Instance}, now)
	must(t, err)
	startSession(t, pool, r, n, "watcher", "owner", "")
	entry := sessions.InboxEntry{Kind: "user", Text: "deliver after rollover"}
	must(t, pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, _, err := r.EnqueueInboxTx(ctx, tx, first.Session.ID, "message-key", entry, now); err != nil {
			return err
		}
		return r.PutWatchTx(ctx, tx, first.Session.ID, sessions.Watch{WatcherSessionID: "watcher", CreatedAt: now})
	}))
	type result struct {
		rolled sessions.Rolled
		err    error
	}
	outputs := make(chan result, 2)
	for range 2 {
		go func() {
			rolled, err := r.Rollover(ctx, sessions.Rollover{AgentID: agent.ID, OwnerID: "owner", Target: n.Instance,
				ExpectedEpoch: 1, Note: "rotate"}, now.Add(time.Second))
			outputs <- result{rolled, err}
		}()
	}
	x, y := <-outputs, <-outputs
	if x.err != nil {
		x, y = y, x
	}
	must(t, x.err)
	status(t, y.err, "EPOCH_CHANGED")
	if x.rolled.Resident.Epoch != 2 || x.rolled.PreviousSessionID != first.Session.ID || x.rolled.Resident.ID != agent.ID {
		t.Fatal("Resident slot was replaced")
	}
	items, err := r.Inbox(ctx, x.rolled.Session.ID, 10)
	must(t, err)
	watches, err := r.Watches(ctx, x.rolled.Session.ID)
	must(t, err)
	if len(items) != 1 || items[0].Text != entry.Text || len(watches) != 1 || watches[0].WatcherSessionID != "watcher" {
		t.Fatal("rollover lost inbox or watch state")
	}
	must(t, pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		replay, changes, err := r.EnqueueInboxTx(ctx, tx, x.rolled.Session.ID, "message-key", entry, now)
		if err == nil && (replay.ID != items[0].ID || len(changes) != 0) {
			t.Error("rollover lost the dedup receipt")
		}
		return err
	}))
	messages, err := r.PendingResidentChanges(ctx, 10)
	must(t, err)
	if len(messages) != 2 || messages[1].Epoch != 2 {
		t.Fatalf("outbox %#v", messages)
	}
	applied, err := r.AcknowledgeResidentChange(ctx, messages[0].ID, now)
	must(t, err)
	duplicate, err := r.AcknowledgeResidentChange(ctx, messages[0].ID, now)
	must(t, err)
	if !applied || duplicate {
		t.Fatal("outbox confirmation was not idempotent")
	}
}

func TestSessionsPGFailedCloseCanRetry(t *testing.T) {
	pool := fresh(t)
	ctx := t.Context()
	r := sessionsFor(t, pool)
	n := sessionNode(enroll(t, fleetFor(t, pool), "owner", "node", fleetReport("instance")))
	s := startSession(t, pool, r, n, "retry", "owner", "")
	for _, ok := range []bool{false, true} {
		_, cmd, _, err := r.RequestCommand(ctx, "owner", s.ID, "close", nil, now)
		must(t, err)
		result := sessions.CommandResult{OK: ok}
		if !ok {
			result.Error = "still alive"
		}
		_, err = r.Acknowledge(ctx, n, sessions.ACK{CommandID: cmd.ID, CommandResult: result}, noACK, now)
		must(t, err)
		got, err := r.View(ctx, verifyAs("owner"), s.ID, now)
		must(t, err)
		if ok && got.Status != "closed" || !ok && got.Status != "error" || got.Error != result.Error {
			t.Fatal(got.Status, got.Error)
		}
	}
}

func TestSessionsPGFailedInboxTurnIsConsumed(t *testing.T) {
	pool := fresh(t)
	ctx := t.Context()
	r := sessionsFor(t, pool)
	n := sessionNode(enroll(t, fleetFor(t, pool), "owner", "node", fleetReport("instance")))
	s := startSession(t, pool, r, n, "inbox", "owner", "")
	var entry sessions.InboxEntry
	must(t, pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "update aib_cp_sessions set status='idle' where id=$1", s.ID); err != nil {
			return err
		}
		var err error
		entry, _, err = r.EnqueueInboxTx(ctx, tx, s.ID, "receipt", sessions.InboxEntry{Kind: "message", Text: "do work"}, now)
		return err
	}))
	_, err := r.DeliverInbox(ctx, s.ID, []string{entry.ID}, now, nil, nil)
	must(t, err)
	cmds, err := r.Pending(ctx, n, 10, now)
	must(t, err)
	if len(cmds) != 1 || cmds[0].Type != "message" {
		t.Fatal(cmds)
	}
	_, err = r.Append(ctx, n, s.ID, sessions.Ingest{Events: []contract.IncomingEvent{
		{EventID: "progress", Type: "assistant_delta", Text: "working"},
		{EventID: "idle", Type: "status", Data: map[string]any{"status": "idle"}},
	}}, now)
	must(t, err)
	_, err = r.Acknowledge(ctx, n, sessions.ACK{CommandID: cmds[0].ID, CommandResult: sessions.CommandResult{Error: "turn failed"}}, noACK, now)
	must(t, err)
	ready, err := r.ReadyInboxSessions(ctx, 10)
	must(t, err)
	var failure string
	must(t, pool.QueryRow(ctx, "select result->>'error' from aib_cp_commands where id=$1", cmds[0].ID).Scan(&failure))
	if len(ready) != 0 || failure != "turn failed" {
		t.Fatal(ready, failure)
	}
}

func TestSessionsPGSystemInboxSteer(t *testing.T) {
	ctx := t.Context()
	pool := fresh(t)
	r := sessionsFor(t, pool)
	n := sessionNode(enroll(t, fleetFor(t, pool), "owner", "node", fleetReport("instance")))
	s := startSession(t, pool, r, n, "inbox-steer", "owner", "")
	_, err := r.Append(ctx, n, s.ID, sessions.Ingest{Events: []contract.IncomingEvent{
		{EventID: "running", Type: "status", Data: map[string]any{"status": "running"}},
		{EventID: "native", Type: "capabilities", Data: map[string]any{"steer": true}},
	}}, now)
	must(t, err)

	enqueue := func(receipt string, in sessions.InboxEntry) (sessions.InboxEntry, error) {
		var entry sessions.InboxEntry
		err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			var err error
			entry, _, err = r.EnqueueInboxTx(ctx, tx, s.ID, receipt, in, now)
			return err
		})
		return entry, err
	}
	in := sessions.InboxEntry{Kind: "message", Source: "messaging", SenderName: "Alice", Text: "update"}
	first, err := enqueue("incoming", in)
	must(t, err)
	replay, err := enqueue("incoming", in)
	must(t, err)
	if first.ID == "" || replay.ID != first.ID {
		t.Fatal(first, replay)
	}
	in.Text = "changed"
	_, err = enqueue("incoming", in)
	status(t, err, "INBOX_CONFLICT")
	if pgValue[int](t, pool, "SELECT count(*) FROM aib_cp_session_inbox WHERE session_id=$1", s.ID) != 0 {
		t.Fatal("steered message left an inbox row")
	}
	if pgValue[int](t, pool, `SELECT count(*) FROM aib_cp_session_events WHERE session_id=$1
		AND event_json @> '{"type":"user_message","text":"update","data":{"steered":true,"source":"messaging","senderName":"Alice"}}'`, s.ID) != 1 {
		t.Fatal("expected one steered event with sender context")
	}

	web, err := enqueue("manual", sessions.InboxEntry{Kind: "message", Source: "web", Text: "later"})
	must(t, err)
	structured, err := enqueue("structured", sessions.InboxEntry{Kind: "message", Message: json.RawMessage(`{"text":"prepared"}`)})
	must(t, err)
	exec(t, pool, "UPDATE aib_cp_machines SET instance_id='replacement' WHERE id=$1", n.MachineID)
	stale, err := enqueue("stale", sessions.InboxEntry{Kind: "message", Source: "runtime", Text: "offline"})
	must(t, err)
	exec(t, pool, "UPDATE aib_cp_machines SET instance_id=$2 WHERE id=$1", n.MachineID, n.InstanceID)
	_, err = r.Append(ctx, n, s.ID, sessions.Ingest{Events: []contract.IncomingEvent{
		{EventID: "fallback", Type: "capabilities", Data: map[string]any{"steer": false}},
	}}, now)
	must(t, err)
	fallback, err := enqueue("fallback", sessions.InboxEntry{Kind: "message", Source: "runtime", Text: "notice"})
	must(t, err)
	items, err := r.Inbox(ctx, s.ID, 10)
	must(t, err)
	if len(items) != 4 || items[0].ID != web.ID || items[1].ID != structured.ID || items[2].ID != stale.ID || items[3].ID != fallback.ID {
		t.Fatal(items)
	}
	if !pgValue[bool](t, pool, `SELECT count(*)=1 AND bool_and(kind='steer' AND record#>>'{command,payload,text}'='update')
		FROM aib_cp_commands WHERE session_id=$1 AND kind IN ('steer','interrupt')`, s.ID) {
		t.Fatal("expected only the original steer command and no interrupt")
	}
}
