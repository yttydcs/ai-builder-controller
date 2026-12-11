package agentplatform

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestResidentDeviceBindingDoesNotReachOrdinaryChild(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 4)
	enableM1(f, machine, node, report)
	owner := newAccount(f, "legacy-device@example.test", "bootstrap", "")
	device := createPrivateProfile(t, owner, "device-resources", "device", map[string]any{
		"name": "Private device", "type": "http", "endpoint": "https://device.example.test",
	})
	created := residentFixture(t, owner, map[string]any{"name": "Plain frontdesk", "machineId": machine, "cwd": "/work", "harnessId": "codex",
		"openSession": true, "boundDevices": []map[string]string{{"deviceId": device, "mode": "allow"}}})
	front := created["session"].(map[string]any)["id"].(string)
	token := runtimeTokenFor(t, f, machine, node, front)
	status, body := f.request("GET", "/api/v1/runtime/devices", token, "", nil)
	expect(t, status, 200, body)
	if devices := body["devices"].([]any); len(devices) != 1 || devices[0].(map[string]any)["mode"] != "allow" {
		t.Fatal("frontdesk lost the direct binding", body)
	}
	status, body = f.request("POST", "/api/v1/runtime/sessions/start", token, f.key(), map[string]any{"harnessId": "codex", "prompt": "Read project notes"})
	expect(t, status, 201, body)
	child := body["session"].(map[string]any)
	if child["parentSessionId"] != front || child["caseId"] != nil {
		t.Fatal(child)
	}
	childToken := runtimeTokenFor(t, f, machine, node, child["id"].(string))
	status, body = f.request("GET", "/api/v1/runtime/devices", childToken, "", nil)
	expect(t, status, 200, body)
	if len(body["devices"].([]any)) != 0 {
		t.Fatal("ordinary child inherited the frontdesk's device", body)
	}
}

func TestCaseTakeoverKeepsUnreportedWorkerBranch(t *testing.T) {
	f, owner, project, machine, node := nasMessages(t, false)
	source := fixtureSession(t, owner, project, machine)
	handoff := scriptRequest(t, owner, "POST", "/api/v1/cases/handoff", map[string]any{"sessionId": source, "title": "Retain candidate"}, 201)
	id := handoff["case"].(map[string]any)["id"].(string)
	c := reconcileFixture(t, f, id)
	worker := c.LatestSessionID
	branch := "aib/" + worker
	f.event(machine, node, worker, "takeover-worktree", "worktree_ready", map[string]any{
		"cwd": "/work/.aib-worktrees/" + worker, "branch": branch, "baseCommit": strings.Repeat("a", 40),
	})
	// The retained candidate from an earlier round must not override the worker's branch.
	if _, err := f.server.messages.pg.Exec(context.Background(), "UPDATE aib_cases SET candidate_branch=$2,candidate_commit=$3 WHERE id=$1", id, "aib/previous", strings.Repeat("b", 40)); err != nil {
		t.Fatal(err)
	}
	takeover := scriptRequest(t, owner, "POST", "/api/v1/cases/"+id+"/takeover", nil, 200)
	candidate := takeover["case"].(map[string]any)
	if candidate["candidateBranch"] != branch || candidate["candidateCommit"] != "" {
		t.Fatal(candidate)
	}
	session := takeover["session"].(map[string]any)["id"].(string)
	openFound, cleanupFound := false, false
	for _, rec := range f.server.store.state.Commands {
		cmd := rec.Command
		switch {
		case cmd.SessionID == session && cmd.Type == "open":
			openFound = cmd.Payload["caseGitRef"] == "refs/heads/"+branch && cmd.Payload["worktree"] == true
		case cmd.SessionID == worker && cmd.Type == "worktree_cleanup":
			cleanupFound = cmd.Payload["branch"] == branch && cmd.Payload["keepBranch"] == true
		}
	}
	if !openFound || !cleanupFound {
		t.Fatalf("takeover seeded from worker branch: %v, cleanup preserves branch: %v", openFound, cleanupFound)
	}
}

func TestCaseWorktreeHandoffAndSignalSubdirectory(t *testing.T) {
	f, owner, project, machine, node := nasMessages(t, false)
	source := fixtureSession(t, owner, project, machine)
	f.server.store.state.Machines[machine].Machine.WorktreeIfGit = true
	for _, protocol := range []string{incidentProtocol, batchProtocol} {
		t.Run(protocol, func(t *testing.T) {
			response := scriptRequest(t, owner, "POST", "/api/v1/cases/handoff", map[string]any{"sessionId": source, "title": "Isolate " + protocol, "protocol": protocol}, 201)
			c := reconcileFixture(t, f, response["case"].(map[string]any)["id"].(string))
			status, body := f.request("GET", "/api/v1/machines/"+machine+"/commands", node, "", nil)
			expect(t, status, 200, body)
			for _, raw := range body["commands"].([]any) {
				cmd := raw.(map[string]any)
				if cmd["sessionId"] == c.LatestSessionID && cmd["type"] == "open" {
					payload := cmd["payload"].(map[string]any)
					if payload["worktree"] != true || payload["worktreeIfGit"] != true {
						t.Fatal(payload)
					}
					return
				}
			}
			t.Fatal("missing case worktree open command")
		})
	}
	t.Run("signal diagnosis in git subdirectory", func(t *testing.T) {
		scriptRequest(t, owner, "POST", "/api/v1/projects/"+project+"/locations", map[string]any{"machineId": machine, "cwd": "/work/subdir", "mode": "attached"}, 201)
		eventSource := fixtureSource(t, owner, project, "Subdirectory duty input")
		agent := caseFixtureResident(t, owner, project, machine, caseFixtureMode(eventSource, incidentProtocol), map[string]any{"cwd": "/work/subdir"})
		f.advance(time.Second)
		caseFixtureSignals(t, f, eventSource, 0, 1)
		c := reconcileFixture(t, f, caseFixtureRow(t, f, project).ID)
		if c.AgentID != agent || c.OriginKind != "signal" || c.Phase != "diagnose" || c.LatestSessionID == "" {
			t.Fatal(c)
		}
		status, body := f.request("GET", "/api/v1/machines/"+machine+"/commands", node, "", nil)
		expect(t, status, 200, body)
		for _, raw := range body["commands"].([]any) {
			cmd := raw.(map[string]any)
			if cmd["sessionId"] != c.LatestSessionID || cmd["type"] != "open" {
				continue
			}
			payload := cmd["payload"].(map[string]any)
			if payload["cwd"] != "/work/subdir" || payload["worktree"] == true || payload["worktreeIfGit"] == true {
				t.Fatal(payload)
			}
			f.event(machine, node, c.LatestSessionID, "diagnosis-opened-in-subdir", "status", map[string]any{"status": "idle"})
			rec := f.server.store.state.Sessions[c.LatestSessionID]
			if rec.Session.Status != "running" || rec.Session.Cwd != "/work/subdir" {
				t.Fatal(rec.Session)
			}
			return
		}
		t.Fatal("no open command for signal-driven diagnosis")
	})
}

func TestCaseDetailPreservesAndBudgetsHistoricalEvidence(t *testing.T) {
	f, owner, project, machine, node := nasMessages(t, false)
	source := fixtureSession(t, owner, project, machine)
	handoff := scriptRequest(t, owner, "POST", "/api/v1/cases/handoff", map[string]any{"sessionId": source, "title": "Evidence history"}, 201)
	id := handoff["case"].(map[string]any)["id"].(string)
	path := "/api/v1/cases/" + id
	evidence := strings.Repeat("x", 220<<10)
	raw, _ := json.Marshal(map[string]string{"log": evidence})
	for i := 0; i < 4; i++ {
		c := reconcileFixture(t, f, id)
		caseFixtureReport(t, f, machine, node, c.LatestSessionID, caseReportInput{Outcome: "blocked", Summary: "Large report", Evidence: raw}, 200)
		if i != 3 {
			scriptRequest(t, owner, "POST", path+"/decide", map[string]any{"action": "reject"}, 200)
		}
	}
	detail := scriptRequest(t, owner, "GET", path, nil, 200)
	latest := detail["case"].(map[string]any)["latestReport"].(map[string]any)["evidence"].(map[string]any)
	if latest["log"] != evidence {
		t.Fatal("latest report evidence was truncated")
	}
	reports := 0
	for _, raw := range detail["timeline"].([]any) {
		event := raw.(map[string]any)
		if event["eventType"] != "case.report" {
			continue
		}
		reports++
		payload := event["payload"].(map[string]any)
		report := payload["report"].(map[string]any)
		if payload["payloadTruncated"] != nil || payload["sessionId"] == nil || report["outcome"] != "blocked" ||
			report["evidence"].(map[string]any)["log"] != evidence {
			t.Fatal("historical report evidence was truncated")
		}
	}
	if reports != 4 {
		t.Fatalf("got %d historical reports", reports)
	}
	var stored int
	if err := f.server.messages.pg.QueryRow(context.Background(), `SELECT count(*) FROM aib_events
WHERE subject_id=$1 AND event_type='case.report' AND length(payload->'report'->'evidence'->>'log')=$2`, id, len(evidence)).Scan(&stored); err != nil || stored != 4 {
		t.Fatal("historical evidence did not remain intact", stored, err)
	}

	ctx := context.Background()
	c, err := loadCase(ctx, f.server.messages.pg, id, false)
	if err != nil {
		t.Fatal(err)
	}
	const extraReports = 28
	if err = pgx.BeginFunc(ctx, f.server.messages.pg, func(tx pgx.Tx) error {
		for i := 1; i <= extraReports; i++ {
			payload := map[string]any{"report": caseReport{Outcome: "blocked", Evidence: raw}}
			if err := appendCaseEvent(ctx, tx, c, "report", "Historical evidence", "", "", payload, f.now().Add(time.Duration(i)*time.Second)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	detail = scriptRequest(t, owner, "GET", path, nil, 200)
	reports, full, downgraded := 0, 0, 0
	for _, raw := range detail["timeline"].([]any) {
		event := raw.(map[string]any)
		if event["eventType"] != "case.report" {
			continue
		}
		reports++
		payload := event["payload"].(map[string]any)
		if payload["payloadTruncated"] == true {
			if full > 0 {
				t.Fatal("a newer report was downgraded before an older report")
			}
			downgraded++
		} else {
			if payload["report"].(map[string]any)["evidence"].(map[string]any)["log"] != evidence {
				t.Fatal("retained report lost evidence")
			}
			full++
		}
	}
	wire, err := json.Marshal(detail)
	if err != nil || len(wire) >= 7<<20 || reports != 4+extraReports || downgraded == 0 || full < 4 {
		t.Fatalf("detail bytes=%d, reports=%d, summary=%d, full=%d (%v)", len(wire), reports, downgraded, full, err)
	}
}

func TestCaseColdHistoryReadsReleaseStoreLock(t *testing.T) {
	f := &fixture{t: t, clock: time.Now().UTC(), path: filepath.Join(t.TempDir(), "state.json")}
	cfg := Config{PostgresDSN: pgControlTestDSN(t), StateFile: f.path, AdminToken: ownerToken, Now: f.now,
		AllowedOrigins: []string{"http://localhost:5173"}, AllowInsecureHTTP: true}
	start := func() {
		t.Helper()
		server, err := NewServer(cfg)
		if err != nil {
			t.Fatal(err)
		}
		f.server = server
		f.server.messages.close() // Reconcile explicitly so the test controls the active attempt.
	}
	start()
	t.Cleanup(func() {
		if f.server != nil {
			if err := f.server.Close(); err != nil {
				t.Error(err)
			}
		}
	})
	machine, node, report := f.machine("linux", 4)
	enableM1(f, machine, node, report)
	owner := newAccount(f, "case-cold@example.test", "bootstrap", "")
	project := owner.project("Cold case history")
	scriptRequest(t, owner, "POST", "/api/v1/projects/"+project+"/locations", map[string]any{"machineId": machine, "cwd": "/work"}, 201)
	source := fixtureSession(t, owner, project, machine)
	archive := func(session, text string) {
		t.Helper()
		f.event(machine, node, session, "cold-idle-"+session, "status", map[string]any{"status": "idle"})
		status, body := f.request("POST", "/api/v1/machines/"+machine+"/sessions/"+session+"/events", node, "", map[string]any{"events": []IncomingEvent{
			{EventID: "cold-turn-started-" + session, Type: "status", Data: map[string]any{"status": "running"}},
			{EventID: "cold-question-" + session, Type: "user_message", Text: text},
			{EventID: "cold-turn-finished-" + session, Type: "status", Data: map[string]any{"status": "idle"}},
		}})
		expect(t, status, 200, body)
		scriptRequest(t, owner, "POST", "/api/v1/sessions/"+session+"/archive", map[string]any{}, 200)
		if !f.server.store.state.Sessions[session].eventsLazy {
			t.Fatal("session history was not evicted")
		}
	}
	withColdRead := func(path string, body any, want int) map[string]any {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		pool := f.server.store.pg.pool
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if _, err = tx.Exec(ctx, "LOCK TABLE aib_cp_session_events IN ACCESS EXCLUSIVE MODE"); err != nil {
			t.Fatal(err)
		}
		type result struct {
			status int
			body   map[string]any
		}
		done := make(chan result, 1)
		key := f.key()
		go func() {
			status, body := owner.withKey("POST", path, body, key)
			done <- result{status, body}
		}()
		var waiting, unlocked bool
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if err = pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks
WHERE relation='aib_cp_session_events'::regclass AND mode='AccessShareLock' AND NOT granted)`).Scan(&waiting); err != nil {
				break
			}
			if waiting && f.server.store.mu.TryLock() {
				f.server.store.mu.Unlock()
				unlocked = true
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if rollbackErr := tx.Rollback(ctx); rollbackErr != nil {
			t.Fatal(rollbackErr)
		}
		select {
		case response := <-done:
			if err != nil || !waiting || !unlocked {
				t.Fatalf("%s: waiting for cold events=%v, store.mu available=%v (%v)", path, waiting, unlocked, err)
			}
			expect(t, response.status, want, response.body)
			return response.body
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		return nil
	}
	archive(source, "cold source question")
	handoff := withColdRead("/api/v1/cases/handoff", map[string]any{"sessionId": source, "title": "Read archived source"}, 201)
	id := handoff["case"].(map[string]any)["id"].(string)
	c := reconcileFixture(t, f, id)
	archive(c.LatestSessionID, "cold attempt question")
	taken := withColdRead("/api/v1/cases/"+id+"/takeover", nil, 200)
	manual := taken["session"].(map[string]any)["id"].(string)
	if prompt := f.server.store.state.Sessions[manual].ResidentHandoff; !strings.Contains(prompt, "cold source question") || !strings.Contains(prompt, "cold attempt question") {
		t.Fatal("takeover did not restore the cold histories")
	}
	if err := f.server.Close(); err != nil {
		t.Fatal(err)
	}
	f.server = nil
	start()
	if !f.server.store.state.Sessions[source].eventsLazy {
		t.Fatal("source history was not cold after restart")
	}
	withColdRead("/api/v1/cases/"+id+"/decide", map[string]any{"action": "accept"}, 200)
	events, _, err := f.server.store.pg.loadSessionEvents(context.Background(), source)
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range events {
		if event.Type == "notice" && event.Data["kind"] == "case_completed" && event.Data["caseId"] == id {
			return
		}
	}
	t.Fatal("completion notice was not written to the archived source")
}
