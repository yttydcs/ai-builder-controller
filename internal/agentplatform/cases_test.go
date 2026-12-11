package agentplatform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func caseFixtureMode(source, protocol string) DutyMode {
	return DutyMode{Enabled: true, Protocol: protocol, Objective: "Gather evidence and report.",
		Intake:    []DutyIntakeRule{{SourceKind: "event_source", SourceRef: source, EventTypes: []string{"health.failed"}, Severities: []string{"warning", "error", "critical"}}},
		Identity:  DutyIdentity{CoalesceSeconds: 60, ReopenWindowSeconds: 600},
		Execution: DutyExecution{MaxAttempts: 3, WakeBudgetPerHour: 2, AttemptLeaseSeconds: 90}}
}

func caseFixtureResident(t *testing.T, owner *accountClient, project, machine string, mode DutyMode, extra map[string]any) string {
	t.Helper()
	in := map[string]any{"scope": "project", "projectId": project, "name": "Duty desk", "machineId": machine, "harnessId": "codex", "cwd": "/work", "mode": mode}
	for key, val := range extra {
		in[key] = val
	}
	return residentFixture(t, owner, in)["agent"].(map[string]any)["id"].(string)
}

func caseFixtureSignals(t *testing.T, f *fixture, source string, offset, count int) {
	t.Helper()
	ctx := context.Background()
	err := pgx.BeginFunc(ctx, f.server.messages.pg, func(tx pgx.Tx) error {
		src, err := loadEventSource(ctx, tx, source)
		if err != nil {
			return err
		}
		for i := offset; i < offset+count; i++ {
			severity := "warning"
			switch i % 3 {
			case 1:
				severity = "error"
			case 2:
				severity = "critical"
			}
			_, _, err = f.server.emitEventTx(ctx, tx, src, eventEmitInput{EventType: "health.failed", Summary: "The service is unavailable",
				Severity: severity, DedupKey: fmt.Sprintf("signal-%d", i), subjectKind: "device", subjectID: "service"}, 0, "", f.now())
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < count; i++ {
		if !fixtureDeliver(t, f) {
			t.Fatalf("missing delivery %d", i)
		}
	}
}

func caseFixtureRow(t *testing.T, f *fixture, project string) Case {
	t.Helper()
	row := f.server.messages.pg.QueryRow(context.Background(), "SELECT "+caseFields+" FROM aib_cases WHERE project_id=$1 ORDER BY created_at DESC,id DESC LIMIT 1", project)
	c, err := scanCase(row)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func reconcileFixture(t *testing.T, f *fixture, id string) Case {
	t.Helper()
	if err := f.server.reconcileCase(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	c, err := loadCase(context.Background(), f.server.messages.pg, id, false)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func caseFixtureReport(t *testing.T, f *fixture, machine, node, session string, in caseReportInput, code int) map[string]any {
	t.Helper()
	token := runtimeTokenFor(t, f, machine, node, session)
	status, resp := f.request("POST", "/api/v1/runtime/cases/current/report", token, f.key(), in)
	expect(t, status, code, resp)
	return resp
}

func TestCaseStormDryRunAndManagedRoute(t *testing.T) {
	f, owner, project, machine, _ := nasMessages(t, false)
	source := fixtureSource(t, owner, project, "Signal storm")
	mode := caseFixtureMode(source, incidentProtocol)
	id := caseFixtureResident(t, owner, project, machine, mode, map[string]any{"openSession": true})
	routeList := scriptRequest(t, owner, "GET", "/api/v1/messages/routes?projectId="+project, nil, 200)["routes"].([]any)
	if len(routeList) != 1 {
		t.Fatal(routeList)
	}
	route := routeList[0].(map[string]any)
	if route["managedByAgentId"] != id || route["managedModeVersion"] != float64(1) {
		t.Fatal(route)
	}
	path := "/api/v1/messages/routes/" + route["id"].(string)
	for _, method := range []string{"PATCH", "DELETE"} {
		res := scriptRequest(t, owner, method, path, map[string]any{"name": "Override"}, 409)
		if res["error"].(map[string]any)["code"] != "MANAGED_ROUTE_READ_ONLY" {
			t.Fatal(res)
		}
	}
	rename := scriptRequest(t, owner, "PATCH", residentAPI+"/"+id, map[string]any{"name": "New frontdesk"}, 200)
	frontID := rename["agent"].(map[string]any)["activeSessionId"].(string)
	if f.server.store.state.Sessions[frontID].Session.Title != "New frontdesk" {
		t.Fatal(rename)
	}
	caseFixtureSignals(t, f, source, 0, 1)
	c := reconcileFixture(t, f, caseFixtureRow(t, f, project).ID)
	if c.AttemptSeq != 1 || c.Status != "running" || c.LatestSessionID == "" {
		t.Fatal(c)
	}
	caseFixtureSignals(t, f, source, 1, 29)
	c = caseFixtureRow(t, f, project)
	if c.Occurrences != 30 || c.Severity != "critical" || c.AttemptSeq != 1 || len(c.wakeHistory) != 1 || len(f.server.store.state.Sessions[frontID].Inbox) != 0 {
		t.Fatal(c)
	}
	pathCase := "/api/v1/cases/" + c.ID
	detail := scriptRequest(t, owner, "GET", pathCase, nil, 200)
	timeline := detail["timeline"].([]any)
	signals := 0
	for _, raw := range timeline {
		if raw.(map[string]any)["eventType"] == "case.signal" {
			signals++
		}
	}
	if signals != 30 {
		t.Fatalf("got %d timeline signals", signals)
	}
	dry := func() map[string]any {
		return scriptRequest(t, owner, "POST", "/api/v1/cases/dry-run", map[string]any{"scope": "project", "projectId": project, "agentId": id, "mode": mode}, 200)
	}
	replay := dry()
	if replay["scannedEvents"] != float64(30) || replay["matchedEvents"] != float64(30) || replay["casesCreated"] != float64(1) ||
		replay["mergedOccurrences"] != float64(29) || replay["estimatedWakes"] != float64(1) || replay["humanInterrupts"] != float64(1) {
		t.Fatal(replay)
	}
	if after := caseFixtureRow(t, f, project); c.Version != after.Version || c.Occurrences != after.Occurrences {
		t.Fatalf("dry run mutated the case: before %d, after %d", c.Version, after.Version)
	}
	res := scriptRequest(t, owner, "GET", residentAPI+"?projectId="+project, nil, 200)["agents"].([]any)[0].(map[string]any)
	if res["openCaseCount"] != float64(1) || res["waitingHumanCaseCount"] != float64(0) {
		t.Fatal(res)
	}
	scriptRequest(t, owner, "PATCH", residentAPI+"/"+id, map[string]any{"mode": nil}, 200)
	r := scriptRequest(t, owner, "GET", path, nil, 200)["route"].(map[string]any)
	if r["enabled"] != false || r["managedModeVersion"] != float64(2) {
		t.Fatal(r)
	}
	scriptRequest(t, owner, "POST", residentAPI+"/"+id+"/delete", map[string]any{}, 200)
	scriptRequest(t, owner, "GET", path, nil, 404)
	scriptRequest(t, owner, "GET", pathCase, nil, 200)
}

func TestCaseAttemptsRecoverAndInheritReadOnly(t *testing.T) {
	f, owner, project, machine, node := nasMessages(t, false)
	source := fixtureSource(t, owner, project, "Incident")
	mode := caseFixtureMode(source, incidentProtocol)
	device := createPrivateProfile(t, owner, "device-resources", "device", map[string]any{"name": "Service", "type": "http", "endpoint": "https://service.example.test"})
	id := caseFixtureResident(t, owner, project, machine, mode, map[string]any{"boundDevices": []map[string]string{{"deviceId": device, "mode": "allow"}}})
	caseFixtureSignals(t, f, source, 0, 1)
	c := reconcileFixture(t, f, caseFixtureRow(t, f, project).ID)
	first := c.LatestSessionID
	token := runtimeTokenFor(t, f, machine, node, first)
	status, data := f.request("GET", "/api/v1/runtime/devices", token, "", nil)
	expect(t, status, 200, data)
	devices := data["devices"].([]any)
	if len(devices) != 1 || devices[0].(map[string]any)["mode"] != "read_only" {
		t.Fatal(devices)
	}
	status, data = f.request("POST", "/api/v1/runtime/devices/"+device+"/exec", token, f.key(), map[string]any{"method": "POST", "path": "/mutate"})
	expect(t, status, 403, data)
	if data["error"].(map[string]any)["code"] != "DEVICE_READ_ONLY" {
		t.Fatal(data)
	}
	f.event(machine, node, first, "case-try-error", "status", map[string]any{"status": "error"})
	c = reconcileFixture(t, f, c.ID)
	if c.Status != "ready" || c.leaseToken != "" || c.NextWakeAt == nil || c.NextWakeAt.Sub(f.now()) != time.Minute ||
		f.server.store.state.Sessions[first].Session.ArchivedAt == nil {
		t.Fatal(c)
	}
	f.setClock(f.now().Add(time.Minute))
	f.server.store.state.Machines[machine].Machine.LastSeen = f.now()
	c = reconcileFixture(t, f, c.ID)
	second := c.LatestSessionID
	if c.AttemptSeq != 2 || second == "" || second == first || c.AgentID != id {
		t.Fatal(c)
	}
	r := f.server.store.state.Sessions[second]
	if r.Session.CaseID != c.ID || r.Session.CaseAttempt != 2 || r.Session.CaseRole != "worker" || len(r.Inbox) != 1 || !strings.Contains(r.Inbox[0].Text, "aib case report") {
		t.Fatal(r.Session)
	}
	token = runtimeTokenFor(t, f, machine, node, second)
	f.setClock(f.now().Add(91 * time.Second))
	status, data = f.request("POST", "/api/v1/runtime/cases/current/report", token, f.key(), caseReportInput{Outcome: "resolved", Summary: "Late"})
	expect(t, status, 409, data)
	c = reconcileFixture(t, f, c.ID)
	if c.Status != "ready" || c.NextWakeAt == nil || !c.NextWakeAt.After(f.now().Add(50*time.Minute)) ||
		f.server.store.state.Sessions[second].Session.ArchivedAt == nil {
		t.Fatal(c)
	}
}

func TestCaseHandoffReviewerFilteringAndTakeover(t *testing.T) {
	f, owner, project, machine, node := nasMessages(t, false)
	original := fixtureSession(t, owner, project, machine)
	sourceToken := runtimeTokenFor(t, f, machine, node, original)
	device := createPrivateProfile(t, owner, "device-resources", "device", map[string]any{"name": "Service", "type": "http", "endpoint": "https://service.example.test"})
	agent := residentFixture(t, owner, map[string]any{"name": "Review duty", "projectId": project, "machineId": machine,
		"harnessId": "codex", "cwd": "/work", "boundDevices": []map[string]string{{"deviceId": device, "mode": "allow"}}})["agent"].(map[string]any)["id"].(string)
	body := map[string]any{"title": "Fix focus", "objective": "Keep the original focus", "reviewerHarnessId": "codex", "agentId": agent}
	status, resp := f.request("POST", "/api/v1/runtime/cases/handoff", sourceToken, f.key(), body)
	expect(t, status, 201, resp)
	id := resp["case"].(map[string]any)["id"].(string)
	path := "/api/v1/cases/" + id
	notice := false
	for _, e := range f.server.store.state.Sessions[original].Events {
		if e.Type == "notice" && e.Data["kind"] == "case_handoff" && e.Data["caseId"] == id {
			notice = true
		}
	}
	if !notice {
		t.Fatal("missing source handoff notice")
	}
	c := reconcileFixture(t, f, id)
	worker := f.server.store.state.Sessions[c.LatestSessionID].Session
	if !worker.Worktree || worker.ParentSessionID != original || worker.CaseRole != "worker" {
		t.Fatal(worker)
	}
	caseFixtureReport(t, f, machine, node, worker.ID, caseReportInput{Outcome: "candidate_ready", Summary: "Candidate is ready"}, 200)
	c = reconcileFixture(t, f, id)
	reviewer := f.server.store.state.Sessions[c.LatestSessionID].Session
	if reviewer.CaseRole != "reviewer" || reviewer.ID == worker.ID || !reviewer.Worktree || reviewer.AutoApprove {
		t.Fatal(reviewer)
	}
	reviewerToken := runtimeTokenFor(t, f, machine, node, reviewer.ID)
	status, devices := f.request("GET", "/api/v1/runtime/devices", reviewerToken, "", nil)
	expect(t, status, 200, devices)
	if list := devices["devices"].([]any); len(list) != 1 || list[0].(map[string]any)["mode"] != "read_only" {
		t.Fatal(devices)
	}
	report := caseReportInput{Outcome: "review_blocking", Summary: "Reviewer suggestions", Findings: []CaseFinding{
		{Category: "correctness", Claim: "Possible stale data", Reproduction: " \t"},
		{Category: "defensive_suggestion", Claim: "Add a global lock", Reproduction: "Speculation"},
	}}
	resp = caseFixtureReport(t, f, machine, node, reviewer.ID, report, 200)
	wire := resp["case"].(map[string]any)
	latest := wire["latestReport"].(map[string]any)
	if wire["status"] != "awaiting_accept" || wire["reviewRound"] != float64(0) || wire["attemptSeq"] != float64(2) || latest["outcome"] != "review_clean" ||
		len(latest["advisoryFindings"].([]any)) != 2 || len(latest["blockingFindings"].([]any)) != 0 {
		t.Fatal(wire)
	}
	scriptRequest(t, owner, "POST", path+"/decide", map[string]any{"action": "accept", "expectedVersion": 1}, 409)
	viewer := newAccount(f, "case-viewer@example.test", "register", owner.invite(project, "viewer", ""))
	scriptRequest(t, viewer, "GET", path, nil, 200)
	scriptRequest(t, viewer, "POST", path+"/decide", map[string]any{"action": "close"}, 403)
	taken := scriptRequest(t, owner, "POST", path+"/takeover", nil, 200)
	manual := taken["session"].(map[string]any)
	if manual["caseId"] != id || manual["caseRole"] != nil || manual["id"] == reviewer.ID || taken["case"].(map[string]any)["status"] != "waiting_human" {
		t.Fatal(taken)
	}
	closed := scriptRequest(t, owner, "POST", path+"/decide", map[string]any{"action": "accept", "expectedVersion": taken["case"].(map[string]any)["version"]}, 200)
	if closed["case"].(map[string]any)["status"] != "closed" {
		t.Fatal(closed)
	}
}

func TestCaseJudgeFilesAndOfflineFallback(t *testing.T) {
	f, owner, project, machine, node := nasMessages(t, false)
	original := fixtureSession(t, owner, project, machine)
	handoff := scriptRequest(t, owner, "POST", "/api/v1/cases/handoff", map[string]any{
		"sessionId": original, "title": "Judge baseline", "judgePaths": []string{"**/*_test.go"}, "autonomyLevel": "L2",
	}, 201)["case"].(map[string]any)
	c := reconcileFixture(t, f, handoff["id"].(string))
	res := caseFixtureReport(t, f, machine, node, c.LatestSessionID, caseReportInput{Outcome: "candidate_ready", Summary: "Changed a judge file",
		ModifiedFiles: []string{"internal/example_test.go"}}, 200)["case"].(map[string]any)
	if res["status"] != "waiting_human" || res["latestReport"].(map[string]any)["judgeModified"] != true {
		t.Fatal(res)
	}

	var sent atomic.Int32
	var last atomic.Value
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body channelMessage
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			w.WriteHeader(400)
			return
		}
		last.Store(body.Text)
		sent.Add(1)
		w.WriteHeader(204)
	}))
	defer hook.Close()
	source := fixtureSource(t, owner, project, "Offline")
	channel := fixtureChannel(t, owner, project, map[string]any{"webhookUrl": hook.URL}, false, true)["id"].(string)
	mode := caseFixtureMode(source, incidentProtocol)
	mode.Execution.FallbackChannelID, mode.Execution.FallbackTimeoutSeconds = channel, 60
	caseFixtureResident(t, owner, project, machine, mode, nil)
	f.setClock(f.now().Add(time.Second))
	caseFixtureSignals(t, f, source, 0, 2)
	c = caseFixtureRow(t, f, project)
	if c.Occurrences != 2 {
		t.Fatal(c)
	}
	f.server.store.state.Machines[machine].Machine.LastSeen = f.now().Add(-time.Minute)
	c = reconcileFixture(t, f, c.ID)
	if c.AttemptSeq != 1 || c.LatestSessionID != "" || c.Status != "ready" {
		t.Fatal(c)
	}
	f.setClock(f.now().Add(59 * time.Second))
	if err := f.server.sendDueCaseAlerts(context.Background()); err != nil || sent.Load() != 0 {
		t.Fatal(err, sent.Load())
	}
	f.setClock(f.now().Add(time.Second))
	for i := 0; i < 2; i++ {
		if err := f.server.sendDueCaseAlerts(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	c = caseFixtureRow(t, f, project)
	message, _ := last.Load().(string)
	if sent.Load() != 1 || c.FallbackSentAt == nil || c.AttemptSeq != 1 ||
		!strings.Contains(message, c.Title) || !strings.Contains(message, "2 occurrences") || !strings.Contains(message, "Snapshot:") {
		t.Fatal(c, message, sent.Load())
	}
}

func TestFrontdeskAutomaticRollover(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 5)
	enableM1(f, machine, node, report)
	owner := newAccount(f, "frontdesk-rollover@example.test", "bootstrap", "")
	created := residentFixture(t, owner, map[string]any{"name": "Desk", "machineId": machine, "cwd": "/work", "harnessId": "codex", "openSession": true})
	agent := created["agent"].(map[string]any)["id"].(string)
	first := created["session"].(map[string]any)["id"].(string)
	f.event(machine, node, first, "rollover-idle", "status", map[string]any{"status": "idle"})
	st := &f.server.store.state
	st.Sessions[first].Session.ContextUsage = &SessionContextUsage{UsedTokens: 80, ContextWindow: 100}
	st.Sessions[first].Session.Status = "running"
	scriptRequest(t, owner, "POST", "/api/v1/sessions/"+first+"/messages", map[string]any{"text": "Keep this pending batch", "queueIfBusy": true}, 202)
	f.event(machine, node, first, "rollover-inbox-idle", "status", map[string]any{"status": "idle"})
	st = &f.server.store.state
	a := st.ResidentAgents[agent]
	second := a.ActiveSessionID
	if a.Epoch != 2 || second == first || st.Sessions[first].Session.ArchivedAt == nil || len(st.Sessions[second].Inbox) != 1 {
		t.Fatal(a, st.Sessions[second].Inbox)
	}
	for i := 0; i < 3; i++ {
		a = st.ResidentAgents[agent]
		st.Sessions[a.ActiveSessionID].Session.Status = "error"
		scriptRequest(t, owner, "POST", residentAPI+"/"+agent+"/ensure-session", map[string]any{}, 200)
		st = &f.server.store.state
	}
	a = st.ResidentAgents[agent]
	if a.Epoch != 4 || len(a.AutoErrorRollovers) != 2 {
		t.Fatal(a)
	}
	f.setClock(f.now().Add(15 * time.Minute))
	st.Machines[machine].Machine.LastSeen = f.now()
	scriptRequest(t, owner, "POST", residentAPI+"/"+agent+"/ensure-session", map[string]any{}, 200)
	if epoch := f.server.store.state.ResidentAgents[agent].Epoch; epoch != 5 {
		t.Fatal(epoch)
	}
}

func TestCaseSnapshotVerifyObservationAndReopen(t *testing.T) {
	f, owner, project, machine, node := nasMessages(t, false)
	src := fixtureSource(t, owner, project, "Observation signals")
	snapshot := newScriptFixture(t, owner, map[string]any{"projectId": project, "machineId": machine})
	verify := newScriptFixture(t, owner, map[string]any{"projectId": project, "machineId": machine})
	mode := caseFixtureMode(src, incidentProtocol)
	mode.Identity.CoalesceSeconds = 0
	mode.Execution.SnapshotScriptID = snapshot
	mode.Acceptance = DutyAcceptance{VerifyScriptID: verify, AutonomyLevel: "L2", ObserveSeconds: 120}
	agent := caseFixtureResident(t, owner, project, machine, mode, nil)
	caseFixtureSignals(t, f, src, 0, 1)
	ctx := context.Background()
	db := f.server.messages.pg
	setScript := func(id, status string) {
		t.Helper()
		if _, err := db.Exec(ctx, "UPDATE aib_script_runs SET status=$2,finished_at=$3 WHERE id=$1", id, status, f.now()); err != nil {
			t.Fatal(err)
		}
	}
	c := reconcileFixture(t, f, caseFixtureRow(t, f, project).ID)
	if c.Phase != "snapshot" || c.SnapshotRunID == "" || c.AttemptSeq != 0 || c.pin.ScriptID != verify || c.pin.ScriptVersion != 1 {
		t.Fatal(c)
	}
	firstRun := c.SnapshotRunID
	c = reconcileFixture(t, f, c.ID)
	if c.SnapshotRunID != firstRun || c.AttemptSeq != 0 {
		t.Fatal(c)
	}
	if _, err := db.Exec(ctx, "INSERT INTO aib_script_run_logs(run_id,seq,stream,chunk,created_at) VALUES($1,1,'stdout','probe evidence',$2)", firstRun, f.now()); err != nil {
		t.Fatal(err)
	}
	setScript(firstRun, "succeeded")
	c = reconcileFixture(t, f, c.ID)
	c = reconcileFixture(t, f, c.ID)
	if c.Phase != "diagnose" || c.AttemptSeq != 1 || c.LatestSessionID == "" {
		t.Fatal(c)
	}
	rec := f.server.store.state.Sessions[c.LatestSessionID]
	if len(rec.Inbox) != 1 || !strings.Contains(rec.Inbox[0].Text, "probe evidence") {
		t.Fatal(rec.Inbox)
	}
	caseFixtureReport(t, f, machine, node, c.LatestSessionID, caseReportInput{Outcome: "resolved", Summary: "Service recovered"}, 200)
	c = reconcileFixture(t, f, c.ID)
	if c.Status != "verifying" || c.VerifyRunID == "" {
		t.Fatal(c)
	}
	setScript(c.VerifyRunID, "succeeded")
	c = reconcileFixture(t, f, c.ID)
	if c.Status != "observing" || c.ObserveUntil == nil {
		t.Fatal(c)
	}
	caseFixtureSignals(t, f, src, 1, 1)
	c = caseFixtureRow(t, f, project)
	a := f.server.store.state.ResidentAgents[agent]
	if c.Status != "ready" || c.ReopenCount != 1 || c.Occurrences != 2 || c.mode.Acceptance.AutonomyLevel != "L1" ||
		a.Mode.Acceptance.AutonomyLevel != "L1" || a.ModeVersion != 2 {
		t.Fatal(c, a)
	}
	if err := f.server.flushResidentMessageChanges(ctx); err != nil {
		t.Fatal(err)
	}
	var level string
	if err := db.QueryRow(ctx, "SELECT mode->'acceptance'->>'autonomyLevel' FROM aib_duty_modes WHERE agent_id=$1 AND version=2", agent).Scan(&level); err != nil || level != "L1" {
		t.Fatal(level, err)
	}
	path := "/api/v1/cases/" + c.ID + "/decide"
	scriptRequest(t, owner, "POST", path, map[string]any{"action": "close"}, 200)
	caseFixtureSignals(t, f, src, 2, 1)
	reopened := caseFixtureRow(t, f, project)
	if reopened.ID != c.ID || reopened.ReopenCount != 2 || reopened.Occurrences != 3 || reopened.Status != "ready" {
		t.Fatal(reopened)
	}
	scriptRequest(t, owner, "POST", path, map[string]any{"action": "close"}, 200)
	f.advance(601 * time.Second)
	caseFixtureSignals(t, f, src, 3, 1)
	if newCase := caseFixtureRow(t, f, project); newCase.ID == c.ID || newCase.Occurrences != 1 {
		t.Fatal(newCase)
	}
}

func TestCaseFeishuThreadAndArchivedChildFallback(t *testing.T) {
	f, owner, project, machine, node := nasMessages(t, false)
	created := residentFixture(t, owner, map[string]any{"projectId": project, "name": "Feishu frontdesk", "machineId": machine, "harnessId": "codex", "cwd": "/work", "openSession": true})
	agent := created["agent"].(map[string]any)["id"].(string)
	front := created["session"].(map[string]any)["id"].(string)
	child := fixtureSession(t, owner, project, machine)
	f.event(machine, node, child, "case-feishu-idle", "status", map[string]any{"status": "idle"})
	childSession := &f.server.store.state.Sessions[child].Session
	childSession.ParentSessionID = front
	childSession.DelegationDepth = 1
	scriptRequest(t, owner, "POST", "/api/v1/sessions/"+child+"/archive", map[string]any{}, 200)
	wire := scriptRequest(t, owner, "POST", "/api/v1/channels", map[string]any{
		"name": "Incident Feishu", "provider": "feishu", "projectId": project, "inboundEnabled": true,
		"config": map[string]any{"appId": "cli_fixture", "appSecret": "fixture-secret", "streamMode": true},
	}, 201)["channel"].(map[string]any)
	ctx := context.Background()
	db := f.server.messages.pg
	channel, err := loadMessageChannel(ctx, db, wire["id"].(string), false)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := f.server.channelConfiguration(channel)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(ctx, `INSERT INTO aib_conversation_links(channel_id,thread_key,session_id,app_id,created_at)
VALUES($1,'om_archived_child',$2,$3,$4)`, channel.ID, child, cfg.AppID, f.now()); err != nil {
		t.Fatal(err)
	}
	dispatch := f.server.feishuMessageDispatcher(channel, cfg)
	reply := func(id, parent string) {
		t.Helper()
		if _, err := dispatch.Do(ctx, []byte(feishuMessageFixture("ou_external", id, parent, "", "p2p", "Fresh evidence"))); err != nil {
			t.Fatal(err)
		}
		if !fixtureDeliver(t, f) {
			t.Fatal("reply was not queued")
		}
	}
	reply("om_to_front", "om_archived_child")
	inbox := f.server.store.state.Sessions[front].Inbox
	if len(inbox) != 1 || !strings.Contains(inbox[0].Text, child) {
		t.Fatal(inbox)
	}
	scriptRequest(t, owner, "PATCH", residentAPI+"/"+agent, map[string]any{"mode": DutyMode{Enabled: true, Protocol: incidentProtocol}}, 200)
	reply("om_to_case", "om_archived_child")
	first := caseFixtureRow(t, f, project)
	if first.AgentID != agent || first.OriginRef != child || first.Occurrences != 1 {
		t.Fatal(first)
	}
	reply("om_linked_case", "om_to_case")
	updated := caseFixtureRow(t, f, project)
	if updated.ID != first.ID || updated.Occurrences != 2 || len(f.server.store.state.Sessions[front].Inbox) != 1 {
		t.Fatal(updated)
	}
}

func TestCaseReportInspectsPinnedWorktreeThroughNode(t *testing.T) {
	f, owner, project, machine, node := nasMessages(t, false)
	source := fixtureSession(t, owner, project, machine)
	wire := scriptRequest(t, owner, "POST", "/api/v1/cases/handoff", map[string]any{
		"sessionId": source, "title": "Check the candidate branch", "judgePaths": []string{"**/*_test.go"}, "autonomyLevel": "L2",
	}, 201)["case"].(map[string]any)
	c := reconcileFixture(t, f, wire["id"].(string))
	session := c.LatestSessionID
	base := strings.Repeat("a", 40)
	branch := "aib/" + session
	f.event(machine, node, session, "case-git-ready", "worktree_ready", map[string]any{
		"cwd": "/work/.aib-worktrees/" + session, "branch": branch, "baseCommit": base,
	})
	token := runtimeTokenFor(t, f, machine, node, session)
	key := f.key()
	type result struct {
		status int
		body   map[string]any
	}
	report := make(chan result, 1)
	go func() {
		status, body := f.request("POST", "/api/v1/runtime/cases/current/report", token, key,
			caseReportInput{Outcome: "candidate_ready", Summary: "Branch is ready", CandidateBranch: branch})
		report <- result{status, body}
	}()
	deadline := time.Now().Add(5 * time.Second)
	var check Command
	for time.Now().Before(deadline) && check.ID == "" {
		f.server.store.mu.Lock()
		for _, cr := range f.server.store.state.Commands {
			if cr.Command.Type == "git_diff" {
				check = cr.Command
				break
			}
		}
		f.server.store.mu.Unlock()
		if check.ID == "" {
			time.Sleep(5 * time.Millisecond)
		}
	}
	if check.ID == "" {
		t.Fatal("no Node Git command for the candidate")
	}
	if check.SessionID != "" || check.MachineID != machine {
		t.Fatalf("git_diff must target machine %s with an empty SessionID, got machine=%q session=%q", machine, check.MachineID, check.SessionID)
	}
	payload := check.Payload
	bases, ok := payload["caseBases"].(map[string]string)
	if !ok || bases["."] != base || payload["candidateBranch"] != branch {
		t.Fatal(payload)
	}
	status, body := f.request("POST", "/api/v1/machines/"+machine+"/commands/"+check.ID+"/result", node, "", map[string]any{
		"ok": true, "gitDiff": map[string]any{"baselineChanges": []string{"internal/baseline_test.go"}, "reportedBaselineFiles": []string{}, "candidateCommit": strings.Repeat("b", 40)},
	})
	expect(t, status, 200, body)
	select {
	case done := <-report:
		expect(t, done.status, 200, done.body)
		row := done.body["case"].(map[string]any)
		if row["status"] != "waiting_human" || row["baseCommit"] != base || row["latestReport"].(map[string]any)["judgeModified"] != true {
			t.Fatal(row)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("case report timed out after the Node result")
	}
}

func TestCaseGitCheckTimeoutRetiresBoundWorkerCommand(t *testing.T) {
	f, cluster := clusterFixture(t)
	const worker = "worker-case-git"
	clusterFakeWorker(t, f, cluster, worker)
	status, body := poolRequest(f.owner, "POST", "/api/v1/sessions", map[string]any{
		"machineId": cluster, "harnessId": "codex", "cwd": "/workspace", "title": "Case Git worktree",
	})
	expect(t, status, 201, body)

	s := f.f.server
	s.store.mu.Lock()
	source := *s.store.state.Sessions[body["id"].(string)]
	instance := s.store.state.Machines[worker].Machine.InstanceID
	s.store.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := s.requestCaseGitCheck(ctx, &source, map[string]any{"cwd": source.Session.Cwd}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("judge check returned %v, want deadline exceeded", err)
	}
	s.store.mu.Lock()
	waiters := len(s.diffWaiters)
	s.store.mu.Unlock()
	if waiters != 0 {
		t.Fatalf("timed-out judge check left %d waiter(s)", waiters)
	}

	raw, err := os.ReadFile(f.f.path)
	if err != nil {
		t.Fatal(err)
	}
	var persisted state
	if err := json.Unmarshal(raw, &persisted); err != nil {
		t.Fatal(err)
	}
	for _, c := range persisted.Commands {
		if c.Command.Type != "git_diff" {
			continue
		}
		if c.Command.SessionID != "" || c.Command.MachineID != worker || c.InstanceID != instance {
			t.Fatalf("git_diff identity machine=%q instance=%q session=%q, want machine=%q instance=%q and empty session",
				c.Command.MachineID, c.InstanceID, c.Command.SessionID, worker, instance)
		}
		if !c.Retired || c.Result != nil {
			t.Fatalf("persisted git_diff after timeout has retired=%t result=%v", c.Retired, c.Result)
		}
		return
	}
	t.Fatal("no persisted git_diff command for the bound worker")
}
