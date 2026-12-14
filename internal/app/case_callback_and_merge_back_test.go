package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control/sessions"
	"github.com/ai-builder/controller/internal/control/workspaces"
	"github.com/ai-builder/controller/internal/kernel"
	"github.com/ai-builder/controller/internal/testkit"
)

func TestCaseCallbackFormattingAndReceipt(t *testing.T) {
	rootCode := kernel.Case{
		State: kernel.State{
			CaseCard: kernel.CaseCard{
				ID:                "case_abc123",
				Title:             "修复登录态刷新",
				Status:            "succeeded",
				Attempt:           1,
				IntegrationBranch: "aib/case-case_abc123",
				CandidateCommit:   strings.Repeat("a", 40),
			},
			WorkspaceID: "ws_1",
			Candidate:   strings.Repeat("a", 40),
			Children: map[string]kernel.ChildSettled{
				"case_c1": {Status: "succeeded"},
				"case_c2": {Status: "succeeded"},
			},
		},
		ProtocolID: "software-deliver/v1",
		Snapshot:   kernel.ProtocolSnapshot{Code: true},
	}

	receipt, ok := caseCallbackReceipt(rootCode)
	if !ok || receipt != "case_cb_case_abc123_succeeded" {
		t.Fatalf("unexpected receipt: %q %v", receipt, ok)
	}
	text := formatCaseCallback(rootCode)
	for _, want := range []string{"修复登录态刷新", "aib/case-case_abc123", "aib case merge-back case_abc123", "ORIGIN_DIRTY", "MERGE_CONFLICT", "已完成 2/2"} {
		if !strings.Contains(text, want) {
			t.Fatalf("callback text missing %q:\n%s", want, text)
		}
	}
	rawAttrs, err := caseCallbackAttributes(rootCode)
	if err != nil {
		t.Fatal(err)
	}
	var attrs map[string]any
	if err := json.Unmarshal(rawAttrs, &attrs); err != nil {
		t.Fatal(err)
	}
	if attrs["kind"] != "case_callback" || attrs["caseId"] != "case_abc123" || attrs["candidateCommit"] != strings.Repeat("a", 40) || attrs["integrationBranch"] != "aib/case-case_abc123" {
		t.Fatalf("unexpected callback attrs: %v", attrs)
	}

	// Already merged back should not tell agent to run merge-back again.
	alreadyMerged := rootCode
	alreadyMerged.MergedBackCommit = strings.Repeat("b", 40)
	if strings.Contains(formatCaseCallback(alreadyMerged), "aib case merge-back") {
		t.Fatalf("already-merged callback should not suggest merge-back: %s", formatCaseCallback(alreadyMerged))
	}

	// Blocked receipt includes attempt number.
	blocked := rootCode
	blocked.Status = "blocked"
	blocked.Attempt = 2
	blocked.QueueReason = "merge_conflict"
	receipt, ok = caseCallbackReceipt(blocked)
	if !ok || receipt != "case_cb_case_abc123_blocked_2" {
		t.Fatalf("unexpected blocked receipt: %q %v", receipt, ok)
	}
	if !strings.Contains(formatCaseCallback(blocked), "merge_conflict") {
		t.Fatalf("blocked callback missing reason: %s", formatCaseCallback(blocked))
	}

	// Waiting human receipt deduplicates per DecisionPacket sequence and includes guidance.
	waiting := rootCode
	waiting.Status = "waiting_human"
	waiting.Packet = &kernel.DecisionPacket{
		ID:          "case_abc123:12",
		ExpectedSeq: 12,
		Reason:      "请确认是否合并候选提交",
		Options: []kernel.Option{
			{ID: "approve", Label: "批准通过"},
			{ID: "reject", Label: "打回修改"},
		},
	}
	receipt, ok = caseCallbackReceipt(waiting)
	if !ok || receipt != "case_cb_case_abc123_wait_12" {
		t.Fatalf("unexpected waiting_human receipt: %q %v", receipt, ok)
	}
	waitText := formatCaseCallback(waiting)
	for _, want := range []string{"正在等待人工决策", "请确认是否合并候选提交", "批准通过 / 打回修改", "事项总览"} {
		if !strings.Contains(waitText, want) {
			t.Fatalf("waiting_human callback text missing %q:\n%s", want, waitText)
		}
	}
	waitAttrsRaw, err := caseCallbackAttributes(waiting)
	if err != nil {
		t.Fatal(err)
	}
	var waitAttrs map[string]any
	if err := json.Unmarshal(waitAttrsRaw, &waitAttrs); err != nil {
		t.Fatal(err)
	}
	if waitAttrs["decisionPacketId"] != "case_abc123:12" || waitAttrs["decisionReason"] != "请确认是否合并候选提交" {
		t.Fatalf("unexpected waiting_human attrs: %v", waitAttrs)
	}

	// Child cases and non-terminal/non-blocked statuses produce no callback receipt.
	child := rootCode
	child.ParentCaseID = "case_parent"
	if _, ok := caseCallbackReceipt(child); ok {
		t.Fatal("child case should not produce callback receipt")
	}
	running := rootCode
	running.Status = "running"
	if _, ok := caseCallbackReceipt(running); ok {
		t.Fatal("running case should not produce callback receipt")
	}
}

func TestParseMergeBackFailure(t *testing.T) {
	p := &casePorts{}

	dirtyOutcome := workspaces.Result{
		OK:    false,
		Error: "dirty",
		Value: json.RawMessage(`{"code":"ORIGIN_DIRTY","details":{"branch":"main"}}`),
	}
	err := p.parseMergeBackFailure(t.Context(), "case_1", dirtyOutcome)
	var prob *contract.Problem
	if !errors.As(err, &prob) || prob.Status != 409 || prob.Code != "ORIGIN_DIRTY" {
		t.Fatalf("expected 409 ORIGIN_DIRTY, got %v", err)
	}

	conflictOutcome := workspaces.Result{
		OK:    false,
		Error: "conflict in main.go",
		Value: json.RawMessage(`{"code":"MERGE_CONFLICT","details":{"conflictFiles":["cmd/main.go"],"branch":"aib/case-case_1","candidateCommit":"` + strings.Repeat("c", 40) + `"}}`),
	}
	err = p.parseMergeBackFailure(t.Context(), "case_1", conflictOutcome)
	if !errors.As(err, &prob) || prob.Status != 409 || prob.Code != "MERGE_CONFLICT" {
		t.Fatalf("expected 409 MERGE_CONFLICT, got %v", err)
	}
	files, ok := prob.Details["conflictFiles"].([]any)
	if !ok || len(files) != 1 || files[0] != "cmd/main.go" {
		t.Fatalf("expected conflictFiles=[cmd/main.go], got %v", prob.Details["conflictFiles"])
	}

	plainOutcome := workspaces.Result{OK: false, Error: "git failed"}
	err = p.parseMergeBackFailure(t.Context(), "case_1", plainOutcome)
	if !errors.As(err, &prob) || prob.Status != 409 || prob.Code != "WORKSPACE_COMMAND_FAILED" {
		t.Fatalf("expected 409 WORKSPACE_COMMAND_FAILED, got %v", err)
	}
}

func TestAppPostgresCaseCallbackRouting(t *testing.T) {
	a, c := serveApp(t, appTestConfig(t, testkit.Postgres(t)))
	c.signIn("bootstrap", "callback@example.test", "")
	node, machine, token := extensionNode(t, c)
	base := "/api/v1/machines/" + machine
	ports := a.caseStore.Notifications.(*casePorts)
	ctx := t.Context()

	// Seed a simple review protocol in personal scope.
	applyBody := `{"scope":{"scope":"personal"},"baseVersion":0,"changes":{"protocols":[` + reviewProtocol + `]}}`
	draft := c.account("/api/v1/automation/apply", applyBody, 202)
	c.account("/api/v1/automation/drafts/"+draft["draftId"].(string)+"/decision", fmt.Sprintf(`{"optionId":"approve","expectedVersion":0,"candidateHash":%q}`, draft["candidateHash"]), 200)

	openSession := func(title string) string {
		t.Helper()
		id := c.account("/api/v1/sessions", fmt.Sprintf(`{"machineId":%q,"harnessId":"codex","cwd":"/workspace","title":%q,"autoApprove":true}`, machine, title), 201)["id"].(string)
		cmd := waitNodeCommand(t, node, base, token, "open")
		node.request("POST", base+"/commands/"+cmd["id"].(string)+"/result", `{"ok":true}`, token, "", 200)
		return id
	}

	// 1. Normal unarchived session receives callback once (idempotent on replay).
	normalSess := openSession("Normal")
	handoff := c.account("/api/v1/cases/handoff", fmt.Sprintf(`{"scope":{"scope":"personal"},"sessionId":%q,"protocolId":"review/v1","title":"Normal Case","objective":"Check"}`, normalSess), 201)
	normalCaseID := handoff["id"].(string)
	c.account("/api/v1/cases/"+normalCaseID+"/cancel", `{"reason":"done"}`, 200)
	require(t, ports.Deliver(ctx, kernel.Effect{CaseID: normalCaseID, Seq: 2, Kind: "notify"}))
	require(t, ports.Deliver(ctx, kernel.Effect{CaseID: normalCaseID, Seq: 2, Kind: "notify"}))
	inbox, err := a.control.Sessions.Inbox(ctx, normalSess, 50)
	require(t, err)
	canceledNormal := 0
	for _, item := range inbox {
		if item.Source == "case_callback" && strings.Contains(item.Text, normalCaseID) && strings.Contains(item.Text, "已取消") {
			canceledNormal++
		}
	}
	if canceledNormal != 1 {
		t.Fatalf("expected exactly 1 canceled callback inbox entry for normal session, got %+v", inbox)
	}

	// 2. Archived session skips callback cleanly.
	archivedSess := openSession("Archived")
	archCase := c.account("/api/v1/cases/handoff", fmt.Sprintf(`{"scope":{"scope":"personal"},"sessionId":%q,"protocolId":"review/v1","title":"Archived Case","objective":"Check"}`, archivedSess), 201)["id"].(string)
	node.request("POST", base+"/sessions/"+archivedSess+"/events", `{"events":[{"eventId":"close_arch","type":"status","data":{"status":"closed"}}]}`, token, "", 200)
	c.account("/api/v1/sessions/"+archivedSess+"/archive", "{}", 200)
	c.account("/api/v1/cases/"+archCase+"/cancel", `{"reason":"canceled"}`, 200)
	require(t, ports.Deliver(ctx, kernel.Effect{CaseID: archCase, Seq: 2, Kind: "notify"}))
	archInbox, err := a.control.Sessions.Inbox(ctx, archivedSess, 50)
	require(t, err)
	for _, item := range archInbox {
		if strings.Contains(item.Text, archCase) && strings.Contains(item.Text, "已取消") {
			t.Fatalf("archived session should skip canceled callback, got %+v", archInbox)
		}
	}

	// 3. ResidentAgent rollover routes callback to current active session, and skips when paused.
	resResp := c.account("/api/v1/resident-agents", fmt.Sprintf(`{"scope":"personal","roleKind":"router","machineId":%q,"name":"DutyBot","harnessId":"codex","cwd":"/workspace","openSession":true}`, machine), 201)
	residentID := resResp["agent"].(map[string]any)["id"].(string)
	oldResSess := resResp["session"].(map[string]any)["id"].(string)
	cmd := waitNodeCommand(t, node, base, token, "open")
	node.request("POST", base+"/commands/"+cmd["id"].(string)+"/result", `{"ok":true}`, token, "", 200)

	// Hand off a case from oldResSess.
	resCaseID := c.account("/api/v1/cases/handoff", fmt.Sprintf(`{"scope":{"scope":"personal"},"sessionId":%q,"protocolId":"review/v1","title":"Resident Case","objective":"Check"}`, oldResSess), 201)["id"].(string)

	// Rollover resident agent to a new active session.
	roll2 := c.account("/api/v1/resident-agents/"+residentID+"/rollover", `{"note":"rotate"}`, 200)
	newResSess := roll2["session"].(map[string]any)["id"].(string)
	if newResSess == oldResSess {
		t.Fatal("expected rollover to create a new session")
	}
	cmd2 := waitNodeCommand(t, node, base, token, "open")
	node.request("POST", base+"/commands/"+cmd2["id"].(string)+"/result", `{"ok":true}`, token, "", 200)

	// Terminate the case and deliver callback -> should land in newResSess!
	c.account("/api/v1/cases/"+resCaseID+"/cancel", `{"reason":"resident_done"}`, 200)
	require(t, ports.Deliver(ctx, kernel.Effect{CaseID: resCaseID, Seq: 2, Kind: "notify"}))
	newInbox, err := a.control.Sessions.Inbox(ctx, newResSess, 50)
	require(t, err)
	hasCanceledCallback := false
	for _, item := range newInbox {
		if item.Source == "case_callback" && strings.Contains(item.Text, resCaseID) && strings.Contains(item.Text, "已取消") {
			hasCanceledCallback = true
		}
	}
	if !hasCanceledCallback {
		t.Fatalf("expected canceled callback routed to new resident session %s, got %+v", newResSess, newInbox)
	}

	// Pause resident agent (enabled=false) and verify callback is skipped.
	pausedCaseID := c.account("/api/v1/cases/handoff", fmt.Sprintf(`{"scope":{"scope":"personal"},"sessionId":%q,"protocolId":"review/v1","title":"Paused Case","objective":"Check"}`, newResSess), 201)["id"].(string)
	_, err = a.state.Exec(ctx, `UPDATE aib_cp_resident_agents SET record=jsonb_set(record,'{enabled}','false'::jsonb) WHERE id=$1`, residentID)
	require(t, err)
	beforePauseCount := len(newInbox)
	c.account("/api/v1/cases/"+pausedCaseID+"/cancel", `{"reason":"paused"}`, 200)
	require(t, ports.Deliver(ctx, kernel.Effect{CaseID: pausedCaseID, Seq: 2, Kind: "notify"}))
	afterPauseInbox, err := a.control.Sessions.Inbox(ctx, newResSess, 50)
	require(t, err)
	for _, item := range afterPauseInbox {
		if strings.Contains(item.Text, pausedCaseID) {
			t.Fatalf("paused resident agent should not receive callbacks for %s, got %+v", pausedCaseID, afterPauseInbox)
		}
	}
	if len(afterPauseInbox) > beforePauseCount {
		t.Fatalf("paused resident agent inbox grew unexpectedly from %d to %d", beforePauseCount, len(afterPauseInbox))
	}
	var pausedReceipt bool
	require(t, a.state.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_session_receipts WHERE session_id=$1 AND kind='inbox' AND receipt_id=$2)`, newResSess, "case_cb_"+pausedCaseID+"_canceled").Scan(&pausedReceipt))
	if pausedReceipt {
		t.Fatalf("paused resident agent should not have received canceled callback receipt for %s", pausedCaseID)
	}

	// 4. Sessionless case publishes platform event once (idempotent).
	sessionlessID := c.account("/api/v1/cases", `{"scope":{"scope":"personal"},"protocolId":"review/v1","title":"Sessionless Case","objective":"Direct"}`, 201)["id"].(string)
	c.account("/api/v1/cases/"+sessionlessID+"/cancel", `{"reason":"manual"}`, 200)
	require(t, ports.Deliver(ctx, kernel.Effect{CaseID: sessionlessID, Seq: 2, Kind: "notify"}))
	require(t, ports.Deliver(ctx, kernel.Effect{CaseID: sessionlessID, Seq: 2, Kind: "notify"}))
	var eventCount int
	require(t, a.state.QueryRow(ctx, `SELECT count(*) FROM aib_events WHERE id=$1 AND event_type='case.canceled'`, "event_case_cb_"+sessionlessID+"_canceled").Scan(&eventCount))
	if eventCount != 1 {
		t.Fatalf("expected 1 platform event for sessionless case, got %d", eventCount)
	}
	_ = sessions.InboxEntry{}
}

func TestAppPostgresCaseMergeBack(t *testing.T) {
	a, c := serveApp(t, appTestConfig(t, testkit.Postgres(t)))
	c.signIn("bootstrap", "mergeback@example.test", "")
	node, machine, token := extensionNode(t, c)
	base := "/api/v1/machines/" + machine
	ctx := t.Context()

	projID := c.account("/api/v1/projects", fmt.Sprintf(`{"name":"MergeBackProj","templateId":"software","initialLocations":[{"machineId":%q,"cwd":"/workspace","mode":"attached"}]}`, machine), 201)["id"].(string)
	w := c.account("/api/v1/workspaces", fmt.Sprintf(`{"name":"Main","kind":"main","projectId":%q,"machineId":%q,"path":"/workspace"}`, projID, machine), 201)
	wsID := w["workspace"].(map[string]any)["id"].(string)
	node.request("POST", base+"/commands/"+w["commandId"].(string)+"/result", fmt.Sprintf(`{"ok":true,"workspaceResult":{"id":%q,"kind":"main","path":"/workspace","repos":[]}}`, wsID), token, "", 200)

	// Open a non-worker interactive session for runtime merge-back verification.
	sessID := c.account("/api/v1/sessions", fmt.Sprintf(`{"machineId":%q,"projectId":%q,"workspaceId":%q,"harnessId":"codex","cwd":"/workspace","title":"Owner"}`, machine, projID, wsID), 201)["id"].(string)
	openCmd := waitNodeCommand(t, node, base, token, "open")
	node.request("POST", base+"/commands/"+openCmd["id"].(string)+"/result", `{"ok":true}`, token, "", 200)
	sessToken := openCmd["payload"].(map[string]any)["sessionToken"].(string)

	// Create a software-deliver/v1 case and transition its projection to succeeded code case with candidate commit.
	created := c.account("/api/v1/cases", fmt.Sprintf(`{"scope":{"scope":"project","id":%q},"protocolId":"software-deliver/v1","workspaceId":%q,"title":"Deliver Fix","objective":"Fix bug"}`, projID, wsID), 201)
	caseID := created["id"].(string)
	candidateSHA := strings.Repeat("d", 40)
	beforeSHA := strings.Repeat("a", 40)
	mergedSHA := strings.Repeat("e", 40)
	branch := "aib/case-" + caseID

	loaded, err := kernel.Load(ctx, a.state, caseID, false)
	require(t, err)
	loaded.Status = "succeeded"
	loaded.CompletionReason = "completed"
	loaded.NodeID = "review"
	loaded.IntegrationBranch = branch
	loaded.BaseCommit = beforeSHA
	loaded.Candidate = candidateSHA
	loaded.CandidateCommit = candidateSHA
	loaded.Verified = true
	loaded.Approved = true
	loaded.NextDueAt = nil
	_, err = a.state.Exec(ctx, `UPDATE aib_cases SET status='succeeded',node_id='review',integration_branch=$2,next_due_at=NULL,projection=$3 WHERE id=$1`, caseID, branch, loaded.State)
	require(t, err)

	runMergeBack := func(useRuntime bool, ackBody string, wantStatus int) map[string]any {
		t.Helper()
		type resp struct {
			body map[string]any
		}
		done := make(chan resp, 1)
		go func() {
			defer close(done)
			if useRuntime {
				_, out := node.request("POST", "/api/v1/runtime/cases/"+caseID+"/merge-back", `{"strategy":"ff"}`, sessToken, "faa01021-b7d3-4e68-99bc-1f0e786dd301", wantStatus)
				done <- resp{out}
			} else {
				out := c.account("/api/v1/cases/"+caseID+"/merge-back", `{"strategy":"ff"}`, wantStatus)
				done <- resp{out}
			}
		}()
		cmd := waitNodeCommand(t, node, base, token, "case_merge_back")
		node.request("POST", base+"/commands/"+cmd["id"].(string)+"/result", ackBody, token, "", 200)
		res, ok := <-done
		if !ok {
			t.Fatal("merge-back request goroutine failed")
		}
		return res.body
	}

	// 1. ORIGIN_DIRTY -> 409.
	dirty := runMergeBack(false, `{"ok":false,"error":"dirty","workspaceResult":{"code":"ORIGIN_DIRTY","details":{"branch":"main"}}}`, 409)
	if dirty["error"].(map[string]any)["code"] != "ORIGIN_DIRTY" {
		t.Fatalf("expected ORIGIN_DIRTY, got %v", dirty)
	}

	// 2. MERGE_CONFLICT -> 409 with conflictFiles.
	conf := runMergeBack(false, fmt.Sprintf(`{"ok":false,"error":"conflict","workspaceResult":{"code":"MERGE_CONFLICT","details":{"conflictFiles":["a.go","b.go"],"branch":%q,"candidateCommit":%q}}}`, branch, candidateSHA), 409)
	errObj := conf["error"].(map[string]any)
	if errObj["code"] != "MERGE_CONFLICT" {
		t.Fatalf("expected MERGE_CONFLICT, got %v", conf)
	}
	if len(errObj["conflictFiles"].([]any)) != 2 {
		t.Fatalf("expected 2 conflictFiles, got %v", errObj)
	}

	// 3. Success via runtime endpoint -> 200 + appends case.merged_back.
	okAck := fmt.Sprintf(`{"ok":true,"workspaceResult":{"merged":true,"alreadyMerged":false,"caseId":%q,"workspaceId":%q,"branch":%q,"targetBranch":"main","beforeHead":%q,"headCommit":%q,"candidateCommit":%q,"strategy":"ff"}}`,
		caseID, wsID, branch, beforeSHA, mergedSHA, candidateSHA)
	res := runMergeBack(true, okAck, 200)
	if res["merged"] != true || res["headCommit"] != mergedSHA || res["targetBranch"] != "main" {
		t.Fatalf("unexpected merge-back result: %v", res)
	}

	// Verify Case detail & list expose mergedBackCommit, mergedBackBranch, candidateCommit, integrationBranch.
	_, detail := c.request("GET", "/api/v1/cases/"+caseID, "", "", "", 200)
	detailCase := detail["case"].(map[string]any)
	if detail["mergedBackCommit"] != mergedSHA || detail["mergedBackBranch"] != "main" || detail["candidateCommit"] != candidateSHA || detail["integrationBranch"] != branch {
		t.Fatalf("case detail missing merge-back/candidate fields: %v", detail)
	}
	if detailCase["mergedBackCommit"] != mergedSHA || detailCase["mergedBackBranch"] != "main" || detailCase["candidateCommit"] != candidateSHA || detailCase["integrationBranch"] != branch {
		t.Fatalf("case detail.case missing merge-back/candidate fields: %v", detailCase)
	}
	_, list := c.request("GET", "/api/v1/cases?scope=project&scopeId="+projID, "", "", "", 200)
	items := list["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("expected 1 case in list, got %v", items)
	}
	card := items[0].(map[string]any)
	if card["mergedBackCommit"] != mergedSHA || card["mergedBackBranch"] != "main" || card["candidateCommit"] != candidateSHA || card["integrationBranch"] != branch {
		t.Fatalf("case list card missing merge-back/candidate fields: %v", card)
	}

	// 4. Repeat call returns 200 idempotently without dispatching a Node command.
	again := c.account("/api/v1/cases/"+caseID+"/merge-back", `{}`, 200)
	if again["merged"] != true || again["alreadyMerged"] != true || again["headCommit"] != mergedSHA || again["strategy"] != "already_merged" {
		t.Fatalf("expected idempotent already-merged response, got %v", again)
	}
	_ = sessID
}

func TestAppPostgresCodeCaseClosesWorkerAndReportsNoCapacity(t *testing.T) {
	a, c := serveApp(t, appTestConfig(t, testkit.Postgres(t)))
	c.signIn("bootstrap", "codeclose@example.test", "")
	ctx := t.Context()

	// Enroll a capacity=1 Case-capable Node.
	enroll := c.account("/api/v1/enrollment-tokens", `{"name":"Code Case Node"}`, 201)
	node := &client{testing: t, url: c.url}
	_, enrolled := node.request("POST", "/api/v1/machines/enroll", fmt.Sprintf(`{"name":"Code Case Node","controllerUrl":%q,"instanceId":"inst-code-1","os":"linux","arch":"amd64","version":"1.0.0","capacity":1,"caseExecutionVersion":1,"aibRuntime":true,"cloudSkills":true,"accountSync":true,"scriptExecution":true,"catalogProbe":true,"resourceSync":true,"workspaceRuntime":true,"workspaceProbe":true,"machineSettings":true,"roots":["/workspace"],"harnesses":[{"id":"codex","name":"Codex","protocol":"codex-app-server","available":true}]}`, c.url), enroll["enrollmentToken"].(string), "", 201)
	machine := enrolled["machineId"].(string)
	token := enrolled["nodeToken"].(string)
	base := "/api/v1/machines/" + machine

	projID := c.account("/api/v1/projects", fmt.Sprintf(`{"name":"CodeCloseProj","templateId":"software","initialLocations":[{"machineId":%q,"cwd":"/workspace/app","mode":"attached"}]}`, machine), 201)["id"].(string)
	w := c.account("/api/v1/workspaces", fmt.Sprintf(`{"name":"Main","kind":"main","projectId":%q,"machineId":%q,"path":"/workspace/app"}`, projID, machine), 201)
	wsID := w["workspace"].(map[string]any)["id"].(string)
	node.request("POST", base+"/commands/"+w["commandId"].(string)+"/result", fmt.Sprintf(`{"ok":true,"workspaceResult":{"id":%q,"kind":"main","path":"/workspace/app","repos":[]}}`, wsID), token, "", 200)

	// Start Case 1 (occupies 1/1 slot) and fulfill catalog probe so open is dispatched.
	case1 := c.account("/api/v1/cases", fmt.Sprintf(`{"scope":{"scope":"project","id":%q},"protocolId":"software-deliver/v1","workspaceId":%q,"title":"Code Fix 1","objective":"Implement fix 1"}`, projID, wsID), 201)["id"].(string)
	ports := a.caseStore.Fleet.(*casePorts)
	require(t, a.caseStore.Step(ctx, case1))
	require(t, ports.observe(ctx))
	inspectCmd := waitNodeCommand(t, node, base, token, "inspect")
	node.request("POST", base+"/commands/"+inspectCmd["id"].(string)+"/result", `{"ok":true,"data":{"kind":"catalog","capabilities":{"models":true},"models":[{"id":"gpt-5","configOptions":[]}]}}`, token, "", 200)
	require(t, ports.observe(ctx))

	openCmd := waitNodeCommand(t, node, base, token, "open")
	workerSessID := openCmd["sessionId"].(string)
	openPayload := openCmd["payload"].(map[string]any)
	sessToken := openPayload["sessionToken"].(string)
	caseExecRaw, err := json.Marshal(openPayload["caseExecution"])
	require(t, err)
	node.request("POST", base+"/commands/"+openCmd["id"].(string)+"/result", `{"ok":true}`, token, "", 200)

	// While Case 1 holds the only slot (1/1), Case 2 in the same project must queue with queueReason == "no_capacity"
	// rather than "no_matching_project_location_or_machine".
	case2 := c.account("/api/v1/cases", fmt.Sprintf(`{"scope":{"scope":"project","id":%q},"protocolId":"software-deliver/v1","workspaceId":%q,"title":"Code Fix 2","objective":"Implement fix 2"}`, projID, wsID), 201)["id"].(string)
	require(t, a.caseStore.Step(ctx, case2))
	loaded2, err := kernel.Load(ctx, a.state, case2, false)
	require(t, err)
	if loaded2.Status != "queued" || loaded2.QueueReason != "no_capacity" {
		t.Fatalf("expected Case 2 to queue with no_capacity, got status=%q queueReason=%q", loaded2.Status, loaded2.QueueReason)
	}

	// Simulate Case 1 worktree ready, prompt delivered, report submitted, session idle, and case_diff verified.
	baseSHA := strings.Repeat("1", 40)
	headSHA := strings.Repeat("2", 40)
	var wtPath string
	require(t, a.state.QueryRow(ctx, `SELECT meta->>'expectedWorktreePath' FROM aib_cp_sessions WHERE id=$1`, workerSessID).Scan(&wtPath))
	branch := "aib/case-" + case1
	msgCmd := waitNodeCommand(t, node, base, token, "message")
	node.request("POST", base+"/commands/"+msgCmd["id"].(string)+"/result", `{"ok":true}`, token, "", 200)
	node.request("POST", base+"/sessions/"+workerSessID+"/events", fmt.Sprintf(`{"events":[
		{"eventId":"wt1","type":"worktree_ready","data":{"caseExecution":%s,"cwd":%q,"branch":%q,"baseCommit":%q}},
		{"eventId":"run1","type":"status","data":{"status":"running"}}
	]}`, caseExecRaw, wtPath, branch, baseSHA), token, "", 200)
	require(t, ports.observe(ctx))

	node.request("POST", "/api/v1/runtime/cases/"+case1+"/report", fmt.Sprintf(`{"summary":"implemented","candidateCommit":%q}`, headSHA), sessToken, "7b80cb1f-f3b9-4de7-a6a4-1a3ce4f0e111", 202)
	node.request("POST", base+"/sessions/"+workerSessID+"/events", `{"events":[{"eventId":"idle1","type":"status","data":{"status":"idle"}}]}`, token, "", 200)
	require(t, ports.observe(ctx))

	diffCmd := waitNodeCommand(t, node, base, token, string(workspaces.CaseDiff))
	diffExec, err := json.Marshal(diffCmd["payload"].(map[string]any)["caseExecution"])
	require(t, err)
	node.request("POST", base+"/commands/"+diffCmd["id"].(string)+"/result", fmt.Sprintf(`{"ok":true,"caseGit":{"workspaceId":%q,"caseExecution":%s,"branch":%q,"baseCommit":%q,"headCommit":%q,"diffSha256":%q,"changedPaths":["main.go"],"clean":true}}`,
		wsID, diffExec, branch, baseSHA, headSHA, strings.Repeat("a", 64)), token, "", 200)

	// Observe completes the code agent node -> MUST queue "close" for the worker session!
	require(t, ports.observe(ctx))
	closeCmd := waitNodeCommand(t, node, base, token, "close")
	if closeCmd["sessionId"] != workerSessID {
		t.Fatalf("expected close for code worker %s, got %v", workerSessID, closeCmd)
	}
	node.request("POST", base+"/commands/"+closeCmd["id"].(string)+"/result", `{"ok":true}`, token, "", 200)

	// Capacity is now released (0/1) while worktree metadata stays intact for verify/merge.
	var occupied int
	require(t, a.state.QueryRow(ctx, `SELECT aib_cp_occupied($1)`, machine).Scan(&occupied))
	if occupied != 0 {
		t.Fatalf("expected aib_cp_occupied==0 after code worker close ACK, got %d", occupied)
	}
	var wtFlag, wtCleaned string
	require(t, a.state.QueryRow(ctx, `SELECT meta#>>'{session,worktree}', coalesce(meta#>>'{session,worktreeCleaned}','false') FROM aib_cp_sessions WHERE id=$1`, workerSessID).Scan(&wtFlag, &wtCleaned))
	if wtFlag != "true" || wtCleaned != "false" {
		t.Fatalf("expected worktree metadata preserved after close, got worktree=%q cleaned=%q", wtFlag, wtCleaned)
	}
}

func TestAppPostgresHibernatedSessionAutoWakesForCaseCallback(t *testing.T) {
	a, c := serveApp(t, appTestConfig(t, testkit.Postgres(t)))
	c.signIn("bootstrap", "wake@example.test", "")
	node, machine, token := extensionNode(t, c)
	base := "/api/v1/machines/" + machine
	ports := a.caseStore.Notifications.(*casePorts)
	ctx := t.Context()

	applyBody := `{"scope":{"scope":"personal"},"baseVersion":0,"changes":{"protocols":[` + reviewProtocol + `]}}`
	draft := c.account("/api/v1/automation/apply", applyBody, 202)
	c.account("/api/v1/automation/drafts/"+draft["draftId"].(string)+"/decision", fmt.Sprintf(`{"optionId":"approve","expectedVersion":0,"candidateHash":%q}`, draft["candidateHash"]), 200)

	// Open a resumable session and hibernate it.
	sessID := c.account("/api/v1/sessions", fmt.Sprintf(`{"machineId":%q,"harnessId":"codex","cwd":"/workspace","title":"Hibernated Owner","autoApprove":true}`, machine), 201)["id"].(string)
	openCmd := waitNodeCommand(t, node, base, token, "open")
	node.request("POST", base+"/commands/"+openCmd["id"].(string)+"/result", `{"ok":true}`, token, "", 200)
	node.request("POST", base+"/sessions/"+sessID+"/events", `{"events":[
		{"eventId":"cap1","type":"capabilities","data":{"resume":true}},
		{"eventId":"nat1","type":"native_session","data":{"nativeSessionId":"native-wake-1"}},
		{"eventId":"hib1","type":"status","data":{"status":"idle","hibernated":true}}
	]}`, token, "", 200)

	// Handoff a Case from the hibernated session and move it to waiting_human with a DecisionPacket.
	caseID := c.account("/api/v1/cases/handoff", fmt.Sprintf(`{"scope":{"scope":"personal"},"sessionId":%q,"protocolId":"review/v1","title":"Need Decision","objective":"Check"}`, sessID), 201)["id"].(string)
	loaded, err := kernel.Load(ctx, a.state, caseID, false)
	require(t, err)
	loaded.Status = "waiting_human"
	loaded.Packet = &kernel.DecisionPacket{
		ID:          caseID + ":5",
		CaseID:      caseID,
		ExpectedSeq: 5,
		Reason:      "请审批本次变更",
		Options:     []kernel.Option{{ID: "approve", Label: "通过"}},
	}
	_, err = a.state.Exec(ctx, `UPDATE aib_cases SET status='waiting_human',projection=$2 WHERE id=$1`, caseID, loaded.State)
	require(t, err)

	// Deliver waiting_human callback twice -> idempotent enqueue, then background worker auto-wakes hibernated session!
	require(t, ports.Deliver(ctx, kernel.Effect{CaseID: caseID, Seq: 5, Kind: "notify"}))
	require(t, ports.Deliver(ctx, kernel.Effect{CaseID: caseID, Seq: 5, Kind: "notify"}))

	resumeOpen := waitNodeCommand(t, node, base, token, "open")
	if resumeOpen["sessionId"] != sessID {
		t.Fatalf("expected resume open for %s, got %v", sessID, resumeOpen)
	}
	resumePayload := resumeOpen["payload"].(map[string]any)
	if resumePayload["resumeSessionId"] != "native-wake-1" || resumePayload["suppressReplay"] != true {
		t.Fatalf("unexpected resume open payload: %v", resumePayload)
	}
	if tok, _ := resumePayload["sessionToken"].(string); tok == "" {
		t.Fatalf("expected fresh sessionToken on woken session open payload: %v", resumePayload)
	}
	node.request("POST", base+"/commands/"+resumeOpen["id"].(string)+"/result", `{"ok":true}`, token, "", 200)

	// Once open ACKs and session returns to awake idle, the queued case_callback is delivered automatically.
	msgCmd := waitNodeCommand(t, node, base, token, "message")
	msgText := msgCmd["payload"].(map[string]any)["text"].(string)
	if msgCmd["sessionId"] != sessID || !strings.Contains(msgText, caseID) || !strings.Contains(msgText, "正在等待人工决策") {
		t.Fatalf("unexpected delivered callback message: %v", msgCmd)
	}

	// Sessionless waiting_human with DecisionPacket must NOT publish a duplicate case.waiting_human platform event.
	sessionlessID := c.account("/api/v1/cases", `{"scope":{"scope":"personal"},"protocolId":"review/v1","title":"Sessionless Wait","objective":"Direct"}`, 201)["id"].(string)
	loadedSL, err := kernel.Load(ctx, a.state, sessionlessID, false)
	require(t, err)
	loadedSL.Status = "waiting_human"
	loadedSL.Packet = &kernel.DecisionPacket{ID: sessionlessID + ":3", CaseID: sessionlessID, ExpectedSeq: 3, Reason: "确认发布", Options: []kernel.Option{{ID: "approve", Label: "通过"}}}
	_, err = a.state.Exec(ctx, `UPDATE aib_cases SET status='waiting_human',projection=$2 WHERE id=$1`, sessionlessID, loadedSL.State)
	require(t, err)
	require(t, ports.Deliver(ctx, kernel.Effect{CaseID: sessionlessID, Seq: 3, Kind: "notify"}))
	var dupCount int
	require(t, a.state.QueryRow(ctx, `SELECT count(*) FROM aib_events WHERE subject_id=$1 AND event_type='case.waiting_human'`, sessionlessID).Scan(&dupCount))
	if dupCount != 0 {
		t.Fatalf("sessionless waiting_human with packet should not emit duplicate case.waiting_human event, got %d", dupCount)
	}
}
