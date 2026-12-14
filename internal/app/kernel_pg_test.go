package app

import (
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ai-builder/controller/internal/capabilities/messaging"
	"github.com/ai-builder/controller/internal/kernel"
	"github.com/ai-builder/controller/internal/testkit"
	"github.com/jackc/pgx/v5"
)

const reviewProtocol = `{"schemaVersion":1,"id":"review/v1","entry":"review","maxLoops":0,"wakeBudgetPerHour":1,"judgePaths":[],"observe":{"seconds":0,"onRegression":"fail"},"autonomy":"L0","nodes":{"review":{"kind":"gate","mode":"human","prompt":"Approve?","next":{"approve":"$succeeded","reject":"$failed"}}}}`

func publishReview(t *testing.T, a *App, c *client, routes string) {
	body := fmt.Sprintf(`{"scope":{"scope":"personal"},"baseVersion":0,"changes":{"protocols":[%s],"routes":[%s]}}`, reviewProtocol, routes)
	snapshot := func() string {
		tables := "agent_profiles protocols automation_releases automation_heads automation_drafts cases case_dependencies case_events case_effects case_resource_slots case_inbox cp_case_placement cp_commands cp_sessions script_runs"
		if a.messageStore != nil {
			tables += " message_routes route_sources route_targets route_case_keys interactions"
		}
		var out strings.Builder
		for _, table := range strings.Fields(tables) {
			var rows string
			require(t, a.state.QueryRow(t.Context(), "select coalesce(jsonb_agg(to_jsonb(r) order by to_jsonb(r))::text,'[]') from aib_"+table+" r").Scan(&rows))
			out.WriteString(rows)
		}
		return out.String()
	}
	before := snapshot()
	valid := c.account("/api/v1/automation/validate", body, 200)
	if valid["valid"] != true {
		t.Fatal(valid)
	}
	c.account("/api/v1/automation/dry-run", body[:len(body)-1]+`,"simulation":{"events":[]}}`, 200)
	if snapshot() != before {
		t.Fatal("validate/dry-run mutated business state")
	}
	d := c.account("/api/v1/automation/apply", body, 202)
	c.account("/api/v1/automation/drafts/"+d["draftId"].(string)+"/decision", fmt.Sprintf(`{"optionId":"approve","expectedVersion":0,"candidateHash":%q}`, d["candidateHash"]), 200)
}
func TestAppPostgresCaseAutomationWithoutMessaging(t *testing.T) {
	cfg := appTestConfig(t, testkit.Postgres(t))
	cfg.DisableMessaging = true
	a, c := serveApp(t, cfg)
	c.signIn("bootstrap", "case@example.test", "")
	c.request("GET", "/api/v1/automation/discover?scope=personal&kind=protocols", "", "", "", 200)
	publishReview(t, a, c, "")
	card := c.account("/api/v1/cases", `{"scope":{"scope":"personal"},"title":"Manual","objective":"Review","protocolId":"review/v1"}`, 201)
	id := card["id"].(string)
	c.request("GET", "/api/v1/cases/"+id+"/events", "", "", "", 200)
	c.account("/api/v1/cases/"+id+"/takeover", "{}", 200)
	c.account("/api/v1/automation/rollback", `{"scope":{"scope":"personal"},"expectedVersion":1,"targetVersion":0}`, 200)
	_, v := c.request("GET", "/api/v1/tables", "", "", "", 503)
	if v["error"].(map[string]any)["code"] != "DATA_STORE_UNCONFIGURED" {
		t.Fatal(v)
	}
}
func TestAppPostgresProtocolDelivery(t *testing.T) {
	a, c := serveApp(t, appTestConfig(t, testkit.Postgres(t)))
	c.signIn("bootstrap", "route@example.test", "")
	src := c.account("/api/v1/event-sources", `{"name":"Health events","scope":"personal"}`, 201)["source"].(map[string]any)["id"].(string)
	route := fmt.Sprintf(`{"id":"lab","scope":"personal","name":"Incidents","enabled":true,"sources":[{"sourceKind":"event_source","sourceRef":%q,"eventTypes":["health.failed"]}],"targets":[{"targetKind":"protocol","targetId":"review/v1","enabled":true,"targetConfig":{"activeKey":{"fields":["subjectId"]},"coalesceSeconds":2,"cooldownSeconds":15}}]}`, src)
	publishReview(t, a, c, route)
	for _, kind := range []string{"projects", "machines", "harnesses", "knowledge", "storage", "accountPools", "skills", "mcp", "scripts", "tables", "channels"} {
		c.request("GET", "/api/v1/automation/discover?scope=personal&kind="+kind, "", "", "", 200)
	}
	srcRecord, err := messaging.LoadSource(t.Context(), a.state, src)
	require(t, err)
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		go func() {
			_, _, err := a.messageStore.PersistMessageEvent(t.Context(), srcRecord, messaging.EventInput{EventType: "health.failed", Summary: "Incident", Severity: "warning", DedupKey: fmt.Sprintf("signal-%d", i%2), SubjectKind: "device", SubjectID: "probe", Payload: []byte("{}")}, 0, "")
			errs <- err
		}()
	}
	for range 8 {
		require(t, <-errs)
	}
	var count, signals, wakes int
	for end := time.Now().Add(12 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		require(t, a.state.QueryRow(t.Context(), `select count(distinct case_id),count(*) filter(where type='case.signal_received'),count(*) filter(where type='case.route_woken') from aib_case_events`).Scan(&count, &signals, &wakes))
		if count == 1 && signals == 2 && wakes == 1 {
			var version int64
			require(t, a.state.QueryRow(t.Context(), `select r.config_version from aib_message_routes r join aib_automation_heads h on h.scope=r.scope and h.scope_id=r.owner_id and h.version=r.config_version`).Scan(&version))
			if version != 1 {
				t.Fatal(version)
			}
			c.account("/api/v1/automation/rollback", `{"scope":{"scope":"personal"},"expectedVersion":1,"targetVersion":0}`, 200)
			var remaining int
			require(t, a.state.QueryRow(t.Context(), "select count(*) from aib_message_routes where config_version>0").Scan(&remaining))
			if remaining != 0 {
				t.Fatal(remaining)
			}
			return
		}
	}
	t.Fatalf("cases=%d signals=%d wakes=%d", count, signals, wakes)
}

func TestAppPostgresCasePreparation(t *testing.T) {
	ctx := t.Context()
	var offset atomic.Int64
	cfg := appTestConfig(t, testkit.Postgres(t))
	cfg.Now = func() time.Time { return time.Now().UTC().Add(time.Duration(offset.Load())) }
	a, c := serveApp(t, cfg)
	c.signIn("bootstrap", "prepare@example.test", "")
	node, machine, token := extensionNode(t, c)
	base := "/api/v1/machines/" + machine
	_, err := a.state.Exec(ctx, `update aib_cp_machines set record=jsonb_set(record,'{machine,caseExecutionVersion}','1') where id=$1`, machine)
	require(t, err)
	project := c.account("/api/v1/projects", `{"name":"Case test"}`, 201)["id"].(string)
	probe := fmt.Sprintf(`{"projectId":%q,"cwd":"/workspace/project"}`, project)
	c.account(base+"/workspace-probe", probe, 200)
	loc := c.account("/api/v1/projects/"+project+"/locations", fmt.Sprintf(`{"machineId":%q,"cwd":"/workspace/project"}`, machine), 201)
	duplicate := c.account("/api/v1/projects/"+project+"/locations", fmt.Sprintf(`{"machineId":%q,"cwd":"/workspace//project/"}`, machine), 200)
	if duplicate["id"] != loc["id"] {
		t.Fatal(duplicate)
	}
	if strings.HasPrefix(loc["createdAt"].(string), "0001") {
		t.Fatal(loc)
	}
	if v, ok := c.account(base+"/workspace-probe", probe, 200)["workspace"]; !ok || v != nil {
		t.Fatal(v)
	}
	scope := fmt.Sprintf(`{"scope":"project","id":%q}`, project)
	changes := fmt.Sprintf(`{"profiles":[{"schemaVersion":1,"id":"worker","name":"Worker","scope":%s,"defaults":{"systemPrompt":"Review","preferences":[{"harnessId":"codex","modelId":"native","effort":"high"}],"skills":[],"mcp":[],"allowedScripts":[],"machineLabels":["os:linux"],"canWriteCode":false,"canSpawnChild":false,"capabilities":{"messaging":"none","knowledge":"none","tables":"none","storage":"none"}}}],"protocols":[{"schemaVersion":1,"id":"agent/v1","entry":"run","maxLoops":0,"wakeBudgetPerHour":2,"judgePaths":[],"observe":{"seconds":0,"onRegression":"fail"},"autonomy":"L0","nodes":{"run":{"kind":"agent","profile":{"id":"worker","version":1},"timeoutSeconds":300,"next":{"reported":"$succeeded","error":"$failed"}}}}]}`, scope)
	body := fmt.Sprintf(`{"scope":%s,"baseVersion":0,"changes":%s}`, scope, changes)
	_, err = a.state.Exec(ctx, `INSERT INTO aib_res_account_pools(id,record) VALUES('pool','{"ownerId":"poolOwner","provider":"codex","accountIds":["one","two"]}');
 UPDATE aib_cp_projects SET record=jsonb_set(record,'{accountPoolIds}','{"codex":"pool"}')`)
	require(t, err)
	if v := c.account("/api/v1/automation/validate", strings.Replace(body, `"effort":"high"`, `"effort":"high","accountPoolId":"pool"`, 1), 200); v["valid"] != true {
		t.Fatal(v)
	}
	if v := c.account("/api/v1/automation/validate", strings.Replace(body, `"effort":"high"`, `"effort":"high","accountPoolId":""`, 1), 200); v["valid"] != true {
		t.Fatal(v)
	}
	if v := c.account("/api/v1/automation/validate", body, 200); v["valid"] != true {
		t.Fatal(v)
	}
	d := c.account("/api/v1/automation/apply", body, 202)
	c.account("/api/v1/automation/drafts/"+d["draftId"].(string)+"/decision", fmt.Sprintf(`{"optionId":"approve","expectedVersion":0,"candidateHash":%q}`, d["candidateHash"]), 200)
	attrs := func(kind string) map[string]any {
		_, v := c.request("GET", "/api/v1/automation/discover?scope=project&scopeId="+project+"&kind="+kind, "", "", "", 200)
		items := v["items"].([]any)
		if len(items) != 1 {
			t.Fatal(v)
		}
		return items[0].(map[string]any)["attributes"].(map[string]any)
	}
	if attrs("account_pools")["memberCount"] != float64(2) {
		t.Fatal("project pool missing")
	}
	if attrs("machines")["os"] != "linux" || attrs("protocols")["requiresCode"] != false || attrs("models")["status"] != "missing" {
		t.Fatal("unexpected discovery")
	}
	ports := a.caseStore.Fleet.(*casePorts)
	create := func() string {
		id := c.account("/api/v1/cases", fmt.Sprintf(`{"scope":%s,"title":"Review","objective":"Review","protocolId":"agent/v1"}`, scope), 201)["id"].(string)
		require(t, a.caseStore.Step(ctx, id))
		require(t, ports.observe(ctx))
		return id
	}
	load := func(id string) kernel.Case { v, e := kernel.Load(ctx, a.state, id, false); require(t, e); return v }
	id := create()
	if load(id).Execution == nil {
		t.Fatal(load(id).State)
	}
	inspect := waitNodeCommand(t, node, base, token, "inspect")
	payload := inspect["payload"].(map[string]any)
	if payload["cwd"] != "/workspace/project" || payload["scopeCwd"] != payload["cwd"] || payload["projectId"] != project || payload["modelId"] != nil || payload["forceRefresh"] != true {
		t.Fatal(payload)
	}
	before := *load(id).LeaseUntil
	offset.Store(int64(time.Minute))
	_, err = a.state.Exec(ctx, "update aib_cp_machines set last_seen=$1", cfg.Now())
	require(t, err)
	require(t, ports.observe(ctx))
	if !load(id).LeaseUntil.After(before) {
		t.Fatal("preparing lease was not renewed")
	}
	ack := func(cmd map[string]any, body string) {
		node.request("POST", base+"/commands/"+cmd["id"].(string)+"/result", body, token, "", 200)
	}
	ack(inspect, `{"ok":true,"data":{"kind":"catalog","capabilities":{"models":true},"models":[{"id":"native","configOptions":[{"id":"reasoning_effort","options":[{"value":"high"}]}]}]}}`)
	if v := attrs("models"); v["status"] != "ready" || !strings.Contains(fmt.Sprint(v["models"]), "high") {
		t.Fatal(v)
	}
	for _, report := range []bool{false, true} {
		if report {
			id = create()
		}
		require(t, ports.observe(ctx))
		open := waitNodeCommand(t, node, base, token, "open")
		payload = open["payload"].(map[string]any)
		if payload["projectId"] != project || payload["scopeCwd"] != "/workspace/project" || payload["modelId"] != "native" {
			t.Fatal("wrong open context")
		}
		_, listing := c.request("GET", "/api/v1/sessions?projectId="+project, "", "", "", 200)
		var worker map[string]any
		for _, item := range listing["sessions"].([]any) {
			session := item.(map[string]any)
			if session["id"] == open["sessionId"] {
				worker = session
				break
			}
		}
		if worker["title"] != "run · Review" || payload["title"] != worker["title"] || worker["caseId"] != id || worker["caseRole"] != "run" || worker["caseAttempt"] != float64(1) {
			t.Fatal(worker)
		}
		var autoApprove bool
		require(t, a.state.QueryRow(ctx, `SELECT (meta#>>'{session,autoApprove}')::boolean FROM aib_cp_sessions WHERE id=$1`, open["sessionId"]).Scan(&autoApprove))
		if !autoApprove || payload["autoApprove"] != true {
			t.Fatal("Case session and open command must both enable autoApprove")
		}
		ack(open, `{"ok":true}`)
		for i := 0; i < 2; i++ {
			msg := waitNodeCommand(t, node, base, token, "message")
			text := msg["payload"].(map[string]any)["text"].(string)
			if !strings.Contains(text, "aib case report --summary") || !strings.Contains(text, id) {
				t.Fatal(text)
			}
			ack(msg, `{"ok":true}`)
			if report {
				node.request("POST", "/api/v1/runtime/cases/"+id+"/report", `{"summary":"done"}`, payload["sessionToken"].(string), "31bba8d2-97ab-4bc7-8c00-000000000001", 202)
			}
			node.request("POST", base+"/sessions/"+open["sessionId"].(string)+"/events", fmt.Sprintf(`{"events":[{"eventId":"start%d","type":"status","data":{"status":"running"}},{"eventId":"end%d","type":"status","data":{"status":"idle"}}]}`, i, i), token, "", 200)
			require(t, ports.observe(ctx))
			if report {
				break
			}
			if i == 0 {
				require(t, ports.observe(ctx))
				if load(id).Status != "running" {
					t.Fatal("failed before reminder delivery")
				}
			}
		}
		ack(waitNodeCommand(t, node, base, token, "close"), `{"ok":true}`)
		v := load(id)
		if report && v.Status != "succeeded" || !report && (v.Status != "failed" || v.CompletionReason != "no_report") {
			t.Fatal(v.State)
		}
		// The Node may flush its final closed event after the Case has released its lease.
		session := open["sessionId"].(string)
		_, receipt := node.request("POST", base+"/sessions/"+session+"/events", `{"events":[{"eventId":"late-close","type":"status","data":{"status":"closed"}}]}`, token, "", 200)
		if receipt["ok"] != true || receipt["lastSequence"] != float64(0) {
			t.Fatal(receipt)
		}
		var persisted bool
		require(t, a.state.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_session_events WHERE session_id=$1 AND event_id='late-close')`, session).Scan(&persisted))
		if persisted || load(id).LastSeq != v.LastSeq {
			t.Fatal("late close mutated the retired session or Case")
		}
	}
}

func TestAppPostgresCaseScriptVersion(t *testing.T) {
	cfg := appTestConfig(t, testkit.Postgres(t))
	a, c := serveApp(t, cfg)
	c.signIn("bootstrap", "exec@example.test", "")
	node, machine, token := extensionNode(t, c)
	ctx := t.Context()
	_, err := a.state.Exec(ctx, `update aib_cp_machines set record=jsonb_set(record,'{machine,caseExecutionVersion}','1') where id=$1`, machine)
	require(t, err)
	id := c.account("/api/v1/scripts", fmt.Sprintf(`{"name":"Probe","runtime":"shell","code":"echo ok","machineId":%q,"casePurpose":"read_only","caseMetrics":[]}`, machine), 201)["script"].(map[string]any)["id"].(string)
	path := "/api/v1/scripts/" + id
	edit := func(body string, version float64) {
		v := c.account(path, body, 200)["script"].(map[string]any)
		if v["version"] != version {
			t.Fatal(v)
		}
	}
	edit(`{"expectedVersion":1,"name":"Renamed","maxParallel":5,"code":"echo ok"}`, 1)
	edit(`{"caseMetrics":["healthy"]}`, 2)
	edit(`{"casePurpose":"scoped_write"}`, 3)
	edit(`{"code":"echo changed"}`, 4)
	for range 2 {
		edit(`{"envVars":[{"name":"EXAMPLE","value":"fixture","isSecret":true}]}`, 5)
	}
	c.account(path, `{"expectedVersion":1,"name":"stale"}`, 409)
	c.account(path, `{"caseMetrics":["bad","bad"]}`, 400)
	c.account(path, `{"casePurpose":"unknown"}`, 400)
	_, v := c.request("GET", "/api/v1/automation/discover?scope=personal&kind=scripts", "", "", "", 200)
	attrs := v["items"].([]any)[0].(map[string]any)["attributes"].(map[string]any)
	if attrs["casePurpose"] != "scoped_write" || attrs["machineId"] != machine || fmt.Sprint(attrs["caseMetrics"]) != "[healthy]" {
		t.Fatal(attrs)
	}
	body := fmt.Sprintf(`{"scope":{"scope":"personal"},"baseVersion":0,"changes":{"protocols":[{"schemaVersion":1,"id":"probe/v1","entry":"probe","maxLoops":0,"wakeBudgetPerHour":1,"judgePaths":[],"observe":{"seconds":0,"onRegression":"fail"},"autonomy":"L0","nodes":{"probe":{"kind":"exec","script":{"id":%q,"version":2},"machineLabels":["os:linux"],"runOn":"fleet","timeoutSeconds":60,"next":{"ok":"$succeeded","error":"$failed"}}}}]}}`, id)
	if r := c.account("/api/v1/automation/validate", strings.Replace(body, "os:linux", "os:windows", 1), 200); r["valid"] != false {
		t.Fatal(r)
	}
	d := c.account("/api/v1/automation/apply", body, 202)
	c.account("/api/v1/automation/drafts/"+d["draftId"].(string)+"/decision", fmt.Sprintf(`{"optionId":"approve","expectedVersion":0,"candidateHash":%q}`, d["candidateHash"]), 200)
	for _, tc := range []struct{ stdout, status, reason string }{
		{`{"healthy":1,"os":"Linux"}`, "succeeded", "completed"},
		{`{"healthy":"yes"}`, "failed", "invalid_case_metric_value"},
	} {
		cid := c.account("/api/v1/cases", `{"scope":{"scope":"personal"},"title":"Probe","objective":"Run","protocolId":"probe/v1"}`, 201)["id"].(string)
		require(t, a.caseStore.Step(ctx, cid))
		base := "/api/v1/machines/" + machine
		start := waitNodeCommand(t, node, base, token, "script_start")
		runID := start["payload"].(map[string]any)["runId"].(string)
		run := base + "/script-runs/" + runID
		_, payload := node.request("GET", run+"/payload", "", token, "", 200)
		if payload["code"] != "echo ok" {
			t.Fatal("wrong version")
		}
		node.request("POST", run+"/events", `{"seq":1,"type":"started","instanceId":"test-instance"}`, token, "", 200)
		// Observe an unfinished run so this also covers the scheduler's deferred poll.
		require(t, a.caseStore.RunOnce(ctx))
		node.request("POST", run+"/events", fmt.Sprintf(`{"seq":2,"type":"log","stream":"stdout","chunk":%q,"instanceId":"test-instance"}`, tc.stdout), token, "", 200)
		finished := `{"seq":3,"type":"finished","status":"succeeded","exitCode":0,"instanceId":"test-instance"}`
		node.request("POST", run+"/events", finished, token, "", 200)
		// The finish event must override the deferred poll without advancing the clock.
		require(t, a.caseStore.RunOnce(ctx))
		result, e := kernel.Load(ctx, a.state, cid, false)
		require(t, e)
		if result.Status != tc.status || result.CompletionReason != tc.reason {
			t.Fatal(result.State)
		}
		var placed bool
		require(t, a.state.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_case_placement WHERE external_id=$1)`, runID).Scan(&placed))
		if placed {
			t.Fatal("finished Case still has a placement")
		}
		node.request("POST", run+"/events", finished, token, "", 200)
	}
	cid := c.account("/api/v1/cases", `{"scope":{"scope":"personal"},"title":"Expired","objective":"Run","protocolId":"probe/v1"}`, 201)["id"].(string)
	require(t, a.caseStore.Step(ctx, cid))
	base := "/api/v1/machines/" + machine
	start := waitNodeCommand(t, node, base, token, "script_start")
	runID := start["payload"].(map[string]any)["runId"].(string)
	runPath := "/script-runs/" + runID
	node.request("GET", base+runPath+"/payload", "", token, "", 200)
	node.request("POST", base+runPath+"/events", `{"seq":1,"type":"invalid","instanceId":"test-instance"}`, token, "", 400)
	_, err = a.state.Exec(ctx, `DELETE FROM aib_cp_case_placement WHERE external_id=$1`, runID)
	require(t, err)
	event := `{"seq":1,"type":"started","instanceId":"test-instance"}`
	node.request("POST", base+runPath+"/events", event, token, "", 200)
	var seq int
	require(t, a.data.QueryRow(ctx, `SELECT event_seq FROM aib_script_runs WHERE id=$1`, runID).Scan(&seq))
	if seq != 0 {
		t.Fatal("stale event advanced the run", seq)
	}
	other, otherID, otherToken := extensionNode(t, c)
	other.request("POST", "/api/v1/machines/"+otherID+runPath+"/events", event, otherToken, "", 403)
}

func TestAppPostgresCaseRetireCloseProof(t *testing.T) {
	ctx := t.Context()
	cfg := appTestConfig(t, testkit.Postgres(t))
	cfg.Now = time.Now
	a, _ := serveApp(t, cfg)
	p := casePorts{app: a, cfg: cfg}
	_, err := a.state.Exec(ctx, `insert into aib_cp_machines(id,instance_id,record) values('m','current','{"machine":{}}')`)
	require(t, err)
	for _, tc := range []struct {
		id, status, instance string
		sleeping             bool
	}{
		{"ended", "closed", "current", false},
		{"sleeping", "idle", "current", true},
		{"replaced", "running", "old", false},
		{"live", "running", "current", false},
	} {
		r := kernel.ExecutionRef{CaseID: tc.id, NodeID: "work", MachineID: "m", InstanceID: tc.instance, ExternalID: "session_" + tc.id, Attempt: 1, LeaseEpoch: 1}
		_, err = a.state.Exec(ctx, `insert into aib_cp_case_placement(reservation_id,machine_id,instance_id,case_id,attempt,node_id,lease_epoch,state,external_id,created_at)
            values($1,'m',$2,$1,1,'work',1,'dispatched',$3,now())`, tc.id, tc.instance, r.ExternalID)
		require(t, err)
		_, err = a.state.Exec(ctx, `insert into aib_cp_sessions(id,owner_id,machine_id,instance_id,status,meta)
            values($1,'owner','m',$2,$3,$4)`, r.ExternalID, tc.instance, tc.status, map[string]any{"hibernated": tc.sleeping, "session": map[string]any{"caseExecution": sessionRef(r)}})
		require(t, err)
		if tc.id == "live" {
			for range 2 {
				if err := p.Retire(ctx, r); err != kernel.ErrUnavailable {
					t.Fatalf("pending close: %v", err)
				}
			}
			_, err = a.state.Exec(ctx, `update aib_cp_commands set result='{"ok":true}' where session_id=$1 and kind='close'`, r.ExternalID)
			require(t, err)
		}
		require(t, p.Retire(ctx, r))
		require(t, p.Retire(ctx, r))
		require(t, pgx.BeginFunc(ctx, a.state, func(tx pgx.Tx) error {
			return p.ReleaseTx(ctx, tx, kernel.MachineReservation{ID: tc.id, MachineID: "m", InstanceID: tc.instance, Generation: 1})
		}))
	}
	var count int
	require(t, a.state.QueryRow(ctx, "select count(*) from aib_cp_commands where kind='close'").Scan(&count))
	if count != 1 {
		t.Fatal("unexpected close commands", count)
	}
}
