package agentplatform

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func scriptFixture(t *testing.T, f *fixture) *pgxpool.Pool {
	t.Helper()
	local := os.Getenv("LOCALAPPDATA")
	if local == "" {
		t.Skip("Private NAS PostgreSQL fixture is unavailable")
	}
	raw, err := os.ReadFile(filepath.Join(local, "AIBuilder", "local", "data-plane-env.json"))
	if errors.Is(err, os.ErrNotExist) {
		t.Skip("Private NAS PostgreSQL fixture is unavailable")
	}
	if err != nil {
		t.Fatal("unable to read private NAS fixture")
	}
	var config struct {
		DSN string `json:"postgresDsn"`
	}
	if json.Unmarshal(raw, &config) != nil || config.DSN == "" {
		t.Fatal("missing PostgreSQL fixture configuration")
	}
	cfg, err := pgxpool.ParseConfig(config.DSN)
	if err != nil {
		t.Fatal("invalid PostgreSQL fixture configuration")
	}
	ctx, stop := context.WithTimeout(context.Background(), 20*time.Second)
	defer stop()
	admin, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal("could not open PostgreSQL fixture pool")
	}
	ns, err := newID("aib_script_fixture_")
	if err != nil {
		t.Fatal(err)
	}
	namespace := pgx.Identifier{ns}.Sanitize()
	if _, err = admin.Exec(ctx, "CREATE SCHEMA "+namespace); err != nil {
		admin.Close()
		t.Fatal("could not create isolated PostgreSQL fixture schema")
	}
	t.Cleanup(func() {
		ctx, stop := context.WithTimeout(context.Background(), 15*time.Second)
		defer stop()
		if _, err := admin.Exec(ctx, "DROP SCHEMA "+namespace+" CASCADE"); err != nil {
			t.Error("could not clean isolated script fixture schema")
		}
		admin.Close()
	})
	isolated, err := pgxpool.ParseConfig(config.DSN)
	if err != nil {
		t.Fatal("invalid PostgreSQL fixture configuration")
	}
	isolated.ConnConfig.RuntimeParams["search_path"] = ns
	pool, err := pgxpool.NewWithConfig(ctx, isolated)
	if err != nil {
		t.Fatal("could not open isolated script fixture")
	}
	t.Cleanup(pool.Close)
	d, err := openScriptStore(Config{PostgresDSN: config.DSN}, &tableStore{pg: pool})
	if err != nil {
		t.Fatal(err)
	}
	f.server.scripts = d
	return pool
}

func scriptRequest(t *testing.T, c *accountClient, method, path string, body any, want int) map[string]any {
	t.Helper()
	status, value := c.request(method, path, body)
	expect(t, status, want, value)
	return value
}

func newScriptFixture(t *testing.T, c *accountClient, extra map[string]any) string {
	t.Helper()
	body := map[string]any{"name": "Script fixture", "runtime": "python", "code": "print('fixture')"}
	for k, v := range extra {
		body[k] = v
	}
	result := scriptRequest(t, c, "POST", "/api/v1/scripts", body, 201)
	return result["script"].(map[string]any)["id"].(string)
}

func scriptRunFixture(t *testing.T, c *accountClient, id string) string {
	t.Helper()
	return scriptRequest(t, c, "POST", "/api/v1/scripts/"+id+"/run", map[string]any{}, 201)["run"].(map[string]any)["id"].(string)
}

func advanceScriptFixture(t *testing.T, f *fixture) {
	t.Helper()
	ctx, stop := context.WithTimeout(context.Background(), 12*time.Second)
	defer stop()
	if err := f.server.advanceScripts(ctx); err != nil {
		t.Fatal(nasTableFailure(err))
	}
}

func scriptStateFixture(t *testing.T, c *accountClient, id string) string {
	t.Helper()
	return scriptRequest(t, c, "GET", "/api/v1/script-runs/"+id, nil, 200)["run"].(map[string]any)["status"].(string)
}

func TestNASScriptQueueSecretsAndCancelPreviousBarrier(t *testing.T) {
	f := setup(t)
	scriptFixture(t, f)
	machine, node, _ := f.machine("linux", 1)
	owner := newAccount(f, "script-owner@example.test", "bootstrap", "")
	m := f.server.store.state.Machines[machine]
	m.Machine.ScriptExecution = true
	m.Machine.ControllerURL = "http://controller"
	const secret = "fixture-deploy-secret"
	id := newScriptFixture(t, owner, map[string]any{"envVars": []any{map[string]any{"name": "DEPLOY_KEY", "value": secret, "isSecret": true}}})
	base := "/api/v1/scripts/" + id
	show := scriptRequest(t, owner, "GET", base, nil, 200)["script"].(map[string]any)
	entry := show["envVars"].([]any)[0].(map[string]any)
	if entry["hasValue"] != true || entry["value"] != nil || entry["secretValueSealed"] != nil {
		t.Fatal(entry)
	}
	first, second := scriptRunFixture(t, owner, id), scriptRunFixture(t, owner, id)
	advanceScriptFixture(t, f)
	if scriptStateFixture(t, owner, first) != "starting" || scriptStateFixture(t, owner, second) != "queued" {
		t.Fatal("queue overbooked one slot")
	}
	commands := func() []any {
		t.Helper()
		status, result := f.request("GET", "/api/v1/machines/"+machine+"/commands", node, "", nil)
		expect(t, status, 200, result)
		return result["commands"].([]any)
	}
	items := commands()
	raw, _ := json.Marshal(items)
	if strings.Contains(string(raw), secret) || !strings.Contains(string(raw), "script_start") {
		t.Fatal("launch data escaped the private payload endpoint")
	}
	payload := func(id string) map[string]any {
		t.Helper()
		status, result := f.request("GET", "/api/v1/machines/"+machine+"/script-runs/"+id+"/payload", node, "", nil)
		expect(t, status, 200, result)
		return result
	}
	send := func(id string, seq int, kind string, body map[string]any) {
		t.Helper()
		if body == nil {
			body = map[string]any{}
		}
		body["type"], body["seq"], body["instanceId"] = kind, seq, m.Machine.InstanceID
		status, result := f.request("POST", "/api/v1/machines/"+machine+"/script-runs/"+id+"/events", node, "", body)
		expect(t, status, 200, result)
	}
	launch := payload(first)
	if launch["env"].(map[string]any)["DEPLOY_KEY"] != secret {
		t.Fatal("the assigned Node did not receive the secret")
	}
	ticket := launch["sessionToken"].(string)
	status, result := f.request("GET", "/api/v1/runtime/status", ticket, "", nil)
	expect(t, status, 200, result)
	if result["runId"] != first {
		t.Fatal(result)
	}
	send(first, 1, "started", nil)
	send(first, 2, "log", map[string]any{"stream": "stdout", "chunk": "one " + secret + "\n"})
	send(first, 2, "log", map[string]any{"stream": "stdout", "chunk": "duplicate"})
	logs := scriptRequest(t, owner, "GET", "/api/v1/script-runs/"+first+"/logs?afterSeq=0", nil, 200)
	text := logs["chunks"].([]any)
	if len(text) != 1 || text[0].(map[string]any)["chunk"] != "one [redacted]\n" || logs["nextSeq"] != float64(2) {
		t.Fatal(logs)
	}
	send(first, 3, "finished", map[string]any{"status": "succeeded", "exitCode": 0})
	status, result = f.request("GET", "/api/v1/runtime/status", ticket, "", nil)
	expect(t, status, 401, result)
	advanceScriptFixture(t, f)
	if scriptStateFixture(t, owner, second) != "starting" {
		t.Fatal("queued run did not receive the freed slot")
	}
	oldToken := payload(second)["sessionToken"].(string)
	send(second, 1, "started", nil)
	scriptRequest(t, owner, "POST", base, map[string]any{"concurrencyPolicy": "cancel_previous"}, 200)
	replaced := scriptRunFixture(t, owner, id)
	last := scriptRunFixture(t, owner, id)
	advanceScriptFixture(t, f)
	if scriptStateFixture(t, owner, second) != "canceling" || scriptStateFixture(t, owner, replaced) != "canceled" || scriptStateFixture(t, owner, last) != "queued" {
		t.Fatal("cancel_previous did not coalesce and wait for exit")
	}
	status, result = f.request("GET", "/api/v1/runtime/status", oldToken, "", nil)
	expect(t, status, 401, result)
	items = commands()
	if len(items) != 1 || items[0].(map[string]any)["type"] != "script_cancel" {
		t.Fatal(items)
	}
	cmd := items[0].(map[string]any)["id"].(string)
	status, result = f.request("POST", "/api/v1/machines/"+machine+"/commands/"+cmd+"/result", node, "", map[string]bool{"ok": true})
	expect(t, status, 200, result)
	advanceScriptFixture(t, f)
	if scriptStateFixture(t, owner, last) != "queued" {
		t.Fatal("a cancel receipt released capacity before process exit")
	}
	send(second, 2, "finished", map[string]any{"status": "canceled"})
	advanceScriptFixture(t, f)
	if scriptStateFixture(t, owner, last) != "starting" {
		t.Fatal("the replacement did not start after exit")
	}
	stateJSON, _ := json.Marshal(f.server.store.state)
	if strings.Contains(string(stateJSON), secret) || strings.Contains(string(stateJSON), last) {
		t.Fatal("script run or credential entered controller state")
	}
}

func TestNASScriptCronRestartAndMemberRemoval(t *testing.T) {
	f := setup(t)
	pg := scriptFixture(t, f)
	machine, _, _ := f.machine("linux", 1)
	owner := newAccount(f, "script-project-owner@example.test", "bootstrap", "")
	project := owner.project("Scripts project")
	editor := newAccount(f, "script-editor@example.test", "register", owner.invite(project, "editor", ""))
	// A project's bound machine is authorized separately from its script editor.
	scriptRequest(t, owner, "POST", "/api/v1/projects/"+project+"/locations", map[string]any{"machineId": machine, "cwd": "/work"}, 201)
	f.server.store.state.Machines[machine].Machine.ScriptExecution = true
	secretID := newScriptFixture(t, owner, map[string]any{"projectId": project, "envVars": []any{map[string]any{"name": "DEPLOY_KEY", "value": "fixture-deploy", "isSecret": true}}})
	secretPath := "/api/v1/scripts/" + secretID
	scriptRequest(t, editor, "POST", secretPath, map[string]any{"code": "modified"}, 403)
	scriptRequest(t, editor, "POST", secretPath+"/run", map[string]any{"machineId": machine}, 403)
	scriptRunFixture(t, editor, secretID)
	advanceScriptFixture(t, f)
	id := newScriptFixture(t, editor, map[string]any{"projectId": project, "cronExpr": "*/5 * * * *", "cronTz": "Asia/Shanghai", "cronEnabled": true})
	base := "/api/v1/scripts/" + id
	f.clock = f.clock.Add(3 * time.Hour)
	f.restart()
	f.server.scripts = &scriptStore{pg: pg, wake: make(chan struct{}, 1), active: map[string]int{}, waiting: map[string]int{}}
	advanceScriptFixture(t, f)
	advanceScriptFixture(t, f)
	runs := scriptRequest(t, owner, "GET", base+"/runs", nil, 200)["runs"].([]any)
	if len(runs) != 1 || runs[0].(map[string]any)["triggeredByKind"] != "cron" {
		t.Fatal("missed cron invocations replayed or disappeared", runs)
	}
	next := scriptRequest(t, owner, "GET", base, nil, 200)["script"].(map[string]any)["nextFireAt"].(string)
	firing, err := time.Parse(time.RFC3339Nano, next)
	if err != nil || !firing.After(f.clock) {
		t.Fatal("cron did not advance past restart time")
	}
	scriptRequest(t, owner, "POST", "/api/v1/projects/"+project+"/members/"+editor.userID+"/remove", map[string]any{}, 200)
	disabled := scriptRequest(t, owner, "GET", base, nil, 200)["script"].(map[string]any)
	if disabled["cronEnabled"] != false || disabled["nextFireAt"] != nil {
		t.Fatal(disabled)
	}
	cronRun := runs[0].(map[string]any)["id"].(string)
	if scriptStateFixture(t, owner, cronRun) != "canceled" {
		t.Fatal("member removal left the queued cron run intact")
	}
	secretRuns := scriptRequest(t, owner, "GET", secretPath+"/runs", nil, 200)["runs"].([]any)
	if len(secretRuns) != 1 || secretRuns[0].(map[string]any)["status"] != "canceling" {
		t.Fatal("member removal did not cancel active run", secretRuns)
	}
}

func TestNASScriptElasticDemandAndWorkerSlot(t *testing.T) {
	remote, cluster := clusterFixture(t)
	f, owner := remote.f, remote.owner
	scriptFixture(t, f)
	id := newScriptFixture(t, owner, map[string]any{"machineId": cluster})
	run := scriptRunFixture(t, owner, id)
	advanceScriptFixture(t, f)
	s := f.server
	s.store.mu.Lock()
	view := s.clusterMachineView(&s.store.state, s.store.state.Machines[cluster])
	s.store.mu.Unlock()
	if view.ClusterStatus.DesiredReplicas != 1 || view.ClusterStatus.ReadyReplicas != 0 {
		t.Fatal(view.ClusterStatus)
	}
	node := clusterFakeWorker(t, remote, cluster, "script-elastic-worker")
	worker := s.store.state.Machines["script-elastic-worker"]
	worker.Machine.ScriptExecution = true
	advanceScriptFixture(t, f)
	if scriptStateFixture(t, owner, run) != "starting" || s.scriptActiveSlots(worker.Machine.ID) != 1 {
		t.Fatal("script did not reserve the newly registered Worker")
	}
	code, response := f.request("GET", "/api/v1/machines/"+worker.Machine.ID+"/script-runs/"+run+"/payload", node, "", nil)
	expect(t, code, 200, response)
	code, response = f.request("POST", "/api/v1/machines/"+worker.Machine.ID+"/script-runs/"+run+"/events", node, "", map[string]any{
		"instanceId": worker.Machine.InstanceID, "seq": 1, "type": "finished", "status": "succeeded", "exitCode": 0,
	})
	expect(t, code, 200, response)
	advanceScriptFixture(t, f)
	s.store.mu.Lock()
	view = s.clusterMachineView(&s.store.state, s.store.state.Machines[cluster])
	s.store.mu.Unlock()
	if view.ClusterStatus.DesiredReplicas != 0 || s.scriptActiveSlots(worker.Machine.ID) != 0 {
		t.Fatal("finished script retained a replica demand")
	}
}
