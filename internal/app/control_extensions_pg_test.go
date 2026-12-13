package app

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ai-builder/controller/internal/capabilities/messaging"
	"github.com/ai-builder/controller/internal/testkit"
	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/jackc/pgx/v5"
)

func extensionNode(t *testing.T, owner *client) (*client, string, string) {
	t.Helper()
	e := owner.account("/api/v1/enrollment-tokens", `{"name":"Protocol extension"}`, 201)
	n := &client{testing: t, url: owner.url}
	_, m := n.request("POST", "/api/v1/machines/enroll", fmt.Sprintf(`{"name":"Protocol extension","controllerUrl":%q,"instanceId":"test-instance","os":"linux","arch":"amd64","version":"1.0.0","capacity":3,"aibRuntime":true,"cloudSkills":true,"accountSync":true,"scriptExecution":true,"catalogProbe":true,"resourceSync":true,"workspaceRuntime":true,"workspaceProbe":true,"machineSettings":true,"roots":["/workspace"],"harnesses":[{"id":"codex","name":"Codex","protocol":"codex-app-server","available":true}]}`, owner.url), e["enrollmentToken"].(string), "", 201)
	return n, m["machineId"].(string), m["nodeToken"].(string)
}

func TestAppPostgresNodeOutboxAfterRestart(t *testing.T) {
	a, owner := serveApp(t, appTestConfig(t, testkit.Postgres(t)))
	owner.signIn("bootstrap", "outbox@example.test", "")
	node, machine, token := extensionNode(t, owner)
	base := "/api/v1/machines/" + machine
	project := owner.account("/api/v1/projects", `{"name":"Outbox"}`, 201)["id"].(string)
	script := owner.account("/api/v1/scripts", fmt.Sprintf(`{"name":"Replay","projectId":%q,"runtime":"python","code":"print(1)","machineId":%q}`, project, machine), 201)["script"].(map[string]any)["id"].(string)
	owner.account("/api/v1/scripts/"+script+"/run", "{}", 201)
	start := waitNodeCommand(t, node, base, token, "script_start")
	run := start["payload"].(map[string]any)["runId"].(string)
	events := "/script-runs/" + run + "/events"
	result := "/commands/" + start["id"].(string) + "/result"
	event := `{"seq":1,"type":"started","instanceId":"test-instance"}`
	node.request("GET", base+"/script-runs/"+run+"/payload", "", token, "", 200)
	node.request("POST", base+events, event, token, "", 200)
	node.request("POST", base+events, `{"seq":2,"type":"finished","status":"succeeded","exitCode":0,"instanceId":"test-instance"}`, token, "", 200)

	session := owner.account("/api/v1/sessions", fmt.Sprintf(`{"machineId":%q,"harnessId":"codex","cwd":"/workspace","title":"Outbox"}`, machine), 201)["id"].(string)
	sessionEvents := "/sessions/" + session + "/events"
	closed := `{"events":[{"eventId":"late-close","type":"status","data":{"status":"closed"}}]}`
	owner.account(base+"/settings", `{"capacity":4,"expectedVersion":0,"expectedInstanceId":"test-instance"}`, 202)
	op := waitNodeCommand(t, node, base, token, "machine_settings")["id"].(string)
	report := strings.Replace(workerReport(owner.url, "restarted"), `"name":"Worker",`, "", 1)
	node.request("POST", base+"/heartbeat", report, token, "", 200)
	snapshot := func() [2]string {
		var state [2]string
		require(t, a.state.QueryRow(t.Context(), `SELECT row_to_json(i)::text FROM aib_cp_fleet_sync_intents i WHERE id=$1 AND status='interrupted'`, op).Scan(&state[0]))
		require(t, a.data.QueryRow(t.Context(), `SELECT row_to_json(r)::text FROM aib_script_runs r WHERE id=$1 AND status='succeeded'`, run).Scan(&state[1]))
		return state
	}
	before := snapshot()
	_, ack := node.request("POST", base+"/commands/"+op+"/result", `{"ok":true,"settingsResult":{"capacity":4,"settingsVersion":1}}`, token, "", 200)
	if ack["ok"] != true {
		t.Fatal(ack)
	}
	other, otherID, otherToken := extensionNode(t, owner)
	other.request("POST", "/api/v1/machines/"+otherID+"/heartbeat", report, otherToken, "", 200)
	node.request("POST", base+"/script-runs/missing/events", event, token, "", 200)
	for _, tc := range []struct {
		id, token string
		status    int
	}{{machine, token, 200}, {otherID, otherToken, 403}, {machine, otherToken, 401}} {
		req, err := http.NewRequestWithContext(t.Context(), "POST", owner.url+"/api/v1/machines/"+tc.id+events, strings.NewReader(event))
		require(t, err)
		req.Header.Set("Authorization", "Bearer "+tc.token)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-AIBuilder-Node-Instance", "test-instance")
		got := <-receiveJSON(req)
		require(t, got.err)
		if got.status != tc.status {
			t.Fatalf("stale instance receipt = %d, want %d", got.status, tc.status)
		}
	}
	for _, path := range []string{sessionEvents, "/sessions/session_deleted/events"} {
		_, receipt := node.request("POST", base+path, closed, token, "", 200)
		if receipt["ok"] != true || receipt["lastSequence"] != float64(0) {
			t.Fatal(receipt)
		}
	}
	node.request("POST", base+sessionEvents, `{"events":false}`, token, "", 400)
	node.request("POST", base+sessionEvents, closed, otherToken, "", 401)
	other.request("POST", "/api/v1/machines/"+otherID+sessionEvents, closed, otherToken, "", 403)
	other.request("POST", "/api/v1/machines/"+otherID+"/commands/"+op+"/result", `{"ok":true}`, otherToken, "", 403)
	for path, body := range map[string]string{result: `{"ok":false,"error":"late"}`, events: event} {
		node.request("POST", base+path, body, token, "", 200)
		other.request("POST", "/api/v1/machines/"+otherID+path, body, otherToken, "", 403)
	}
	if snapshot() != before {
		t.Fatal("outbox replay changed the interrupted operation or completed script run")
	}
}

func TestAppPostgresAccountCaptureAndQuota(t *testing.T) {
	a, owner := serveApp(t, appTestConfig(t, testkit.Postgres(t)))
	owner.signIn("bootstrap", "capture@example.test", "")
	n, machine, token := extensionNode(t, owner)
	path := "/api/v1/machines/" + machine
	pull := owner.account("/api/v1/account-sync/pull", fmt.Sprintf(`{"machineId":%q,"harnessId":"codex","name":"Captured"}`, machine), 202)["operation"].(map[string]any)
	pullID := pull["id"].(string)
	data := fmt.Sprintf(`{"payload":{"version":1,"vendor":"codex","authKind":"api_key","format":"codex_api_key_v1","token":"test-portable-token"},"state":{"vendor":"codex","status":"authenticated","storageMode":"env","quotaStatus":"not_applicable","checkedAt":%q}}`, time.Now().UTC().Format(time.RFC3339Nano))
	opPath := path + "/account-sync/" + pullID + "/payload"
	_, captured := n.request("POST", opPath, data, token, "", 200)
	_, replay := n.request("POST", opPath, data, token, "", 200)
	if replay["accountId"] != captured["accountId"] || replay["payloadHash"] != captured["payloadHash"] {
		t.Fatal("capture receipt did not replay")
	}
	n.request("POST", opPath, strings.Replace(data, "test-portable-token", "different-token", 1), token, "", 409)
	accountID := captured["accountId"].(string)
	ack := fmt.Sprintf(`{"ok":true,"accountSyncResult":{"action":"pull","vendor":"codex","supported":true,"accountId":%q,"accountVersion":1}}`, accountID)
	n.request("POST", path+"/commands/"+pullID+"/result", ack, token, "", 200)
	var leaked bool
	require(t, a.state.QueryRow(t.Context(), `SELECT record::text LIKE '%test-portable-token%' FROM aib_res_records WHERE id=$1`, accountID).Scan(&leaked))
	if leaked {
		t.Fatal("credentials are present in plaintext in the resource record")
	}
	push := owner.account("/api/v1/account-sync/push", fmt.Sprintf(`{"accountId":%q,"expectedAccountVersion":1,"targets":[{"machineId":%q,"harnessId":"codex"}]}`, accountID, machine), 202)["operations"].([]any)[0].(map[string]any)["id"].(string)
	_, delivered := n.request("GET", path+"/account-sync/"+push+"/payload", "", token, "", 200)
	if delivered["payload"].(map[string]any)["token"] != "test-portable-token" {
		t.Fatal("wrong decrypted credential")
	}
	n.request("POST", path+"/commands/"+push+"/result", fmt.Sprintf(`{"ok":true,"accountSyncResult":{"action":"push","vendor":"codex","supported":true,"applied":true,"accountId":%q,"accountVersion":1}}`, accountID), token, "", 200)
	now := time.Now().UTC()
	report := func(generation string) string {
		return fmt.Sprintf(`{"bindingGeneration":%q,"harnessId":"codex","accountId":%q,"payloadHash":%q,"checkedAt":%q,"quotas":[{"id":"daily","usedPercent":13,"windowMinutes":1440,"resetsAt":%q}]}`, generation, accountID, captured["payloadHash"], now.Format(time.RFC3339Nano), now.Add(time.Hour).Format(time.RFC3339Nano))
	}
	for i, generation := range []string{pullID, push, push} {
		_, response := n.request("POST", path+"/account-quota", report(generation), token, "", 200)
		if response["applied"] != (i == 1) {
			t.Fatal(response)
		}
	}
	pool := owner.account("/api/v1/account-pools", fmt.Sprintf(`{"name":"Team accounts","provider":"codex","accountIds":[%q],"strategy":"round_robin"}`, accountID), 201)["accountPool"].(map[string]any)
	bound := owner.account("/api/v1/account-pools/bind", fmt.Sprintf(`{"machineId":%q,"harnessId":"codex","poolId":%q,"syncNow":true}`, machine, pool["id"]), 202)
	intent := bound["operation"].(map[string]any)["id"].(string)
	n.request("POST", path+"/commands/"+intent+"/result", fmt.Sprintf(`{"ok":true,"accountSyncResult":{"action":"push","vendor":"codex","supported":true,"applied":true,"accountId":%q,"accountVersion":1}}`, accountID), token, "", 200)
	_, pools := owner.request("GET", "/api/v1/account-pools", "", "", "", 200)
	if len(pools["accountPools"].([]any)) != 1 {
		t.Fatal(pools)
	}

}

func TestAppPostgresWorkspaceDiffOutbox(t *testing.T) {
	_, owner := serveApp(t, appTestConfig(t, testkit.Postgres(t)))
	owner.signIn("bootstrap", "workspace-diff@example.test", "")
	node, machine, token := extensionNode(t, owner)
	base := "/api/v1/machines/" + machine
	project := owner.account("/api/v1/projects", `{"name":"Diff"}`, 201)["id"].(string)
	w := owner.account("/api/v1/workspaces", fmt.Sprintf(`{"name":"Diff","projectId":%q,"machineId":%q,"kind":"main","path":"/workspace"}`, project, machine), 201)
	id := w["workspace"].(map[string]any)["id"].(string)
	node.request("POST", base+"/commands/"+w["commandId"].(string)+"/result",
		fmt.Sprintf(`{"ok":true,"workspaceResult":{"id":%q,"kind":"main","path":"/workspace","repos":[]}}`, id), token, "", 200)

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", owner.url+"/api/v1/workspaces/"+id+"/diff", nil)
	require(t, err)
	req.AddCookie(owner.cookie)
	type response struct {
		status int
		body   map[string]any
		err    error
	}
	done := make(chan response, 1)
	go func() {
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			done <- response{err: err}
			return
		}
		defer res.Body.Close()
		var body map[string]any
		err = json.NewDecoder(res.Body).Decode(&body)
		done <- response{res.StatusCode, body, err}
	}()
	cmd := waitNodeCommand(t, node, base, token, "workspace_diff")
	path := base + "/commands/" + cmd["id"].(string) + "/result"
	diff := fmt.Sprintf(`{"workspaceId":%q,"path":"/workspace","hasGit":true,"clean":false,
		"repos":[{"relPath":"repo","dirty":true,"ahead":1,"behind":0,"stat":"1 insertion","diff":"+hello\n"}],
		"nonGitChanges":[{"relPath":"notes.txt","status":"modified"}],"truncated":true}`, id)
	receipt := `{"ok":true,"workspaceResult":` + diff + `}`
	node.request("POST", path, `{"ok":true,"gitDiff":`+diff+`}`, token, "", 400)
	node.request("POST", path, receipt, token, "", 200)
	got := <-done
	require(t, got.err)
	var want map[string]any
	require(t, json.Unmarshal([]byte(diff), &want))
	if got.status != 200 || !reflect.DeepEqual(got.body, want) {
		t.Fatalf("workspace diff = %d %v, want 200 %v", got.status, got.body, want)
	}
	node.request("POST", path, receipt, token, "", 200)
	other, otherID, otherToken := extensionNode(t, owner)
	other.request("POST", "/api/v1/machines/"+otherID+"/commands/"+cmd["id"].(string)+"/result", receipt, otherToken, "", 403)
	report := strings.Replace(workerReport(owner.url, "restarted"), `"name":"Worker",`, "", 1)
	node.request("POST", base+"/heartbeat", report, token, "", 200)
	node.request("POST", path, receipt, token, "", 200)
}

func TestAppPostgresSessionGitDiff(t *testing.T) {
	_, owner := serveApp(t, appTestConfig(t, testkit.Postgres(t)))
	owner.signIn("bootstrap", "git@example.test", "")
	n, machine, secret := extensionNode(t, owner)
	session := owner.account("/api/v1/sessions", fmt.Sprintf(`{"machineId":%q,"harnessId":"codex","cwd":"/workspace","title":"Git protocol"}`, machine), 201)["id"].(string)
	path := "/api/v1/machines/" + machine + "/commands"
	_, poll := n.request("GET", path, "", secret, "", 200)
	open := poll["commands"].([]any)[0].(map[string]any)["id"].(string)
	n.request("POST", path+"/"+open+"/result", `{"ok":true}`, secret, "", 200)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, "POST", owner.url+"/api/v1/sessions/"+session+"/git-diff", strings.NewReader("{}"))
	require(t, err)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", owner.url)
	r.Header.Set("X-CSRF-Token", owner.csrf)
	r.AddCookie(owner.cookie)
	type response struct {
		status int
		body   []byte
		err    error
	}
	result := make(chan response, 1)
	go func() {
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			result <- response{err: err}
			return
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		result <- response{res.StatusCode, body, err}
	}()
	for {
		_, poll = n.request("GET", path, "", secret, "", 200)
		if cmds := poll["commands"].([]any); len(cmds) != 0 {
			cmd := cmds[0].(map[string]any)
			if cmd["type"] != "git_diff" || cmd["sessionId"] != "" || cmd["payload"].(map[string]any)["cwd"] != "/workspace" {
				t.Fatal(cmd)
			}
			n.request("POST", path+"/"+cmd["id"].(string)+"/result", `{"ok":true,"gitDiff":{"files":[],"truncated":false}}`, secret, "", 200)
			break
		}
		select {
		case unexpected := <-result:
			t.Fatalf("Git diff ended before a Node command was queued: %d %s %v", unexpected.status, unexpected.body, unexpected.err)
		case <-ctx.Done():
			t.Fatal("Git diff command was never delivered")
		case <-time.After(20 * time.Millisecond):
		}
	}
	select {
	case response := <-result:
		require(t, response.err)
		var payload map[string]any
		require(t, json.Unmarshal(response.body, &payload))
		if response.status != 200 || payload["truncated"] != false {
			t.Fatal(response.status, payload)
		}
	case <-ctx.Done():
		t.Fatal("Git result did not wake the HTTP request")
	}
}

func TestAppPostgresKubernetesReconcile(t *testing.T) {
	a, owner := serveApp(t, appTestConfig(t, testkit.Postgres(t)))
	owner.signIn("bootstrap", "cluster@example.test", "")
	_, relayMachine, token := extensionNode(t, owner)
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	socket, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(owner.url, "http")+"/api/v1/machines/"+relayMachine+"/remote-relay",
		&websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + token}}})
	require(t, err)
	defer socket.CloseNow()
	require(t, wsjson.Write(ctx, socket, map[string]any{"type": "hello", "protocolVersion": 1, "instanceId": "test-instance"}))
	var frame map[string]any
	require(t, wsjson.Read(ctx, socket, &frame))
	if frame["type"] != "hello_ack" {
		t.Fatal(frame)
	}
	cred := owner.account("/api/v1/credentials", `{"name":"K8s fixture","type":"api_key","secret":"fixture-only"}`, 201)["credential"].(map[string]any)["id"].(string)
	dev := owner.account("/api/v1/device-resources", fmt.Sprintf(`{"name":"K8s fixture","type":"kubernetes","endpoint":"https://192.0.2.1:6443","namespace":"ai-builder-agents","credentialId":%q}`, cred), 201)["device"].(map[string]any)["id"].(string)
	m := owner.account("/api/v1/machines/k8s-nodes", fmt.Sprintf(`{"name":"Managed","k8sNodeConfig":{"deviceResourceId":%q,"controllerUrl":%q}}`, dev, owner.url), 201)["machine"].(map[string]any)
	require(t, wsjson.Read(ctx, socket, &frame))
	if frame["type"] != "run_operation" {
		t.Fatalf("unexpected frame %q", frame["type"])
	}
	request := frame["request"].(map[string]any)
	spec := request["clusterNode"].(map[string]any)
	if request["kind"] != "kubernetes_node_ensure" || spec["machineId"] != m["id"] || spec["enrollmentToken"] == "" {
		t.Fatal("unexpected managed workload request")
	}
	require(t, wsjson.Write(ctx, socket, map[string]any{"type": "operation_result", "operationId": frame["operationId"], "result": map[string]any{"phase": "Pending"}}))
	for {
		var pending bool
		require(t, a.state.QueryRow(ctx, `SELECT lease_id IS NOT NULL OR NOT (status ? 'lastReconciledAt') FROM aib_cp_cluster_reconcile WHERE machine_id=$1`, m["id"]).Scan(&pending))
		if !pending {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("the lease was not settled")
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func TestAppPostgresResourceDeploymentAndSettings(t *testing.T) {
	_, owner := serveApp(t, appTestConfig(t, testkit.Postgres(t)))
	owner.signIn("bootstrap", "sync@example.test", "")
	node, machine, token := extensionNode(t, owner)
	const varKey = "83bba8d2-97ab-4bc7-8c00-000000000001"
	varBody := `{"expectedVersion":0,"variables":[{"name":"example","secret":true,"value":"sensitive-test-value"}]}`
	_, set := owner.request("POST", "/api/v1/configuration-variables", varBody, "", varKey, 200)
	_, replayed := owner.request("POST", "/api/v1/configuration-variables", varBody, "", varKey, 200)
	if set["version"] != float64(1) || replayed["version"] != float64(1) {
		t.Fatal(set, replayed)
	}
	_, vars := owner.request("GET", "/api/v1/configuration-variables", "", "", "", 200)
	if vars["variables"].([]any)[0].(map[string]any)["value"] != nil && vars["variables"].([]any)[0].(map[string]any)["value"] != "" {
		t.Fatal("configuration list exposed the secret")
	}

	resource := owner.account("/api/v1/configurations", `{"name":"Sample settings","kind":"json","filename":"settings.json","content":"{\"model\":\"sample\"}"}`, 201)
	configID := resource["configuration"].(map[string]any)["id"].(string)
	path := "/api/v1/machines/" + machine + "/commands"
	queue := func(action, body string) string {
		return owner.account("/api/v1/resource-sync/"+action, body, 202)["operation"].(map[string]any)["id"].(string)
	}
	poll := func(id, kind string) map[string]any {
		t.Helper()
		_, out := node.request("GET", path, "", token, "", 200)
		for _, v := range out["commands"].([]any) {
			c := v.(map[string]any)
			if c["id"] == id {
				if c["type"] != kind || c["sessionId"] != "" {
					t.Fatal(c)
				}
				return c["payload"].(map[string]any)
			}
		}
		t.Fatalf("command %s missing: %v", id, out)
		return nil
	}
	ack := func(id, value string) { node.request("POST", path+"/"+id+"/result", value, token, "", 200) }
	targets := queue("targets", fmt.Sprintf(`{"machineId":%q,"harnessId":"codex"}`, machine))
	poll(targets, "harness_sync")
	ack(targets, `{"ok":true,"syncResult":{"action":"targets","supported":true,"targets":[{"id":"settings","label":"Settings","scopes":["user"],"kinds":["json"],"maxBytes":2048}]}}`)
	preview := queue("preview", fmt.Sprintf(`{"machineId":%q,"harnessId":"codex","resourceId":%q,"expectedVersion":1,"targetId":"settings","scope":"user"}`, machine, configID))
	payload := poll(preview, "harness_sync")
	resultHash := fmt.Sprintf("%x", sha256.Sum256([]byte(payload["content"].(string))))
	if payload["contentHash"] != resultHash {
		t.Fatal(payload)
	}
	ack(preview, fmt.Sprintf(`{"ok":true,"syncResult":{"action":"preview","supported":true,"targetId":"settings","scope":"user","currentHash":"absent","resultHash":%q,"canApply":true}}`, resultHash))
	apply := queue("apply", fmt.Sprintf(`{"previewId":%q}`, preview))
	if result := poll(apply, "harness_sync"); result["expectedResultHash"] != resultHash {
		t.Fatal(result)
	}
	ack(apply, fmt.Sprintf(`{"ok":true,"syncResult":{"action":"apply","supported":true,"targetId":"settings","scope":"user","appliedHash":%q,"backupId":"backup_one"}}`, resultHash))
	_, applied := owner.request("GET", "/api/v1/resource-sync/operations/"+apply, "", "", "", 200)
	if applied["operation"].(map[string]any)["status"] != "succeeded" {
		t.Fatal(applied)
	}
	rollback := queue("rollback", fmt.Sprintf(`{"operationId":%q}`, apply))
	if result := poll(rollback, "harness_sync"); result["backupId"] != "backup_one" {
		t.Fatal(result)
	}
	ack(rollback, `{"ok":true,"syncResult":{"action":"rollback","supported":true,"targetId":"settings","scope":"user","appliedHash":"absent","rolledBack":true}}`)
	settings := owner.account("/api/v1/machines/"+machine+"/settings", `{"capacity":4,"expectedVersion":0,"expectedInstanceId":"test-instance"}`, 202)
	settingID := settings["operation"].(map[string]any)["id"].(string)
	poll(settingID, "machine_settings")
	ack(settingID, `{"ok":true,"settingsResult":{"capacity":4,"settingsVersion":1}}`)
	_, out := owner.request("GET", "/api/v1/machine-settings/operations/"+settingID, "", "", "", 200)
	if out["operation"].(map[string]any)["status"] != "succeeded" {
		t.Fatal(out)
	}
}

func TestAppPostgresElasticsearchMessagingBatch(t *testing.T) {
	dsn, es := testkit.PostgresAndElasticsearch(t)
	cfg := appTestConfig(t, dsn)
	cfg.ElasticsearchURL, cfg.ElasticsearchUser, cfg.ElasticsearchPassword, cfg.ElasticsearchIndex = es.URL, es.User, es.Password, es.Index
	a, owner := serveApp(t, cfg)
	owner.signIn("bootstrap", "batch@example.test", "")
	node, machine, secret := extensionNode(t, owner)
	project := owner.account("/api/v1/projects", `{"name":"Automation"}`, 201)["id"].(string)
	workspace := owner.account("/api/v1/workspaces", fmt.Sprintf(`{"name":"Script workspace","projectId":%q,"machineId":%q,"kind":"main","path":"/workspace"}`, project, machine), 201)
	workspaceID := workspace["workspace"].(map[string]any)["id"].(string)
	node.request("POST", "/api/v1/machines/"+machine+"/commands/"+workspace["commandId"].(string)+"/result",
		fmt.Sprintf(`{"ok":true,"workspaceResult":{"id":%q,"kind":"main","path":"/workspace","repos":[]}}`, workspaceID), secret, "", 200)

	src := owner.account("/api/v1/event-sources", fmt.Sprintf(`{"name":"Fixture events","projectId":%q,"scope":"project"}`, project), 201)["source"].(map[string]any)["id"].(string)
	standard := owner.account("/api/v1/event-sources/"+src+"/create-standard-table", "{}", 201)
	sub := standard["subscription"].(map[string]any)
	if sub["sourceId"] != src || sub["targetKind"] != "table" || len(sub["columnMappings"].([]any)) < 3 {
		t.Fatal(standard)
	}

	script := owner.account("/api/v1/scripts", fmt.Sprintf(`{"name":"Script","projectId":%q,"runtime":"python","code":"print('fixture')","machineId":%q}`, project, machine), 201)["script"].(map[string]any)["id"].(string)
	table := owner.account("/api/v1/tables", fmt.Sprintf(`{"name":"Batch source","projectId":%q,"columns":[{"name":"Output","type":"text"}]}`, project), 201)["table"].(map[string]any)["id"].(string)
	var col string
	require(t, a.data.QueryRow(t.Context(), `SELECT id FROM aib_data_columns WHERE table_id=$1 AND name='Output'`, table).Scan(&col))
	tablePath := "/api/v1/tables/" + table
	rows := owner.account(tablePath+"/rows/append", `{"rows":[{"Title":"First"},{"Title":"Second"}]}`, 200)["rowIds"].([]any)
	job := owner.account("/api/v1/messages/runs", fmt.Sprintf(`{"name":"Run rows","projectId":%q,"sourceKind":"table_view","sourceRef":%q,"targetKind":"script","targetId":%q,"writebackConfig":{"enabled":true,"outputColumnId":%q}}`, project, table, script, col), 201)["run"].(map[string]any)["id"].(string)
	owner.account(tablePath+"/rows/patch", fmt.Sprintf(`{"patches":[{"rowId":%q,"cells":{"Title":"Edited"}}]}`, rows[0]), 200)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	processed := map[string]bool{}
	commands := "/api/v1/machines/" + machine + "/commands"
	for {
		_, run := owner.request("GET", "/api/v1/messages/runs/"+job, "", "", "", 200)
		value := run["run"].(map[string]any)
		if value["status"] == "completed_with_errors" {
			if value["succeededItems"] != float64(1) || value["conflictItems"] != float64(1) {
				t.Fatal(value)
			}
			break
		}
		_, pending := node.request("GET", commands, "", secret, "", 200)
		for _, raw := range pending["commands"].([]any) {
			cmd := raw.(map[string]any)
			if cmd["type"] != "script_start" {
				continue
			}
			id := cmd["payload"].(map[string]any)["runId"].(string)
			if processed[id] {
				continue
			}
			processed[id] = true
			path := "/api/v1/machines/" + machine + "/script-runs/" + id
			_, payload := node.request("GET", path+"/payload", "", secret, "", 200)
			if payload["canceled"] == true {
				t.Fatal(payload)
			}
			for _, event := range []string{
				`{"seq":1,"type":"started","instanceId":"test-instance"}`,
				`{"seq":2,"type":"log","stream":"stdout","chunk":"written","instanceId":"test-instance"}`,
				`{"seq":3,"type":"finished","status":"succeeded","exitCode":0,"instanceId":"test-instance"}`,
			} {
				node.request("POST", path+"/events", event, secret, "", 200)
			}
		}
		select {
		case <-ctx.Done():
			t.Fatalf("batch did not settle: %v", run)
		case <-time.After(60 * time.Millisecond):
		}
	}
	for i, row := range rows {
		var out *string
		require(t, a.data.QueryRow(ctx, `SELECT cells->>$3 FROM aib_data_rows WHERE table_id=$1 AND row_id=$2`, table, row, col).Scan(&out))
		if i == 0 && out != nil || i == 1 && (out == nil || *out != "written") {
			t.Fatalf("incorrect row %d writeback %v", i, out)
		}
	}
}

func TestAppPostgresCloseIdleSessionAfterRestart(t *testing.T) {
	a, owner := serveApp(t, appTestConfig(t, testkit.Postgres(t)))
	owner.signIn("bootstrap", "close-restart@example.test", "")
	node, machine, token := extensionNode(t, owner)
	base := "/api/v1/machines/" + machine
	opened := owner.account("/api/v1/sessions", fmt.Sprintf(`{"machineId":%q,"harnessId":"codex","cwd":"/workspace","title":"Restart"}`, machine), 201)
	id := opened["id"].(string)
	route := "/api/v1/sessions/" + id
	open := waitNodeCommand(t, node, base, token, "open")
	node.request("POST", base+"/commands/"+open["id"].(string)+"/result", `{"ok":true}`, token, "", 200)
	owner.account(route+"/auto-approve", `{"autoApprove":true}`, 200)

	// Advance the Node before background recovery processes the old idle session.
	m, err := a.control.Fleet.Machine(t.Context(), opened["ownerId"].(string), machine, time.Now())
	require(t, err)
	m.NodeReport.InstanceID = "restarted"
	_, err = a.control.Fleet.Heartbeat(t.Context(), machine, token, m.NodeReport, time.Now())
	require(t, err)
	owner.account(route+"/interrupt", `{}`, 409)
	closed := owner.account(route+"/close", `{}`, 200)
	if closed["commandId"] != nil || closed["session"].(map[string]any)["status"] != "closed" {
		t.Fatal(closed)
	}
	var clean bool
	require(t, a.state.QueryRow(t.Context(), `SELECT runtime_token_hash IS NULL AND NOT EXISTS (
		SELECT 1 FROM aib_cp_commands WHERE session_id=$1 AND result IS NULL AND NOT retired)
		FROM aib_cp_sessions WHERE id=$1`, id).Scan(&clean))
	if !clean {
		t.Fatal("closed session retained a runtime token or pending command")
	}
	owner.account(route+"/close", `{}`, 409)
	owner.request("DELETE", route, "", "", "33bba8d2-97ab-4bc7-8c00-000000000099", 200)
}

func TestAppPostgresSessionOpenOptions(t *testing.T) {
	_, owner := serveApp(t, appTestConfig(t, testkit.Postgres(t)))
	owner.signIn("bootstrap", "open-options@example.test", "")
	node, machine, token := extensionNode(t, owner)
	open := fmt.Sprintf(`{"machineId":%q,"harnessId":"codex","cwd":"/workspace","title":"Resume",`, machine)
	source := owner.account("/api/v1/sessions", open+`"resumeSessionId":"native-1"}`, 201)["id"]
	_, commands := node.request("GET", "/api/v1/machines/"+machine+"/commands", "", token, "", 200)
	if commands["commands"].([]any)[0].(map[string]any)["payload"].(map[string]any)["resumeSessionId"] != "native-1" {
		t.Fatal("missing native resume ID")
	}
	branch := owner.account("/api/v1/sessions", open+fmt.Sprintf(`"handoffFromSessionId":%q,"handoffMode":"branch","handoffUpToSequence":0}`, source), 201)
	if branch["handoffFromSessionId"] != source || branch["handoffMode"] != "branch" {
		t.Fatal(branch)
	}
}

func TestAppPostgresRuntimeWorkspaceAndCatalog(t *testing.T) {
	a, owner := serveApp(t, appTestConfig(t, testkit.Postgres(t)))
	owner.signIn("bootstrap", "runtime-workspace@example.test", "")
	node, machine, token := extensionNode(t, owner)
	project := owner.account("/api/v1/projects", fmt.Sprintf(`{"name":"Runtime source","initialLocations":[{"machineId":%q,"cwd":"/workspace","mode":"attached"}]}`, machine), 201)["id"].(string)
	_, detail := owner.request("GET", "/api/v1/projects/"+project, "", "", "", 200)
	if locations := detail["locations"].([]any); len(locations) != 1 || locations[0].(map[string]any)["machineId"] != machine {
		t.Fatal(detail)
	}
	w := owner.account("/api/v1/workspaces", fmt.Sprintf(`{"name":"Runtime","kind":"main","projectId":%q,"machineId":%q,"path":"/workspace"}`, project, machine), 201)
	workspace := w["workspace"].(map[string]any)["id"].(string)
	path := "/api/v1/machines/" + machine + "/commands"
	node.request("POST", path+"/"+w["commandId"].(string)+"/result", fmt.Sprintf(`{"ok":true,"workspaceResult":{"id":%q,"kind":"main","path":"/workspace","repos":[]}}`, workspace), token, "", 200)
	session := owner.account("/api/v1/sessions", fmt.Sprintf(`{"projectId":%q,"workspaceId":%q,"machineId":%q,"harnessId":"codex","cwd":"/workspace","title":"Runtime source"}`, project, workspace, machine), 201)["id"].(string)
	_, commands := node.request("GET", path, "", token, "", 200)
	c := commands["commands"].([]any)[0].(map[string]any)
	runtimeToken := c["payload"].(map[string]any)["sessionToken"].(string)
	open := c["id"].(string)
	node.request("POST", path+"/"+open+"/result", `{"ok":true}`, token, "", 200)
	_, result := node.request("GET", "/api/v1/runtime/workspace", "", runtimeToken, "", 200)
	if result["workspace"].(map[string]any)["id"] != workspace {
		t.Fatal(result)
	}
	node.request("GET", "/api/v1/runtime/skills", "", runtimeToken, "", 200)
	node.request("GET", "/api/v1/runtime/devices", "", runtimeToken, "", 200)
	node.request("GET", "/api/v1/runtime/targets?projectId=other", "", runtimeToken, "", 403)
	_, targets := node.request("GET", "/api/v1/runtime/targets", "", runtimeToken, "", 200)
	if len(targets["targets"].([]any)) != 1 {
		t.Fatal(targets)
	}
	fetchedAt := time.Now().UTC().Format(time.RFC3339Nano)
	msg := fmt.Sprintf(`{"type":"catalog_observed","eventId":"catalog_fixture","data":{"openId":%q,"harnessKey":"codex-app-server:codex","fetchedAt":%q,"capabilities":{"models":true},"defaultModelId":"m1","models":[{"id":"m1","name":"Model one"}]}}`, open, fetchedAt)
	catalogPath := "/api/v1/machines/" + machine + "/sessions/" + session + "/catalog-observed"
	for i, raw := range []string{msg, msg, strings.Replace(msg, "Model one", "Changed title", 1)} {
		_, obs := node.request("POST", catalogPath, raw, token, "", 200)
		if obs["dropped"] != (i == 2) {
			t.Fatal(obs)
		}
	}
	var revision int
	require(t, a.state.QueryRow(t.Context(), `SELECT revision FROM aib_cp_catalog_records WHERE machine_id=$1 AND harness_id='codex'`, machine).Scan(&revision))
	if revision != 1 {
		t.Fatal("catalog replay advanced the revision", revision)
	}
	inspect := "/api/v1/machines/" + machine + "/harnesses/codex/inspect"
	cached := owner.account(inspect, fmt.Sprintf(`{"kind":"catalog","cwd":"/workspace","refreshPolicy":"auto","sessionId":%q,"warmCluster":true}`, session), 202)["operation"].(map[string]any)
	if cached["status"] != "succeeded" || cached["result"].(map[string]any)["capabilities"].(map[string]any)["skills"] != false {
		t.Fatal(cached)
	}
	for _, field := range []string{`"refreshPolicy":"auto"`, `"forceRefresh":true`, `"modelId":"m1"`, `"sessionId":"s"`, `"warmCluster":true`} {
		owner.account(inspect, `{"kind":"native_sessions","cwd":"/workspace",`+field+`}`, 400)
	}
	owner.account(inspect, `{"kind":"catalog","refreshPolicy":"invalid"}`, 400)
	for _, fields := range []string{`"refreshPolicy":"force"`, `"refreshPolicy":"auto","forceRefresh":true`, `"refreshPolicy":"auto","modelId":"m1"`} {
		op := owner.account(inspect, `{"kind":"catalog","cwd":"/workspace",`+fields+`}`, 202)["operation"].(map[string]any)
		if op["status"] != "pending" {
			t.Fatal(op)
		}
	}
	_, commands = node.request("GET", path, "", token, "", 200)
	probes := commands["commands"].([]any)
	if len(probes) != 3 {
		t.Fatal(probes)
	}
	for i, probe := range probes {
		payload := probe.(map[string]any)["payload"].(map[string]any)
		if i < 2 && payload["forceRefresh"] != true || i == 2 && (payload["modelId"] != "m1" || payload["allowColdProbe"] != true) {
			t.Fatal(payload)
		}
	}
}

func TestAppPostgresRuntimeDeviceApproval(t *testing.T) {
	a, owner := serveApp(t, appTestConfig(t, testkit.Postgres(t)))
	owner.signIn("bootstrap", "device-approval@example.test", "")
	node, machine, token := extensionNode(t, owner)
	project := owner.account("/api/v1/projects", `{"name":"Device project"}`, 201)["id"].(string)
	credential := owner.account("/api/v1/credentials", `{"name":"Fixture API","type":"api_key","secret":"fixture-authorized-key"}`, 201)["credential"].(map[string]any)["id"].(string)
	device := owner.account("/api/v1/device-resources", fmt.Sprintf(`{"name":"Fixture HTTP","type":"http","endpoint":"https://192.0.2.1","credentialId":%q}`, credential), 201)["device"].(map[string]any)["id"].(string)
	owner.account("/api/v1/projects/"+project+"/bound-devices", fmt.Sprintf(`{"deviceId":%q,"mode":"ask"}`, device), 201)
	w := owner.account("/api/v1/workspaces", fmt.Sprintf(`{"name":"Runtime","kind":"main","projectId":%q,"machineId":%q,"path":"/workspace"}`, project, machine), 201)
	workspace := w["workspace"].(map[string]any)["id"].(string)
	node.request("POST", "/api/v1/machines/"+machine+"/commands/"+w["commandId"].(string)+"/result",
		fmt.Sprintf(`{"ok":true,"workspaceResult":{"id":%q,"kind":"main","path":"/workspace","repos":[]}}`, workspace), token, "", 200)
	session := owner.account("/api/v1/sessions", fmt.Sprintf(`{"projectId":%q,"machineId":%q,"workspaceId":%q,"harnessId":"codex","cwd":"/workspace","title":"Device source"}`, project, machine, workspace), 201)["id"].(string)
	base := "/api/v1/machines/" + machine
	_, commands := node.request("GET", base+"/commands", "", token, "", 200)
	open := commands["commands"].([]any)[0].(map[string]any)
	runtimeToken := open["payload"].(map[string]any)["sessionToken"].(string)
	node.request("POST", base+"/commands/"+open["id"].(string)+"/result", `{"ok":true}`, token, "", 200)
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	relay, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(owner.url, "http")+base+"/remote-relay", &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + token}},
	})
	require(t, err)
	defer relay.CloseNow()
	require(t, wsjson.Write(ctx, relay, map[string]any{"type": "hello", "protocolVersion": 1, "instanceId": "test-instance"}))
	var frame map[string]any
	require(t, wsjson.Read(ctx, relay, &frame))
	if frame["type"] != "hello_ack" {
		t.Fatal(frame)
	}
	request, err := http.NewRequestWithContext(ctx, "POST", owner.url+"/api/v1/runtime/devices/"+device+"/exec", strings.NewReader(`{"method":"POST","path":"/fixture","body":"{}"}`))
	require(t, err)
	request.Header.Set("Authorization", "Bearer "+runtimeToken)
	request.Header.Set("Content-Type", "application/json")
	type response struct {
		status int
		body   []byte
		err    error
	}
	replied := make(chan response, 1)
	go func() {
		res, err := http.DefaultClient.Do(request)
		if err != nil {
			replied <- response{err: err}
			return
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		replied <- response{res.StatusCode, body, err}
	}()
	var approval string
	for {
		err = a.state.QueryRow(ctx, `SELECT id FROM aib_cp_device_approvals WHERE session_id=$1 AND status='pending'`, session).Scan(&approval)
		if err == nil {
			break
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal(err)
		}
		select {
		case unexpected := <-replied:
			t.Fatalf("no human approval was requested: %d %s %v", unexpected.status, unexpected.body, unexpected.err)
		case <-ctx.Done():
			t.Fatal("no pending approval")
		case <-time.After(30 * time.Millisecond):
		}
	}
	node.request("POST", "/api/v1/runtime/sessions/"+session+"/answer", fmt.Sprintf(`{"requestId":%q,"optionId":"allow"}`, approval), runtimeToken, "ffbba8d2-97ab-4bc7-8c00-000000000001", 403)
	owner.account("/api/v1/sessions/"+session+"/permissions", fmt.Sprintf(`{"requestId":%q,"optionId":"allow"}`, approval), 200)
	require(t, wsjson.Read(ctx, relay, &frame))
	if frame["type"] != "run_operation" {
		t.Fatal(frame)
	}
	wire := frame["request"].(map[string]any)
	if wire["kind"] != "http_request" || wire["method"] != "POST" || wire["path"] != "/fixture" {
		t.Fatal("wrong approved operation")
	}
	require(t, wsjson.Write(ctx, relay, map[string]any{"type": "operation_result", "operationId": frame["operationId"], "result": map[string]any{"status": 200}}))
	select {
	case res := <-replied:
		require(t, res.err)
		if res.status != 200 || !strings.Contains(string(res.body), `"status":200`) {
			t.Fatalf("approved request: %d %s", res.status, res.body)
		}
	case <-ctx.Done():
		t.Fatal("the relay response did not reach the approved request")
	}
}

type quotaTransport func(*http.Request) (*http.Response, error)

func (f quotaTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAppPostgresCloudQuotaRefresh(t *testing.T) {
	cfg := appTestConfig(t, testkit.Postgres(t))
	cfg.quotaHTTP = &http.Client{Transport: quotaTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "chatgpt.com" || r.Header.Get("Authorization") != "Bearer fixture-oauth-token" {
			return nil, fmt.Errorf("unexpected provider request for %s", r.URL.Host)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"plan_type":"plus","rate_limit":{"primary_window":{"used_percent":15,"limit_window_seconds":18000}}}`)), Header: make(http.Header)}, nil
	})}
	_, owner := serveApp(t, cfg)
	owner.signIn("bootstrap", "cloud-quota@example.test", "")
	n, machine, secret := extensionNode(t, owner)
	pull := owner.account("/api/v1/account-sync/pull", fmt.Sprintf(`{"machineId":%q,"harnessId":"codex","name":"Cloud quota"}`, machine), 202)["operation"].(map[string]any)["id"].(string)
	_, captured := n.request("POST", "/api/v1/machines/"+machine+"/account-sync/"+pull+"/payload",
		fmt.Sprintf(`{"payload":{"version":1,"vendor":"codex","authKind":"oauth_session","format":"codex_auth_json_v1","rawJson":{"auth_mode":"chatgpt","tokens":{"access_token":"fixture-oauth-token","account_id":"acct-fixture"}}},"state":{"vendor":"codex","status":"authenticated","storageMode":"file","quotaStatus":"unavailable","checkedAt":%q}}`, time.Now().UTC().Format(time.RFC3339Nano)), secret, "", 200)
	response := owner.account("/api/v1/subscription-accounts/"+captured["accountId"].(string)+"/refresh-quota", "{}", 200)
	value := response["account"].(map[string]any)
	if response["source"] != "cloud" || value["plan"] != "plus" || value["lastQuota"].(map[string]any)["quotas"].([]any)[0].(map[string]any)["usedPercent"] != float64(15) {
		t.Fatal(response)
	}
	raw, err := json.Marshal(response)
	require(t, err)
	if strings.Contains(string(raw), "fixture-oauth-token") {
		t.Fatal("provider credential leaked in account response")
	}
}

func TestAppPostgresMailAttachmentReceipt(t *testing.T) {
	cfg := appTestConfig(t, testkit.Postgres(t))
	a, owner := serveApp(t, cfg)
	owner.signIn("bootstrap", "mail-attachment@example.test", "")
	var user string
	require(t, a.state.QueryRow(t.Context(), `SELECT id FROM aib_cp_users WHERE email=$1`, "mail-attachment@example.test").Scan(&user))
	project := owner.account("/api/v1/projects", `{"name":"Mail attachments"}`, 201)["id"].(string)
	cfg.Now = time.Now
	ports := messagePorts{app: a, config: cfg}
	channel := messaging.MessageChannel{ID: "mail_fixture", Scope: "project", ProjectID: project, OwnerID: user}
	payload := []messaging.MailAsset{{Name: "message.txt", Content: []byte("fixture attachment")}}
	first, err := ports.saveMailAssets(channel, "mail-one", payload)
	require(t, err)
	replay, err := ports.saveMailAssets(channel, "mail-one", payload)
	require(t, err)
	if len(first) != 1 || len(replay) != 1 || first[0] != replay[0] {
		t.Fatal(first, replay)
	}
	var count int
	require(t, a.state.QueryRow(t.Context(), `SELECT count(*) FROM aib_res_records WHERE id=$1 AND record->>'projectId'=$2`, first[0].ID, project).Scan(&count))
	if count != 1 {
		t.Fatal(count)
	}
	channel.ProjectID = "unknown_project"
	if _, err := ports.saveMailAssets(channel, "mail-two", payload); err == nil {
		t.Fatal("mail attachments were written without current project access")
	}
}

func TestAppPostgresAutomaticConfigurationDeployment(t *testing.T) {
	_, owner := serveApp(t, appTestConfig(t, testkit.Postgres(t)))
	owner.signIn("bootstrap", "deploy@example.test", "")
	n, machine, secret := extensionNode(t, owner)
	rec := owner.account("/api/v1/configurations", `{"name":"Fixture MCP","kind":"json","category":"mcp","filename":"mcp.json","content":"{\"mcpServers\":{\"test\":{\"url\":\"https://example.test/mcp\"}}}"}`, 201)
	id := rec["configuration"].(map[string]any)["id"].(string)
	route := "/api/v1/configurations/" + id + "/sync-policy"
	_, initial := owner.request("GET", route, "", "", "", 200)
	if initial["policy"].(map[string]any)["version"] != float64(0) {
		t.Fatal(initial)
	}
	owner.account(route, `{"expectedVersion":0,"autoSync":true,"scope":"all"}`, 200)
	command := "/api/v1/machines/" + machine + "/commands"
	confirm := func(action, receipt string) {
		t.Helper()
		for stop := time.Now().Add(8 * time.Second); time.Now().Before(stop); {
			_, wire := n.request("GET", command, "", secret, "", 200)
			for _, raw := range wire["commands"].([]any) {
				item := raw.(map[string]any)
				if item["type"] != "harness_sync" {
					continue
				}
				payload := item["payload"].(map[string]any)
				if payload["action"] != action || item["sessionId"] != "" {
					t.Fatal(item)
				}
				n.request("POST", command+"/"+item["id"].(string)+"/result", receipt, secret, "", 200)
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("missing automatic %s command", action)
	}
	confirm("targets", `{"ok":true,"syncResult":{"action":"targets","supported":true,"targets":[{"id":"codex-user-mcp","label":"MCP","scopes":["user"],"kinds":["json"],"maxBytes":2048}]}}`)
	hash := strings.Repeat("a", 64)
	confirm("preview", fmt.Sprintf(`{"ok":true,"syncResult":{"action":"preview","supported":true,"targetId":"codex-user-mcp","scope":"user","currentHash":"absent","resultHash":%q,"canApply":true}}`, hash))
	confirm("apply", fmt.Sprintf(`{"ok":true,"syncResult":{"action":"apply","supported":true,"targetId":"codex-user-mcp","scope":"user","appliedHash":%q,"backupId":"backup_one"}}`, hash))
	_, read := owner.request("GET", route, "", "", "", 200)
	value := read["deployments"].([]any)[0].(map[string]any)
	if value["status"] != "synced" || value["syncedVersion"] != float64(1) {
		t.Fatal(value)
	}
	owner.account(route, `{"expectedVersion":1,"autoSync":false,"scope":"all"}`, 200)
	_, read = owner.request("GET", route, "", "", "", 200)
	if read["deployments"].([]any)[0].(map[string]any)["status"] != "disabled" {
		t.Fatal(read)
	}
}

func TestAppPostgresAccountFailoverResumesAfterClose(t *testing.T) {
	_, owner := serveApp(t, appTestConfig(t, testkit.Postgres(t)))
	owner.signIn("bootstrap", "failover@example.test", "")
	n, machine, secret := extensionNode(t, owner)
	path := "/api/v1/machines/" + machine
	command := path + "/commands"
	capture := func(name string) string {
		t.Helper()
		pull := owner.account("/api/v1/account-sync/pull", fmt.Sprintf(`{"machineId":%q,"harnessId":"codex","name":%q}`, machine, name), 202)["operation"].(map[string]any)["id"].(string)
		_, record := n.request("POST", path+"/account-sync/"+pull+"/payload",
			fmt.Sprintf(`{"payload":{"version":1,"vendor":"codex","authKind":"api_key","format":"codex_api_key_v1","token":%q},"state":{"vendor":"codex","status":"authenticated","storageMode":"env","quotaStatus":"not_applicable","checkedAt":%q}}`, name, time.Now().UTC().Format(time.RFC3339Nano)), secret, "", 200)
		id := record["accountId"].(string)
		n.request("POST", command+"/"+pull+"/result", fmt.Sprintf(`{"ok":true,"accountSyncResult":{"action":"pull","vendor":"codex","supported":true,"accountId":%q,"accountVersion":1}}`, id), secret, "", 200)
		return id
	}
	first, second := capture("first-credential"), capture("second-credential")
	pool := owner.account("/api/v1/account-pools", fmt.Sprintf(`{"provider":"codex","name":"Failover","accountIds":[%q,%q],"autoFailover":true,"strategy":"round_robin"}`, first, second), 201)["accountPool"].(map[string]any)["id"].(string)
	binding := owner.account("/api/v1/account-pools/bind", fmt.Sprintf(`{"machineId":%q,"harnessId":"codex","poolId":%q,"syncNow":true}`, machine, pool), 202)["operation"].(map[string]any)["id"].(string)
	ackPush := func(key, account string) {
		n.request("POST", command+"/"+key+"/result", fmt.Sprintf(`{"ok":true,"accountSyncResult":{"action":"push","vendor":"codex","supported":true,"applied":true,"accountId":%q,"accountVersion":1}}`, account), secret, "", 200)
	}
	_, selected := n.request("GET", path+"/account-sync/"+binding+"/payload", "", secret, "", 200)
	startAccount := selected["accountId"].(string)
	nextAccount := second
	if startAccount == second {
		nextAccount = first
	}
	ackPush(binding, startAccount)
	id := owner.account("/api/v1/sessions", fmt.Sprintf(`{"machineId":%q,"harnessId":"codex","cwd":"/workspace","title":"Failover"}`, machine), 201)["id"].(string)
	wait := func(wanted string) map[string]any {
		t.Helper()
		for stop := time.Now().Add(8 * time.Second); time.Now().Before(stop); {
			_, wire := n.request("GET", command, "", secret, "", 200)
			for _, raw := range wire["commands"].([]any) {
				item := raw.(map[string]any)
				if item["type"] == wanted {
					return item
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("missing %s", wanted)
		return nil
	}
	open := wait("open")["id"].(string)
	n.request("POST", command+"/"+open+"/result", `{"ok":false,"error":"quota","accountFailure":{"kind":"quota_exhausted","message":"quota"}}`, secret, "", 200)
	closing := wait("close")
	_, before := n.request("GET", command, "", secret, "", 200)
	for _, raw := range before["commands"].([]any) {
		if raw.(map[string]any)["type"] == "account_sync" {
			t.Fatal("account sync was released before close ACK")
		}
	}
	n.request("POST", command+"/"+closing["id"].(string)+"/result", `{"ok":true}`, secret, "", 200)
	sync := wait("account_sync")
	if sync["sessionId"] != "" {
		t.Fatal(sync)
	}
	op := sync["id"].(string)
	_, next := n.request("GET", path+"/account-sync/"+op+"/payload", "", secret, "", 200)
	if next["accountId"] != nextAccount {
		t.Fatal("the exhausted account was selected again")
	}
	ackPush(op, nextAccount)
	reopened := wait("open")
	if reopened["sessionId"] != id || reopened["id"] == open || reopened["payload"].(map[string]any)["sessionToken"] == "" {
		t.Fatal("the session did not reopen with a fresh execution credential")
	}
}

func TestAppPostgresClusterDispatchFromZero(t *testing.T) {
	a, owner := serveApp(t, appTestConfig(t, testkit.Postgres(t)))
	owner.signIn("bootstrap", "cluster-session@example.test", "")
	_, relayMachine, token := extensionNode(t, owner)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	socket, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(owner.url, "http")+"/api/v1/machines/"+relayMachine+"/remote-relay",
		&websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + token}}})
	require(t, err)
	defer socket.CloseNow()
	require(t, wsjson.Write(ctx, socket, map[string]any{"type": "hello", "protocolVersion": 1, "instanceId": "test-instance"}))
	var frame map[string]any
	require(t, wsjson.Read(ctx, socket, &frame))
	cred := owner.account("/api/v1/credentials", `{"name":"K8s fixture","type":"api_key","secret":"cluster-dispatch-fixture"}`, 201)["credential"].(map[string]any)["id"].(string)
	dev := owner.account("/api/v1/device-resources", fmt.Sprintf(`{"name":"K8s fixture","type":"kubernetes","endpoint":"https://192.0.2.1:6443","namespace":"ai-builder-agents","credentialId":%q}`, cred), 201)["device"].(map[string]any)["id"].(string)
	m := owner.account("/api/v1/machines/clusters", fmt.Sprintf(`{"name":"Elastic","clusterConfig":{"deviceResourceId":%q,"controllerUrl":%q,"minReplicas":0,"maxReplicas":1}}`, dev, owner.url), 201)["machine"].(map[string]any)
	cluster := m["id"].(string)
	opened := owner.account("/api/v1/sessions", fmt.Sprintf(`{"machineId":%q,"harnessId":"codex","cwd":"/workspace","title":"Await worker"}`, cluster), 201)
	id := opened["id"].(string)
	if opened["status"] != "opening" {
		t.Fatal(opened)
	}
	require(t, wsjson.Read(ctx, socket, &frame))
	operation := frame["request"].(map[string]any)
	if operation["kind"] != "kubernetes_cluster_ensure_pod" {
		t.Fatal(operation)
	}
	spec := operation["clusterPod"].(map[string]any)
	require(t, wsjson.Write(ctx, socket, map[string]any{"type": "operation_result", "operationId": frame["operationId"], "result": map[string]any{"phase": "Running"}}))
	worker := &client{testing: t, url: owner.url}
	_, credentials := worker.request("POST", "/api/v1/machines/enroll", fmt.Sprintf(`{"name":"Elastic cluster worker","instanceId":"fixture-worker","controllerUrl":%q,"version":"1.0.0","os":"linux","arch":"amd64","capacity":1,"accountSync":true,"aibRuntime":true,"roots":["/workspace"],"harnesses":[{"id":"codex","name":"Codex","available":true,"protocol":"codex-app-server"}]}`, owner.url), spec["enrollmentToken"].(string), "", 201)
	machine, secret := credentials["machineId"].(string), credentials["nodeToken"].(string)
	base := "/api/v1/machines/" + machine
	for {
		_, wire := worker.request("GET", base+"/commands", "", secret, "", 200)
		commands := wire["commands"].([]any)
		if len(commands) > 0 {
			open := commands[0].(map[string]any)
			if open["sessionId"] != id || open["type"] != "open" {
				t.Fatal(open)
			}
			_, list := owner.request("GET", "/api/v1/machines", "", "", "", 200)
			var summary map[string]any
			for _, raw := range list["machines"].([]any) {
				item := raw.(map[string]any)
				if item["id"] == cluster {
					status := item["clusterStatus"].(map[string]any)
					summary = status["workers"].([]any)[0].(map[string]any)
				}
			}
			if summary["phase"] != "busy" || summary["activeSessionCount"] != 1.0 {
				t.Fatalf("unexpected worker: %v", summary)
			}
			created, err := time.Parse(time.RFC3339, summary["createdAt"].(string))
			if err != nil || created.IsZero() {
				t.Fatalf("invalid worker createdAt: %v", summary)
			}
			worker.request("POST", base+"/commands/"+open["id"].(string)+"/result", `{"ok":true}`, secret, "", 200)
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("cluster Worker was not assigned")
		case <-time.After(50 * time.Millisecond):
		}
	}
	var waiters int
	require(t, a.state.QueryRow(ctx, `SELECT count(*) FROM aib_cp_cluster_session_queue WHERE session_id=$1`, id).Scan(&waiters))
	if waiters != 0 {
		t.Fatal("assigned session remained in the queue")
	}
	_, session := owner.request("GET", "/api/v1/sessions/"+id, "", "", "", 200)
	if session["machineId"] != cluster || session["status"] != "idle" {
		t.Fatal(session)
	}
}

type jsonResponse struct {
	status int
	body   map[string]any
	err    error
}

func receiveJSON(req *http.Request) <-chan jsonResponse {
	result := make(chan jsonResponse, 1)
	go func() {
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			result <- jsonResponse{err: err}
			return
		}
		defer res.Body.Close()
		var body map[string]any
		err = json.NewDecoder(res.Body).Decode(&body)
		result <- jsonResponse{status: res.StatusCode, body: body, err: err}
	}()
	return result
}

func TestAppPostgresBoundWorkspacePayloads(t *testing.T) {
	_, owner := serveApp(t, appTestConfig(t, testkit.Postgres(t)))
	owner.signIn("bootstrap", "bound@example.test", "")
	node, machine, token := extensionNode(t, owner)
	base := "/api/v1/machines/" + machine
	project := owner.account("/api/v1/projects", `{"name":"Probe"}`, 201)["id"].(string)
	w := owner.account("/api/v1/workspaces", fmt.Sprintf(`{"name":"Probe","projectId":%q,"machineId":%q,"kind":"main","path":"/workspace"}`, project, machine), 201)
	id := w["workspace"].(map[string]any)["id"].(string)
	node.request("POST", base+"/commands/"+w["commandId"].(string)+"/result",
		fmt.Sprintf(`{"ok":true,"workspaceResult":{"id":%q,"kind":"main","path":"/workspace","repos":[]}}`, id), token, "", 200)
	for _, tc := range []struct{ kind, ack string }{
		{"workspace_probe", `{"ok":true,"workspaceProbe":{"roots":["/workspace"],"entries":[]}}`},
		{"workspace_files", `{"ok":true,"workspaceFiles":{"cwd":"/workspace","files":[],"truncated":false}}`},
	} {
		body := fmt.Sprintf(`{"workspaceId":%q,"cwd":"/workspace","query":"file","limit":42}`, id)
		req, err := http.NewRequestWithContext(t.Context(), "POST", owner.url+base+"/"+strings.ReplaceAll(tc.kind, "_", "-"), strings.NewReader(body))
		require(t, err)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", owner.url)
		req.Header.Set("X-CSRF-Token", owner.csrf)
		req.AddCookie(owner.cookie)
		response := receiveJSON(req)
		cmd := waitNodeCommand(t, node, base, token, tc.kind)
		payload := cmd["payload"].(map[string]any)
		_, query := payload["query"]
		_, limit := payload["limit"]
		if payload["cwd"] != "/workspace" || tc.kind == "workspace_probe" && (query || limit) ||
			tc.kind == "workspace_files" && (payload["query"] != "file" || payload["limit"] != float64(42)) {
			t.Error(tc.kind, payload)
		}
		node.request("POST", base+"/commands/"+cmd["id"].(string)+"/result", tc.ack, token, "", 200)
		got := <-response
		require(t, got.err)
		if got.status != 200 {
			t.Fatal(got.status, got.body)
		}
	}
}

func TestAppPostgresWorkspaceProbeBeforeBinding(t *testing.T) {
	_, owner := serveApp(t, appTestConfig(t, testkit.Postgres(t)))
	owner.signIn("bootstrap", "probe@example.test", "")
	n, machine, secret := extensionNode(t, owner)
	path := "/api/v1/machines/" + machine
	owner.account(path+"/workspace-files", `{"cwd":"/other","query":"lookup"}`, 403)
	for _, test := range []struct{ route, kind, body, ack, key string }{
		{"/workspace-probe", "workspace_probe", `{}`, `{"ok":true,"workspaceProbe":{"roots":["/workspace"],"entries":[]}}`, "roots"},
		{"/workspace-files", "workspace_files", `{"cwd":"/workspace","query":"file"}`, `{"ok":true,"workspaceFiles":{"cwd":"/workspace","files":[],"truncated":false}}`, "files"},
	} {
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		req, err := http.NewRequestWithContext(ctx, "POST", owner.url+path+test.route, strings.NewReader(test.body))
		require(t, err)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", owner.url)
		req.Header.Set("X-CSRF-Token", owner.csrf)
		req.AddCookie(owner.cookie)
		response := receiveJSON(req)
		for {
			_, wire := n.request("GET", path+"/commands", "", secret, "", 200)
			commands := wire["commands"].([]any)
			if len(commands) > 0 {
				value := commands[0].(map[string]any)
				if value["type"] != test.kind || value["sessionId"] != "" {
					t.Fatal(value)
				}
				n.request("POST", path+"/commands/"+value["id"].(string)+"/result", test.ack, secret, "", 200)
				break
			}
			select {
			case <-ctx.Done():
				cancel()
				t.Fatal("workspace request did not queue")
			case <-time.After(40 * time.Millisecond):
			}
		}
		result := <-response
		cancel()
		require(t, result.err)
		if result.status != 200 || result.body[test.key] == nil {
			t.Fatal(result.status, result.body)
		}
	}
}

func TestAppPostgresEmailAndFeishuPermissionWriteback(t *testing.T) {
	a, owner := serveApp(t, appTestConfig(t, testkit.Postgres(t)))
	owner.signIn("bootstrap", "approval@example.test", "")
	n, machine, secret := extensionNode(t, owner)
	base := "/api/v1/machines/" + machine
	session := owner.account("/api/v1/sessions", fmt.Sprintf(`{"machineId":%q,"harnessId":"codex","cwd":"/workspace","title":"Confirm"}`, machine), 201)["id"].(string)
	_, commands := n.request("GET", base+"/commands", "", secret, "", 200)
	open := commands["commands"].([]any)[0].(map[string]any)["id"].(string)
	n.request("POST", base+"/commands/"+open+"/result", `{"ok":true}`, secret, "", 200)
	nodeEvents := base + "/sessions/" + session + "/events"
	n.request("POST", nodeEvents, `{"events":[{"eventId":"permission_capability","type":"capabilities","data":{"permissions":true}}]}`, secret, "", 200)
	requestItem := func(id string) messaging.MessageInteraction {
		t.Helper()
		n.request("POST", nodeEvents, fmt.Sprintf(`{"events":[{"eventId":%q,"type":"permission_request","data":{"requestId":%q,"title":"Approve fixture","options":[{"id":"approve_once","name":"Approve","kind":"allow_once"},{"id":"approve_always","name":"Always","kind":"allow_always"}]}}]}`, "event_"+id, id), secret, "", 200)
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		defer cancel()
		for {
			var item string
			err := a.data.QueryRow(ctx, `SELECT id FROM aib_interactions WHERE subject_id=$1 AND request_ref=$2`, session, id).Scan(&item)
			if err == nil {
				value, err := messaging.LoadMessageInteraction(ctx, a.data, item)
				require(t, err)
				return value
			}
			if !errors.Is(err, pgx.ErrNoRows) {
				t.Fatal(err)
			}
			select {
			case <-ctx.Done():
				t.Fatal("the durable message outbox did not publish the permission request")
			case <-time.After(50 * time.Millisecond):
			}
		}
	}
	mail := requestItem("ask_email")
	emailToken, err := a.messageStore.IssueEmailAction(t.Context(), mail, mail.Options[0], mail.OwnerID, "fixture_mail")
	require(t, err)
	route := "/api/v1/messages/email-actions/" + emailToken
	_, preview := owner.request("GET", route, "", "", "", 200)
	if preview["canConfirm"] != true {
		t.Fatal(preview)
	}
	first := owner.account(route, "{}", 200)
	if first["outcome"] != "won" {
		t.Fatal(first)
	}
	owner.account(route, "{}", 409)
	feishu := requestItem("ask_feishu")
	_, err = a.data.Exec(t.Context(), `INSERT INTO aib_identity_bindings(id,provider,app_id,external_id,user_id,verified_via,verified_at,created_at,feishu_ws_verified)
        VALUES('fixture-binding','feishu','fixture-app','fixture-open',$1,'bot_code',now(),now(),true)`, mail.OwnerID)
	require(t, err)
	identity := messaging.ResponseIdentity{UserID: mail.OwnerID, AppID: "fixture-app", OpenID: "fixture-open"}
	if _, _, err := a.messageStore.Respond(t.Context(), identity, feishu.ID, "approve_always", "", "feishu-high", "feishu"); err == nil {
		t.Fatal("high-risk permission was accepted through a card")
	}
	status, approved, err := a.messageStore.Respond(t.Context(), identity, feishu.ID, "approve_once", "", "feishu-single", "feishu")
	require(t, err)
	if status != 200 || approved.(map[string]any)["outcome"] != "won" {
		t.Fatal(approved)
	}
	status, replay, err := a.messageStore.Respond(t.Context(), identity, feishu.ID, "approve_once", "", "feishu-single", "feishu")
	require(t, err)
	if status != 200 || replay.(map[string]any)["replayed"] != true {
		t.Fatal(replay)
	}
	var queued int
	require(t, a.state.QueryRow(t.Context(), `SELECT count(*) FROM aib_cp_commands WHERE session_id=$1 AND kind='permission'`, session).Scan(&queued))
	if queued != 2 {
		t.Fatal("review was applied more than once", queued)
	}
}

func TestAppPostgresResidentDeviceGrant(t *testing.T) {
	_, owner := serveApp(t, appTestConfig(t, testkit.Postgres(t)))
	owner.signIn("bootstrap", "resident-grant@example.test", "")
	n, machine, secret := extensionNode(t, owner)
	cred := owner.account("/api/v1/credentials", `{"name":"Resident credential","type":"api_key","secret":"fixture-secret"}`, 201)["credential"].(map[string]any)["id"].(string)
	device := owner.account("/api/v1/device-resources", fmt.Sprintf(`{"name":"Fixture device","type":"http","endpoint":"https://192.0.2.1","credentialId":%q}`, cred), 201)["device"].(map[string]any)["id"].(string)
	result := owner.account("/api/v1/resident-agents", fmt.Sprintf(`{"name":"Fixture router","scope":"personal","roleKind":"router","machineId":%q,"harnessId":"codex","cwd":"/workspace","openSession":true,"boundDevices":[{"deviceId":%q,"mode":"read_only"}]}`, machine, device), 201)
	id := result["agent"].(map[string]any)["id"].(string)
	session := result["session"].(map[string]any)["id"].(string)
	ensured := owner.account("/api/v1/resident-agents/"+id+"/ensure-session", "{}", 200)
	if ensured["session"].(map[string]any)["id"] != session {
		t.Fatal("ensure opened another execution")
	}
	base := "/api/v1/machines/" + machine
	_, wire := n.request("GET", base+"/commands", "", secret, "", 200)
	command := wire["commands"].([]any)[0].(map[string]any)
	runtime := command["payload"].(map[string]any)["sessionToken"].(string)
	_, inventory := n.request("GET", "/api/v1/runtime/devices", "", runtime, "", 200)
	entry := inventory["devices"].([]any)[0].(map[string]any)
	if entry["id"] != device || entry["mode"] != "read_only" || entry["source"] != "resident_agent" {
		t.Fatal(inventory)
	}
	n.request("POST", "/api/v1/runtime/devices/"+device+"/exec", `{"method":"POST","path":"/fixture"}`, runtime, "", 403)
}
