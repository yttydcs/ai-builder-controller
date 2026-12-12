package app

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ai-builder/controller/internal/testkit"
	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

func waitNodeCommand(t *testing.T, n *client, base, token, kind string) map[string]any {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	poll := time.NewTicker(40 * time.Millisecond)
	defer poll.Stop()
	for {
		_, wire := n.request("GET", base+"/commands", "", token, "", 200)
		for _, raw := range wire["commands"].([]any) {
			c := raw.(map[string]any)
			if c["type"] == kind {
				return c
			}
		}
		select {
		case <-ctx.Done():
			t.Fatalf("Node did not receive %s: %v", kind, wire)
			return nil
		case <-poll.C:
		}
	}
}

func binaryNodeRequest(t *testing.T, method, url, token string, body []byte, want int) []byte {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, url, bytes.NewReader(body))
	require(t, err)
	req.Header.Set("Authorization", "Bearer "+token)
	if method == "PUT" {
		req.Header.Set("Content-Type", "application/gzip")
	}
	res, err := http.DefaultClient.Do(req)
	require(t, err)
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	require(t, err)
	if res.StatusCode != want {
		t.Fatalf("%s %s = %d, want %d: %s", method, url, res.StatusCode, want, data)
	}
	return data
}

func TestAppPostgresMessageContextAndTemporaryGrant(t *testing.T) {
	a, owner := serveApp(t, appTestConfig(t, testkit.Postgres(t)))
	owner.signIn("bootstrap", "references@example.test", "")
	node, machine, token := extensionNode(t, owner)
	base := "/api/v1/machines/" + machine
	open := func() (string, string) {
		id := owner.account("/api/v1/sessions", fmt.Sprintf(`{"machineId":%q,"harnessId":"codex","cwd":"/workspace","title":"Resource reference"}`, machine), 201)["id"].(string)
		command := waitNodeCommand(t, node, base, token, "open")
		node.request("POST", base+"/commands/"+command["id"].(string)+"/result", `{"ok":true}`, token, "", 200)
		return id, command["payload"].(map[string]any)["sessionToken"].(string)
	}
	session, runtime := open()
	sourceSession, otherRuntime := open()
	node.request("POST", base+"/sessions/"+sourceSession+"/events", `{"events":[{"eventId":"source_fixture_answer","type":"assistant_message","text":"Previous session result."}]}`, token, "", 200)
	_, me := owner.request("GET", "/api/v1/auth/me", "", "", "", 200)
	ownerID := me["user"].(map[string]any)["id"].(string)
	owner.request("GET", "/api/v1/storage/volumes", "", "", "", 200)
	drive := "vol_home_" + ownerID
	owner.request("PUT", "/api/v1/storage/volumes/"+drive+"/upload?path=/drive-reference.txt", "Reference text from the Drive.", "", "", 200)
	item := owner.account("/api/v1/memory/items", `{"scope":"global","title":"Build runbook","summary":"Build context","content":"Run the reference checks."}`, 201)["item"].(map[string]any)["id"].(string)
	asset := owner.account("/api/v1/assets", `{"name":"notes.txt","contentBase64":"Rml4dHVyZSBhdHRhY2htZW50"}`, 201)["asset"].(map[string]any)["id"].(string)
	skill := owner.account("/api/v1/cloud-skills", `{"slug":"review-runbook","name":"Review Runbook","files":[{"path":"SKILL.md","content":"# Review"},{"path":"checks.txt","content":"Check files"}]}`, 201)["skill"].(map[string]any)["id"].(string)
	device := owner.account("/api/v1/device-resources", `{"name":"Fixture relay","type":"http","endpoint":"https://fixture.example.test"}`, 201)["device"].(map[string]any)["id"].(string)
	route := "/api/v1/sessions/" + session
	before := func(runtime string) {
		t.Helper()
		_, inventory := node.request("GET", "/api/v1/runtime/devices", "", runtime, "", 200)
		for _, v := range inventory["devices"].([]any) {
			if v.(map[string]any)["id"] == device {
				t.Fatalf("device grant leaked: %v", v)
			}
		}
	}
	before(runtime)
	owner.account(route+"/messages", fmt.Sprintf(`{"text":"Reject unsafe files","references":[{"kind":"device","id":%q},{"kind":"file","id":"../outside.txt"}]}`, device), 400)
	before(runtime)
	const text = "Apply the runbook"
	id := owner.account(route+"/messages", fmt.Sprintf(`{"text":%q,"cloudSkillIds":[%q],"attachments":[{"assetId":%q}],"references":[{"kind":"file","id":"docs/README.md"},{"kind":"memory","id":%q},{"kind":"device","id":%q},{"kind":"drive_file","id":%q},{"kind":"session","id":%q}]}`, text, skill, asset, item, device, drive+":/drive-reference.txt", sourceSession), 202)["commandId"].(string)
	command := waitNodeCommand(t, node, base, token, "message")
	payload := command["payload"].(map[string]any)
	prompt := payload["text"].(string)
	if command["id"] != id || !strings.Contains(prompt, "Run the reference checks.") || !strings.Contains(prompt, "Reference text from the Drive.") ||
		!strings.Contains(prompt, "Previous session result.") || !strings.HasSuffix(prompt, text) || payload["fileReferences"].([]any)[0] != "docs/README.md" || payload["controllerMessage"] != true {
		t.Fatal(command)
	}
	attachment := payload["attachments"].([]any)[0].(map[string]any)
	if attachment["assetId"] != asset || attachment["name"] != "notes.txt" {
		t.Fatal(attachment)
	}
	download := binaryNodeRequest(t, "GET", owner.url+"/api/v1/node/commands/"+id+"/attachments/"+asset, token, nil, 200)
	if string(download) != "Fixture attachment" {
		t.Fatal("attachment changed in transit")
	}
	wireSkill := payload["cloudSkills"].([]any)[0].(map[string]any)
	archiveURL := owner.url + "/api/v1/node/commands/" + id + "/cloud-skills/" + skill
	binaryNodeRequest(t, "GET", archiveURL, "invalid-token", nil, 401)
	zipData := binaryNodeRequest(t, "GET", archiveURL, token, nil, 200)
	gz, err := gzip.NewReader(bytes.NewReader(zipData))
	require(t, err)
	defer gz.Close()
	bundle := tar.NewReader(gz)
	entries := map[string]bool{}
	for {
		file, err := bundle.Next()
		if err == io.EOF {
			break
		}
		require(t, err)
		entries[file.Name] = true
	}
	if len(entries) != 2 || wireSkill["id"] != skill || wireSkill["archiveHash"] != fmt.Sprintf("%x", sha256.Sum256(zipData)) {
		t.Fatal(wireSkill, entries)
	}
	_, events := owner.request("GET", route+"/events", "", "", "", 200)
	found := false
	for _, raw := range events["events"].([]any) {
		ev := raw.(map[string]any)
		if ev["type"] == "user_message" && ev["text"] == text {
			found = len(ev["data"].(map[string]any)["references"].([]any)) == 5
		}
	}
	if !found {
		t.Fatal(events)
	}
	_, inventory := node.request("GET", "/api/v1/runtime/devices", "", runtime, "", 200)
	items := inventory["devices"].([]any)
	if len(items) != 1 {
		t.Fatal(inventory)
	}
	grant := items[0].(map[string]any)
	if grant["id"] != device || grant["mode"] != "ask" || grant["source"] != "session_grant" {
		t.Fatal(inventory)
	}
	before(otherRuntime)
	queuedDevice := owner.account("/api/v1/device-resources", `{"name":"Queued fixture","type":"http","endpoint":"https://queued.example.test"}`, 201)["device"].(map[string]any)["id"].(string)
	memory := "/api/v1/memory/items/" + item
	owner.account(route+"/messages", fmt.Sprintf(`{"text":"Followup","queueIfBusy":true,"references":[{"kind":"memory","id":%q},{"kind":"device","id":%q}]}`, item, queuedDevice), 202)
	secondSkill := owner.account("/api/v1/cloud-skills", `{"slug":"another-skill","name":"Another Skill","files":[{"path":"SKILL.md","content":"# Another"}]}`, 201)["skill"].(map[string]any)["id"].(string)
	owner.account(route+"/messages", fmt.Sprintf(`{"text":"Wrap up with $another-skill","queueIfBusy":true,"cloudSkillIds":[%q]}`, skill), 202)
	owner.account(route+"/messages", fmt.Sprintf(`{"text":"Check the attachment again","queueIfBusy":true,"attachments":[{"assetId":%q}],"cloudSkillIds":[%q]}`, asset, skill), 202)
	_, current := node.request("GET", "/api/v1/runtime/devices", "", runtime, "", 200)
	if len(current["devices"].([]any)) != 2 {
		t.Fatal("an accepted queued reference did not grant access to the current session")
	}
	owner.account(memory, `{"title":"Build runbook","summary":"Build context","content":"Updated with the latest instructions.","expectedVersion":1}`, 200)
	node.request("POST", base+"/commands/"+id+"/result", `{"ok":true}`, token, "", 200)
	node.request("POST", base+"/sessions/"+session+"/events", `{"events":[{"eventId":"idle_after_message","type":"status","data":{"status":"idle"}}]}`, token, "", 200)
	follow := waitNodeCommand(t, node, base, token, "message")
	batch := follow["payload"].(map[string]any)
	batchPrompt := batch["text"].(string)
	if !strings.Contains(batchPrompt, "Updated with the latest instructions.") || !strings.Contains(batchPrompt, "Wrap up with $another-skill") ||
		!strings.Contains(batchPrompt, "Check the attachment again") {
		t.Fatal(follow)
	}
	skills := batch["cloudSkills"].([]any)
	if len(skills) != 2 || skills[0].(map[string]any)["id"] != skill || skills[1].(map[string]any)["id"] != secondSkill {
		t.Fatal(skills)
	}
	if got := batch["attachments"].([]any); len(got) != 1 || got[0].(map[string]any)["assetId"] != asset {
		t.Fatal(got)
	}
	owner.account(route+"/close", `{}`, 202)
	var count int
	require(t, a.state.QueryRow(t.Context(), "SELECT count(*) FROM aib_cp_session_device_grants WHERE session_id=$1", session).Scan(&count))
	if count != 0 {
		t.Fatal("grant survived session close")
	}
	binaryNodeRequest(t, "GET", archiveURL, token, nil, 404)
}

type clusterFixture struct {
	owner, worker                                *client
	relayID, relayToken, cluster, machine, token string
}

func newClusterFixture(t *testing.T, owner *client, pools string, beforeEnroll func(string)) clusterFixture {
	t.Helper()
	f := clusterFixture{owner: owner, worker: &client{testing: t, url: owner.url}}
	_, f.relayID, f.relayToken = extensionNode(t, owner)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	socket, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(owner.url, "http")+"/api/v1/machines/"+f.relayID+"/remote-relay",
		&websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + f.relayToken}}})
	require(t, err)
	t.Cleanup(func() { socket.CloseNow() })
	require(t, wsjson.Write(ctx, socket, map[string]any{"type": "hello", "protocolVersion": 1, "instanceId": "test-instance"}))
	var frame map[string]any
	require(t, wsjson.Read(ctx, socket, &frame))
	cred := owner.account("/api/v1/credentials", `{"name":"K8s fixture","type":"api_key","secret":"fixture"}`, 201)["credential"].(map[string]any)["id"].(string)
	dev := owner.account("/api/v1/device-resources", fmt.Sprintf(`{"name":"K8s fixture","type":"kubernetes","endpoint":"https://192.0.2.1:6443","namespace":"ai-builder-agents","credentialId":%q}`, cred), 201)["device"].(map[string]any)["id"].(string)
	m := owner.account("/api/v1/machines/clusters", fmt.Sprintf(`{"name":"Elastic","clusterConfig":{"deviceResourceId":%q,"controllerUrl":%q,"minReplicas":0,"maxReplicas":1,"workspaceStorage":"emptyDir","accountPoolIds":%s}}`, dev, owner.url, pools), 201)["machine"].(map[string]any)
	f.cluster = m["id"].(string)
	beforeEnroll(f.cluster)
	require(t, wsjson.Read(ctx, socket, &frame))
	operation := frame["request"].(map[string]any)
	if operation["kind"] != "kubernetes_cluster_ensure_pod" {
		t.Fatal(operation)
	}
	spec := operation["clusterPod"].(map[string]any)
	require(t, wsjson.Write(ctx, socket, map[string]any{"type": "operation_result", "operationId": frame["operationId"], "result": map[string]any{"phase": "Running"}}))
	_, auth := f.worker.request("POST", "/api/v1/machines/enroll", workerReport(owner.url, "worker-one"), spec["enrollmentToken"].(string), "", 201)
	f.machine, f.token = auth["machineId"].(string), auth["nodeToken"].(string)
	return f
}

func workerReport(url, instance string) string {
	return fmt.Sprintf(`{"name":"Worker","instanceId":%q,"controllerUrl":%q,"version":"1.0.0","os":"linux","arch":"amd64","capacity":1,"accountSync":true,"aibRuntime":true,"workspaceRuntime":true,"roots":["/workspace"],"harnesses":[{"id":"codex","name":"Codex","available":true,"protocol":"codex-app-server"}]}`, instance, url)
}

func TestAppPostgresClusterWorkspaceArchiveRecovery(t *testing.T) {
	a, owner := serveApp(t, appTestConfig(t, testkit.Postgres(t)))
	owner.signIn("bootstrap", "cluster-workspace@example.test", "")
	credential := owner.account("/api/v1/credentials", `{"name":"Git fixture","type":"api_key","secret":"fixture-git-secret","username":"git"}`, 201)["credential"].(map[string]any)["id"].(string)
	project := owner.account("/api/v1/projects", fmt.Sprintf(`{"name":"Restore project","gitCredentialIds":{"git.example.test":%q},"repoManifest":{"primaryRemoteUrl":"https://git.example.test/source.git","defaultBranch":"main"}}`, credential), 201)["id"].(string)
	var workspace string
	f := newClusterFixture(t, owner, "{}", func(cluster string) {
		w := owner.account("/api/v1/workspaces", fmt.Sprintf(`{"name":"Restore","kind":"main","projectId":%q,"machineId":%q,"path":"/workspace","bootstrapFromManifest":true}`, project, cluster), 201)
		workspace = w["workspace"].(map[string]any)["id"].(string)
		if w["workspace"].(map[string]any)["status"] != "provisioning" {
			t.Fatal(w)
		}
	})
	base := "/api/v1/machines/" + f.machine
	ack := fmt.Sprintf(`{"ok":true,"workspaceResult":{"id":%q,"kind":"main","path":"/workspace","repos":[]}}`, workspace)
	original := waitNodeCommand(t, f.worker, base, f.token, "workspace_prepare")
	f.worker.request("POST", base+"/commands/"+original["id"].(string)+"/result", ack, f.token, "", 200)
	create := func() string {
		return owner.account("/api/v1/sessions", fmt.Sprintf(`{"workspaceId":%q,"projectId":%q,"machineId":%q,"harnessId":"codex","cwd":"/workspace","title":"Use cluster workspace"}`, workspace, project, f.cluster), 201)["id"].(string)
	}
	session := create()
	open := waitNodeCommand(t, f.worker, base, f.token, "open")
	f.worker.request("POST", base+"/commands/"+open["id"].(string)+"/result", `{"ok":true}`, f.token, "", 200)
	f.worker.request("POST", base+"/sessions/"+session+"/events", `{"events":[
		{"eventId":"native_fixture","type":"native_session","data":{"nativeSessionId":"fixture-native"}},
		{"eventId":"resume_supported","type":"capabilities","data":{"resume":true}}
	]}`, f.token, "", 200)
	priorRuntime := open["payload"].(map[string]any)["sessionToken"].(string)
	var archive bytes.Buffer
	z := gzip.NewWriter(&archive)
	_, err := z.Write([]byte("workspace recovery fixture"))
	require(t, err)
	require(t, z.Close())
	binaryNodeRequest(t, "PUT", owner.url+base+"/sessions/"+session+"/archive", f.token, archive.Bytes(), 200)
	f.worker.request("POST", base+"/heartbeat", strings.Replace(workerReport(owner.url, "worker-two"), `"name":"Worker",`, "", 1), f.token, "", 200)
	f.worker.request("GET", "/api/v1/runtime/devices", "", priorRuntime, "", 401)
	restore := waitNodeCommand(t, f.worker, base, f.token, "workspace_prepare")
	renew := restore["id"].(string)
	payload := restore["payload"].(map[string]any)
	if renew == original["id"] || restore["sessionId"] != "" || payload["rebuild"] != true || payload["workspaceArchiveSessionId"] != session {
		t.Fatal(restore)
	}
	credentialForHost := payload["gitCredentials"].(map[string]any)["git.example.test"].(map[string]any)
	if credentialForHost["secret"] != "fixture-git-secret" {
		t.Fatal("wrong Git clone credential delivered")
	}
	var stored bool
	require(t, a.state.QueryRow(t.Context(), `SELECT record#>'{command,payload}' ? 'gitCredentials'
		FROM aib_cp_commands WHERE id=$1`, renew).Scan(&stored))
	if stored {
		t.Fatal("Git credentials were stored in the clear in the workspace command")
	}
	got := binaryNodeRequest(t, "GET", owner.url+base+"/workspace-commands/"+renew+"/archive", f.token, nil, 200)
	if !bytes.Equal(got, archive.Bytes()) {
		t.Fatal("recovery archive changed")
	}
	owner.account("/api/v1/sessions/"+session+"/messages", `{"text":"Continue on the replacement Worker"}`, 202)
	_, wire := f.worker.request("GET", base+"/commands", "", f.token, "", 200)
	for _, c := range wire["commands"].([]any) {
		if c.(map[string]any)["type"] == "open" {
			t.Fatalf("opened before recovery ACK: %v", c)
		}
	}
	f.worker.request("POST", base+"/commands/"+renew+"/result", ack, f.token, "", 200)
	next := waitNodeCommand(t, f.worker, base, f.token, "open")
	var rebuild bool
	var instance string
	require(t, a.state.QueryRow(t.Context(), "SELECT needs_rebuild,worker_instance_id FROM aib_cp_workspaces WHERE id=$1", workspace).Scan(&rebuild, &instance))
	if next["sessionId"] != session || rebuild || instance != "worker-two" ||
		next["payload"].(map[string]any)["restoreNativeOnly"] != true || next["payload"].(map[string]any)["restoreArchive"] != true ||
		next["payload"].(map[string]any)["resumeSessionId"] != "fixture-native" {
		t.Fatal(next, rebuild, instance)
	}
	f.worker.request("POST", base+"/commands/"+next["id"].(string)+"/result", `{"ok":true}`, f.token, "", 200)
	msg := waitNodeCommand(t, f.worker, base, f.token, "message")
	if msg["sessionId"] != session || msg["payload"].(map[string]any)["text"] != "Continue on the replacement Worker" {
		t.Fatal(msg)
	}
}

func TestAppPostgresClusterAccountPoolsBeforeOpen(t *testing.T) {
	_, owner := serveApp(t, appTestConfig(t, testkit.Postgres(t)))
	owner.signIn("bootstrap", "cluster-account@example.test", "")
	source, machine, token := extensionNode(t, owner)
	path := "/api/v1/machines/" + machine
	makePool := func(name string) (string, string) {
		t.Helper()
		pull := owner.account("/api/v1/account-sync/pull", fmt.Sprintf(`{"machineId":%q,"harnessId":"codex","name":%q}`, machine, name), 202)["operation"].(map[string]any)["id"].(string)
		_, captured := source.request("POST", path+"/account-sync/"+pull+"/payload",
			fmt.Sprintf(`{"payload":{"version":1,"vendor":"codex","authKind":"api_key","format":"codex_api_key_v1","token":%q},"state":{"vendor":"codex","status":"authenticated","storageMode":"env","quotaStatus":"not_applicable","checkedAt":%q}}`, name, time.Now().UTC().Format(time.RFC3339Nano)), token, "", 200)
		id := captured["accountId"].(string)
		source.request("POST", path+"/commands/"+pull+"/result", fmt.Sprintf(`{"ok":true,"accountSyncResult":{"action":"pull","vendor":"codex","supported":true,"accountId":%q,"accountVersion":1}}`, id), token, "", 200)
		pool := owner.account("/api/v1/account-pools", fmt.Sprintf(`{"provider":"codex","name":%q,"accountIds":[%q],"strategy":"round_robin"}`, name, id), 201)["accountPool"].(map[string]any)["id"].(string)
		return pool, id
	}
	clusterPool, clusterAccount := makePool("cluster-credential")
	projectPool, projectAccount := makePool("project-credential")
	var session string
	f := newClusterFixture(t, owner, fmt.Sprintf(`{"codex":%q}`, clusterPool), func(cluster string) {
		session = owner.account("/api/v1/sessions", fmt.Sprintf(`{"machineId":%q,"harnessId":"codex","cwd":"/workspace","title":"Cluster policy"}`, cluster), 201)["id"].(string)
	})
	base := "/api/v1/machines/" + f.machine
	checkSync := func(session, account string) {
		t.Helper()
		sync := waitNodeCommand(t, f.worker, base, f.token, "account_sync")
		if sync["sessionId"] != "" {
			t.Fatal(sync)
		}
		op := sync["id"].(string)
		_, wire := f.worker.request("GET", base+"/commands", "", f.token, "", 200)
		for _, c := range wire["commands"].([]any) {
			if c.(map[string]any)["type"] == "open" {
				t.Fatal("session opened before account ACK")
			}
		}
		_, secret := f.worker.request("GET", base+"/account-sync/"+op+"/payload", "", f.token, "", 200)
		if secret["accountId"] != account {
			t.Fatalf("Worker did not receive the selected account %s", account)
		}
		f.worker.request("POST", base+"/commands/"+op+"/result", fmt.Sprintf(`{"ok":true,"accountSyncResult":{"action":"push","vendor":"codex","supported":true,"applied":true,"accountId":%q,"accountVersion":1}}`, account), f.token, "", 200)
		open := waitNodeCommand(t, f.worker, base, f.token, "open")
		if open["sessionId"] != session {
			t.Fatal(open)
		}
		f.worker.request("POST", base+"/commands/"+open["id"].(string)+"/result", `{"ok":true}`, f.token, "", 200)
	}
	checkSync(session, clusterAccount)
	owner.account("/api/v1/sessions/"+session+"/close", `{}`, 202)
	closeCommand := waitNodeCommand(t, f.worker, base, f.token, "close")
	f.worker.request("POST", base+"/commands/"+closeCommand["id"].(string)+"/result", `{"ok":true}`, f.token, "", 200)
	project := owner.account("/api/v1/projects", fmt.Sprintf(`{"name":"Project policy","accountPoolIds":{"codex":%q}}`, projectPool), 201)["id"].(string)
	w := owner.account("/api/v1/workspaces", fmt.Sprintf(`{"name":"Project workspace","kind":"main","machineId":%q,"projectId":%q,"path":"/workspace"}`, f.cluster, project), 201)["workspace"].(map[string]any)["id"].(string)
	prep := waitNodeCommand(t, f.worker, base, f.token, "workspace_prepare")
	f.worker.request("POST", base+"/commands/"+prep["id"].(string)+"/result", fmt.Sprintf(`{"ok":true,"workspaceResult":{"id":%q,"kind":"main","path":"/workspace","repos":[]}}`, w), f.token, "", 200)
	session = owner.account("/api/v1/sessions", fmt.Sprintf(`{"machineId":%q,"projectId":%q,"workspaceId":%q,"harnessId":"codex","cwd":"/workspace","title":"Project policy"}`, f.cluster, project, w), 201)["id"].(string)
	checkSync(session, projectAccount)
}

func TestAppPostgresElasticsearchMessageTableReference(t *testing.T) {
	dsn, es := testkit.PostgresAndElasticsearch(t)
	cfg := appTestConfig(t, dsn)
	cfg.ElasticsearchURL, cfg.ElasticsearchUser, cfg.ElasticsearchPassword = es.URL, es.User, es.Password
	cfg.ElasticsearchIndex = es.Index
	_, owner := serveApp(t, cfg)
	owner.signIn("bootstrap", "table-reference@example.test", "")
	node, machine, token := extensionNode(t, owner)
	base := "/api/v1/machines/" + machine
	project := owner.account("/api/v1/projects", `{"name":"Private table scope"}`, 201)["id"].(string)
	w := owner.account("/api/v1/workspaces", fmt.Sprintf(`{"name":"Table context","kind":"main","projectId":%q,"machineId":%q,"path":"/workspace"}`, project, machine), 201)
	workspace := w["workspace"].(map[string]any)["id"].(string)
	node.request("POST", base+"/commands/"+w["commandId"].(string)+"/result", fmt.Sprintf(`{"ok":true,"workspaceResult":{"id":%q,"kind":"main","path":"/workspace","repos":[]}}`, workspace), token, "", 200)
	table := owner.account("/api/v1/tables", fmt.Sprintf(`{"name":"Reference table","projectId":%q,"columns":[{"name":"Fixture detail","type":"text"}]}`, project), 201)["table"].(map[string]any)["id"].(string)
	open := func(input string) string {
		t.Helper()
		session := owner.account("/api/v1/sessions", input, 201)["id"].(string)
		cmd := waitNodeCommand(t, node, base, token, "open")
		node.request("POST", base+"/commands/"+cmd["id"].(string)+"/result", `{"ok":true}`, token, "", 200)
		return session
	}
	projectSession := open(fmt.Sprintf(`{"machineId":%q,"workspaceId":%q,"projectId":%q,"harnessId":"codex","cwd":"/workspace","title":"Scoped"}`, machine, workspace, project))
	personal := open(fmt.Sprintf(`{"machineId":%q,"harnessId":"codex","cwd":"/workspace","title":"Out of scope"}`, machine))
	body := fmt.Sprintf(`{"text":"Use these rows","references":[{"kind":"table","id":%q}]}`, table)
	_, outside := owner.request("POST", "/api/v1/sessions/"+personal+"/messages", body, "", "c1a36978-588a-4f89-a4b0-021ecbbc3ddb", 404)
	if outside["error"] == nil {
		t.Fatal(outside)
	}
	message := owner.account("/api/v1/sessions/"+projectSession+"/messages", body, 202)["commandId"].(string)
	cmd := waitNodeCommand(t, node, base, token, "message")
	prompt := cmd["payload"].(map[string]any)["text"].(string)
	if cmd["id"] != message || !strings.Contains(prompt, "Fixture detail (text)") || !strings.Contains(prompt, "aib table query "+table) {
		t.Fatal(cmd)
	}
}

func TestAppPostgresSharedMessageReferencesAndRevocation(t *testing.T) {
	a, owner := serveApp(t, appTestConfig(t, testkit.Postgres(t)))
	owner.signIn("bootstrap", "message-shares@example.test", "")
	node, machine, token := extensionNode(t, owner)
	path := "/api/v1/machines/" + machine
	project := owner.account("/api/v1/projects", `{"name":"Shared references"}`, 201)["id"].(string)
	invite := owner.account("/api/v1/projects/"+project+"/invitations", `{"role":"viewer","permanent":true}`, 201)["inviteToken"].(string)
	sender := &client{testing: t, url: owner.url}
	sender.signIn("register", "shared-messages@example.test", invite)
	w := owner.account("/api/v1/workspaces", fmt.Sprintf(`{"name":"Shared workspace","kind":"main","projectId":%q,"machineId":%q,"path":"/workspace"}`, project, machine), 201)
	workspace := w["workspace"].(map[string]any)["id"].(string)
	node.request("POST", path+"/commands/"+w["commandId"].(string)+"/result",
		fmt.Sprintf(`{"ok":true,"workspaceResult":{"id":%q,"kind":"main","path":"/workspace","repos":[]}}`, workspace), token, "", 200)
	session := owner.account("/api/v1/sessions", fmt.Sprintf(`{"machineId":%q,"projectId":%q,"workspaceId":%q,"harnessId":"codex","cwd":"/workspace","title":"Shared message"}`, machine, project, workspace), 201)["id"].(string)
	c := waitNodeCommand(t, node, path, token, "open")
	payload := c["payload"].(map[string]any)
	if payload["projectId"] != project || payload["scopeCwd"] != "/workspace" {
		t.Fatalf("project open did not include its authorized workspace scope: %v", payload["scopeCwd"])
	}
	node.request("POST", path+"/commands/"+c["id"].(string)+"/result", `{"ok":true}`, token, "", 200)
	route := "/api/v1/sessions/" + session
	item := sender.account("/api/v1/memory/items", `{"scope":"global","title":"Sender note","summary":"Sender only","content":"Context provided by the collaborator."}`, 201)["item"].(map[string]any)["id"].(string)
	body := fmt.Sprintf(`{"text":"Use my note","references":[{"kind":"memory","id":%q}]}`, item)
	sender.account(route+"/messages", body, 404)
	share := owner.account(route+"/shares", `{"scope":"project","audience":"all","contentMode":"live","permission":"write"}`, 201)["share"].(map[string]any)["id"].(string)
	view := sender.account(route+"/open-share", "{}", 200)
	if view["ok"] != true || !strings.HasPrefix(view["viewToken"].(string), "asview_") {
		t.Fatal("project share did not open by session ID")
	}
	device := sender.account("/api/v1/device-resources", `{"name":"Collaborator device","type":"http","endpoint":"https://collaborator.example.test"}`, 201)["device"].(map[string]any)["id"].(string)
	sender.account(route+"/messages", fmt.Sprintf(`{"text":"Grant my device","references":[{"kind":"device","id":%q}]}`, device), 404)
	cmd := sender.account(route+"/messages", body, 202)["commandId"].(string)
	msg := waitNodeCommand(t, node, path, token, "message")
	if msg["id"] != cmd || !strings.Contains(msg["payload"].(map[string]any)["text"].(string), "Context provided by the collaborator.") {
		t.Fatal(msg)
	}
	pending := sender.account(route+"/messages", fmt.Sprintf(`{"text":"Wait for my note","queueIfBusy":true,"references":[{"kind":"memory","id":%q}]}`, item), 202)["envelopeId"].(string)
	owner.account(route+"/shares/"+share+"/revoke", `{}`, 200)
	node.request("POST", path+"/commands/"+cmd+"/result", `{"ok":true}`, token, "", 200)
	node.request("POST", path+"/sessions/"+session+"/events", `{"events":[{"eventId":"fixture_idle","type":"status","data":{"status":"idle"}}]}`, token, "", 200)
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	for {
		var present bool
		require(t, a.state.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_session_inbox WHERE session_id=$1 AND id=$2)`, session, pending).Scan(&present))
		if !present {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("queued message from revoked share remained deliverable")
		case <-time.After(50 * time.Millisecond):
		}
	}
	_, wire := node.request("GET", path+"/commands", "", token, "", 200)
	if len(wire["commands"].([]any)) != 0 {
		t.Fatal(wire)
	}
}
