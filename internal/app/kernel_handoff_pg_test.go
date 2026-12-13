package app

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ai-builder/controller/internal/control"
	"github.com/ai-builder/controller/internal/kernel"
	"github.com/ai-builder/controller/internal/testkit"
)

func TestAppPostgresInteractiveHandoff(t *testing.T) {
	a, c := serveApp(t, appTestConfig(t, testkit.Postgres(t)))
	c.signIn("bootstrap", "handoff@example.test", "")
	node, machine, token := extensionNode(t, c)
	base := "/api/v1/machines/" + machine
	start := fmt.Sprintf(`{"machineId":%q,"harnessId":"codex","cwd":"/workspace","title":"Plan"`, machine)
	for _, scopes := range []string{`[]`, `["unknown"]`, `["project_delegate"]`, `["automation_config","sessions"]`, `["automation_config","automation_config"]`} {
		c.account("/api/v1/sessions", start+`,"automationScopes":`+scopes+"}", 400)
	}
	open := func(extra string) (string, string) {
		t.Helper()
		id := c.account("/api/v1/sessions", start+extra+"}", 201)["id"].(string)
		cmd := waitNodeCommand(t, node, base, token, "open")
		if cmd["sessionId"] != id {
			t.Fatal("wrong session")
		}
		node.request("POST", base+"/commands/"+cmd["id"].(string)+"/result", `{"ok":true}`, token, "", 200)
		return id, cmd["payload"].(map[string]any)["sessionToken"].(string)
	}
	ordinary, plain := open("")
	config, granted := open(`,"automationScopes":["automation_config"]`)
	const automation = "/api/v1/runtime/automation/"
	node.request("GET", automation+"discover?kind=protocols", "", plain, "", 403)
	node.request("GET", automation+"discover?kind=protocols", "", granted, "", 200)
	node.request("GET", "/api/v1/runtime/my/projects", "", granted, "", 403)
	body := `{"baseVersion":0,"changes":{"protocols":[` + reviewProtocol + `]}}`
	_, validation := node.request("POST", automation+"validate", body, granted, "", 200)
	if validation["valid"] != true {
		t.Fatal(validation)
	}
	_, draft := node.request("POST", automation+"apply", body, granted, "faa01021-b7d3-4e68-99bc-1f0e786dd201", 202)
	c.account("/api/v1/automation/drafts/"+draft["draftId"].(string)+"/decision", fmt.Sprintf(`{"optionId":"approve","expectedVersion":0,"candidateHash":%q}`, draft["candidateHash"]), 200)

	const fields = `"title":"Review","objective":"Review plan","protocolId":"review/v1"}`
	const path = "/api/v1/runtime/cases/handoff"
	node.request("POST", path, fmt.Sprintf(`{"sessionId":%q,`, ordinary)+fields, granted, "faa01021-b7d3-4e68-99bc-1f0e786dd202", 400)
	web := c.account("/api/v1/cases/handoff", fmt.Sprintf(`{"scope":{"scope":"personal"},"sessionId":%q,`, ordinary)+fields, 201)
	for id, secret := range map[string]string{ordinary: plain, config: granted} {
		const key = "faa01021-b7d3-4e68-99bc-1f0e786dd203"
		wake, release := a.control.Runtime.Watch(control.WakeKey{Kind: "session", ID: id})
		_, card := node.request("POST", path, "{"+fields, secret, key, 201)
		release()
		select {
		case <-wake:
		default:
			t.Fatal("handoff did not notify the source session")
		}
		_, replay := node.request("POST", path, "{"+fields, secret, key, 201)
		if card["id"] != replay["id"] || card["sourceSessionId"] != id {
			t.Fatal(card, replay)
		}
		node.request("GET", "/api/v1/runtime/cases/"+card["id"].(string), "", secret, "", 200)
		expected := map[string]any{card["id"].(string): card["status"]}
		if id == ordinary {
			expected[web["id"].(string)] = web["status"]
		}
		_, history := c.request("GET", "/api/v1/sessions/"+id+"/events", "", "", "", 200)
		for _, raw := range history["events"].([]any) {
			event := raw.(map[string]any)
			data, _ := event["data"].(map[string]any)
			if data["kind"] != "case_handoff" {
				continue
			}
			caseID, _ := data["caseId"].(string)
			status, ok := expected[caseID]
			if !ok || event["type"] != "notice" || event["text"] != "已交接后台事项：Review" || data["title"] != "Review" || data["protocolId"] != "review/v1" || data["status"] != status {
				t.Fatal(event)
			}
			delete(expected, caseID)
		}
		if len(expected) != 0 {
			t.Fatal("missing handoff notices", expected)
		}
	}
	node.request("POST", base+"/sessions/"+ordinary+"/events", `{"events":[{"eventId":"closed","type":"status","data":{"status":"closed"}}]}`, token, "", 200)
	c.account("/api/v1/sessions/"+ordinary+"/archive", "{}", 200)
	c.account("/api/v1/cases/handoff", fmt.Sprintf(`{"scope":{"scope":"personal"},"sessionId":%q,`, ordinary)+fields, 422)
}

func TestAppPostgresCodeHandoff(t *testing.T) {
	a, c := serveApp(t, appTestConfig(t, testkit.Postgres(t)))
	c.signIn("bootstrap", "code-handoff@example.test", "")
	node, machine, token := extensionNode(t, c)
	project := c.account("/api/v1/projects", fmt.Sprintf(`{"name":"Code","initialLocations":[{"machineId":%q,"cwd":"/workspace","mode":"attached"}]}`, machine), 201)["id"].(string)
	w := c.account("/api/v1/workspaces", fmt.Sprintf(`{"name":"Main","kind":"main","projectId":%q,"machineId":%q,"path":"/workspace"}`, project, machine), 201)
	ws := w["workspace"].(map[string]any)["id"].(string)
	node.request("POST", "/api/v1/machines/"+machine+"/commands/"+w["commandId"].(string)+"/result", fmt.Sprintf(`{"ok":true,"workspaceResult":{"id":%q,"kind":"main","path":"/workspace","repos":[]}}`, ws), token, "", 200)
	start := fmt.Sprintf(`{"machineId":%q,"projectId":%q,"workspaceId":%q,"harnessId":"codex","cwd":"/workspace","title":"Plan"}`, machine, project, ws)
	id := c.account("/api/v1/sessions", start, 201)["id"].(string)
	scope := fmt.Sprintf(`{"scope":"project","id":%q}`, project)
	body := fmt.Sprintf(`{"scope":%[1]s,"baseVersion":0,"changes":{"profiles":[{"schemaVersion":1,"id":"worker","name":"Worker","scope":%[1]s,
		"defaults":{"systemPrompt":"Implement","preferences":[{"harnessId":"codex","modelId":"native","effort":"high"}],"skills":[],"mcp":[],"allowedScripts":[],"machineLabels":[],"canWriteCode":true,"canSpawnChild":false,"capabilities":{"messaging":"none","knowledge":"none","tables":"none","storage":"none"}}}],
		"protocols":[{"schemaVersion":1,"id":"code/v1","entry":"run","maxLoops":0,"wakeBudgetPerHour":2,"judgePaths":["tests/**"],"observe":{"seconds":0,"onRegression":"fail"},"autonomy":"L1","nodes":{
			"run":{"kind":"agent","profile":{"id":"worker","version":1},"timeoutSeconds":300,"next":{"reported":"check","error":"$failed"}},
			"check":{"kind":"gate","mode":"rule","checks":[{"kind":"judgePathsUnchanged"}],"next":{"pass":"review","fail":"$failed"}},
			"review":{"kind":"gate","mode":"human","prompt":"Approve?","next":{"approve":"$succeeded","reject":"$failed"}}}}]}}`, scope)
	d := c.account("/api/v1/automation/apply", body, 202)
	c.account("/api/v1/automation/drafts/"+d["draftId"].(string)+"/decision", fmt.Sprintf(`{"optionId":"approve","expectedVersion":0,"candidateHash":%q}`, d["candidateHash"]), 200)
	const path = "/api/v1/cases/handoff"
	in := fmt.Sprintf(`{"scope":%s,"sessionId":%q,"protocolId":"code/v1","title":"Code","objective":"Implement"`, scope, id)
	hand := func(extra string) kernel.Case {
		t.Helper()
		card := c.account(path, in+extra+"}", 201)
		v, err := kernel.Load(t.Context(), a.state, card["id"].(string), false)
		require(t, err)
		if v.WorkspaceID != ws || !v.Snapshot.Code || v.SourceSessionID != id {
			t.Fatal(v.CaseCard)
		}
		return v
	}
	c.account(path, in+`,"workspaceId":"other"}`, 422)
	if hand("").BaseCommit != "" {
		t.Fatal("ordinary session unexpectedly pinned a commit")
	}
	_, err := a.state.Exec(t.Context(), `UPDATE aib_cp_sessions SET workspace_id='' WHERE id=$1`, id)
	require(t, err)
	if result := c.account(path, in+"}", 422); result["error"].(map[string]any)["message"] != "Workspace required" {
		t.Fatal(result)
	}
	hand(fmt.Sprintf(`,"workspaceId":%q`, ws))
	base := strings.Repeat("a", 40)
	_, err = a.state.Exec(t.Context(), `UPDATE aib_cp_sessions SET workspace_id=$2,meta=jsonb_set(meta,'{session,caseBaseCommit}',to_jsonb($3::text)) WHERE id=$1`, id, ws, base)
	require(t, err)
	if hand("").BaseCommit != base {
		t.Fatal("source base commit not pinned")
	}
	var notices int
	require(t, a.state.QueryRow(t.Context(), `SELECT count(*) FROM aib_cp_session_events WHERE session_id=$1 AND event_json#>>'{data,kind}'='case_handoff'`, id).Scan(&notices))
	if notices != 3 {
		t.Fatalf("got %d notices for three successful handoffs", notices)
	}
	_, err = a.state.Exec(t.Context(), `UPDATE aib_cp_project_members SET role='viewer' WHERE project_id=$1`, project)
	require(t, err)
	c.account("/api/v1/sessions", start[:len(start)-1]+`,"automationScopes":["automation_config"]}`, 403)
}

func TestAppPostgresAutomationTargetScope(t *testing.T) {
	a, c := serveApp(t, appTestConfig(t, testkit.Postgres(t)))
	c.signIn("bootstrap", "target@example.test", "")
	node, machine, token := extensionNode(t, c)
	project := c.account("/api/v1/projects", `{"name":"Config"}`, 201)["id"].(string)
	base := "/api/v1/machines/" + machine
	const path = "/api/v1/sessions"
	start := fmt.Sprintf(`{"machineId":%q,"harnessId":"codex","cwd":"/workspace"`, machine)
	config := start + `,"automationScopes":["automation_config"]`
	global := config + `,"automationTargetScope":"global"}`
	target := fmt.Sprintf(`,"automationTargetScope":"project","projectId":%q}`, project)
	c.account(path, config+`,"automationTargetScope":"project"}`, 400)
	c.account(path, config+`,"automationTargetScope":"other"}`, 400)
	c.account(path, start+target, 403)
	c.account(path, strings.Replace(config+target, "/workspace", "/outside", 1), 403)
	open := func(body string) string {
		t.Helper()
		session := c.account(path, body, 201)
		cmd := waitNodeCommand(t, node, base, token, "open")
		if cmd["sessionId"] != session["id"] {
			t.Fatal("unexpected session")
		}
		node.request("POST", base+"/commands/"+cmd["id"].(string)+"/result", `{"ok":true}`, token, "", 200)
		return cmd["payload"].(map[string]any)["sessionToken"].(string)
	}
	const discover = "/api/v1/runtime/automation/discover?kind=protocols"
	secret := open(config + target)
	_, v := node.request("GET", discover, "", secret, "", 200)
	scope := v["scope"].(map[string]any)
	if scope["scope"] != "project" || scope["id"] != project {
		t.Fatal(scope)
	}
	secret = open(global)
	_, v = node.request("GET", discover, "", secret, "", 200)
	if v["scope"].(map[string]any)["scope"] != "system" {
		t.Fatal(v)
	}
	plain := open(start + `,"automationTargetScope":"global"}`)
	node.request("GET", discover, "", plain, "", 403)
	_, err := a.state.Exec(t.Context(), `update aib_cp_project_members set role='viewer'; update aib_cp_users set is_site_admin=false`)
	require(t, err)
	c.account(path, config+target, 403)
	c.account(path, global, 403)
	node.request("GET", discover, "", secret, "", 403)
}
