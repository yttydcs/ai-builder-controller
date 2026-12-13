package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ai-builder/controller/internal/testkit"
)

func TestAppPostgresInvitationContracts(t *testing.T) {
	_, owner := serveApp(t, appTestConfig(t, testkit.Postgres(t)))
	owner.signIn("bootstrap", "owner@example.test", "")
	member := &client{testing: t, url: owner.url}
	first := owner.account("/api/v1/projects", `{"name":"First"}`, 201)["id"].(string)
	signup := owner.account("/api/v1/projects/"+first+"/invitations", `{"role":"viewer"}`, 201)
	member.signIn("register", "member@example.test", signup["inviteToken"].(string))
	id := owner.account("/api/v1/projects", `{"name":"Second"}`, 201)["id"].(string)
	path := "/api/v1/projects/" + id
	invite := owner.account(path+"/invitations", `{"role":"editor","permanent":true,"unlimitedUses":true}`, 201)
	accepted := member.account("/api/v1/invitations/accept", fmt.Sprintf(`{"inviteToken":%q}`, invite["inviteToken"]), 200)
	project := accepted["project"].(map[string]any)
	if accepted["ok"] != true || project["id"] != id || project["myRole"] != "editor" {
		t.Fatal(accepted)
	}
	_, detail := owner.request("GET", path, "", "", "", 200)
	list := detail["invitations"].([]any)
	if len(list) != 1 {
		t.Fatal(list)
	}
	row := list[0].(map[string]any)
	if row["usedCount"] != float64(1) || row["usedAt"] == nil || row["unlimitedUses"] != true || row["permanent"] != true || row["projectId"] != id || row["inviteToken"] != nil || row["tokenHash"] != nil {
		t.Fatal("invalid invitation projection")
	}
	_, detail = member.request("GET", path, "", "", "", 200)
	if len(detail["invitations"].([]any)) != 0 {
		t.Fatal("editor can read invitations")
	}
}

func TestAppPostgresWorkspaceContracts(t *testing.T) {
	app, owner := serveApp(t, appTestConfig(t, testkit.Postgres(t)))
	owner.signIn("bootstrap", "workspace@example.test", "")
	node, machine, token := extensionNode(t, owner)
	base := "/api/v1/machines/" + machine
	settle := func(id, body string) {
		t.Helper()
		node.request("POST", base+"/commands/"+id+"/result", body, token, "", 200)
	}
	const ws = "/api/v1/workspaces"
	list := func(query string) []any {
		t.Helper()
		_, body := owner.request("GET", ws+"?"+query, "", "", "", 200)
		return body["workspaces"].([]any)
	}
	key := func() string { owner.key++; return fmt.Sprintf("55bba8d2-97ab-4bc7-8c00-%012d", owner.key) }
	remove := func(path string, status int) map[string]any {
		t.Helper()
		_, out := owner.request("DELETE", path, "", "", key(), status)
		return out
	}
	deleted := func(id string, out map[string]any) {
		t.Helper()
		if out["ok"] != true || out["deleted"] != true || out["id"] != id {
			t.Fatal(out)
		}
	}
	run := func(method, path, body, kind, receipt string, status int) (map[string]any, map[string]any) {
		t.Helper()
		ctx := t.Context()
		if status == 504 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, time.Second)
			defer cancel()
		}
		req := httptest.NewRequestWithContext(ctx, method, owner.url+path, strings.NewReader(body))
		req.AddCookie(owner.cookie)
		req.Header.Set("Origin", owner.url)
		req.Header.Set("X-AIBuilder-Request", "1")
		req.Header.Set("X-CSRF-Token", owner.csrf)
		req.Header.Set("Idempotency-Key", key())
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		done := make(chan struct{})
		go func() { defer close(done); app.ServeHTTP(rec, req) }()
		cmd := waitNodeCommand(t, node, base, token, kind)
		if status == 504 {
			<-done
		}
		settle(cmd["id"].(string), receipt)
		<-done
		if rec.Code != status {
			t.Fatalf("%s = %d %s", path, rec.Code, rec.Body)
		}
		var out map[string]any
		require(t, json.Unmarshal(rec.Body.Bytes(), &out))
		return cmd["payload"].(map[string]any), out
	}
	project := owner.account("/api/v1/projects", `{"name":"Test","repoManifest":{"primaryRemoteUrl":"https://example.test/repo.git"}}`, 201)["id"].(string)
	locations := "/api/v1/projects/" + project + "/locations"
	managed := fmt.Sprintf(`{"machineId":%q,"mode":"managed"}`, machine)
	empty := owner.account("/api/v1/projects", `{"name":"No manifest"}`, 201)["id"].(string)
	owner.account("/api/v1/projects/"+empty+"/locations", managed, 400)
	loc := owner.account(locations, managed, 201)
	cwd := "/workspace/.aib-managed/" + project + "/" + loc["id"].(string)
	prep := waitNodeCommand(t, node, base, token, "workspace_prepare")
	payload := prep["payload"].(map[string]any)
	main := payload["workspace"].(map[string]any)
	if loc["cwd"] != cwd || main["path"] != cwd || main["sourceLocationId"] != loc["id"] || main["kind"] != "main" || payload["createDirectory"] != true || payload["repoManifest"] == nil {
		t.Fatal(payload)
	}
	settle(prep["id"].(string), `{"ok":false,"error":"clone failed"}`)
	failed := main["id"].(string)
	deleted(failed, remove(ws+"/"+failed, 200))
	if len(list("projectId="+project)) != 0 {
		t.Fatal("failed main remains")
	}
	loc = owner.account(locations, fmt.Sprintf(`{"machineId":%q,"mode":"attached","cwd":"/workspace"}`, machine), 201)
	origin := list("projectId=" + project)[0].(map[string]any)
	id := origin["id"].(string)
	if origin["sourceLocationId"] != loc["id"] || origin["status"] != "ready" {
		t.Fatal(origin)
	}
	path := locations + "/" + loc["id"].(string)
	diff := fmt.Sprintf(`{"ok":true,"workspaceResult":{"workspaceId":%q,"clean":true}}`, id)
	_, out := run("POST", path+"/diff", "{}", "workspace_diff", diff, 200)
	if out["workspaceId"] != id {
		t.Fatal(out)
	}
	_, err := app.state.Exec(t.Context(), `UPDATE aib_cp_workspaces SET record=record #- '{workspace,sourceLocationId}' WHERE id=$1`, id)
	require(t, err)
	sync := owner.account(path+"/sync", "{}", 202)
	settle(sync["commandId"].(string), fmt.Sprintf(`{"ok":true,"workspaceResult":{"id":%q,"kind":"main","path":"/workspace","repos":[]}}`, id))
	personal := owner.account(ws+"/ensure-personal", fmt.Sprintf(`{"machineId":%q}`, machine), 201)
	settle(personal["commandId"].(string), `{"ok":false,"error":"prepare failed"}`)
	if items := list("projectId=personal&machineId=" + machine); len(items) != 1 || items[0].(map[string]any)["id"] != personal["workspace"].(map[string]any)["id"] || len(list("machineId=other")) != 0 {
		t.Fatal(items)
	}
	session := owner.account("/api/v1/sessions", fmt.Sprintf(`{"projectId":%q,"workspaceId":%q,"machineId":%q,"harnessId":"codex","cwd":"/workspace","title":"Active"}`, project, id, machine), 201)["id"].(string)
	if remove(ws+"/"+id, 409)["error"].(map[string]any)["code"] != "WORKSPACE_IN_USE" {
		t.Fatal("active session guard")
	}
	node.request("POST", base+"/sessions/"+session+"/events", `{"events":[{"eventId":"closed","type":"status","data":{"status":"closed"}}]}`, token, "", 200)
	owner.account("/api/v1/sessions/"+session+"/archive", "{}", 200)
	deleted(session, remove("/api/v1/sessions/"+session, 200))
	branch := owner.account(ws, fmt.Sprintf(`{"kind":"branch","name":"Branch","parentWorkspaceId":%q,"branchName":"test"}`, id), 201)
	data, err := json.Marshal(branch["workspace"])
	require(t, err)
	settle(branch["commandId"].(string), `{"ok":true,"workspaceResult":`+string(data)+"}")
	if remove(ws+"/"+id, 409)["error"].(map[string]any)["code"] != "WORKSPACE_HAS_CHILDREN" {
		t.Fatal("child guard")
	}
	bid := branch["workspace"].(map[string]any)["id"].(string)
	target := ws + "/" + bid
	owner.account(target+"/merge-back", `{"strategy":"other"}`, 400)
	conflict := func(method, path, body, kind, code string) map[string]any {
		t.Helper()
		payload, res := run(method, path, body, kind, fmt.Sprintf(`{"ok":false,"error":"blocked","workspaceResult":{"code":%q,"details":{"repo":"a"}}}`, code), 409)
		failure := res["error"].(map[string]any)
		if failure["code"] != code || failure["message"] != "blocked" || failure["details"].(map[string]any)["repo"] != "a" {
			t.Fatal(res)
		}
		return payload
	}
	_, out = run("POST", target+"/merge-back", "", "workspace_merge_back", `{"ok":false,"error":"late"}`, 504)
	if out["error"].(map[string]any)["code"] != "WORKSPACE_TIMEOUT" {
		t.Fatal(out)
	}
	payload = conflict("POST", target+"/merge-back", "", "workspace_merge_back", "MERGE_CONFLICT")
	if payload["strategy"] != "ff-only" || payload["includeNonGit"] != false {
		t.Fatal(payload)
	}
	payload, out = run("POST", target+"/merge-back", `{"strategy":"merge","includeNonGit":true}`, "workspace_merge_back", `{"ok":true,"workspaceResult":{"merged":true,"repos":[]}}`, 200)
	if payload["strategy"] != "merge" || payload["includeNonGit"] != true || out["merged"] != true || out["repos"] == nil {
		t.Fatal(payload, out)
	}
	_, out = run("DELETE", target, "", "workspace_delete", `{"ok":false,"error":"late"}`, 504)
	if out["error"].(map[string]any)["code"] != "WORKSPACE_TIMEOUT" {
		t.Fatal(out)
	}
	payload = conflict("DELETE", target, "", "workspace_delete", "WORKSPACE_DIRTY")
	if payload["force"] != false {
		t.Fatal(payload)
	}
	payload, out = run("DELETE", target+"?force=true", "", "workspace_delete", `{"ok":false,"error":"failed"}`, 409)
	if payload["force"] != true || out["error"].(map[string]any)["code"] != "WORKSPACE_COMMAND_FAILED" {
		t.Fatal(payload, out)
	}
	payload, out = run("DELETE", target, `{"force":true}`, "workspace_delete", `{"ok":true,"workspaceResult":{"deleted":true}}`, 200)
	if payload["force"] != true {
		t.Fatal(payload)
	}
	deleted(bid, out)
	deleted(id, remove(ws+"/"+id, 200))
	var count int
	require(t, app.state.QueryRow(t.Context(), `SELECT count(*) FROM aib_cp_commands WHERE kind='workspace_delete' AND workspace_id<>$1`, bid).Scan(&count))
	if count != 0 {
		t.Fatal("main delete reached Node")
	}

	_, err = app.state.Exec(t.Context(), `UPDATE aib_cp_machines SET record=jsonb_set(record,'{machine,roots}','[]') WHERE id=$1`, machine)
	require(t, err)
	owner.account(locations, managed, 400)
	_, err = app.state.Exec(t.Context(), `UPDATE aib_cp_machines SET record=jsonb_set(jsonb_set(record,'{machine,roots}','["D:/Root"]'),'{machine,os}','"windows"') WHERE id=$1`, machine)
	require(t, err)
	loc = owner.account(locations, managed, 201)
	cwd = `D:\Root\.aib-managed\` + project + `\` + loc["id"].(string)
	if loc["cwd"] != cwd {
		t.Fatal(loc)
	}
	prep = waitNodeCommand(t, node, base, token, "workspace_prepare")
	id = prep["payload"].(map[string]any)["workspace"].(map[string]any)["id"].(string)
	settle(prep["id"].(string), fmt.Sprintf(`{"ok":true,"workspaceResult":{"id":%q,"kind":"main","path":%q,"repos":[]}}`, id, cwd))
	_, err = app.state.Exec(t.Context(), `UPDATE aib_cp_workspaces SET record=record #- '{workspace,sourceLocationId}',path=lower(replace(path,chr(92),'/')) WHERE id=$1`, id)
	require(t, err)
	_, out = run("POST", locations+"/"+loc["id"].(string)+"/diff", "{}", "workspace_diff", fmt.Sprintf(`{"ok":true,"workspaceResult":{"workspaceId":%q,"clean":true}}`, id), 200)
	if out["workspaceId"] != id {
		t.Fatal(out)
	}
}
