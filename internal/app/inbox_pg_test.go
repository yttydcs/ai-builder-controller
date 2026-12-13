package app

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ai-builder/controller/internal/control/sessions"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/ai-builder/controller/internal/testkit"
	"github.com/jackc/pgx/v5"
)

func TestAppPostgresInboxManagement(t *testing.T) {
	a, owner := serveApp(t, appTestConfig(t, testkit.Postgres(t)))
	owner.signIn("bootstrap", "queue@example.test", "")
	node, machine, token := extensionNode(t, owner)
	base := "/api/v1/machines/" + machine
	id := owner.account("/api/v1/sessions", fmt.Sprintf(`{"machineId":%q,"harnessId":"codex","cwd":"/workspace","title":"Queue"}`, machine), 201)["id"].(string)
	route := "/api/v1/sessions/" + id
	inbox := route + "/inbox"
	ack := func(cmd any, body string) {
		t.Helper()
		node.request("POST", base+"/commands/"+cmd.(string)+"/result", body, token, "", 200)
	}
	ack(waitNodeCommand(t, node, base, token, "open")["id"], `{"ok":true}`)
	events := func(body string) {
		t.Helper()
		node.request("POST", base+"/sessions/"+id+"/events", `{"events":[`+body+`]}`, token, "", 200)
	}
	check := func(out map[string]any, want ...string) {
		t.Helper()
		items, ok := out["items"].([]any)
		if !ok {
			t.Fatal(out)
		}
		var got []string
		for _, raw := range items {
			item := raw.(map[string]any)
			if len(item) != 6 || item["senderName"] == nil || item["createdAt"] == nil || item["text"] == nil || item["kind"] == nil || item["source"] == nil {
				t.Fatal(item)
			}
			got = append(got, item["id"].(string))
		}
		if !slices.Equal(got, want) {
			t.Fatalf("queue %v, want %v", got, want)
		}
	}
	list := func(want ...string) {
		t.Helper()
		_, out := owner.request("GET", inbox, "", "", "", 200)
		check(out, want...)
	}
	list()
	main := owner.account(route+"/messages", `{"text":"main","steer":true}`, 202)
	if main["mode"] != nil || main["commandId"] == nil {
		t.Fatal(main)
	}
	enqueue := func(text string) string {
		t.Helper()
		return owner.account(route+"/messages", fmt.Sprintf(`{"text":%q,"queueIfBusy":true}`, text), 202)["envelopeId"].(string)
	}
	asset := owner.account("/api/v1/assets", `{"name":"notes.txt","contentBase64":"bm90ZXM="}`, 201)["asset"].(map[string]any)["id"].(string)
	skill := owner.account("/api/v1/cloud-skills", `{"slug":"queue-check","name":"Queue Check","files":[{"path":"SKILL.md","content":"# Check"}]}`, 201)["skill"].(map[string]any)["id"].(string)
	first := owner.account(route+"/messages", fmt.Sprintf(`{"text":"one","queueIfBusy":true,"attachments":[{"assetId":%q}],"cloudSkillIds":[%q],"references":[{"kind":"file","id":"notes.txt"}]}`, asset, skill), 202)["envelopeId"].(string)
	second, third := enqueue("two"), enqueue("three")
	list(first, second, third)
	order := fmt.Sprintf(`{"envelopeIds":[%q,%q]}`, second, first)
	const key = "3dc57e4c-588a-4f89-a4b0-021ecbbc3ddb"
	project := owner.account("/api/v1/projects", `{"name":"Queue test"}`, 201)["id"].(string)
	invite := owner.account("/api/v1/projects/"+project+"/invitations", `{"role":"viewer","permanent":true}`, 201)
	other := &client{testing: t, url: owner.url}
	other.signIn("register", "queue-other@example.test", invite["inviteToken"].(string))
	other.request("GET", inbox, "", "", "", 403)
	other.request("PUT", inbox+"/order", order, "", key, 403)
	other.account(inbox+"/"+first+"/steer", "{}", 403)
	owner.request("PUT", inbox+"/order", order, "", "", 400)
	noCSRF := *owner
	noCSRF.csrf = ""
	noCSRF.request("POST", inbox+"/"+first+"/steer", "{}", "", key, 403)

	ctx := t.Context()
	var late sessions.InboxEntry
	done := make(chan error, 1)
	go func() {
		done <- pgutil.Transact(ctx, a.state, func(tx pgx.Tx) error {
			var err error
			late, _, err = a.control.Sessions.EnqueueInboxTx(ctx, tx, id, "arrival", sessions.InboxEntry{Kind: "notice", Text: "late"}, time.Now())
			return err
		})
	}()
	_, out := owner.request("PUT", inbox+"/order", order, "", key, 200)
	require(t, <-done)
	if len(out["items"].([]any)) == 4 {
		check(out, second, first, third, late.ID)
	} else {
		check(out, second, first, third)
	}
	list(second, first, third, late.ID)
	events(`{"eventId":"native","type":"capabilities","data":{"steer":true}}`)
	path := inbox + "/" + first + "/steer"
	const replay = "4dc57e4c-588a-4f89-a4b0-021ecbbc3ddb"
	_, out = owner.request("POST", path, "{}", "", replay, 200)
	_, again := owner.request("POST", path, "{}", "", replay, 200)
	cmd := waitNodeCommand(t, node, base, token, "steer")
	if out["ok"] != true || out["mode"] != "steer" || out["commandId"] != cmd["id"] || again["commandId"] != cmd["id"] || !strings.HasSuffix(cmd["payload"].(map[string]any)["text"].(string), "one") {
		t.Fatal(out, cmd, again)
	}
	if cmd["payload"].(map[string]any)["fileReferences"].([]any)[0] != "notes.txt" {
		t.Fatal(cmd)
	}
	download := owner.url + "/api/v1/node/commands/" + cmd["id"].(string)
	if string(binaryNodeRequest(t, "GET", download+"/attachments/"+asset, token, nil, 200)) != "notes" {
		t.Fatal("steered attachment changed")
	}
	binaryNodeRequest(t, "GET", download+"/cloud-skills/"+skill, token, nil, 200)
	owner.account(path, "{}", 404)
	ack(cmd["id"], `{"ok":false,"error":"steer rejected"}`)
	list(second, third, late.ID)
	direct := owner.account(route+"/messages", `{"text":"direct","steer":true,"queueIfBusy":true}`, 202)
	cmd = waitNodeCommand(t, node, base, token, "steer")
	if direct["mode"] != "steer" || direct["commandId"] != cmd["id"] || cmd["payload"].(map[string]any)["text"] != "direct" {
		t.Fatal(direct, cmd)
	}
	ack(cmd["id"], `{"ok":true}`)
	var count int
	require(t, a.state.QueryRow(ctx, `SELECT count(*) FROM aib_cp_session_events WHERE session_id=$1 AND event_json->>'type'='user_message' AND event_json#>>'{data,steered}'='true'`, id).Scan(&count))
	if count != 2 {
		t.Fatal(count)
	}
	events(`{"eventId":"fallback","type":"capabilities","data":{"steer":false}}`)
	out = owner.account(inbox+"/"+third+"/steer", "{}", 200)
	cmd = waitNodeCommand(t, node, base, token, "interrupt")
	if out["ok"] != true || out["mode"] != "interrupt_and_send" || out["commandId"] != cmd["id"] {
		t.Fatal(out, cmd)
	}
	ack(cmd["id"], `{"ok":true}`)
	list(third, second, late.ID)
	out = owner.account(route+"/messages", `{"text":"urgent","steer":true}`, 202)
	if out["queued"] != true || out["mode"] != "interrupt_and_send" {
		t.Fatal(out)
	}
	urgent := out["envelopeId"].(string)
	list(urgent, third, second, late.ID)
	ack(waitNodeCommand(t, node, base, token, "interrupt")["id"], `{"ok":true}`)

	// Keep the background poller from winning the idle delivery race.
	a.cancel()
	a.workers.Wait()
	ack(main["commandId"], `{"ok":true}`)
	events(`{"eventId":"idle","type":"status","data":{"status":"idle"}}`)
	out = owner.account(inbox+"/"+second+"/steer", "{}", 200)
	cmd = waitNodeCommand(t, node, base, token, "message")
	if out["mode"] != "deliver" || out["commandId"] != nil || cmd["payload"].(map[string]any)["text"] != "two" {
		t.Fatal(out, cmd)
	}
	list(urgent, third, late.ID)
	owner.account(inbox+"/"+second+"/steer", "{}", 404)
	_, err := a.state.Exec(ctx, `UPDATE aib_cp_machines SET last_seen=now()-interval '1 hour' WHERE id=$1`, machine)
	require(t, err)
	owner.account(inbox+"/"+third+"/steer", "{}", 409)
	list(urgent, third, late.ID)
}
