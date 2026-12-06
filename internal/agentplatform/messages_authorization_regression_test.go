package agentplatform

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestMessageDelegationNeedsCurrentAuthorityAndMatchingInteraction(t *testing.T) {
	f, owner, project, machine, _ := nasMessages(t, false)
	f.server.store.state.Machines[machine].Machine.AIBRuntime = true
	session := fixtureSession(t, owner, project, machine)
	admin := newAccount(f, "route-admin@example.test", "register", owner.invite(project, "admin", ""))
	editor := newAccount(f, "route-editor@example.test", "register", owner.invite(project, "editor", ""))
	route := func(who *accountClient, class, kind, ref, event string, status int) {
		t.Helper()
		scriptRequest(t, who, "POST", "/api/v1/messages/routes", map[string]any{
			"projectId": project, "name": "Delegation", "deliveryClass": class,
			"sources": []map[string]any{{"sourceKind": kind, "sourceRef": ref, "eventTypes": []string{event}}},
			"targets": []map[string]any{{"targetKind": "in_app", "targetId": editor.userID}},
		}, status)
	}
	route(editor, "interaction", "session", session, "agent.question", 403)
	route(editor, "interaction", "project_sessions", project, "agent.question", 201)
	route(admin, "notification", "session", session, "agent.question", 201)
	route(admin, "interaction", "session", session, "session.permission.requested", 201)
	question := func(options bool) string {
		t.Helper()
		body := map[string]any{"eventType": "agent.question", "title": "Review", "summary": "Provide your response", "details": map[string]string{"internal": "private"}}
		if options {
			body["options"] = []map[string]string{{"id": "yes", "name": "Yes"}}
		}
		out := scriptRequest(t, owner, "POST", "/api/v1/sessions/"+session+"/emit-event", body, 201)
		return out["interaction"].(map[string]any)["id"].(string)
	}
	path := "/api/v1/messages/interactions/" + question(false) + "/respond"
	answer := map[string]any{"answerText": "Approve in phase two", "idempotencyKey": "answer-1"}
	var sessionSource string
	if err := f.server.messages.pg.QueryRow(context.Background(), "SELECT id FROM aib_event_sources WHERE origin_kind='session' AND origin_ref=$1", session).Scan(&sessionSource); err != nil {
		t.Fatal(err)
	}
	route(editor, "interaction", "event_source", sessionSource, "agent.question", 403)
	scriptRequest(t, editor, "POST", path, answer, 403)
	route(admin, "interaction", "session", session, "agent.question", 201)
	report := scriptRequest(t, owner, "POST", "/api/v1/sessions/"+session+"/emit-event", map[string]any{
		"eventType": "agent.report", "title": "Report", "summary": "Review report",
		"options": []map[string]string{{"id": "yes", "name": "Yes"}},
	}, 201)["interaction"].(map[string]any)
	if _, err := f.server.messages.pg.Exec(context.Background(), "UPDATE aib_interactions SET event_type='' WHERE id=$1", report["id"]); err != nil {
		t.Fatal(err)
	}
	scriptRequest(t, editor, "POST", "/api/v1/messages/interactions/"+report["id"].(string)+"/respond", map[string]string{"optionId": "yes"}, 403)
	rec := f.server.store.state.Sessions[session]
	rec.CircuitBroken, rec.AutoHopCount = true, 15
	won := scriptRequest(t, editor, "POST", path, answer, 200)
	resolution := won["interaction"].(map[string]any)["resolution"].(map[string]any)
	if resolution["answerText"] != answer["answerText"] {
		t.Fatal(won)
	}
	rec = f.server.store.state.Sessions[session]
	if len(rec.Inbox) != 1 || rec.Inbox[0].Kind != "interaction_answer" || rec.Inbox[0].AutoApprove != nil ||
		rec.Inbox[0].Text != answer["answerText"] || !rec.CircuitBroken || rec.AutoHopCount != 15 {
		t.Fatalf("delegate answer altered user authority: %+v", rec.Inbox)
	}
	scriptRequest(t, editor, "POST", path, answer, 200)
	scriptRequest(t, editor, "POST", path, map[string]any{"answerText": "Changed", "idempotencyKey": "answer-1"}, 409)

	item, err := loadMessageInteraction(context.Background(), f.server.messages.pg, question(true))
	if err != nil {
		t.Fatal(err)
	}
	makeToken := func(key string) string {
		t.Helper()
		token, err := f.server.issueEmailAction(context.Background(), item, item.Options[0], editor.userID, key)
		if err != nil || token == "" {
			t.Fatalf("token issuance failed: %v", err)
		}
		return token
	}
	used, expired, resolved := makeToken("mail-used"), makeToken("mail-expired"), makeToken("mail-resolved")
	emailPath := "/api/v1/messages/email-actions/"
	scriptRequest(t, editor, "POST", emailPath+used, nil, 200)
	expiredID, _, _ := strings.Cut(expired, ".")
	if _, err := f.server.messages.pg.Exec(context.Background(), "UPDATE aib_action_tokens SET expires_at=$2 WHERE id=$1",
		expiredID, f.now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	scriptRequest(t, owner, "PATCH", "/api/v1/projects/"+project+"/members/"+admin.userID, map[string]any{"role": "editor"}, 200)
	for _, token := range []string{used, expired, resolved} {
		out := scriptRequest(t, editor, "POST", emailPath+token, nil, 403)
		if out["interaction"] != nil {
			t.Fatal("revoked email capability disclosed an interaction")
		}
		preview := scriptRequest(t, editor, "GET", emailPath+token, nil, 200)
		redacted := preview["interaction"].(map[string]any)
		if preview["canConfirm"] != false || redacted["details"] != nil || redacted["resolution"] != nil || len(redacted["options"].([]any)) != 0 {
			t.Fatal(preview)
		}
	}
	scriptRequest(t, editor, "POST", "/api/v1/messages/interactions/"+question(false)+"/respond", answer, 403)
}

func TestMessageOpenCountAndTerminalSessionCancellation(t *testing.T) {
	f, owner, project, machine, node := nasMessages(t, false)
	first, second := fixtureSession(t, owner, project, machine), fixtureSession(t, owner, project, machine)
	for n, id := range []string{first, second} {
		f.event(machine, node, id, fmt.Sprintf("run-%d", n), "status", map[string]any{"status": "running"})
		for _, ref := range []string{"permission-native", "devperm_fixture"} {
			f.event(machine, node, id, ref, "permission_request", map[string]any{"requestId": ref, "title": "Allow?",
				"options": []map[string]string{{"id": "allow", "name": "Allow"}, {"id": "deny", "name": "Deny"}}})
		}
		scriptRequest(t, owner, "POST", "/api/v1/sessions/"+id+"/emit-event", map[string]any{
			"eventType": "agent.question", "title": "Waiting", "summary": "Respond here",
		}, 201)
	}
	listPath := "/api/v1/messages/interactions?limit=1&projectId=" + project
	got := scriptRequest(t, owner, "GET", listPath, nil, 200)
	if got["openCount"] != float64(6) || len(got["interactions"].([]any)) != 1 {
		t.Fatal(got)
	}
	resolved := scriptRequest(t, owner, "GET", listPath+"&status=resolved", nil, 200)
	if resolved["openCount"] != float64(6) || len(resolved["interactions"].([]any)) != 0 {
		t.Fatal(resolved)
	}
	scriptRequest(t, owner, "POST", "/api/v1/sessions/"+first+"/close", map[string]any{}, 202)
	got = scriptRequest(t, owner, "GET", listPath, nil, 200)
	if got["openCount"] != float64(3) {
		t.Fatal(got)
	}
	heartbeat := f.report("linux", "restarted-message-node", 4)
	status, body := f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", heartbeat)
	expect(t, status, 200, body)
	got = scriptRequest(t, owner, "GET", "/api/v1/messages/interactions?status=all&projectId="+project, nil, 200)
	if got["openCount"] != float64(0) || len(got["interactions"].([]any)) != 6 {
		t.Fatal(got)
	}
	for _, entry := range got["interactions"].([]any) {
		if entry.(map[string]any)["status"] != "canceled" {
			t.Fatal(entry)
		}
	}
}

func TestMessageLimitedCredentialsCannotRespond(t *testing.T) {
	f, owner, project, machine, node := nasMessages(t, false)
	session := fixtureSession(t, owner, project, machine)
	sessionToken := runtimeTokenFor(t, f, machine, node, session)
	f.event(machine, node, session, "start-credential-test", "status", map[string]any{"status": "running"})
	pat := scriptRequest(t, owner, "POST", "/api/v1/account/tokens", map[string]any{
		"name": "Messages write token", "mode": "write", "allScopes": true, "scopes": []string{"messages"},
	}, 201)["secret"].(string)
	script := newScriptFixture(t, owner, map[string]any{"projectId": project, "machineId": machine})
	run := scriptRunFixture(t, owner, script)
	advanceScriptFixture(t, f)
	status, launch := f.request("GET", "/api/v1/machines/"+machine+"/script-runs/"+run+"/payload", node, "", nil)
	expect(t, status, 200, launch)
	runToken := launch["sessionToken"].(string)
	path := "/api/v1/messages/interactions/"
	free := scriptRequest(t, owner, "POST", "/api/v1/sessions/"+session+"/emit-event", map[string]any{
		"eventType": "agent.question", "title": "Free answer", "summary": "Enter text",
	}, 201)["interaction"].(map[string]any)["id"].(string)
	choice := emitMessageQuestion(t, owner, session)["interaction"].(map[string]any)["id"].(string)
	answer := map[string]string{"answerText": "Browser answer"}
	option := map[string]string{"optionId": "yes"}
	rec := f.server.store.state.Sessions[session]
	rec.CircuitBroken, rec.AutoHopCount = true, 15
	for _, credential := range []string{pat, sessionToken, runToken} {
		status, body := f.request("GET", strings.TrimSuffix(path, "/")+"?projectId="+project, credential, "", nil)
		expect(t, status, 200, body)
		status, body = f.request("POST", path+free+"/respond", credential, "", answer)
		expect(t, status, 403, body)
		status, body = f.request("POST", path+choice+"/respond", credential, "", option)
		expect(t, status, 403, body)
	}
	rec = f.server.store.state.Sessions[session]
	if len(rec.Inbox) != 0 || !rec.CircuitBroken || rec.AutoHopCount != 15 {
		t.Fatalf("restricted credentials changed session state: %+v", rec.Inbox)
	}
	list := scriptRequest(t, owner, "GET", strings.TrimSuffix(path, "/")+"?projectId="+project, nil, 200)
	if list["openCount"] != float64(2) {
		t.Fatal(list)
	}
	scriptRequest(t, owner, "POST", path+free+"/respond", answer, 200)
	inbox := f.server.store.state.Sessions[session].Inbox
	if len(inbox) != 1 || inbox[0].Kind != "user" || inbox[0].Text != answer["answerText"] {
		t.Fatalf("browser owner did not retain inbox user authority: %+v", inbox)
	}
	scriptRequest(t, owner, "POST", path+choice+"/respond", option, 200)
}

func TestMessageArchiveCancelsEveryInteraction(t *testing.T) {
	f, owner, project, machine, node := nasMessages(t, false)
	session := fixtureSession(t, owner, project, machine)
	f.event(machine, node, session, "archive-start", "status", map[string]any{"status": "running"})
	request := func(ref string) {
		t.Helper()
		f.event(machine, node, session, ref, "permission_request", map[string]any{"requestId": ref, "title": "Allow?",
			"options": []map[string]string{{"id": "allow", "name": "Allow"}, {"id": "deny", "name": "Deny"}}})
	}
	request("archive-native")
	request("devperm_archive_fixture")
	question := map[string]any{"eventType": "agent.question", "title": "Open question", "summary": "Awaiting answer"}
	scriptRequest(t, owner, "POST", "/api/v1/sessions/"+session+"/emit-event", question, 201)
	other := fixtureSession(t, owner, project, machine)
	scriptRequest(t, owner, "POST", "/api/v1/sessions/"+other+"/emit-event", question, 201)
	list := "/api/v1/messages/interactions?projectId=" + project + "&status=all"
	if got := scriptRequest(t, owner, "GET", list, nil, 200); got["openCount"] != float64(4) {
		t.Fatal(got)
	}
	// Prepare an idle session with unresolved approvals from its previous turn.
	f.server.store.state.Sessions[session].Session.Status = "idle"
	scriptRequest(t, owner, "POST", "/api/v1/sessions/"+session+"/archive", map[string]any{}, 200)
	request("archive-late-node-event")
	scriptRequest(t, owner, "POST", "/api/v1/sessions/"+session+"/emit-event", question, 409)
	got := scriptRequest(t, owner, "GET", list, nil, 200)
	if got["openCount"] != float64(1) || len(got["interactions"].([]any)) != 4 {
		t.Fatal(got)
	}
	for _, v := range got["interactions"].([]any) {
		item := v.(map[string]any)
		if item["subjectId"] == session && item["status"] != "canceled" || item["subjectId"] == other && item["status"] != "open" {
			t.Fatal(item)
		}
	}
}
