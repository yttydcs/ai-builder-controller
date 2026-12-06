package agentplatform

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func createSessionMessageRoute(t *testing.T, owner *accountClient, project, session string, targets []map[string]any, delay int) {
	t.Helper()
	scriptRequest(t, owner, "POST", "/api/v1/messages/routes", map[string]any{
		"projectId": project, "name": "Session flow", "deliveryClass": "interaction",
		"policy":  map[string]any{"delayExternalSeconds": delay},
		"sources": []map[string]any{{"sourceKind": "session", "sourceRef": session, "emitterMode": "lifecycle"}},
		"targets": targets,
	}, 201)
}

func emitMessageQuestion(t *testing.T, owner *accountClient, session string) map[string]any {
	t.Helper()
	return scriptRequest(t, owner, "POST", "/api/v1/sessions/"+session+"/emit-event", map[string]any{
		"eventType": "agent.question", "title": "Review change?", "summary": "<at id=all></at> @all **Review**",
		"options": []map[string]any{{"id": "yes", "name": "Accept"}, {"id": "allow_always", "name": "Always allow"}},
	}, 201)
}

func TestMessageLifecycleGateAndTrace(t *testing.T) {
	f, owner, project, machine, node := nasMessages(t, false)
	session := fixtureSession(t, owner, project, machine)
	f.event(machine, node, session, "unobserved-start", "status", map[string]any{"status": "running"})
	f.event(machine, node, session, "unobserved-end", "status", map[string]any{"status": "idle"})
	if got := len(f.server.store.state.Sessions[session].MessageOutbox); got != 0 {
		t.Fatalf("unobserved lifecycle producer stored %d items", got)
	}
	got := scriptRequest(t, owner, "POST", "/api/v1/sessions/"+session+"/messages/emit", map[string]any{
		"eventType": "agent.report", "title": "Report", "summary": "No observers",
	}, 201)
	if len(got) != 0 {
		t.Fatal(got)
	}
	question := scriptRequest(t, owner, "POST", "/api/v1/sessions/"+session+"/emit-event", map[string]any{
		"eventType": "agent.question", "title": "Feedback", "summary": "Question without predefined options",
	}, 201)
	if question["interaction"] == nil || question["event"] != nil {
		t.Fatal(question)
	}
	createSessionMessageRoute(t, owner, project, session, []map[string]any{{"targetKind": "in_app", "targetId": "project_editors"}}, 0)
	f.event(machine, node, session, "observed-start", "status", map[string]any{"status": "running"})
	f.event(machine, node, session, "observed-end", "status", map[string]any{"status": "idle"})
	f.event(machine, node, session, "observed-failure", "status", map[string]any{"status": "error"})
	ctx := context.Background()
	if err := f.server.flushSessionOutbox(ctx); err != nil {
		t.Fatal(err)
	}
	var eventID string
	var count int
	db := f.server.messages.pg
	if err := db.QueryRow(ctx, "SELECT count(*) FROM aib_events").Scan(&count); err != nil || count != 2 {
		t.Fatalf("expected both observed lifecycle events: count=%d, %v", count, err)
	}
	if err := db.QueryRow(ctx, "SELECT id FROM aib_events WHERE event_type='session.turn.completed'").Scan(&eventID); err != nil {
		t.Fatal(err)
	}
	trace := scriptRequest(t, owner, "GET", "/api/v1/messages/events/"+eventID+"/trace", nil, 200)
	if trace["rootEventId"] != eventID || trace["events"].([]any)[0].(map[string]any)["subjectId"] != session {
		t.Fatal(trace)
	}
}

func TestMessageEmailActionPrefetchAndDelayedPush(t *testing.T) {
	f, owner, project, machine, _ := nasMessages(t, false)
	sess := fixtureSession(t, owner, project, machine)
	editor := newAccount(f, "message-editor@example.test", "register", owner.invite(project, "editor", ""))
	channel := fixtureChannel(t, owner, project, map[string]any{"webhookUrl": "http://127.0.0.1:1/unused"}, false, true)["id"].(string)
	createSessionMessageRoute(t, owner, project, sess, []map[string]any{
		{"targetKind": "channel", "targetId": channel}, {"targetKind": "in_app", "targetId": "project_editors"},
	}, 30)
	question := emitMessageQuestion(t, owner, sess)
	event := question["event"].(map[string]any)["id"].(string)
	id := question["interaction"].(map[string]any)["id"].(string)
	if fixtureDeliver(t, f) {
		t.Fatal("delayed interaction became eligible too early")
	}
	ctx := context.Background()
	item, err := loadMessageInteraction(ctx, f.server.messages.pg, id)
	if err != nil {
		t.Fatal(err)
	}
	token, err := f.server.issueEmailAction(ctx, item, item.Options[0], owner.userID, "fixture-email")
	if err != nil || token == "" {
		t.Fatal(err)
	}
	mail := channelMessage{To: "message-owner@example.test", interactionID: id, confirmOrigin: "https://dashboard.example.test"}
	if err := f.server.attachEmailActions(ctx, channelConfig{}, &mail, "fixture-email"); err != nil ||
		!strings.Contains(mail.Text, "https://dashboard.example.test/?emailActionToken="+token) ||
		strings.Contains(mail.Text, "Always allow") {
		t.Fatalf("unexpected email confirmation links: %v", err)
	}
	path := "/api/v1/messages/email-actions/" + token
	status, data := f.request("GET", path, "", "", nil)
	expect(t, status, 200, data)
	if data["canConfirm"] != false {
		t.Fatal("anonymous GET can confirm")
	}
	preview := scriptRequest(t, owner, "GET", path, nil, 200)
	if preview["canConfirm"] != true || preview["optionId"] != "yes" {
		t.Fatal(preview)
	}
	head := httptest.NewRequest(http.MethodHead, path, nil)
	head.AddCookie(owner.cookie)
	headResult := httptest.NewRecorder()
	f.server.ServeHTTP(headResult, head)
	if headResult.Code != 200 {
		t.Fatalf("HEAD preview returned %d", headResult.Code)
	}
	scriptRequest(t, editor, "POST", path, nil, 403)
	var consumed bool
	if err := f.server.messages.pg.QueryRow(ctx, "SELECT used_at IS NOT NULL FROM aib_action_tokens").Scan(&consumed); err != nil || consumed {
		t.Fatalf("preview or wrong actor consumed token: %v, %v", consumed, err)
	}
	// A fresh confirmation page has the account cookie and signed link.
	status, result, _ := accountRequest(f, "POST", path, map[string]any{}, owner.cookie, "", "email-confirm", "", "http://localhost:5173")
	expect(t, status, 200, result)
	if result["outcome"] != "won" {
		t.Fatal(result)
	}
	scriptRequest(t, owner, "POST", path, nil, 409)
	f.setClock(f.now().Add(31 * time.Second))
	if !fixtureDeliver(t, f) {
		t.Fatal("delayed interaction did not settle")
	}
	trace := scriptRequest(t, owner, "GET", "/api/v1/messages/events/"+event+"/trace", nil, 200)
	if trace["deliveries"].([]any)[0].(map[string]any)["status"] != "skipped" || len(trace["sends"].([]any)) != 0 ||
		trace["interactions"].([]any)[0].(map[string]any)["status"] != "resolved" {
		t.Fatal(trace)
	}
}

func TestMessageUnobservedProducersAllocateNothing(t *testing.T) {
	s := &Server{messages: &messageStore{}}
	record := &sessionRecord{Session: Session{ID: "sess_unobserved", ProjectID: "proj_unobserved"}}
	table := TableSummary{ID: "tbl_unobserved", ProjectID: "proj_unobserved"}
	got := testing.AllocsPerRun(100, func() {
		s.appendSessionLifecycle(record, "node_event", "session.failed", "Session failed")
		if err := s.emitTableMessageChange(context.Background(), nil, table, tableActor{}, nil); err != nil {
			t.Fatal(err)
		}
	})
	if got != 0 || len(record.MessageOutbox) != 0 {
		t.Fatalf("unobserved producers allocated %.1f objects and wrote %d outbox entries", got, len(record.MessageOutbox))
	}
}
