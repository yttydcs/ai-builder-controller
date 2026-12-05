package agentplatform

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func nasMessages(t *testing.T, withTables bool) (*fixture, *accountClient, string, string, string) {
	t.Helper()
	f := setup(t)
	pool := scriptFixture(t, f)
	d, err := openMessageStore(f.server.scripts, true)
	if err != nil {
		t.Fatal(err)
	}
	f.server.messages = d
	t.Cleanup(d.http.CloseIdleConnections)
	if withTables {
		if _, err = pool.Exec(context.Background(), tableDDL, pgx.QueryExecModeSimpleProtocol); err != nil {
			t.Fatal(nasTableFailure(err))
		}
		f.server.tables = &tableStore{pg: pool, now: f.server.now, writeGates: map[string]*tableWriteGate{}}
		t.Cleanup(func() { f.server.tables = nil })
	}
	machine, node, report := f.machine("linux", 4)
	enableM1(f, machine, node, report)
	owner := newAccount(f, "message-owner@example.test", "bootstrap", "")
	f.server.store.state.Machines[machine].Machine.ScriptExecution = true
	project := owner.project("Messaging fixture")
	scriptRequest(t, owner, "POST", "/api/v1/projects/"+project+"/locations", map[string]any{"machineId": machine, "cwd": "/work"}, 201)
	return f, owner, project, machine, node
}

func fixtureSource(t *testing.T, c *accountClient, project, name string) string {
	return scriptRequest(t, c, "POST", "/api/v1/event-sources", map[string]any{"scope": "project", "projectId": project, "name": name}, 201)["source"].(map[string]any)["id"].(string)
}

func fixtureChannel(t *testing.T, c *accountClient, project string, config map[string]any, inbound, outbound bool) map[string]any {
	return scriptRequest(t, c, "POST", "/api/v1/channels", map[string]any{"projectId": project, "name": "Fixture channel", "provider": "webhook",
		"inboundEnabled": inbound, "outboundEnabled": outbound, "config": config}, 201)["channel"].(map[string]any)
}

func fixtureSubscription(t *testing.T, c *accountClient, source, kind, target string, attrs map[string]any) string {
	t.Helper()
	body := map[string]any{"targetKind": kind, "targetId": target}
	for k, v := range attrs {
		body[k] = v
	}
	return scriptRequest(t, c, "POST", "/api/v1/event-sources/"+source+"/subscriptions", body, 201)["subscription"].(map[string]any)["id"].(string)
}

func fixtureSession(t *testing.T, c *accountClient, project, machine string) string {
	t.Helper()
	return scriptRequest(t, c, "POST", "/api/v1/sessions", map[string]any{"projectId": project, "machineId": machine, "harnessId": "codex",
		"cwd": "/work", "title": "Event consumer"}, 201)["id"].(string)
}

func fixtureHook(t *testing.T, f *fixture, channel, secret, body string, want int) map[string]any {
	t.Helper()
	req := httptest.NewRequest("POST", "http://controller/api/v1/hooks/"+channel, strings.NewReader(body))
	req.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(macSHA256([]byte(secret), []byte(body))))
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	var result map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal("non-JSON hook response")
	}
	expect(t, rec.Code, want, result)
	return result
}

func fixtureDeliver(t *testing.T, f *fixture) bool {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	worked, err := f.server.deliverNextEvent(ctx)
	if err != nil {
		t.Fatal(nasTableFailure(err))
	}
	return worked
}

func TestNASMessagesSignedWebhookFanout(t *testing.T) {
	f, owner, project, machine, node := nasMessages(t, true)
	session := fixtureSession(t, owner, project, machine)
	f.event(machine, node, session, "native-message-fanout", "native_session", map[string]any{"nativeSessionId": "message-fanout"})
	f.event(machine, node, session, "idle-message-fanout", "status", map[string]any{"status": "idle"})
	script := newScriptFixture(t, owner, map[string]any{"projectId": project, "machineId": machine})
	const secret = "fixture-inbound-key"
	inbound := fixtureChannel(t, owner, project, map[string]any{"secret": secret}, true, false)
	ch, source := inbound["id"].(string), inbound["eventSourceId"].(string)
	config := inbound["config"].(map[string]any)
	if config["hasSecret"] != true || config["secret"] != nil {
		t.Fatal("unmasked channel credential")
	}
	posts := make(chan channelMessage, 2)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in channelMessage
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || r.Header.Get("Idempotency-Key") == "" {
			w.WriteHeader(400)
			return
		}
		posts <- in
		w.WriteHeader(204)
	}))
	defer receiver.Close()
	outbound := fixtureChannel(t, owner, project, map[string]any{"webhookUrl": receiver.URL + "/record"}, false, true)["id"].(string)
	fixtureSubscription(t, owner, source, "session", session, nil)
	fixtureSubscription(t, owner, source, "script", script, nil)
	fixtureSubscription(t, owner, source, "channel", outbound, map[string]any{
		"messageTemplate": "Sent {{payload.customer}}",
		"targetConfig":    map[string]any{"to": "ou_alerts"},
	})
	base := "/api/v1/event-sources/" + source
	standard := scriptRequest(t, owner, "POST", base+"/create-standard-table", nil, 201)
	standardTable := standard["table"].(map[string]any)["id"].(string)
	if standard["subscription"].(map[string]any)["tableMode"] != "upsert" {
		t.Fatal(standard)
	}
	create := func(name string, cols []any) string {
		return tableTestRequest(t, owner, "POST", "/api/v1/tables", map[string]any{"name": name, "projectId": project, "columns": cols}, 201)["table"].(map[string]any)["id"].(string)
	}
	customers := create("Customers", nil)
	customer := tableTestRequest(t, owner, "POST", "/api/v1/tables/"+customers+"/rows/append", map[string]any{
		"rows": []map[string]any{{"Title": "ACME"}},
	}, 200)["rowIds"].([]any)[0]
	mapped := create("Mapped messages", []any{
		map[string]any{"name": "Customer", "type": "relation", "config": map[string]any{"targetTableId": customers}},
	})
	sub := fixtureSubscription(t, owner, source, "table", mapped, map[string]any{"tableMode": "upsert", "upsertKeyColumn": "Title", "columnMappings": []any{
		map[string]any{"columnId": "Title", "jsonPath": "$.eventId"},
		map[string]any{"columnId": "Customer", "jsonPath": "$.payload.customer", "relationKeyColumn": "Title"},
	}})
	const body = `{"summary":"Customer notice","dedupKey":"fanout-1","eventType":"customer.changed","payload":{"customer":"ACME"}}`
	fixtureHook(t, f, ch, "wrong", body, 401)
	created := fixtureHook(t, f, ch, secret, body, 201)["event"].(map[string]any)
	eventID := created["id"].(string)
	repeated := fixtureHook(t, f, ch, secret, body, 200)
	if repeated["deduplicated"] != true || repeated["event"].(map[string]any)["id"] != eventID {
		t.Fatal(repeated)
	}
	fixtureHook(t, f, ch, secret, strings.Replace(body, "Customer notice", "Different", 1), 409)
	for i := 0; i < 5; i++ {
		if !fixtureDeliver(t, f) {
			t.Fatalf("delivery %d missing", i)
		}
	}
	if fixtureDeliver(t, f) {
		t.Fatal("duplicate delivery")
	}
	event := scriptRequest(t, owner, "GET", "/api/v1/events/"+eventID, nil, 200)
	kinds := map[string]int{}
	for _, item := range event["deliveries"].([]any) {
		d := item.(map[string]any)
		if d["status"] != "succeeded" {
			t.Fatalf("delivery failed: %v", d)
		}
		kinds[d["targetKind"].(string)]++
	}
	if kinds["session"] != 1 || kinds["script"] != 1 || kinds["table"] != 2 || kinds["channel"] != 1 {
		t.Fatal(kinds)
	}
	select {
	case in := <-posts:
		if in.Text != "Sent ACME" || in.To != "ou_alerts" {
			t.Fatalf("unexpected forwarded message: %q to %q", in.Text, in.To)
		}
	default:
		t.Fatal("webhook was not delivered")
	}
	db := f.server.messages.pg
	var stored string
	if err := db.QueryRow(context.Background(), "SELECT dst_row FROM aib_data_relations WHERE src_table=$1", mapped).Scan(&stored); err != nil || stored != customer {
		t.Fatal("mapped relation was not written", nasTableFailure(err))
	}
	var count int
	if err := db.QueryRow(context.Background(), "SELECT count(*) FROM aib_data_rows WHERE table_id=$1", standardTable).Scan(&count); err != nil || count != 1 {
		t.Fatal("standard message row missing", count, nasTableFailure(err))
	}
	srec := f.server.store.state.Sessions[session]
	if srec.Session.Status != "running" || !strings.Contains(srec.Events[len(srec.Events)-1].Text, "Inbox") {
		t.Fatal("event did not wake the Session")
	}
	runs := scriptRequest(t, owner, "GET", "/api/v1/scripts/"+script+"/runs", nil, 200)["runs"].([]any)
	run := runs[0].(map[string]any)
	if len(runs) != 1 || run["triggerEventId"] != eventID || run["triggeredByKind"] != "event" {
		t.Fatal(runs)
	}
	advanceScriptFixture(t, f)
	runID := run["id"].(string)
	code, result := f.request("GET", "/api/v1/machines/"+machine+"/script-runs/"+runID+"/payload", node, "", nil)
	expect(t, code, 200, result)
	code, result = f.request("POST", "/api/v1/machines/"+machine+"/script-runs/"+runID+"/events", node, "", map[string]any{
		"instanceId": "instance-1", "seq": 1, "type": "finished", "status": "succeeded", "exitCode": 0,
	})
	expect(t, code, 200, result)
	if scriptStateFixture(t, owner, runID) != "succeeded" {
		t.Fatal("event run did not finish")
	}
	deliveries := scriptRequest(t, owner, "GET", "/api/v1/event-deliveries?eventId="+eventID+"&subscriptionId="+sub, nil, 200)
	if len(deliveries["deliveries"].([]any)) != 1 {
		t.Fatal(deliveries)
	}
}

func TestNASMessagesSessionBurstReservesHumanCapacity(t *testing.T) {
	f, owner, project, machine, _ := nasMessages(t, false)
	session := fixtureSession(t, owner, project, machine)
	f.server.store.state.Sessions[session].Session.Status = "running"
	source := fixtureSource(t, owner, project, "Busy consumer")
	subscription := fixtureSubscription(t, owner, source, "session", session, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
	defer cancel()
	db := f.server.messages.pg
	// Release a backlog in one commit so the worker sees all arrivals at once.
	err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO aib_events(id,source_id,scope,project_id,dedup_key,root_event_id,summary,created_at)
		SELECT 'evt_burst_'||n,$1,'project',$2,n::text,'evt_burst_'||n,'Burst message',$3 FROM generate_series(1,1000) n`, source, project, f.clock)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO aib_event_deliveries(id,event_id,subscription_id,source_id,target_kind,target_id,status,next_retry_at,created_at,updated_at)
		SELECT 'dlv_burst_'||n,'evt_burst_'||n,$1,$2,'session',$3,'pending',$4,$4,$4 FROM generate_series(1,1000) n`, subscription, source, session, f.clock)
		return err
	})
	if err != nil {
		t.Fatal(nasTableFailure(err))
	}

	for i := 0; i < 65; i++ {
		if !fixtureDeliver(t, f) {
			t.Fatal("delivery queue drained prematurely")
		}
	}
	if fixtureDeliver(t, f) {
		t.Fatal("saturated session deliveries should be delayed")
	}
	var pending, failed int
	if err = db.QueryRow(ctx, "SELECT count(*) FILTER (WHERE status='pending'),count(*) FILTER (WHERE status='failed') FROM aib_event_deliveries WHERE source_id=$1", source).Scan(&pending, &failed); err != nil {
		t.Fatal(nasTableFailure(err))
	}
	r := f.server.store.state.Sessions[session]
	if len(r.Inbox) != 64 || pending != 936 || failed != 0 {
		t.Fatal(len(r.Inbox), pending, failed)
	}
	res := scriptRequest(t, owner, "POST", "/api/v1/sessions/"+session+"/messages", map[string]any{"text": "Human message", "queueIfBusy": true}, 202)
	if res["queued"] != true {
		t.Fatal(res)
	}
	for _, env := range f.server.store.state.Sessions[session].Inbox {
		if env.Kind == "user" && env.Text == "Human message" {
			return
		}
	}
	t.Fatal("human message did not reach the inbox")
}

func TestNASMessagesChainingFailureAndMemberRemoval(t *testing.T) {
	f, owner, project, machine, node := nasMessages(t, false)
	source1 := fixtureSource(t, owner, project, "Script trigger")
	source2 := fixtureSource(t, owner, project, "Consumer trigger")
	failure := fixtureSource(t, owner, project, "Script failures")
	script := newScriptFixture(t, owner, map[string]any{"projectId": project, "machineId": machine, "onFailureSourceId": failure})
	session := fixtureSession(t, owner, project, machine)
	sessionToken := runtimeTokenFor(t, f, machine, node, session)
	f.event(machine, node, session, "native-message-chain", "native_session", map[string]any{"nativeSessionId": "message-chain"})
	f.event(machine, node, session, "idle-message-chain", "status", map[string]any{"status": "idle"})
	fixtureSubscription(t, owner, source1, "script", script, nil)
	fixtureSubscription(t, owner, source2, "session", session, nil)
	emitPath := func(id string) string { return "/api/v1/event-sources/" + id + "/emit" }
	scriptRequest(t, owner, "POST", emitPath(source1), map[string]any{"summary": "forged hop", "hopCount": 99}, 400)
	first := scriptRequest(t, owner, "POST", emitPath(source1), map[string]any{"summary": "kickoff"}, 201)["event"].(map[string]any)
	if first["hopCount"] != float64(0) {
		t.Fatal(first)
	}
	if !fixtureDeliver(t, f) {
		t.Fatal("script trigger missing")
	}
	advanceScriptFixture(t, f)
	runs := scriptRequest(t, owner, "GET", "/api/v1/scripts/"+script+"/runs", nil, 200)["runs"].([]any)
	run := runs[0].(map[string]any)["id"].(string)
	path := "/api/v1/machines/" + machine + "/script-runs/" + run
	status, out := f.request("GET", path+"/payload", node, "", nil)
	expect(t, status, 200, out)
	ticket := out["sessionToken"].(string)
	status, out = f.request("POST", emitPath(source2), ticket, "", map[string]any{"summary": "script result"})
	expect(t, status, 201, out)
	second := out["event"].(map[string]any)
	if second["hopCount"] != float64(1) || second["rootEventId"] != first["id"] {
		t.Fatal(second)
	}
	if !fixtureDeliver(t, f) {
		t.Fatal("consumer delivery missing")
	}
	if f.server.store.state.Sessions[session].AutoHopCount != 1 {
		t.Fatal("a chained connector reset the inbox hop")
	}
	status, out = f.request("POST", path+"/events", node, "", map[string]any{"instanceId": "instance-1", "seq": 1, "type": "finished", "status": "failed", "exitCode": 1})
	expect(t, status, 200, out)
	failures := scriptRequest(t, owner, "GET", "/api/v1/event-sources/"+failure+"/events", nil, 200)["events"].([]any)
	if len(failures) != 1 || failures[0].(map[string]any)["rootEventId"] != first["id"] || failures[0].(map[string]any)["hopCount"] != float64(1) {
		t.Fatal(failures)
	}
	status, out = f.request("POST", emitPath(source2), ticket, "", map[string]any{"summary": "expired runtime"})
	expect(t, status, 401, out)
	for hop := 2; hop <= maxAutoHops; hop++ {
		// The Node reports its previous turn complete before the next inbox wakeup.
		f.event(machine, node, session, fmt.Sprintf("message-loop-running-%d", hop), "status", map[string]any{"status": "running"})
		f.event(machine, node, session, fmt.Sprintf("message-loop-%d", hop), "status", map[string]any{"status": "idle"})
		status, out = f.request("POST", emitPath(source2), sessionToken, "", map[string]any{"summary": fmt.Sprintf("hop %d", hop)})
		expect(t, status, 201, out)
		event := out["event"].(map[string]any)
		if event["hopCount"] != float64(hop) || event["rootEventId"] != first["id"] {
			t.Fatal(event)
		}
		if hop == maxAutoHops {
			if event["circuitBroken"] != true || fixtureDeliver(t, f) {
				t.Fatal("circuit breaker fanned out a 15-hop event", event)
			}
		} else if !fixtureDeliver(t, f) || f.server.store.state.Sessions[session].AutoHopCount != hop {
			t.Fatal("connector lost hop", hop)
		}
	}
	editor := newAccount(f, "message-editor@example.test", "register", owner.invite(project, "editor", ""))
	sub := fixtureSubscription(t, editor, source2, "script", script, nil)
	scriptRequest(t, owner, "POST", emitPath(source2), map[string]any{"summary": "pending authorization"}, 201)
	scriptRequest(t, owner, "POST", "/api/v1/projects/"+project+"/members/"+editor.userID+"/remove", map[string]any{}, 200)
	list := scriptRequest(t, owner, "GET", "/api/v1/event-deliveries?subscriptionId="+sub, nil, 200)["deliveries"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["status"] != "paused_auth" {
		t.Fatal(list)
	}
	subs := scriptRequest(t, owner, "GET", "/api/v1/event-sources/"+source2+"/subscriptions", nil, 200)["subscriptions"].([]any)
	for _, item := range subs {
		if v := item.(map[string]any); v["id"] == sub && v["enabled"] == false && v["status"] == "paused_auth" {
			return
		}
	}
	t.Fatal("subscription was not disabled")
}

func TestMessageTransportBlocksPrivateAndRedirects(t *testing.T) {
	calls := 0
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++; w.WriteHeader(204) }))
	defer sink.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, sink.URL, 307) }))
	defer redirect.Close()
	for _, tc := range []struct {
		allow    bool
		endpoint string
	}{{false, sink.URL}, {true, redirect.URL}} {
		d := &messageStore{http: messageHTTPClient(tc.allow)}
		_, err := d.postChannelJSON(context.Background(), tc.endpoint, nil, map[string]string{"text": "fixture"})
		d.http.CloseIdleConnections()
		if err == nil || calls != 0 {
			t.Fatal("outbound safeguards did not block the request")
		}
	}
}

func TestMessageMIMEParsing(t *testing.T) {
	raw := bytes.NewBufferString("From: Sender <inbox@example.test>\r\nSubject: =?UTF-8?B?5raI5oGv?=\r\nMessage-ID: <fixture@example.test>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=tag\r\n\r\n")
	_, _ = io.WriteString(raw, "--tag\r\nContent-Type: text/html; charset=UTF-8\r\n\r\n<p>内容</p><script>ignored</script>\r\n--tag\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=data.txt\r\nContent-Transfer-Encoding: base64\r\n\r\ndGVzdA==\r\n--tag--\r\n")
	in, files, err := parseChannelMail(raw.Bytes(), 1024)
	if err != nil || in.Summary != "消息" || in.Sender != "inbox@example.test" || in.DedupKey != "fixture@example.test" ||
		len(files) != 1 || files[0].name != "data.txt" || string(files[0].content) != "test" ||
		!bytes.Contains(in.Payload, []byte("内容")) || bytes.Contains(in.Payload, []byte("ignored")) {
		t.Fatal("MIME content was not decoded", err)
	}
}

func TestNASMessagesChannelProvisioningAndBotCallbacks(t *testing.T) {
	f, owner, project, _, _ := nasMessages(t, false)
	channelPath := "/api/v1/channels"
	call := func(id, body string, headers map[string]string, want int) map[string]any {
		t.Helper()
		r := httptest.NewRequest("POST", "http://controller/api/v1/hooks/"+id, strings.NewReader(body))
		for key, value := range headers {
			r.Header.Set(key, value)
		}
		w := httptest.NewRecorder()
		f.server.ServeHTTP(w, r)
		var out map[string]any
		if json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatal("non-JSON hook response")
		}
		expect(t, w.Code, want, out)
		return out
	}
	ch := scriptRequest(t, owner, "POST", channelPath, map[string]any{"scope": "project", "projectId": project,
		"name": "Feishu provisioning", "provider": "feishu", "inboundEnabled": true, "outboundEnabled": false,
		"config": map[string]any{"streamMode": false},
	}, 201)["channel"].(map[string]any)
	id := ch["id"].(string)
	if ch["status"] != "idle" || ch["eventSourceId"] == nil {
		t.Fatal(ch)
	}
	call(id, `{"type":"url_verification","challenge":"proof","token":"callback-token"}`, nil, 404)
	updated := scriptRequest(t, owner, "POST", channelPath+"/"+id, map[string]any{"expectedVersion": 1, "config": map[string]any{"verificationToken": "callback-token"}}, 200)["channel"].(map[string]any)
	if updated["version"] != float64(2) || updated["config"].(map[string]any)["verificationToken"] != nil {
		t.Fatal("invalid channel version or masked config")
	}
	scriptRequest(t, owner, "POST", channelPath+"/"+id, map[string]any{"expectedVersion": 1, "name": "stale"}, 409)
	challenge := call(id, `{"type":"url_verification","challenge":"proof","token":"callback-token"}`, nil, 200)
	if challenge["challenge"] != "proof" {
		t.Fatal(challenge)
	}
	feishu := `{"schema":"2.0","header":{"event_type":"im.message.receive_v1","token":"callback-token","event_id":"feishu-event"},"event":{"sender":{"sender_type":"user","sender_id":{"open_id":"ou_sender"}},"message":{"message_id":"om_message","content":"{\"text\":\"Hi\"}"}}}`
	val := call(id, feishu, nil, 200)["event"].(map[string]any)
	if val["summary"] != "Hi" || val["payload"].(map[string]any)["header"].(map[string]any)["token"] != nil {
		t.Fatal("invalid Feishu normalization")
	}
	if res := call(id, strings.Replace(feishu, `"user"`, `"app"`, 1), nil, 200); res["ignored"] != true {
		t.Fatal("Feishu bot echo accepted")
	}
	ding := scriptRequest(t, owner, "POST", channelPath, map[string]any{"projectId": project, "name": "DingTalk bot",
		"provider": "dingtalk", "inboundEnabled": true, "config": map[string]any{"appSecret": "fixture-ding-credential"},
	}, 201)["channel"].(map[string]any)["id"].(string)
	timestamp := strconv.FormatInt(f.clock.UnixMilli(), 10)
	sig := base64.StdEncoding.EncodeToString(macSHA256([]byte("fixture-ding-credential"), []byte(timestamp+"\nfixture-ding-credential")))
	headers := map[string]string{"timestamp": timestamp, "sign": sig}
	dingData := `{"msgId":"message-1","senderId":"user1","chatbotUserId":"bot1","text":{"content":"Hello"},"sessionWebhook":"https://example.test/private"}`
	call(ding, dingData, nil, 401)
	dingEvent := call(ding, dingData, headers, 200)["event"].(map[string]any)
	if dingEvent["summary"] != "Hello" || dingEvent["payload"].(map[string]any)["sessionWebhook"] != nil {
		t.Fatal("invalid DingTalk normalization")
	}
	if res := call(ding, strings.Replace(dingData, `"user1"`, `"bot1"`, 1), headers, 200); res["ignored"] != true {
		t.Fatal("DingTalk bot echo accepted")
	}

	_, readToken := owner.memoryToken(map[string]any{"name": "Messages read", "mode": "read", "scopes": []string{"messages"}, "projectIds": []string{project}})
	status, out := f.request("GET", "/api/v1/event-sources?scope=project&projectId="+project, readToken, "", nil)
	expect(t, status, 200, out)
	status, out = f.request("POST", "/api/v1/event-sources/"+ch["eventSourceId"].(string)+"/emit", readToken, "", map[string]string{"summary": "Denied"})
	expect(t, status, 403, out)
	_, legacy := owner.memoryToken(map[string]any{"name": "Memory only", "mode": "read", "projectIds": []string{project}})
	status, out = f.request("GET", "/api/v1/event-sources?scope=project&projectId="+project, legacy, "", nil)
	expect(t, status, 403, out)
}

func TestNASMessagesEmailAttachmentsAndCursor(t *testing.T) {
	f, owner, project, _, _ := nasMessages(t, false)
	channel := scriptRequest(t, owner, "POST", "/api/v1/channels", map[string]any{"projectId": project, "name": "Mailbox",
		"provider": "email", "inboundEnabled": true,
		"config": map[string]any{"imapHost": "mail.example.test", "imapUser": "incoming", "imapPassword": "fixture-mail"},
	}, 201)["channel"].(map[string]any)
	ctx := context.Background()
	c, err := loadMessageChannel(ctx, f.server.messages.pg, channel["id"].(string), false)
	if err != nil {
		t.Fatal(nasTableFailure(err))
	}
	cfg, err := f.server.channelConfiguration(c)
	if err != nil {
		t.Fatal("mail configuration unavailable")
	}
	files := []mailAsset{{"sample.txt", []byte("asset body")}}
	first, err := f.server.saveMailAssets(c, "message@example.test", files)
	if err != nil || len(first) != 1 {
		t.Fatal(nasTableFailure(err))
	}
	retry, err := f.server.saveMailAssets(c, "message@example.test", files)
	if err != nil || len(retry) != 1 || first[0].ID != retry[0].ID {
		t.Fatal("email attachment retry created a duplicate", nasTableFailure(err))
	}
	in := eventEmitInput{Summary: "Attachment received", DedupKey: "message@example.test", attachments: first}
	e, _, err := f.server.receiveChannelEvent(ctx, c, cfg, in, "external@example.test", map[string]any{"lastUid": 42, "uidValidity": 7})
	if err != nil || len(e.Attachments) != 1 || e.Attachments[0].ID != first[0].ID {
		t.Fatal("the event attachment was not saved", nasTableFailure(err))
	}
	c, err = loadMessageChannel(ctx, f.server.messages.pg, c.ID, false)
	if err != nil || c.status.LastUID != 42 || c.status.UIDValidity != 7 {
		t.Fatal("the mailbox cursor did not commit with the event", nasTableFailure(err))
	}
	asset := scriptRequest(t, owner, "GET", "/api/v1/assets/"+first[0].ID, nil, 200)["asset"].(map[string]any)
	if asset["projectId"] != project {
		t.Fatal("the email attachment was not project scoped")
	}
}
