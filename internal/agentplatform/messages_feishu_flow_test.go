package agentplatform

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestFeishuInteractionCardsAndCallbackConvergence(t *testing.T) {
	f, owner, project, machine, node := nasMessages(t, false)
	f.server.store.state.Machines[machine].Machine.AIBRuntime = true
	session := fixtureSession(t, owner, project, machine)
	f.event(machine, node, session, "feishu-running", "status", map[string]any{"status": "running"})
	body := map[string]any{"name": "Feishu", "provider": "feishu", "projectId": project,
		"inboundEnabled": true, "outboundEnabled": true,
		"config": map[string]any{"appId": "cli_fixture", "appSecret": "fixture-app-secret", "verificationToken": "fixture-hook-token", "encryptKey": "fixture-encrypt-key", "secret": "fixture-token-header"}}
	c := scriptRequest(t, owner, "POST", "/api/v1/channels", body, 201)["channel"].(map[string]any)
	channel := c["id"].(string)
	cap := c["capabilities"].(map[string]any)
	if cap["receive"] != true || cap["send"] != true || cap["cardCallback"] != false || cap["updateCard"] != true ||
		c["config"].(map[string]any)["appSecret"] != nil {
		t.Fatal(c)
	}
	body["exclusiveInbound"] = true
	scriptRequest(t, owner, "POST", "/api/v1/channels", body, 409)
	scriptRequest(t, owner, "POST", "/api/v1/channels/"+channel, map[string]any{"exclusiveInbound": true}, 200)
	body["exclusiveInbound"] = false
	scriptRequest(t, owner, "POST", "/api/v1/channels", body, 409)

	binding := scriptRequest(t, owner, "POST", "/api/v1/messages/identity-bindings", map[string]any{
		"provider": "feishu", "channelId": channel, "externalId": "ou_owner",
	}, 201)["binding"].(map[string]any)
	if binding["appId"] != "cli_fixture" || binding["appSecret"] != nil {
		t.Fatal(binding)
	}
	createSessionMessageRoute(t, owner, project, session, []map[string]any{
		{"targetKind": "channel", "targetId": channel, "to": "oc_room_a"},
		{"targetKind": "channel", "targetId": channel, "to": "oc_room_b"},
	}, 0)

	member := newAccount(f, "feishu-member@example.test", "register", owner.invite(project, "viewer", ""))
	sends, patches, confirmations := 0, 0, 0
	failedCard := false
	f.server.messages.http.Transport = feishuTestTransport(func(r *http.Request) (*http.Response, error) {
		switch {
		case strings.Contains(r.URL.Path, "tenant_access_token"):
			var creds map[string]string
			if err := json.NewDecoder(r.Body).Decode(&creds); err != nil {
				return nil, err
			}
			if creds["app_id"] != "cli_fixture" || creds["app_secret"] != "fixture-app-secret" {
				return feishuTestResponse(401, `{"code":10003}`)
			}
			return feishuTestResponse(200, `{"code":0,"tenant_access_token":"fixture"}`)
		case r.Method == http.MethodPatch:
			patches++
			if r.URL.Path == "/open-apis/im/v1/messages/om_card_1" && !failedCard {
				failedCard = true
				return feishuTestResponse(500, `{"code":999}`)
			}
			return feishuTestResponse(200, `{"code":0}`)
		default:
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				return nil, err
			}
			if body["msg_type"] == "text" && body["receive_id"] == "ou_member" && strings.Contains(body["content"], "已绑定") {
				confirmations++
				return feishuTestResponse(200, `{"code":0,"data":{"message_id":"om_confirmed"}}`)
			}
			if body["msg_type"] != "interactive" ||
				strings.Contains(body["content"], "allow_always") || strings.Contains(body["content"], "@all") ||
				!strings.Contains(body["content"], "interactionId") {
				t.Errorf("unsafe or incomplete card: %v", body)
			}
			sends++
			return feishuTestResponse(200, fmt.Sprintf(`{"code":0,"data":{"message_id":"om_card_%d"}}`, sends))
		}
	})
	scriptRequest(t, member, "POST", "/api/v1/messages/identity-bindings", map[string]any{
		"provider": "feishu", "channelId": channel, "externalId": "ou_owner",
	}, 403)
	challengePath := "/api/v1/messages/identity-bindings/challenge"
	challengeInput := map[string]any{"provider": "feishu", "channelId": channel}
	scriptRequest(t, member, "POST", challengePath, challengeInput, 422)
	config := body["config"].(map[string]any)
	config["streamMode"], config["appSecret"] = true, "wrong-app-secret"
	scriptRequest(t, owner, "POST", "/api/v1/channels/"+channel, map[string]any{"config": config}, 200)
	scriptRequest(t, member, "POST", challengePath, challengeInput, 422)
	config["appSecret"] = "fixture-app-secret"
	scriptRequest(t, owner, "POST", "/api/v1/channels/"+channel, map[string]any{"config": config}, 200)
	challenge := scriptRequest(t, member, "POST", challengePath, challengeInput, 201)["challenge"].(map[string]any)
	code := challenge["code"].(string)
	expiry, err := time.Parse(time.RFC3339Nano, challenge["expiresAt"].(string))
	if err != nil || !expiry.Equal(f.now().Add(10*time.Minute)) {
		t.Fatalf("unexpected challenge expiry: %v, %v", expiry, err)
	}
	codeMessage := func(open, message string) string {
		return feishuMessageFixture(open, message, "", "", "p2p", "Verify "+code)
	}
	fixtureHook(t, f, channel, "", codeMessage("ou_untrusted", "om_code_token"), 200)
	list := func() []any {
		return scriptRequest(t, member, "GET", "/api/v1/messages/identity-bindings", nil, 200)["bindings"].([]any)
	}
	if len(list()) != 0 {
		t.Fatal("a token-only webhook consumed the challenge")
	}
	signedFeishuFixture(t, f, channel, "verify-nonce", f.now(), codeMessage("ou_member", "om_code_verified"), 200)
	signedFeishuFixture(t, f, channel, "verify-nonce", f.now(), codeMessage("ou_member", "om_code_verified"), 401)
	if len(list()) != 0 {
		t.Fatal("a signed HTTP webhook consumed the WS challenge")
	}
	ctx := context.Background()
	configured, err := loadMessageChannel(ctx, f.server.messages.pg, channel, false)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := f.server.channelConfiguration(configured)
	if err != nil {
		t.Fatal(err)
	}
	dispatch := f.server.feishuMessageDispatcher(configured, cfg)
	streamMessage := func(message string) {
		t.Helper()
		if _, err := dispatch.Do(ctx, []byte(message)); err != nil {
			t.Fatal(err)
		}
	}
	streamMessage(codeMessage("ou_member", "om_stream_code"))
	streamMessage(codeMessage("ou_untrusted", "om_code_replayed"))
	if rows := list(); len(rows) != 1 || rows[0].(map[string]any)["verifiedVia"] != "bot_code" ||
		rows[0].(map[string]any)["externalId"] != "ou_member" {
		t.Fatal(rows)
	}
	expired := scriptRequest(t, member, "POST", challengePath, map[string]any{"provider": "feishu", "channelId": channel}, 201)["challenge"].(map[string]any)
	if _, err := f.server.messages.pg.Exec(context.Background(), "UPDATE aib_identity_challenges SET expires_at=$2 WHERE id=$1",
		expired["id"], f.now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	streamMessage(feishuMessageFixture("ou_expired", "om_code_expired", "", "", "p2p", expired["code"].(string)))
	if len(list()) != 1 {
		t.Fatal("expired challenge created a binding")
	}
	if worked, err := f.server.deliverFeishuIdentityReply(context.Background()); err != nil || !worked || confirmations != 1 {
		t.Fatalf("expected one private confirmation: %v %d %v", worked, confirmations, err)
	}
	var businessEvents int
	if err := f.server.messages.pg.QueryRow(context.Background(), "SELECT count(*) FROM aib_events").Scan(&businessEvents); err != nil || businessEvents != 0 {
		t.Fatalf("challenge attempts produced %d business events: %v", businessEvents, err)
	}
	q := emitMessageQuestion(t, owner, session)
	id := q["interaction"].(map[string]any)["id"].(string)
	event := q["event"].(map[string]any)["id"].(string)
	if !fixtureDeliver(t, f) || !fixtureDeliver(t, f) || sends != 2 {
		t.Fatalf("expected two persisted card sends, got %d", sends)
	}
	var links int
	if err := f.server.messages.pg.QueryRow(context.Background(), "SELECT count(*) FROM aib_conversation_links").Scan(&links); err != nil || links != 2 {
		t.Fatalf("expected two conversation links for confirmed sends: %d, %v", links, err)
	}
	streamReply := func(sender, message, parent, thread string) {
		t.Helper()
		streamMessage(feishuMessageFixture(sender, message, parent, thread, "group", "Follow up"))
		if !fixtureDeliver(t, f) {
			t.Fatal("linked WS reply was not queued")
		}
	}
	streamReply("ou_owner", "om_reply_a", "om_card_1", "omt_link")
	streamReply("ou_member", "om_reply_b", "", "omt_link")
	fixtureHook(t, f, channel, "", feishuMessageFixture("ou_owner", "om_token_reply", "om_card_1", "", "group", "Token-only reply"), 200)
	if !fixtureDeliver(t, f) {
		t.Fatal("token-only reply did not enter the connector lane")
	}
	httpReply := signedFeishuFixture(t, f, channel, "signed-reply", f.now(),
		feishuMessageFixture("ou_owner", "om_signed_reply", "om_card_1", "omt_http", "group", "Signed HTTP reply"), 200)
	httpEventID := httpReply["event"].(map[string]any)["id"]
	// Pre-upgrade deliveries used this flag for both signed HTTP and WS.
	if _, err := f.server.messages.pg.Exec(ctx, "UPDATE aib_event_deliveries SET ingress_verified=true WHERE event_id=$1", httpEventID); err != nil {
		t.Fatal(err)
	}
	if !fixtureDeliver(t, f) {
		t.Fatal("signed HTTP reply did not enter the connector lane")
	}
	inbox := f.server.store.state.Sessions[session].Inbox
	if len(inbox) != 4 || inbox[0].Kind != "user" || inbox[0].SenderUserID != owner.userID {
		t.Fatalf("incorrect inbox authority: %+v", inbox)
	}
	for _, envelope := range inbox[1:] {
		if envelope.Kind != "connector" || envelope.SenderUserID != "" {
			t.Fatalf("untrusted reply acquired user authority: %+v", envelope)
		}
	}
	streamMessage(feishuMessageFixture("ou_owner", "om_unlinked_reply", "", "omt_http", "group", "Unknown thread"))
	if fixtureDeliver(t, f) {
		t.Fatal("the signed HTTP reply established a trusted thread link")
	}

	action := func(sender, option, message, event string) string {
		return fmt.Sprintf(
			`{"schema":"2.0","header":{"event_type":"card.action.trigger","event_id":%q,"app_id":"cli_fixture","token":"fixture-hook-token"},"event":{"operator":{"open_id":%q},"context":{"open_message_id":%q},"action":{"value":{"interactionId":%q,"optionId":%q}}}}`,
			event, sender, message, id, option)
	}
	click := func(sender, option, message, event string) map[string]any {
		t.Helper()
		reply, err := dispatch.Do(ctx, []byte(action(sender, option, message, event)))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(reply)
		if err != nil {
			t.Fatal(err)
		}
		var result map[string]any
		if err := json.Unmarshal(raw, &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	tokenRequest := httptest.NewRequest(http.MethodPost, "/api/v1/hooks/"+channel,
		strings.NewReader(action("ou_owner", "yes", "om_card_1", "token-only")))
	tokenRequest.Header.Set("X-Webhook-Token", "fixture-token-header")
	tokenResponse := httptest.NewRecorder()
	f.server.ServeHTTP(tokenResponse, tokenRequest)
	if tokenResponse.Code != 401 {
		t.Fatalf("a standard webhook token authorized a card callback: %d", tokenResponse.Code)
	}
	if _, err := f.server.messages.pg.Exec(context.Background(), `INSERT INTO aib_identity_bindings
 (id,provider,app_id,external_id,user_id,verified_via,verified_at,created_at)
 VALUES('ibind_legacy','feishu','cli_fixture','ou_legacy',$1,'email_lookup',$2,$2),
 ('ibind_http_code','feishu','cli_fixture','ou_legacy_code',$1,'bot_code',$2,$2)`, owner.userID, f.now()); err != nil {
		t.Fatal(err)
	}
	signedFeishuFixture(t, f, channel, "current-signature", f.now(), action("ou_owner", "yes", "om_card_1", "signed-http"), 401)
	unchanged, err := loadMessageInteraction(ctx, f.server.messages.pg, id)
	if err != nil || unchanged.Status != "open" {
		t.Fatalf("HTTP callback changed the interaction: %s %v", unchanged.Status, err)
	}
	for _, rejected := range []map[string]any{
		click("ou_unbound", "yes", "om_card_1", "unbound"),
		click("ou_legacy", "yes", "om_card_1", "unsupported-proof"),
		click("ou_legacy_code", "yes", "om_card_1", "unverified-legacy-code"),
		click("ou_member", "yes", "om_card_1", "no-write-access"),
		click("ou_owner", "allow_always", "om_card_1", "web-only"),
		click("ou_owner", "yes", "om_wrong", "unknown-card"),
	} {
		if rejected["toast"] == nil || rejected["card"] != nil {
			t.Fatal(rejected)
		}
	}
	if click("ou_owner", "yes", "om_card_1", "winner")["card"] == nil {
		t.Fatal("accepted callback did not return a terminal card")
	}
	for range 2 {
		if worked, err := f.server.updateNextFeishuCard(ctx); !worked || err != nil {
			t.Fatalf("card convergence: %v %v", worked, err)
		}
	}
	if patches != 2 || click("ou_owner", "yes", "om_card_1", "stale-card")["card"] == nil {
		t.Fatal("stale card did not self-heal")
	}
	reply, err := dispatch.Do(ctx, []byte(action("ou_owner", "yes", "om_card_2", "websocket-replay")))
	if err != nil {
		t.Fatal(err)
	}
	if data, _ := json.Marshal(reply); !strings.Contains(string(data), `"type":"raw"`) {
		t.Fatalf("SDK dispatch did not return the authoritative card: %s", data)
	}
	f.setClock(f.now().Add(61 * time.Second))
	if worked, err := f.server.updateNextFeishuCard(ctx); !worked || err != nil {
		t.Fatalf("failed PATCH did not retry: %v %v", worked, err)
	}
	trace := scriptRequest(t, owner, "GET", "/api/v1/messages/events/"+event+"/trace", nil, 200)
	if got := len(trace["sends"].([]any)); got != 5 {
		t.Fatalf("expected 2 sends and 3 update attempts, got %d", got)
	}
	scriptRequest(t, owner, "POST", "/api/v1/messages/identity-bindings/"+binding["id"].(string)+"/delete", nil, 200)
	streamReply("ou_owner", "om_reply_revoked", "om_card_1", "omt_link")
	inbox = f.server.store.state.Sessions[session].Inbox
	if inbox[len(inbox)-1].Kind != "connector" {
		t.Fatal("a revoked binding still granted user inbox authority")
	}
}

func feishuMessageFixture(sender, message, parent, thread, chatType, text string) string {
	content, _ := json.Marshal(map[string]string{"text": text})
	return fmt.Sprintf(`{"header":{"event_type":"im.message.receive_v1","app_id":"cli_fixture","token":"fixture-hook-token"},"event":{"sender":{"sender_type":"user","sender_id":{"open_id":%q}},"message":{"message_id":%q,"parent_id":%q,"thread_id":%q,"chat_id":"oc_room_a","chat_type":%q,"message_type":"text","content":%q}}}`,
		sender, message, parent, thread, chatType, content)
}

func signedFeishuFixture(t *testing.T, f *fixture, channel, nonce string, ts time.Time, body string, status int) map[string]any {
	t.Helper()
	timestamp := strconv.FormatInt(ts.Unix(), 10)
	signature := sha256.Sum256([]byte(timestamp + nonce + "fixture-encrypt-key" + body))
	req := httptest.NewRequest(http.MethodPost, "/api/v1/hooks/"+channel, strings.NewReader(body))
	req.Header.Set("X-Lark-Request-Timestamp", timestamp)
	req.Header.Set("X-Lark-Request-Nonce", nonce)
	req.Header.Set("X-Lark-Signature", hex.EncodeToString(signature[:]))
	w := httptest.NewRecorder()
	f.server.ServeHTTP(w, req)
	var result map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	expect(t, w.Code, status, result)
	return result
}

func TestFeishuSignedNonceRetryAfterDownstreamFailure(t *testing.T) {
	f, owner, project, _, _ := nasMessages(t, false)
	cfg := map[string]any{"appId": "cli_fixture", "appSecret": "fixture-app-secret", "verificationToken": "fixture-hook-token"}
	channel := scriptRequest(t, owner, "POST", "/api/v1/channels", map[string]any{
		"name": "Token-only Feishu", "projectId": project, "provider": "feishu", "inboundEnabled": true, "outboundEnabled": true, "config": cfg,
	}, 201)["channel"].(map[string]any)
	id := channel["id"].(string)
	if c := channel["capabilities"].(map[string]any); c["receive"] != true || c["cardCallback"] != false {
		t.Fatal(c)
	}
	path := "/api/v1/channels/" + id
	cfg["streamMode"] = true
	channel = scriptRequest(t, owner, "POST", path, map[string]any{"config": cfg}, 200)["channel"].(map[string]any)
	if channel["capabilities"].(map[string]any)["cardCallback"] != true {
		t.Fatal(channel)
	}
	channel = scriptRequest(t, owner, "POST", path, map[string]any{
		"capabilityPreferences": map[string]bool{"cardCallback": false},
	}, 200)["channel"].(map[string]any)
	if c := channel["capabilities"].(map[string]any); c["receive"] != true || c["cardCallback"] != false {
		t.Fatal(c)
	}
	channel = scriptRequest(t, owner, "POST", "/api/v1/channels", map[string]any{
		"name": "Signed Feishu", "projectId": project, "provider": "feishu", "inboundEnabled": true, "outboundEnabled": true,
		"config": map[string]any{"appId": "cli_fixture", "encryptKey": "fixture-encrypt-key", "verificationToken": "fixture-hook-token"},
	}, 201)["channel"].(map[string]any)
	id = channel["id"].(string)
	if c := channel["capabilities"].(map[string]any); c["receive"] != true || c["cardCallback"] != false || c["send"] != false || c["updateCard"] != false {
		t.Fatal(channel)
	}

	ctx := context.Background()
	db := f.server.messages.pg
	if _, err := db.Exec(ctx, `ALTER TABLE aib_events ADD CONSTRAINT fixture_reject_feishu_event CHECK (event_type <> 'im.message.receive_v1')`); err != nil {
		t.Fatal(err)
	}
	body := feishuMessageFixture("ou_sender", "om_retry", "", "", "group", "Retry after recovery")
	signedFeishuFixture(t, f, id, "retry-proof", f.now(), body, 503)
	var receipts int
	if err := db.QueryRow(ctx, "SELECT count(*) FROM aib_feishu_ingress_receipts").Scan(&receipts); err != nil || receipts != 0 {
		t.Fatalf("failed acceptance retained %d nonce receipts: %v", receipts, err)
	}
	if _, err := db.Exec(ctx, "ALTER TABLE aib_events DROP CONSTRAINT fixture_reject_feishu_event"); err != nil {
		t.Fatal(err)
	}
	signedFeishuFixture(t, f, id, "retry-proof", f.now(), body, 200)
	signedFeishuFixture(t, f, id, "retry-proof", f.now(), body, 401)
	var events int
	if err := db.QueryRow(ctx, "SELECT count(*) FROM aib_events").Scan(&events); err != nil || events != 1 {
		t.Fatalf("signed retry stored %d events: %v", events, err)
	}
}
