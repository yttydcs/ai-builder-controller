package agentplatform

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

type feishuTestTransport func(*http.Request) (*http.Response, error)

func (f feishuTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func feishuTestResponse(status int, body string) (*http.Response, error) {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
}

func feishuTestServer(f feishuTestTransport) *Server {
	return &Server{messages: &messageStore{http: &http.Client{Transport: f}}, now: func() time.Time {
		return time.Unix(1700000000, 0)
	}}
}

func TestFeishuAppSend(t *testing.T) {
	const authPath = "/open-apis/auth/v3/tenant_access_token/internal"
	const messagePath = "/open-apis/im/v1/messages"
	for _, tc := range []struct {
		name, target, endpoint, receiveID, text, payload, msgType, content string
	}{
		{"direct", " ou_user ", messagePath + "?receive_id_type=open_id", "ou_user", "你好", "", "text", `{"text":"你好"}`},
		{"group", "oc_group", messagePath + "?receive_id_type=chat_id", "oc_group", "Hi", "", "text", `{"text":"Hi"}`},
		{"union", "on_user", messagePath + "?receive_id_type=union_id", "on_user", "Hi", "", "text", `{"text":"Hi"}`},
		{"email", "user@example.test", messagePath + "?receive_id_type=email", "user@example.test", "Hi", "", "text", `{"text":"Hi"}`},
		{"quote", "om_message", messagePath + "/om_message/reply", "", "Hi", `{"other":true}`, "text", `{"text":"Hi"}`},
		{"post", "reply: om_message ", messagePath + "/om_message/reply", "", "", `{"msg_type":"post","content":{"en_us":{"title":"Hello"}}}`, "post", `{"en_us":{"title":"Hello"}}`},
		{"card", "oc_group", messagePath + "?receive_id_type=chat_id", "oc_group", "", `{"msg_type":"interactive","content":"unused","card":{"schema":"2.0"}}`, "interactive", `{"schema":"2.0"}`},
		{"string content", "oc_group", messagePath + "?receive_id_type=chat_id", "oc_group", "", `{"msg_type":"post","content":"  {}  "}`, "post", "  {}  "},
		{"array content", "oc_group", messagePath + "?receive_id_type=chat_id", "oc_group", "", `{"msg_type":"post","content":[{"tag":"text"}]}`, "post", `[{"tag":"text"}]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests int
			s := feishuTestServer(func(r *http.Request) (*http.Response, error) {
				requests++
				if r.Method != http.MethodPost || r.URL.Host != "open.feishu.cn" {
					t.Fatalf("unexpected request: %s %s", r.Method, r.URL)
				}
				var body map[string]string
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Fatal(err)
				}
				if requests == 1 {
					if r.URL.RequestURI() != authPath || body["app_id"] != "cli_fixture" || body["app_secret"] != "fixture-secret" {
						t.Fatal("incorrect Feishu auth request")
					}
					return feishuTestResponse(200, `{"code":0,"tenant_access_token":"fixture-token"}`)
				}
				want := map[string]string{"msg_type": tc.msgType, "content": tc.content, "uuid": digest([]byte("delivery_fixture"))[:32]}
				if tc.receiveID != "" {
					want["receive_id"] = tc.receiveID
				}
				if r.URL.RequestURI() != tc.endpoint || r.Header.Get("Authorization") != "Bearer fixture-token" || !reflect.DeepEqual(body, want) {
					t.Fatalf("request = %s %#v, want %s %#v", r.URL.RequestURI(), body, tc.endpoint, want)
				}
				return feishuTestResponse(200, `{"code":0,"data":{"message_id":"om_sent"}}`)
			})
			id, err := s.sendFeishu(context.Background(), channelConfig{AppID: "cli_fixture", AppSecret: "fixture-secret"},
				channelMessage{To: tc.target, Text: tc.text, Payload: json.RawMessage(tc.payload)}, "delivery_fixture")
			if err != nil || id != "om_sent" || requests != 2 {
				t.Fatalf("send = (%q, %v), requests = %d", id, err, requests)
			}
		})
	}
}

func TestFeishuSignedWebhookPayload(t *testing.T) {
	s := feishuTestServer(func(r *http.Request) (*http.Response, error) {
		var body struct {
			MsgType   string `json:"msg_type"`
			Card      map[string]string
			Timestamp string
			Sign      string
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if body.MsgType != "interactive" || body.Card["schema"] != "2.0" || body.Timestamp != "1700000000" ||
			body.Sign != "eSSBpPPdWfBl7avPl9BWSBfQOnLGZ91Xn8G5oZis0sc=" {
			t.Fatalf("unexpected signed webhook body: %#v", body)
		}
		return feishuTestResponse(200, `{"StatusCode":0}`)
	})
	_, err := s.sendFeishu(context.Background(), channelConfig{BotWebhookURL: "https://example.test", BotSecret: "fixture-secret"},
		channelMessage{Payload: json.RawMessage(`{"msg_type":"interactive","card":{"schema":"2.0"},"sign":"ignored","timestamp":"ignored"}`)}, "send_fixture")
	if err != nil {
		t.Fatal(err)
	}
}

func TestFeishuSafeProviderErrors(t *testing.T) {
	for _, tc := range []struct {
		name     string
		auth     bool
		httpCode int
		body     string
		want     string
	}{
		{"bad credential", true, 400, `{"code":10015,"msg":"private-value"}`, "App ID and App Secret"},
		{"no bot capability", false, 200, `{"code":230006,"msg":"private-value"}`, "bot capability"},
		{"missing scope", false, 403, `{"code":99991672,"msg":"private-value"}`, "im:message"},
		{"unavailable user", false, 400, `{"code":230013,"msg":"private-value"}`, "availability scope"},
		{"bad receiver", false, 400, `{"code":230034,"msg":"private-value"}`, "recipient or original message ID"},
		{"gateway unavailable", false, 502, "private-value", "Feishu rejected"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := feishuTestServer(func(r *http.Request) (*http.Response, error) {
				if !tc.auth && strings.Contains(r.URL.Path, "/auth/") {
					return feishuTestResponse(200, `{"code":0,"tenant_access_token":"private-value"}`)
				}
				return feishuTestResponse(tc.httpCode, tc.body)
			})
			_, err := s.sendFeishu(context.Background(), channelConfig{}, channelMessage{To: "ou_fixture", Text: "test"}, "send_fixture")
			var api *apiError
			if !errors.As(err, &api) || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "private-value") {
				t.Fatalf("unexpected provider error: %v", err)
			}
		})
	}
}

func TestFeishuEventSummaryAndReplyTargets(t *testing.T) {
	for _, tc := range []struct {
		name, chatType, msgType, content, summary, replyTo string
	}{
		{"text and mentions", "p2p", "text", `{"text":"  @_user_1  请通知 @_user_10 和 @_user_2  "}`,
			"请通知 @李雷 和 @_user_2", "ou_sender"},
		{"direct post", "group", "post",
			`{"title":"构建结束","content":[[{"tag":"at","user_id":"@_user_1"},{"tag":"text","text":"  查看 "},{"tag":"a","text":"日志","href":"https://example.test"}],[{"tag":"at","user_id":"ou_colleague"},{"tag":"text","text":" 请检查"}],[{"tag":"code_block","text":"exit 1"}]]}`,
			"构建结束\n查看 日志\n@李雷 请检查\nexit 1", "oc_chat"},
		{"localized post", "group", "post",
			`{"metadata":0,"ja_jp":{"title":"結果","content":[[{"tag":"text","text":"完了"}]]}}`, "結果\n完了", "oc_chat"},
		{"image", "group", "image", `{"image_key":"img_private"}`, "[飞书图片]", "oc_chat"},
		{"file", "group", "file", `{"file_name":"report.pdf","file_key":"file_private"}`, "[飞书文件: report.pdf]", "oc_chat"},
		{"audio", "group", "audio", `{"file_key":"audio_private"}`, "[飞书语音]", "oc_chat"},
		{"media", "group", "media", `{"file_name":"demo.mp4"}`, "[飞书视频: demo.mp4]", "oc_chat"},
		{"interactive", "group", "interactive", `{"elements":[{"text":"private"}]}`, "[飞书卡片]", "oc_chat"},
		{"legacy text", "p2p", "", `{"text":"Hi"}`, "Hi", "ou_sender"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			content, err := json.Marshal(tc.content)
			if err != nil {
				t.Fatal(err)
			}
			raw := `{"header":{"event_type":"im.message.receive_v1","token":"private-value","event_id":"fallback"},"event":{
				"sender":{"sender_type":"user","sender_id":{"open_id":"ou_sender"}},
				"message":{"chat_id":"oc_chat","message_id":"om_message","chat_type":"` + tc.chatType +
				`","message_type":"` + tc.msgType + `","content":` + string(content) + `,"mentions":[
				{"key":"@_user_1","name":"机器人","id":{"open_id":"ou_bot"}},
				{"key":"@_user_10","name":"李雷","id":{"open_id":"ou_colleague"}}]}},"ai_builder":{"replyTo":"wrong"}}`
			in, sender, err := decodeBotEvent("feishu", []byte(raw), channelConfig{BotUserID: "ou_bot"})
			if err != nil || sender != "ou_sender" || in.Summary != tc.summary || in.DedupKey != "om_message" {
				t.Fatalf("decode = (%+v, %q, %v), want summary %q", in, sender, err, tc.summary)
			}
			var before, after struct {
				Header map[string]string
				Event  json.RawMessage
				Meta   map[string]string `json:"ai_builder"`
			}
			if err := json.Unmarshal([]byte(raw), &before); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(in.Payload, &after); err != nil {
				t.Fatal(err)
			}
			originalEvent, _ := json.Marshal(before.Event)
			delete(before.Header, "token")
			expected := map[string]string{"chatId": "oc_chat", "chatType": tc.chatType, "messageId": "om_message",
				"senderOpenId": "ou_sender", "replyTo": tc.replyTo, "quoteReplyTo": "om_message"}
			if !reflect.DeepEqual(after.Meta, expected) || !reflect.DeepEqual(after.Header, before.Header) || string(after.Event) != string(originalEvent) {
				t.Fatalf("unexpected normalized payload: %s", in.Payload)
			}
		})
	}
}

func TestFeishuIgnoresOtherEventsAndAppMessages(t *testing.T) {
	for _, raw := range []string{
		`{"header":{"event_type":"im.chat.member.bot.added_v1"},"event":{}}`,
		`{"header":{"event_type":"im.message.receive_v1"},"event":{"sender":{"sender_type":"app"}}}`,
	} {
		in, sender, err := decodeBotEvent("feishu", []byte(raw), channelConfig{})
		if err != nil || sender != "" || in.Summary != "" || len(in.Payload) != 0 {
			t.Fatalf("unexpected ignored event: %+v, %q, %v", in, sender, err)
		}
	}
}

func TestFeishuStreamStatusRedactsProviderError(t *testing.T) {
	for _, tc := range []struct{ message, want string }{
		{"invalid credential: private-value", "App ID and App Secret"},
		{"AppSecret is invalid: private-value", "App ID and App Secret"},
		{"app is not using websocket mode: wss://example.test/private-value", "long connection mode"},
		{"network error: wss://example.test/private-value", "Check the provider settings."},
	} {
		got := inboundConnectionError("feishu", errors.New(tc.message))
		if !strings.Contains(got, tc.want) || strings.Contains(got, "private-value") || strings.Contains(got, "example.test") {
			t.Fatalf("unexpected status: %s", got)
		}
	}
}
