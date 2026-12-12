package app

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ai-builder/controller/internal/capabilities/messaging"
	"github.com/ai-builder/controller/internal/testkit"

	"github.com/larksuite/oapi-sdk-go/v3/event/dispatcher/callback"
)

func TestAppPostgresCaseCardRace(t *testing.T) {
	a, c := serveApp(t, appTestConfig(t, testkit.Postgres(t)))
	c.signIn("bootstrap", "card@example.test", "")
	publishReview(t, a, c, "")
	id := c.account("/api/v1/cases", `{"scope":{"scope":"personal"},"title":"Manual","objective":"Review","protocolId":"review/v1"}`, 201)["id"].(string)
	path := "/api/v1/cases/" + id
	_, detail := c.request("GET", path, "", "", "", 200)
	packet := detail["decisionPacket"].(map[string]any)
	var item, user string
	for end := time.Now().Add(8 * time.Second); item == ""; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("missing approval interaction")
		}
		require(t, a.data.QueryRow(t.Context(), "select coalesce(max(id),''),coalesce(max(owner_id),'') from aib_interactions where subject_id=$1", id).Scan(&item, &user))
	}
	_, e := a.data.Exec(t.Context(), `insert into aib_identity_bindings(id,provider,app_id,external_id,user_id,verified_via,verified_at,created_at,feishu_ws_verified) values('binding','feishu','app','open',$1,'bot_code',now(),now(),true)`, user)
	require(t, e)
	_, e = a.data.Exec(t.Context(), `insert into aib_channels(id,scope,owner_id,name,provider,inbound_enabled,created_at,updated_at) values('chan','personal',$1,'Test','feishu',true,now(),now())`, user)
	require(t, e)
	_, e = a.data.Exec(t.Context(), `insert into aib_channel_sends(id,channel_id,status,created_at,provider_message_id,interaction_id,provider_app_id) values('sent','chan','succeeded',now(),'message',$1,'app')`, item)
	require(t, e)
	var event callback.CardActionTriggerEvent
	require(t, json.Unmarshal([]byte(fmt.Sprintf(`{"schema":"2.0","header":{"app_id":"app","event_id":"delivery"},"event":{"operator":{"open_id":"open"},"context":{"open_message_id":"message"},"action":{"value":{"interactionId":%q,"optionId":"approve"}}}}`, item)), &event))
	ch := messaging.MessageChannel{ID: "chan", Version: 1, Enabled: true, InboundEnabled: true, Provider: "feishu"}
	cfg := messaging.ChannelConfig{AppID: "app", AppSecret: "fixture", StreamMode: true}
	decision := fmt.Sprintf(`{"packetId":%q,"expectedSeq":%v,"optionId":"reject"}`, packet["id"], packet["expectedSeq"])
	req, e := http.NewRequestWithContext(t.Context(), "POST", c.url+path+"/decide", strings.NewReader(decision))
	require(t, e)
	req.AddCookie(c.cookie)
	req.Header.Set("Origin", c.url)
	req.Header.Set("X-CSRF-Token", c.csrf)
	req.Header.Set("X-AIBuilder-Request", "1")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", "accba8d2-97ab-4bc7-8c00-012345678921")
	done := make(chan error, 1)
	go func() {
		_, err := a.messageStore.HandleFeishuStreamCardAction(t.Context(), ch, cfg, &event)
		done <- err
	}()
	res, e := http.DefaultClient.Do(req)
	require(t, e)
	defer res.Body.Close()
	require(t, <-done)
	var result map[string]any
	require(t, json.NewDecoder(res.Body).Decode(&result))
	if res.StatusCode != 200 && (res.StatusCode != 409 || result["error"].(map[string]any)["code"] != "DECISION_ALREADY_RECORDED") {
		t.Fatal(result)
	}
	var count int
	require(t, a.state.QueryRow(t.Context(), "select count(*) from aib_case_events where case_id=$1 and type='case.decision_recorded'", id).Scan(&count))
	if count != 1 {
		t.Fatal(count)
	}
	// A losing callback must identify the decision conflict explicitly.
	if res.StatusCode == 200 {
		response, e := a.messageStore.HandleFeishuStreamCardAction(t.Context(), ch, cfg, &event)
		require(t, e)
		raw, e := json.Marshal(response)
		require(t, e)
		if !strings.Contains(string(raw), "已有决定") {
			t.Fatal(string(raw))
		}
	}
}

func TestAppPostgresMyDelegation(t *testing.T) {
	_, o := serveApp(t, appTestConfig(t, testkit.Postgres(t)))
	o.signIn("bootstrap", "owner@example.test", "")
	create := func(name string) string {
		return o.account("/api/v1/projects", fmt.Sprintf(`{"name":%q}`, name), 201)["id"].(string)
	}
	project := create("Lab")
	create("Lab")
	hidden := create("Secret")
	_, list := o.request("GET", "/api/v1/my/projects?query=lab", "", "", "", 200)
	if len(list["items"].([]any)) != 2 {
		t.Fatal(list)
	}
	c := &client{testing: t, url: o.url}
	invitation := o.account("/api/v1/projects/"+project+"/invitations", `{"role":"viewer","permanent":true}`, 201)
	c.signIn("register", "viewer@example.test", invitation["inviteToken"].(string))
	_, me := c.request("GET", "/api/v1/auth/me", "", "", "", 200)
	member := me["user"].(map[string]any)["id"].(string)
	delegate := func(id string, code int) map[string]any {
		return c.account("/api/v1/my/case-delegations", fmt.Sprintf(`{"projectId":%q,"protocolId":"review/v1","title":"Review","objective":"Decide"}`, id), code)
	}
	delegate(hidden, 404)
	denied := delegate(project, 403)
	if denied["error"].(map[string]any)["code"] != "PROJECT_WRITE_REQUIRED" {
		t.Fatal(denied)
	}
	d := o.account("/api/v1/automation/apply", fmt.Sprintf(`{"scope":{"scope":"project","id":%q},"baseVersion":0,"changes":{"protocols":[%s]}}`, project, reviewProtocol), 202)
	url := "/api/v1/projects/" + project + "/members/" + member
	o.request("PATCH", url, `{"role":"editor"}`, "", "33bba8d2-97ab-4bc7-8c00-000100000000", 200)
	approve := "/api/v1/automation/drafts/" + d["draftId"].(string) + "/decision"
	body := fmt.Sprintf(`{"optionId":"approve","expectedVersion":0,"candidateHash":%q}`, d["candidateHash"])
	c.account(approve, body, 403)
	o.account(approve, body, 200)
	created := delegate(project, 201)
	if created["projectId"] != project {
		t.Fatal(created)
	}
	inbox := func(n int) {
		_, v := c.request("GET", "/api/v1/my/case-inbox", "", "", "", 200)
		if len(v["items"].([]any)) != n {
			t.Fatal(v)
		}
	}
	inbox(1)
	o.account(url+"/remove", "{}", 200)
	inbox(0)
	c.request("GET", "/api/v1/cases/"+created["caseId"].(string), "", "", "", 404)
}

func TestAppPostgresResidentGrantsAndLabels(t *testing.T) {
	a, c := serveApp(t, appTestConfig(t, testkit.Postgres(t)))
	c.signIn("bootstrap", "router@example.test", "")
	n, id, key := extensionNode(t, c)
	var version int64
	require(t, a.state.QueryRow(t.Context(), "select version from aib_cp_machines where id=$1", id).Scan(&version))
	c.request("PATCH", "/api/v1/machines/"+id+"/case-labels", fmt.Sprintf(`{"caseLabels":["ci"],"expectedVersion":%d}`, version), "", "543ba8d2-97ab-4bc7-8c00-012345678921", 200)
	v := c.account("/api/v1/resident-agents", fmt.Sprintf(`{"scope":"personal","roleKind":"router","name":"Manager","machineId":%q,"cwd":"/workspace","harnessId":"codex","openSession":true,"automationScopes":["project_delegate","automation_config"]}`, id), 201)
	agent := v["agent"].(map[string]any)["id"].(string)
	_, commands := n.request("GET", "/api/v1/machines/"+id+"/commands", "", key, "", 200)
	cmd := commands["commands"].([]any)[0].(map[string]any)
	token := cmd["payload"].(map[string]any)["sessionToken"].(string)
	n.request("GET", "/api/v1/runtime/my/projects", "", token, "", 200)
	n.request("GET", "/api/v1/runtime/automation/discover?kind=protocols", "", token, "", 200)
	c.request("PATCH", "/api/v1/resident-agents/"+agent, `{"automationScopes":[]}`, "", "543ba8d2-97ab-4bc7-8c00-012345678922", 200)
	n.request("GET", "/api/v1/runtime/my/projects", "", token, "", 403)
	n.request("GET", "/api/v1/runtime/automation/discover?kind=protocols", "", token, "", 403)
}
