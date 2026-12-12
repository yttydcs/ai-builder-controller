package app

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ai-builder/controller/internal/capabilities/messaging"
	"github.com/ai-builder/controller/internal/testkit"
)

const reviewProtocol = `{"schemaVersion":1,"id":"review/v1","entry":"review","maxLoops":0,"wakeBudgetPerHour":1,"judgePaths":[],"observe":{"seconds":0,"onRegression":"fail"},"autonomy":"L0","nodes":{"review":{"kind":"gate","mode":"human","prompt":"Approve?","next":{"approve":"$succeeded","reject":"$failed"}}}}`

func publishReview(t *testing.T, a *App, c *client, routes string) {
	body := fmt.Sprintf(`{"scope":{"scope":"personal"},"baseVersion":0,"changes":{"protocols":[%s],"routes":[%s]}}`, reviewProtocol, routes)
	snapshot := func() string {
		tables := "agent_profiles protocols automation_releases automation_heads automation_drafts cases case_dependencies case_events case_effects case_resource_slots case_inbox cp_case_placement cp_commands cp_sessions script_runs"
		if a.messageStore != nil {
			tables += " message_routes route_sources route_targets route_case_keys interactions"
		}
		var out strings.Builder
		for _, table := range strings.Fields(tables) {
			var rows string
			require(t, a.state.QueryRow(t.Context(), "select coalesce(jsonb_agg(to_jsonb(r) order by to_jsonb(r))::text,'[]') from aib_"+table+" r").Scan(&rows))
			out.WriteString(rows)
		}
		return out.String()
	}
	before := snapshot()
	valid := c.account("/api/v1/automation/validate", body, 200)
	if valid["valid"] != true {
		t.Fatal(valid)
	}
	c.account("/api/v1/automation/dry-run", body[:len(body)-1]+`,"simulation":{"events":[]}}`, 200)
	if snapshot() != before {
		t.Fatal("validate/dry-run mutated business state")
	}
	d := c.account("/api/v1/automation/apply", body, 202)
	c.account("/api/v1/automation/drafts/"+d["draftId"].(string)+"/decision", fmt.Sprintf(`{"optionId":"approve","expectedVersion":0,"candidateHash":%q}`, d["candidateHash"]), 200)
}
func TestAppPostgresCaseAutomationWithoutMessaging(t *testing.T) {
	cfg := appTestConfig(t, testkit.Postgres(t))
	cfg.DisableMessaging = true
	a, c := serveApp(t, cfg)
	c.signIn("bootstrap", "case@example.test", "")
	c.request("GET", "/api/v1/automation/discover?scope=personal&kind=protocols", "", "", "", 200)
	publishReview(t, a, c, "")
	card := c.account("/api/v1/cases", `{"scope":{"scope":"personal"},"title":"Manual","objective":"Review","protocolId":"review/v1"}`, 201)
	id := card["id"].(string)
	c.request("GET", "/api/v1/cases/"+id+"/events", "", "", "", 200)
	c.account("/api/v1/cases/"+id+"/takeover", "{}", 200)
	c.account("/api/v1/automation/rollback", `{"scope":{"scope":"personal"},"expectedVersion":1,"targetVersion":0}`, 200)
	_, v := c.request("GET", "/api/v1/tables", "", "", "", 503)
	if v["error"].(map[string]any)["code"] != "DATA_STORE_UNCONFIGURED" {
		t.Fatal(v)
	}
}
func TestAppPostgresProtocolDelivery(t *testing.T) {
	a, c := serveApp(t, appTestConfig(t, testkit.Postgres(t)))
	c.signIn("bootstrap", "route@example.test", "")
	src := c.account("/api/v1/event-sources", `{"name":"Health events","scope":"personal"}`, 201)["source"].(map[string]any)["id"].(string)
	route := fmt.Sprintf(`{"id":"lab","scope":"personal","name":"Incidents","enabled":true,"sources":[{"sourceKind":"event_source","sourceRef":%q,"eventTypes":["health.failed"]}],"targets":[{"targetKind":"protocol","targetId":"review/v1","enabled":true,"targetConfig":{"activeKey":{"fields":["subjectId"]},"coalesceSeconds":2,"cooldownSeconds":15}}]}`, src)
	publishReview(t, a, c, route)
	for _, kind := range []string{"projects", "machines", "harnesses", "knowledge", "storage", "accountPools", "skills", "mcp", "scripts", "tables", "channels"} {
		c.request("GET", "/api/v1/automation/discover?scope=personal&kind="+kind, "", "", "", 200)
	}
	srcRecord, err := messaging.LoadSource(t.Context(), a.state, src)
	require(t, err)
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		go func() {
			_, _, err := a.messageStore.PersistMessageEvent(t.Context(), srcRecord, messaging.EventInput{EventType: "health.failed", Summary: "Incident", Severity: "warning", DedupKey: fmt.Sprintf("signal-%d", i%2), SubjectKind: "device", SubjectID: "probe", Payload: []byte("{}")}, 0, "")
			errs <- err
		}()
	}
	for range 8 {
		require(t, <-errs)
	}
	var count, signals, wakes int
	for end := time.Now().Add(12 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		require(t, a.state.QueryRow(t.Context(), `select count(distinct case_id),count(*) filter(where type='case.signal_received'),count(*) filter(where type='case.route_woken') from aib_case_events`).Scan(&count, &signals, &wakes))
		if count == 1 && signals == 2 && wakes == 1 {
			var version int64
			require(t, a.state.QueryRow(t.Context(), `select r.config_version from aib_message_routes r join aib_automation_heads h on h.scope=r.scope and h.scope_id=r.owner_id and h.version=r.config_version`).Scan(&version))
			if version != 1 {
				t.Fatal(version)
			}
			c.account("/api/v1/automation/rollback", `{"scope":{"scope":"personal"},"expectedVersion":1,"targetVersion":0}`, 200)
			var remaining int
			require(t, a.state.QueryRow(t.Context(), "select count(*) from aib_message_routes where config_version>0").Scan(&remaining))
			if remaining != 0 {
				t.Fatal(remaining)
			}
			return
		}
	}
	t.Fatalf("cases=%d signals=%d wakes=%d", count, signals, wakes)
}
