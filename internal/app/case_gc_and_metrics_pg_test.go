package app

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ai-builder/controller/internal/kernel"
	"github.com/ai-builder/controller/internal/testkit"
)

func TestAppPostgresCaseWorktreeGCAndTreeMetrics(t *testing.T) {
	a, c := serveApp(t, appTestConfig(t, testkit.Postgres(t)))
	c.signIn("bootstrap", "gcmetrics@example.test", "")
	ctx := t.Context()

	enroll := c.account("/api/v1/enrollment-tokens", `{"name":"GC Metrics Node"}`, 201)
	node := &client{testing: t, url: c.url}
	_, enrolled := node.request("POST", "/api/v1/machines/enroll", fmt.Sprintf(`{"name":"GC Metrics Node","controllerUrl":%q,"instanceId":"inst-gc-1","os":"linux","arch":"amd64","version":"1.0.0","capacity":2,"caseExecutionVersion":1,"aibRuntime":true,"cloudSkills":true,"accountSync":true,"scriptExecution":true,"catalogProbe":true,"resourceSync":true,"workspaceRuntime":true,"workspaceProbe":true,"machineSettings":true,"roots":["/workspace"],"harnesses":[{"id":"codex","name":"Codex","protocol":"codex-app-server","available":true}]}`, c.url), enroll["enrollmentToken"].(string), "", 201)
	machine := enrolled["machineId"].(string)
	token := enrolled["nodeToken"].(string)
	base := "/api/v1/machines/" + machine

	projID := c.account("/api/v1/projects", fmt.Sprintf(`{"name":"GCMetricsProj","templateId":"software","initialLocations":[{"machineId":%q,"cwd":"/workspace/app","mode":"attached"}]}`, machine), 201)["id"].(string)
	w := c.account("/api/v1/workspaces", fmt.Sprintf(`{"name":"Main","kind":"main","projectId":%q,"machineId":%q,"path":"/workspace/app"}`, projID, machine), 201)
	wsID := w["workspace"].(map[string]any)["id"].(string)
	node.request("POST", base+"/commands/"+w["commandId"].(string)+"/result", fmt.Sprintf(`{"ok":true,"workspaceResult":{"id":%q,"kind":"main","path":"/workspace/app","repos":[]}}`, wsID), token, "", 200)

	// Open an owner interactive session in the project for handoff.
	ownerSessID := c.account("/api/v1/sessions", fmt.Sprintf(`{"machineId":%q,"projectId":%q,"workspaceId":%q,"harnessId":"codex","cwd":"/workspace/app","title":"Owner","autoApprove":true}`, machine, projID, wsID), 201)["id"].(string)
	openOwner := waitNodeCommand(t, node, base, token, "open")
	node.request("POST", base+"/commands/"+openOwner["id"].(string)+"/result", `{"ok":true}`, token, "", 200)

	// Create root Case + child Case via handoff.
	handoff := c.account("/api/v1/cases/handoff", fmt.Sprintf(`{
		"scope":{"scope":"project","id":%q},
		"sessionId":%q,
		"protocolId":"software-milestone/v1",
		"workspaceId":%q,
		"title":"GC & Metrics Root",
		"objective":"Verify GC, metrics and retry",
		"children":[{"key":"m1","protocolId":"software-deliver/v1","title":"Child M1","objective":"Implement M1"}]
	}`, projID, ownerSessID, wsID), 201)
	rootID := handoff["id"].(string)
	_, rootDetailInit := c.request("GET", "/api/v1/cases/"+rootID, "", "", "", 200)
	childID := rootDetailInit["children"].([]any)[0].(map[string]any)["id"].(string)

	// Seed a closed worker session with token usage + uncleaned Case worktree on the child
	// (from a prior Node instance before restart/OTA), and a completed case_prepare command on the root.
	workerSessID := "session_gc_worker_1"
	var ownerID string
	require(t, a.state.QueryRow(ctx, `SELECT owner_id FROM aib_cp_machines WHERE id=$1`, machine).Scan(&ownerID))
	_, err := a.state.Exec(ctx, `INSERT INTO aib_cp_sessions(id,owner_id,project_id,machine_id,harness_id,workspace_id,status,instance_id,updated_at,meta)
		VALUES($1,$2,$3,$4,'codex',$5,'closed','inst-gc-prev',now(),$6)`,
		workerSessID, ownerID, projID, machine, wsID, map[string]any{
			"session": map[string]any{
				"title":           "implement · Child M1",
				"cwd":             "/workspace/app/.aib-worktrees/" + workerSessID,
				"caseId":          childID,
				"worktree":        true,
				"worktreeBranch":  "aib/case-" + childID,
				"worktreeCleaned": false,
				"contextUsage": map[string]any{
					"inputTokens":  12000,
					"cachedTokens": 4000,
					"outputTokens": 3000,
					"totalTokens":  15000,
				},
			},
		})
	require(t, err)
	prepCmdID := "prepare_" + rootID
	_, err = a.state.Exec(ctx, `INSERT INTO aib_cp_commands(id,machine_id,instance_id,workspace_id,session_id,kind,record,result,updated_at)
		VALUES($1,$2,'inst-gc-prev',$3,'','case_prepare',$4,'{"ok":true}'::jsonb,now())
		ON CONFLICT(id) DO UPDATE SET result='{"ok":true}'::jsonb,record=excluded.record,instance_id='inst-gc-prev'`,
		prepCmdID, machine, wsID, map[string]any{
			"command": map[string]any{
				"id":        prepCmdID,
				"machineId": machine,
				"type":      "case_prepare",
				"payload": map[string]any{
					"workspaceId":  wsID,
					"worktreePath": "/workspace/app/.aib-worktrees/" + rootID,
					"branch":       "aib/case-" + rootID,
					"caseExecution": map[string]any{
						"caseId": rootID,
					},
				},
			},
		})
	require(t, err)

	// 1. Verify Case detail metrics aggregate child tokens into root tree metrics.
	_, detail := c.request("GET", "/api/v1/cases/"+rootID, "", "", "", 200)
	metrics, ok := detail["metrics"].(map[string]any)
	if !ok {
		t.Fatalf("missing metrics in case detail: %v", detail)
	}
	tree := metrics["tree"].(map[string]any)
	if tree["totalTokens"] != float64(15000) || tree["inputTokens"] != float64(12000) || tree["outputTokens"] != float64(3000) || tree["sessionCount"] != float64(1) {
		t.Fatalf("unexpected tree metrics: %v", tree)
	}
	byCase := metrics["byCase"].(map[string]any)
	childMetrics := byCase[childID].(map[string]any)
	if childMetrics["totalTokens"] != float64(15000) || childMetrics["maxLoops"] != float64(3) {
		t.Fatalf("unexpected child metrics: %v", childMetrics)
	}

	// 2. Verify unmerged succeeded root Case is NOT reaped, while succeeded child IS reaped.
	loadedRoot, err := kernel.Load(ctx, a.state, rootID, false)
	require(t, err)
	loadedRoot.Status = "succeeded"
	loadedRoot.Candidate = strings.Repeat("a", 40)
	loadedRoot.NextDueAt = nil
	_, err = a.state.Exec(ctx, `UPDATE aib_cases SET status='succeeded',next_due_at=NULL,projection=$2 WHERE id=$1`, rootID, loadedRoot.State)
	require(t, err)

	loadedChild, err := kernel.Load(ctx, a.state, childID, false)
	require(t, err)
	loadedChild.Status = "succeeded"
	loadedChild.NextDueAt = nil
	_, err = a.state.Exec(ctx, `UPDATE aib_cases SET status='succeeded',next_due_at=NULL,projection=$2 WHERE id=$1`, childID, loadedChild.State)
	require(t, err)

	now := time.Now().UTC()
	require(t, a.reapCaseWorktrees(ctx, now))
	childCleanup := waitNodeCommand(t, node, base, token, "worktree_cleanup")
	if childCleanup["payload"].(map[string]any)["targetSessionId"] != workerSessID {
		t.Fatalf("expected cleanup for child worker %s, got %v", workerSessID, childCleanup)
	}
	node.request("POST", base+"/commands/"+childCleanup["id"].(string)+"/result", `{"ok":true}`, token, "", 200)

	// Root prepared worktree must NOT be cleaned while unmerged!
	var prepCleaned bool
	require(t, a.state.QueryRow(ctx, `SELECT coalesce((record->>'worktreeCleaned')::boolean,false) FROM aib_cp_commands WHERE id=$1`, prepCmdID).Scan(&prepCleaned))
	if prepCleaned {
		t.Fatal("unmerged succeeded root worktree must not be cleaned")
	}

	// Mark root mergedBackCommit -> GC must now reap the prepared parent worktree!
	loadedRoot.MergedBackCommit = strings.Repeat("b", 40)
	_, err = a.state.Exec(ctx, `UPDATE aib_cases SET projection=$2 WHERE id=$1`, rootID, loadedRoot.State)
	require(t, err)
	require(t, a.reapCaseWorktrees(ctx, now.Add(time.Second)))
	rootCleanup := waitNodeCommand(t, node, base, token, "worktree_cleanup")
	if rootCleanup["payload"].(map[string]any)["targetSessionId"] != rootID || rootCleanup["payload"].(map[string]any)["branch"] != "aib/case-"+rootID {
		t.Fatalf("expected cleanup for merged root %s, got %v", rootID, rootCleanup)
	}
	node.request("POST", base+"/commands/"+rootCleanup["id"].(string)+"/result", `{"ok":true}`, token, "", 200)

	require(t, a.state.QueryRow(ctx, `SELECT coalesce((record->>'worktreeCleaned')::boolean,false) FROM aib_cp_commands WHERE id=$1`, prepCmdID).Scan(&prepCleaned))
	if !prepCleaned {
		t.Fatal("expected prepared root worktree marked cleaned after ACK")
	}
	var sessCleaned string
	require(t, a.state.QueryRow(ctx, `SELECT coalesce(meta#>>'{session,worktreeCleaned}','false') FROM aib_cp_sessions WHERE id=$1`, workerSessID).Scan(&sessCleaned))
	if sessCleaned != "true" {
		t.Fatalf("expected worker session worktreeCleaned=true, got %q", sessCleaned)
	}

	// 3. Verify user can retry a failed child Case via HTTP POST /api/v1/cases/{id}/retry.
	loadedChild.Status = "failed"
	loadedChild.Loops = 3
	loadedChild.NextDueAt = nil
	_, err = a.state.Exec(ctx, `UPDATE aib_cases SET status='failed',next_due_at=NULL,projection=$2 WHERE id=$1`, childID, loadedChild.State)
	require(t, err)
	retried := c.account("/api/v1/cases/"+childID+"/retry", `{"reason":"retry failed milestone"}`, 200)
	retriedStatus, _ := retried["status"].(string)
	if retriedStatus == "" {
		if nested, ok := retried["case"].(map[string]any); ok {
			retriedStatus, _ = nested["status"].(string)
		}
	}
	if retriedStatus != "queued" {
		t.Fatalf("expected retried failed child to move to queued, got %v", retried)
	}
}
