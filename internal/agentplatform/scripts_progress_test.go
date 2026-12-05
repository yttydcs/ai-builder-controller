package agentplatform

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestScriptMilestoneValidation(t *testing.T) {
	valid := []ScriptMilestoneDef{{"fetch", strings.Repeat("步", 60)}, {strings.Repeat("x", 64), "Final"}}
	if err := validateScriptMilestones(valid); err != nil {
		t.Fatal(err)
	}
	for _, defs := range [][]ScriptMilestoneDef{
		{{"../bad", "Label"}}, {{strings.Repeat("x", 65), "Label"}}, {{"step", " "}},
		{{"step", strings.Repeat("步", 61)}}, {{"step", "One"}, {"step", "Two"}}, make([]ScriptMilestoneDef, 21),
	} {
		if validateScriptMilestones(defs) == nil {
			t.Fatal("accepted invalid milestones", defs)
		}
	}
}

func TestScriptProgressMergeAndTerminal(t *testing.T) {
	now := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	defs := []ScriptMilestoneDef{{"fetch", "Fetch"}, {"save", "Save"}}
	initial := initialScriptProgress(defs, now)
	merge := func(p *ScriptRunProgress, in scriptProgressUpdate, at time.Time) *ScriptRunProgress {
		t.Helper()
		out, err := mergeScriptProgress(p, in, at)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	percent, detail := 45, strings.Repeat("步", 81)
	fetch := merge(initial, scriptProgressUpdate{Step: "fetch", Percent: &percent, Detail: &detail}, now)
	save := merge(fetch, scriptProgressUpdate{Step: "save"}, now.Add(2*time.Second))
	if initial.Milestones[0].Status != "pending" || fetch.Milestones[0].Status != "running" || *fetch.Percent != 45 ||
		fetch.Detail != strings.Repeat("步", 80) || save.CurrentStep != "save" || *save.Percent != 50 ||
		save.Milestones[0].Status != "done" || *save.Milestones[0].DurationMs != 2000 {
		t.Fatalf("unexpected merge: %#v / %#v / %#v", initial, fetch, save)
	}
	newDefs := []ScriptMilestoneDef{{"save", "Store"}, {"fetch", "Fetch"}}
	reorder := merge(save, scriptProgressUpdate{Milestones: &newDefs}, now.Add(3*time.Second))
	if reorder.Milestones[0].Status != "running" || reorder.Milestones[0].Label != "Store" || reorder.Milestones[1].Status != "done" {
		t.Fatal(reorder)
	}
	last := merge(save, scriptProgressUpdate{Step: "notify", Label: "Send notification", Status: "skipped"}, now)
	if len(last.Milestones) != 3 || last.Milestones[2].Status != "skipped" || last.Milestones[2].Label != "Send notification" {
		t.Fatal(last)
	}
	for runStatus, wantStep := range map[string]string{"succeeded": "done", "failed": "failed", "timed_out": "failed", "canceled": "running"} {
		p := finishScriptProgress(save, runStatus, now.Add(5*time.Second))
		if p.Milestones[1].Status != wantStep || save.Milestones[1].Status != "running" ||
			wantStep != "running" && *p.Milestones[1].DurationMs != 3000 || runStatus == "succeeded" && *p.Percent != 100 {
			t.Fatal(runStatus, p)
		}
	}
	tooMuch := 101
	for _, in := range []scriptProgressUpdate{{Step: "bad/id"}, {Step: "save", Status: "unknown"}, {Percent: &tooMuch}} {
		if _, err := mergeScriptProgress(save, in, now); err == nil {
			t.Fatalf("accepted %#v", in)
		}
	}
	many := make([]ScriptMilestoneDef, 20)
	for i := range many {
		many[i] = ScriptMilestoneDef{fmt.Sprint(i), "Step"}
	}
	if _, err := mergeScriptProgress(nil, scriptProgressUpdate{Milestones: &many, Step: "extra"}, now); err == nil {
		t.Fatal("allowed a 21st milestone")
	}
}

func TestNASScriptProgressAuthorizationAndResourceActivity(t *testing.T) {
	f, owner, project, machine, node := nasMessages(t, false)
	session := fixtureSession(t, owner, project, machine)
	token := runtimeTokenFor(t, f, machine, node, session)
	call := func(method, path, credential string, body any, want int) map[string]any {
		t.Helper()
		status, result := f.request(method, path, credential, f.key(), body)
		expect(t, status, want, result)
		return result
	}
	const secret = "fixture-script-secret"
	result := call("POST", "/api/v1/scripts", token, map[string]any{
		"projectId": project, "name": "Progress fixture", "runtime": "python", "code": "print('fixture')",
		"milestones": []ScriptMilestoneDef{{"fetch", "Fetch"}, {"save", "Save"}},
		"envVars":    []map[string]any{{"name": "API_KEY", "value": secret, "isSecret": true}},
	}, 201)
	script := result["script"].(map[string]any)["id"].(string)
	scriptPath := "/api/v1/scripts/" + script
	call("POST", scriptPath, token, map[string]any{"description": "Milestones retained"}, 200)
	listed := call("GET", "/api/v1/scripts?projectId="+project, token, nil, 200)
	if len(listed["scripts"].([]any)[0].(map[string]any)["milestones"].([]any)) != 2 {
		t.Fatal(listed)
	}
	run := call("POST", scriptPath+"/run", token, nil, 201)["run"].(map[string]any)
	id := run["id"].(string)
	if run["progress"].(map[string]any)["milestones"].([]any)[0].(map[string]any)["status"] != "pending" {
		t.Fatal(run)
	}
	other := call("POST", scriptPath+"/run", token, nil, 201)["run"].(map[string]any)["id"].(string)
	advanceScriptFixture(t, f)
	nodePath := "/api/v1/machines/" + machine + "/script-runs/" + id
	launch := call("GET", nodePath+"/payload", node, nil, 200)
	if launch["env"].(map[string]any)["AIB_SCRIPT_RUN_ID"] != id {
		t.Fatal("missing run ID in script payload")
	}
	runToken := launch["sessionToken"].(string)
	progressPath := "/api/v1/script-runs/" + id + "/progress"
	patch := map[string]any{"step": "fetch", "percent": 45, "detail": "using " + secret}
	call("POST", progressPath, token, patch, 401)
	call("POST", progressPath, runToken+"invalid", patch, 401)
	call("POST", "/api/v1/script-runs/"+other+"/progress", runToken, patch, 401)
	call("POST", progressPath, runToken, map[string]any{"percent": 123}, 400)
	send := func(seq int, kind string, data map[string]any) {
		t.Helper()
		data["instanceId"], data["seq"], data["type"] = "instance-1", seq, kind
		call("POST", nodePath+"/events", node, data, 200)
	}
	send(1, "started", map[string]any{})
	updated := call("POST", progressPath, runToken, patch, 200)["progress"].(map[string]any)
	if updated["detail"] != "using [redacted]" || updated["percent"] != float64(45) {
		t.Fatal("incorrect HTTP progress or secret leaked")
	}
	send(2, "progress", map[string]any{"progress": map[string]any{"step": "save", "status": "unrecognized"}})
	send(3, "progress", map[string]any{"progress": json.RawMessage(`{"step":"save","detail":"fixture\u002dscript-secret"}`)})
	send(3, "progress", map[string]any{"progress": map[string]any{"step": "save"}})
	send(4, "finished", map[string]any{"status": "succeeded", "exitCode": 0})
	call("POST", progressPath, runToken, patch, 401)
	call("POST", "/api/v1/script-runs/"+other+"/cancel", token, nil, 200)
	final := call("GET", "/api/v1/script-runs/"+id, token, nil, 200)["run"].(map[string]any)
	progress := final["progress"].(map[string]any)
	if final["status"] != "succeeded" || progress["percent"] != float64(100) || progress["detail"] != "[redacted]" {
		t.Fatal("wrong persisted terminal progress or secret leaked")
	}
	call("POST", scriptPath+"/delete", token, nil, 200)
	history := scriptRequest(t, owner, "GET", "/api/v1/sessions/"+session+"/events", nil, 200)["events"].([]any)
	var statuses, scriptActions []string
	for _, value := range history {
		event := value.(map[string]any)
		if event["type"] != "resource_activity" {
			continue
		}
		data := event["data"].(map[string]any)
		meta := data["meta"].(map[string]any)
		if data["title"] != "Progress fixture" || data["projectId"] != project {
			t.Fatal(data)
		}
		if data["resourceKind"] == "script" {
			scriptActions = append(scriptActions, data["action"].(string))
			continue
		}
		if data["resourceKind"] != "script_run" || data["action"] != "ran" || data["resourceId"] != meta["runId"] || meta["scriptId"] != script {
			t.Fatal(data)
		}
		statuses = append(statuses, meta["status"].(string))
	}
	if strings.Join(scriptActions, ",") != "created,updated,deleted" || strings.Join(statuses, ",") != "queued,queued,running,running,succeeded,canceled" {
		t.Fatal(scriptActions, statuses)
	}
}
