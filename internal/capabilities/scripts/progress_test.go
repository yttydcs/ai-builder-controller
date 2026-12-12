package scripts

import (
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
