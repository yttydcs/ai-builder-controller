package agentplatform

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const maxScriptMilestones = 20

type ScriptMilestoneDef struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

type ScriptMilestoneState struct {
	ID         string     `json:"id"`
	Label      string     `json:"label"`
	Status     string     `json:"status"`
	Percent    *int       `json:"percent,omitempty"`
	Detail     string     `json:"detail,omitempty"`
	StartedAt  *time.Time `json:"startedAt,omitempty"`
	FinishedAt *time.Time `json:"finishedAt,omitempty"`
	DurationMs *int64     `json:"durationMs,omitempty"`
}

type ScriptRunProgress struct {
	Percent     *int                   `json:"percent,omitempty"`
	CurrentStep string                 `json:"currentStep,omitempty"`
	Detail      string                 `json:"detail,omitempty"`
	Milestones  []ScriptMilestoneState `json:"milestones"`
	UpdatedAt   time.Time              `json:"updatedAt"`
}

type scriptProgressUpdate struct {
	Milestones *[]ScriptMilestoneDef `json:"milestones,omitempty"`
	Step       string                `json:"step,omitempty"`
	Label      string                `json:"label,omitempty"`
	Status     string                `json:"status,omitempty"`
	Percent    *int                  `json:"percent,omitempty"`
	Detail     *string               `json:"detail,omitempty"`
}

func validateScriptMilestones(defs []ScriptMilestoneDef) error {
	if len(defs) > maxScriptMilestones {
		return invalid("Use at most 20 script milestones.")
	}
	seen := make(map[string]bool, len(defs))
	for _, def := range defs {
		if len(def.ID) > 64 || !safeID(def.ID) || !label(def.Label, 60) || seen[def.ID] {
			return invalid("Milestones require unique safe IDs of 1 to 64 characters and labels of 1 to 60 characters.")
		}
		seen[def.ID] = true
	}
	return nil
}

func initialScriptProgress(defs []ScriptMilestoneDef, now time.Time) *ScriptRunProgress {
	milestones := make([]ScriptMilestoneState, len(defs))
	for i, def := range defs {
		milestones[i] = ScriptMilestoneState{ID: def.ID, Label: def.Label, Status: "pending"}
	}
	percent := 0
	return &ScriptRunProgress{Percent: &percent, Milestones: milestones, UpdatedAt: now}
}

func mergeScriptProgress(current *ScriptRunProgress, update scriptProgressUpdate, now time.Time) (*ScriptRunProgress, error) {
	p := ScriptRunProgress{Milestones: []ScriptMilestoneState{}, UpdatedAt: now}
	if current != nil {
		p = *current
		p.Milestones = slices.Clone(current.Milestones)
		p.UpdatedAt = now
	}
	find := func(id string) int {
		return slices.IndexFunc(p.Milestones, func(m ScriptMilestoneState) bool { return m.ID == id })
	}
	if update.Milestones != nil {
		if err := validateScriptMilestones(*update.Milestones); err != nil {
			return nil, err
		}
		steps := make([]ScriptMilestoneState, 0, len(*update.Milestones))
		for _, def := range *update.Milestones {
			step := ScriptMilestoneState{ID: def.ID, Status: "pending"}
			if i := find(def.ID); i >= 0 {
				step = p.Milestones[i]
			}
			step.Label = def.Label
			steps = append(steps, step)
		}
		p.Milestones = steps
		if find(p.CurrentStep) < 0 {
			p.CurrentStep = ""
		}
	}
	if update.Percent != nil && (*update.Percent < 0 || *update.Percent > 100) {
		return nil, invalid("Progress percent must be between 0 and 100.")
	}
	if update.Detail != nil {
		p.Detail = activityText(strings.ReplaceAll(*update.Detail, "\x00", "�"), 80)
	}
	if update.Step != "" {
		if len(update.Step) > 64 || !safeID(update.Step) || update.Label != "" && !label(update.Label, 60) {
			return nil, invalid("Use a safe step ID of 1 to 64 characters and a label of at most 60 characters.")
		}
		i := find(update.Step)
		if i < 0 {
			if len(p.Milestones) >= maxScriptMilestones {
				return nil, invalid("Use at most 20 script milestones.")
			}
			i = len(p.Milestones)
			p.Milestones = append(p.Milestones, ScriptMilestoneState{ID: update.Step, Label: activityText(update.Step, 60), Status: "pending"})
		}
		status := update.Status
		if status == "" {
			status = "running"
		}
		switch status {
		case "pending", "running", "done", "failed", "skipped":
		default:
			return nil, invalid("Use pending, running, done, failed or skipped for a milestone status.")
		}
		if status == "running" || status == "done" {
			for j := range p.Milestones[:i] {
				if m := &p.Milestones[j]; m.Status == "running" {
					setScriptMilestoneStatus(m, "done", now)
				}
			}
		}
		step := &p.Milestones[i]
		if update.Label != "" {
			step.Label = update.Label
		}
		if update.Percent != nil {
			step.Percent = update.Percent
		}
		if update.Detail != nil {
			step.Detail = p.Detail
		}
		setScriptMilestoneStatus(step, status, now)
		p.CurrentStep = step.ID
	} else if update.Status != "" || update.Label != "" {
		return nil, invalid("Provide a step when reporting a milestone status or label.")
	}
	if update.Percent != nil {
		p.Percent = update.Percent
	} else if len(p.Milestones) > 0 && (update.Step != "" || update.Milestones != nil) {
		percent := 0
		for _, step := range p.Milestones {
			switch step.Status {
			case "done", "skipped":
				percent += 100
			case "running", "failed":
				if step.Percent != nil {
					percent += *step.Percent
				}
			}
		}
		percent /= len(p.Milestones)
		p.Percent = &percent
	}
	return &p, nil
}

func setScriptMilestoneStatus(step *ScriptMilestoneState, status string, now time.Time) {
	switch status {
	case "pending":
		step.StartedAt, step.FinishedAt, step.DurationMs = nil, nil, nil
	case "running":
		if step.Status != "running" || step.StartedAt == nil {
			step.StartedAt = &now
		}
		step.FinishedAt, step.DurationMs = nil, nil
	default:
		if step.StartedAt == nil {
			step.StartedAt = &now
		}
		if step.Status != status || step.FinishedAt == nil {
			duration := max(int64(0), now.Sub(*step.StartedAt).Milliseconds())
			step.FinishedAt, step.DurationMs = &now, &duration
		}
	}
	step.Status = status
}

func finishScriptProgress(current *ScriptRunProgress, status string, now time.Time) *ScriptRunProgress {
	if current == nil {
		return nil
	}
	p := *current
	p.Milestones = slices.Clone(p.Milestones)
	p.UpdatedAt = now
	var stepStatus string
	switch status {
	case "succeeded":
		percent := 100
		p.Percent, stepStatus = &percent, "done"
	case "failed", "timed_out":
		stepStatus = "failed"
	}
	for i := range p.Milestones {
		if stepStatus != "" && p.Milestones[i].Status == "running" {
			setScriptMilestoneStatus(&p.Milestones[i], stepStatus, now)
		}
	}
	return &p
}

// Decode before redacting so JSON-escaped secret values cannot appear in the
// session history through progress strings (including dynamic IDs and labels).
func (s *Server) decodeScriptProgress(run ScriptRun, raw []byte) (scriptProgressUpdate, error) {
	var update scriptProgressUpdate
	if !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) {
		return update, invalid("Send a JSON object as script progress.")
	}
	if err := decodeBody(raw, &update); err != nil {
		return update, err
	}
	secrets, err := s.scriptEventSecrets(run)
	if err != nil {
		return update, err
	}
	update.Step, update.Label = redactScriptText(update.Step, secrets), redactScriptText(update.Label, secrets)
	if update.Detail != nil {
		*update.Detail = redactScriptText(*update.Detail, secrets)
	}
	if update.Milestones != nil {
		for i := range *update.Milestones {
			m := &(*update.Milestones)[i]
			m.ID, m.Label = redactScriptText(m.ID, secrets), redactScriptText(m.Label, secrets)
		}
	}
	return update, nil
}

func (s *Server) updateScriptProgress(ctx context.Context, st *state, r *http.Request, id string, raw []byte) (int, any, error) {
	secret, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "+scriptTokenPrefix)
	boundID, _, hasSignature := strings.Cut(secret, ".")
	if !ok || !hasSignature || id != boundID {
		return 0, nil, memoryUnauthorized()
	}
	if _, err := s.activeScriptIdentity(ctx, st, scriptTokenPrefix+secret, ""); err != nil {
		return 0, nil, err
	}
	var run ScriptRun
	err := pgx.BeginFunc(ctx, s.scripts.pg, func(tx pgx.Tx) error {
		var err error
		run, err = loadScriptRun(ctx, tx, id, true)
		if err != nil {
			return err
		}
		now := s.now().UTC()
		if (run.Status != "starting" && run.Status != "running") || run.deadline == nil || !now.Before(*run.deadline) {
			return memoryUnauthorized()
		}
		update, err := s.decodeScriptProgress(run, raw)
		if err != nil {
			return err
		}
		run.Progress, err = mergeScriptProgress(run.Progress, update, now)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "UPDATE aib_script_runs SET progress=$2 WHERE id=$1", id, run.Progress)
		return err
	})
	if err != nil {
		return 0, nil, err
	}
	s.emitScriptRunActivity(run)
	return 200, map[string]any{"progress": run.Progress}, nil
}

func (s *Server) emitScriptRunActivity(run ScriptRun) {
	if run.TriggeredBySessionID == "" {
		return
	}
	var def struct{ Name, Runtime string }
	if err := json.Unmarshal(run.definition, &def); err != nil {
		return
	}
	s.emitScriptRunActivityNamed(run, def.Name, def.Runtime, false)
}

func (s *Server) emitScriptRunActivityNamed(run ScriptRun, name, runtime string, initial bool) {
	meta := map[string]any{"scriptId": run.ScriptID, "runId": run.ID, "runtime": runtime, "status": run.Status, "progress": run.Progress}
	if !initial {
		var duration int64
		if run.StartedAt != nil && run.FinishedAt != nil {
			duration = max(int64(0), run.FinishedAt.Sub(*run.StartedAt).Milliseconds())
		}
		meta["exitCode"], meta["durationMs"] = run.ExitCode, duration
	}
	s.emitSessionResourceActivity(s.store.state.Sessions[run.TriggeredBySessionID], sessionResourceActivity{
		"script_run", "ran", run.ID, name, sessionResourceScope(run.ProjectID), run.ProjectID, meta,
	})
}
