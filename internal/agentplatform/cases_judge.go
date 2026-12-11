package agentplatform

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"
)

type caseGitCheck struct {
	CandidateCommit       string   `json:"candidateCommit"`
	BaselineChanges       []string `json:"baselineChanges"`
	ReportedBaselineFiles []string `json:"reportedBaselineFiles"`
}

func (s *Server) checkCaseJudge(ctx context.Context, c Case, source *sessionRecord, in caseReportInput) (modified, unverified bool, commit string, err error) {
	patterns := c.mode.Acceptance.JudgePaths
	if c.Protocol != softwareProtocol || len(patterns) == 0 {
		return
	}
	claimed := []string{}
	for _, file := range in.ModifiedFiles {
		if isJudgePath(patterns, file) {
			claimed = append(claimed, file)
		}
	}
	bases := map[string]string{}
	for _, repo := range c.pin.Repos {
		if validCaseCommit(repo.BaseCommit) {
			name := repo.RelPath
			if name == "" {
				name = "."
			}
			bases[name] = repo.BaseCommit
		}
	}
	if validCaseCommit(c.BaseCommit) && len(bases) == 0 {
		bases["."] = c.BaseCommit
	}
	if len(bases) == 0 || source.WorktreeCleaned || !source.Session.Worktree {
		return len(claimed) > 0, true, "", nil
	}
	candidate, branch := in.CandidateCommit, in.CandidateBranch
	if source.Session.CaseRole == "reviewer" {
		candidate, branch = c.CandidateCommit, c.CandidateBranch
	}
	result, err := s.requestCaseGitCheck(ctx, source, map[string]any{"cwd": source.Session.Cwd, "caseBases": bases,
		"candidateCommit": candidate, "candidateBranch": branch, "reportedPaths": claimed})
	if err != nil {
		if ctx.Err() != nil {
			return false, false, "", ctx.Err()
		}
		return len(claimed) > 0, true, "", nil
	}
	for _, file := range append(result.BaselineChanges, result.ReportedBaselineFiles...) {
		if isJudgePath(patterns, file) {
			return true, false, result.CandidateCommit, nil
		}
	}
	return false, false, result.CandidateCommit, nil
}

func (s *Server) requestCaseGitCheck(ctx context.Context, source *sessionRecord, payload map[string]any) (caseGitCheck, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	waiter := make(chan probeOutcome, 1)
	var id string
	err := func() error {
		s.store.mu.Lock()
		defer s.store.mu.Unlock()
		st := &s.store.state
		current := st.Sessions[source.Session.ID]
		if current == nil || current.Session.ArchivedAt != nil || current.Session.Cwd != source.Session.Cwd {
			return missing()
		}
		m := st.Machines[executionMachineID(current)]
		if m == nil || !s.machineAvailable(st, m.Machine) || !pathAllowed(current.Session.Cwd, m.Machine) {
			return conflict("The candidate worktree is unavailable for judge verification.")
		}
		next, err := cloneState(*st)
		if err != nil {
			return err
		}
		record := &sessionRecord{
			Session:         Session{MachineID: current.Session.MachineID},
			WorkerMachineID: current.WorkerMachineID,
			InstanceID:      m.Machine.InstanceID,
		}
		command, err := s.queue(&next, record, "git_diff", payload)
		if err != nil {
			return err
		}
		if err = s.saveRuntimeState(next); err != nil {
			return err
		}
		id = command.ID
		if s.diffWaiters == nil {
			s.diffWaiters = map[string]chan probeOutcome{}
		}
		s.diffWaiters[id] = waiter
		return nil
	}()
	if err != nil {
		return caseGitCheck{}, err
	}
	defer func() {
		s.store.mu.Lock()
		defer s.store.mu.Unlock()
		delete(s.diffWaiters, id)
		for i, c := range s.store.state.Commands {
			if c.Command.ID != id || c.Result != nil || c.Retired {
				continue
			}
			next, err := cloneState(s.store.state)
			if err == nil {
				next.Commands[i].Retired = true
				err = s.saveRuntimeState(next)
			}
			if err != nil {
				slog.Error("retire case Git diff waiter", "commandId", id, "error", err)
			}
			break
		}
	}()
	select {
	case <-ctx.Done():
		return caseGitCheck{}, ctx.Err()
	case res := <-waiter:
		if res.Error != "" {
			return caseGitCheck{}, problem(http.StatusConflict, "JUDGE_GIT_UNAVAILABLE", res.Error)
		}
		var result caseGitCheck
		if err = json.Unmarshal(res.Data, &result); err != nil {
			return result, err
		}
		if result.BaselineChanges == nil || result.ReportedBaselineFiles == nil || result.CandidateCommit != "" && !validCaseCommit(result.CandidateCommit) {
			return result, conflict("The Node did not return a pinned Git comparison.")
		}
		return result, nil
	}
}
