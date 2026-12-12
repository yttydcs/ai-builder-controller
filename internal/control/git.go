package control

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control/fleet"
	"github.com/ai-builder/controller/internal/control/sessions"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

func (s *Service) SessionGitDiff(ctx context.Context, verify sessions.VerifyViewer, id, caseID, pinnedCwd string, judge map[string]any) (json.RawMessage, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	read := func(ctx context.Context) (sessions.View, error) {
		view, err := s.Sessions.View(ctx, func(ctx context.Context, tx pgx.Tx) (sessions.Viewer, error) {
			viewer, err := verify(ctx, tx)
			viewer.RequireLive = true
			return viewer, err
		}, id, s.now())
		if err == nil && (view.ArchivedAt != nil || caseID != "" && (view.CaseID != caseID || view.Cwd != pinnedCwd || !view.Worktree)) {
			err = contract.NewProblem(404, "NOT_FOUND", "The session working directory is unavailable.")
		}
		return view, err
	}
	var original sessions.View
	var cmd fleet.Command
	err := pgutil.WithTransaction(ctx, s.pool, func(ctx context.Context, _ pgx.Tx) error {
		var err error
		original, err = read(ctx)
		if err != nil {
			return err
		}
		target := original.Target()
		var changes contract.CommittedChanges
		cmd, changes, err = s.Fleet.QueueGitDiff(ctx, original.OwnerID, fleet.Instance{MachineID: target.MachineID, InstanceID: target.InstanceID}, original.Cwd, judge, s.now())
		if err == nil {
			s.publishAfter(ctx, changes)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	for {
		wake, release := s.Runtime.Watch(WakeKey{Kind: "operation", ID: cmd.ID})
		value, pending, err := s.Fleet.GitDiff(ctx, original.OwnerID, cmd.ID)
		if err != nil || !pending {
			release()
			if err != nil {
				if errors.Is(err, context.DeadlineExceeded) {
					return nil, gitTimeout()
				}
				return nil, err
			}
			current, err := read(ctx)
			if err == nil && (current.Target() != original.Target() || current.Cwd != original.Cwd) {
				err = contract.NewProblem(409, "INSTANCE_CHANGED", "The session's Node or directory changed.")
			}
			return value, err
		}
		select {
		case <-ctx.Done():
			release()
			return nil, gitTimeout()
		case <-wake:
			release()
		}
	}
}

func gitTimeout() error {
	return contract.NewProblem(504, "GIT_DIFF_TIMEOUT", "Git diff did not complete within 10 seconds.")
}
