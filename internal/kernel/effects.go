package kernel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

type Effect struct {
	CaseID                   string
	Seq                      int64
	Kind, Status, ExternalID string
	Input                    json.RawMessage
}

func blockError(err error, send func(string, any) error) error {
	var p *contract.Problem
	if errors.As(err, &p) && p.Status < 500 {
		return send("blocked", Reason{string(p.Code)})
	}
	return err
}

func addEffect(ctx context.Context, tx pgx.Tx, c Case, kind string, input any) error {
	_, e := tx.Exec(ctx, `insert into aib_case_effects(case_id,seq,kind,input,not_before,status) values($1,$2,$3,$4,$5,'pending') on conflict do nothing`, c.ID, c.LastSeq, kind, raw(input), c.UpdatedAt)
	return e
}

type stopping struct {
	Ref         ExecutionRef
	Reservation MachineReservation
	Kind        string
}

func (s *Store) release(ctx context.Context, tx pgx.Tx, x stopping) error {
	if e := s.Fleet.ReleaseTx(ctx, tx, x.Reservation); e != nil {
		return e
	}
	_, e := tx.Exec(ctx, "delete from aib_case_resource_slots where case_id=$1 and lease_epoch=$2", x.Ref.CaseID, x.Ref.LeaseEpoch)
	return e
}

func (s *Store) effects(ctx context.Context, tx pgx.Tx, c Case, prev State, v Event) error {
	add := func(k string, input any) error { return addEffect(ctx, tx, c, k, input) }
	if s.Notifications != nil {
		if e := add("notify", object{"type": v.Type, "packet": c.Packet}); e != nil {
			return e
		}
	}
	if prev.Execution != nil && c.Execution == nil {
		x := stopping{*prev.Execution, *prev.Reservation, c.Snapshot.Protocol.Nodes[prev.NodeID].Kind}
		if v.Type == "case.execution_finished" {
			if e := s.release(ctx, tx, x); e != nil {
				return e
			}
		} else if e := add("stop", x); e != nil {
			return e
		}
		if _, e := tx.Exec(ctx, "update aib_case_effects set status='canceled' where case_id=$1 and kind in ('binding','script') and status in ('pending','bound')", c.ID); e != nil {
			return e
		}
	}
	if v.Type != "case.merge_conflicted" && c.ParentCaseID != "" && (c.terminal() || c.Status == "blocked" || c.QueueReason == "awaiting_parent_merge" || v.Type == "case.retry_requested" && v.Actor.Kind == "user" && c.Status == "queued") && prev.Status != c.Status {
		if e := add("settle", ChildSettled{nil, c.ID, c.LastSeq, c.Status, c.Candidate, c.IntegratedHead}); e != nil {
			return e
		}
	}
	if v.Type == "case.decision_recorded" && prev.QueueReason == "merge_conflict" && c.QueueReason == "children" {
		for _, id := range sorted(prev.Children) {
			if prev.Children[id].Status != "conflict" {
				continue
			}
			child, err := Load(ctx, tx, id, true)
			if err != nil {
				return err
			}
			if child.Status != "blocked" || child.QueueReason != "merge_conflict" {
				return conflict("Child changed during merge decision")
			}
			_, err = s.append(ctx, tx, child, system(id, "retry_requested", fmt.Sprintf("parent:%s:%d", c.ID, v.Seq), Reason{"merge_conflict"}))
			if err != nil {
				return err
			}
		}
	}
	if c.Status == "canceled" {
		for id := range c.Children {
			if e := add("cancel:"+id, id); e != nil {
				return e
			}
		}
	}
	// Make the next wave eligible as soon as its base or prerequisites settle.
	if v.Type == "case.integration_ready" || v.Type == "case.child_settled" || v.Type == "case.queued" && prev.QueueReason == "dependencies" && c.Frozen {
		if _, err := tx.Exec(ctx, `update aib_case_effects e set not_before=$2 from aib_cases child
 where child.parent_case_id=$1 and child.id=e.case_id and e.kind='dependencies' and e.status='pending' and e.not_before>$2`, c.ID, c.UpdatedAt); err != nil {
			return err
		}
	}
	if c.QueueReason == "children" && c.IntegrationHead != "" && v.Type != "case.fact_recorded" {
		var busy bool
		if err := tx.QueryRow(ctx, "select exists(select from aib_case_effects where case_id=$1 and kind='merge' and status in ('pending','bound'))", c.ID).Scan(&busy); err != nil || busy {
			return err
		}
		for _, id := range slices.Sorted(maps.Keys(c.Children)) {
			if c.Children[id].Status == "waiting_dependencies" && c.Facts["integration:"+id].Seq == 0 {
				return add("merge", id)
			}
		}
	}
	return nil
}

// Make a deferred poll due on commit. Changing status also fences an in-flight
// pending poll so it cannot defer the finished run again.
func (s *Store) ScriptFinishedTx(ctx context.Context, tx pgx.Tx, runID string) error {
	_, err := tx.Exec(ctx, `UPDATE aib_case_effects SET status='bound', external_id=$1, not_before=$2
		WHERE kind='script' AND status='pending' AND input->>'externalId'=$1`, runID, s.now())
	return err
}

func (s *Store) Pending(ctx context.Context) ([]Effect, error) {
	rows, e := s.Pool.Query(ctx, `select case_id,seq,kind,status,coalesce(external_id,''),input from aib_case_effects where status in ('pending','bound') and kind<>'binding' and not_before<=$1 order by not_before,case_id,seq,kind limit 64`, s.now())
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	var out []Effect
	for rows.Next() {
		var x Effect
		if e = rows.Scan(&x.CaseID, &x.Seq, &x.Kind, &x.Status, &x.ExternalID, &x.Input); e != nil {
			return nil, e
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

func (s *Store) RunOnce(ctx context.Context) error {
	pending, e := s.Pending(ctx)
	if e != nil {
		return e
	}
	var errs []error
	for _, x := range pending {
		if e = s.ProcessEffect(ctx, x); e != nil {
			errs = append(errs, e)
		}
	}
	rows, e := s.Pool.Query(ctx, `select id from aib_cases where next_due_at<=$1 order by next_due_at,id limit 64`, s.now())
	if e != nil {
		return e
	}
	ids, e := pgx.CollectRows(rows, pgx.RowTo[string])
	if e != nil {
		return e
	}
	for _, id := range ids {
		if e = s.Step(ctx, id); e != nil {
			errs = append(errs, e)
		}
	}
	return errors.Join(errs...)
}

func (s *Store) Run(ctx context.Context, wake <-chan struct{}, report func(error)) {
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for {
		if e := s.RunOnce(ctx); e != nil {
			report(e)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case _, ok := <-wake:
			if !ok {
				wake = nil
			}
		}
	}
}

func (s *Store) ProcessEffect(ctx context.Context, x Effect) error {
	var script ScriptObservation
	var git GitObservation
	var binding ExecutionBinding
	var stop stopping
	var e error
	switch x.Kind {
	case "notify":
		if e = s.Notifications.Deliver(ctx, x); e != nil {
			return e
		}
	case "stop":
		if e = json.Unmarshal(x.Input, &stop); e != nil {
			return e
		}
		if stop.Kind == "exec" {
			e = s.Scripts.Cancel(ctx, stop.Ref)
		} else {
			e = s.Sessions.Retire(ctx, stop.Ref)
		}
		if e != nil {
			return e
		}
	case "script":
		if e = json.Unmarshal(x.Input, &binding); e != nil {
			return e
		}
		script, e = s.Scripts.Result(ctx, binding)
		if e != nil {
			return e
		}
	case "merge", "case_prepare":
		if x.Status == "bound" {
			if e = json.Unmarshal(x.Input, &binding); e != nil {
				return e
			}
			git, e = s.Git.Result(ctx, binding)
			if e != nil {
				return e
			}
		}
	}
	return pgutil.WithTransaction(ctx, s.Pool, func(ctx context.Context, tx pgx.Tx) error {
		var c Case
		var err error
		if x.Kind != "notify" {
			c, err = Load(ctx, tx, x.CaseID, x.Kind != "settle")
			if err != nil {
				return err
			}
		}
		tag, err := tx.Exec(ctx, `update aib_case_effects set status='done'  where case_id=$1 and seq=$2 and kind=$3 and status=$4`, x.CaseID, x.Seq, x.Kind, x.Status)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		deferWork := func() error {
			_, err := tx.Exec(ctx, `update aib_case_effects set status=$4,not_before=$5 where case_id=$1 and seq=$2 and kind=$3`, x.CaseID, x.Seq, x.Kind, x.Status, s.now().Add(15*time.Second))
			return err
		}
		if x.Kind == "notify" {
			return nil
		}

		send := func(typ string, p any) error {
			cmd := system(c.ID, typ, fmt.Sprintf("effect:%d:%s:%s", x.Seq, x.Kind, typ), p)
			out, err := s.append(ctx, tx, c, cmd)
			if err == nil {
				c = out.Case
			}
			return err
		}
		switch x.Kind {
		case "stop":
			if e = s.release(ctx, tx, stop); e != nil {
				return e
			}
			if c.QueueReason == "stopping" {
				if c.Snapshot.Scripts[c.NodeID].Purpose == "scoped_write" {
					return send("blocked", Reason{"uncertain_result"})
				}
				return send("queued", Queued{"stopped", s.now().Add(time.Millisecond * 100)})
			}
		case "dependencies":
			if c.QueueReason != "dependencies" {
				return nil
			}
			for _, id := range c.DependsOn {
				d, e := Load(ctx, tx, id, false)
				if e != nil {
					return e
				}
				if d.Status == "failed" || d.Status == "blocked" || d.Status == "canceled" {
					return send("blocked", Reason{"dependency_failed"})
				}
				if d.Status != "succeeded" || d.Snapshot.Code && d.IntegratedHead == "" {
					return deferWork()
				}
			}
			if c.Snapshot.WaitParent {
				parent, err := Load(ctx, tx, c.ParentCaseID, false)
				if err != nil {
					return err
				}
				if parent.terminal() || parent.Status == "blocked" {
					return send("blocked", Reason{"parent_unavailable"})
				}
				if parent.QueueReason == "dependencies" || c.Snapshot.Code && parent.IntegrationHead == "" {
					return deferWork()
				}
				if c.Snapshot.Code {
					if err = send("base_pinned", Base{c.Snapshot.Repo, c.WorkspaceID, parent.IntegrationHead, c.IntegrationBranch}); err != nil {
						return err
					}
				}
			}
			if err = send("queued", Queued{"ready", s.now().Add(time.Second)}); err != nil {
				return err
			}
			if c.Snapshot.SeedCount > 0 && c.Snapshot.Code {
				return addEffect(ctx, tx, c, "case_prepare", object{})
			}
			return nil
		case "settle":
			var child ChildSettled
			if e = json.Unmarshal(x.Input, &child); e != nil {
				return e
			}
			c, err = Load(ctx, tx, c.ParentCaseID, true)
			if err != nil {
				return err
			}
			if c.terminal() || c.Children[child.ChildID].ChildSeq >= child.ChildSeq {
				return nil
			}
			_, err = s.append(ctx, tx, c, system(c.ID, "child_settled", fmt.Sprintf("child:%s:%d", child.ChildID, child.ChildSeq), child))
			return err
		case "script":
			if c.Execution == nil || *c.Execution != binding.ExecutionRef || !s.now().Before(*c.LeaseUntil) {
				return nil
			}
			if !script.Done {
				return deferWork()
			}
			return s.finishScript(ctx, tx, c, script)
		case "merge", "case_prepare":
			if c.QueueReason != "children" {
				return nil
			}
			if err = s.AuthorizeTx(ctx, tx, Actor{UserID: c.RunAs}, c.Scope, "write"); err != nil {
				return blockError(err, send)
			}
			if x.Status == "pending" {
				r := ExecutionRef{CaseID: c.ID, NodeID: c.NodeID, Attempt: c.Attempt, LeaseEpoch: c.LeaseEpoch}
				d := GitDispatch{ExecutionRef: r, WorkspaceID: c.WorkspaceID}
				if x.Kind == "case_prepare" {
					d.Prepare = true
					d.ExpectedHead = c.BaseCommit
					d.ExternalID = "prepare_" + c.ID
				} else {
					var target string
					if err = json.Unmarshal(x.Input, &target); err != nil {
						return err
					}
					child, err := Load(ctx, tx, target, false)
					if err != nil {
						return err
					}
					if child.QueueReason != "awaiting_parent_merge" || child.ParentCaseID != c.ID || child.Candidate != c.Children[target].Head {
						return nil
					}
					d.ExternalID = "merge_" + target + "_" + child.Candidate
					d.ExpectedHead, d.Candidate = c.IntegrationHead, child.Candidate
				}
				b, err := s.Git.EnqueueTx(ctx, tx, d)
				if err != nil {
					return err
				}
				_, err = tx.Exec(ctx, `update aib_case_effects set status='bound',external_id=$4,input=$5 where case_id=$1 and seq=$2 and kind=$3`, c.ID, x.Seq, x.Kind, b.ExternalID, b)
				return err
			}
			if !git.Done {
				return deferWork()
			}
			if x.Kind == "case_prepare" {
				if git.Failure != "" {
					return send("blocked", Reason{git.Failure})
				}
				if c.BaseCommit == "" {
					if err = send("base_pinned", Base{c.Snapshot.Repo, c.WorkspaceID, git.Head, c.IntegrationBranch}); err != nil {
						return err
					}
				}
				return send("integration_ready", IntegrationReady{Repo: c.Snapshot.Repo, Branch: c.IntegrationBranch, HeadCommit: git.Head})
			}
			return s.integrate(ctx, tx, c, binding, git)
		default:
			if !strings.HasPrefix(x.Kind, "cancel:") {
				return invalid("Unknown effect")
			}
			child, e := Load(ctx, tx, strings.TrimPrefix(x.Kind, "cancel:"), true)
			if e != nil || child.terminal() {
				return e
			}
			_, e = s.append(ctx, tx, child, system(child.ID, "canceled", "parent:"+c.ID, Reason{"parent_canceled"}))
			return e
		}
		return nil
	})
}

func (s *Store) finishScript(ctx context.Context, tx pgx.Tx, c Case, o ScriptObservation) error {
	r := c.Execution
	finish := func(result string) error {
		cmd := system(c.ID, "execution_finished", "run:"+r.ExternalID+":finish", Finished{NodeID: c.NodeID, Result: result, FinishedRef: r.ExternalID, Reason: o.FailureReason})
		cmd.Execution = r
		_, err := s.append(ctx, tx, c, cmd)
		return err
	}
	if o.FailureReason != "" {
		return finish("error")
	}
	if o.Diff != nil {
		if !o.Diff.Clean || executionCommit(c) != "" && o.Diff.HeadCommit != executionCommit(c) {
			_, err := s.append(ctx, tx, c, system(c.ID, "blocked", "run:"+r.ExternalID+":dirty", Reason{"candidate_changed"}))
			return err
		}
		fact := Fact{"git_diff", r.NodeID, *r, o.Diff.HeadCommit, raw(o.Diff)}
		for _, item := range []struct {
			kind    string
			payload any
		}{{"fact_recorded", fact}, {"candidate_pinned", Candidate{o.Diff.HeadCommit, c.LastSeq + 1}}} {
			cmd := system(c.ID, item.kind, "run:"+r.ExternalID+":git:"+item.kind, item.payload)
			cmd.Execution = r
			result, err := s.append(ctx, tx, c, cmd)
			if err != nil {
				return err
			}
			c = result.Case
		}
	}
	if c.Snapshot.Code && c.Candidate == "" {
		_, err := s.append(ctx, tx, c, system(c.ID, "blocked", "run:"+r.ExternalID+":proof", Reason{"missing_git_proof"}))
		return err
	}
	record := func(k string, v any) error {
		f := Fact{k, c.NodeID, *r, c.Candidate, raw(v)}
		cmd := system(c.ID, "fact_recorded", "run:"+r.ExternalID+":"+k+":"+hash(v), f)
		cmd.Execution = r
		out, e := s.append(ctx, tx, c, cmd)
		if e == nil {
			c = out.Case
		}
		return e
	}
	result := "error"
	if o.Exit != nil {
		if e := record("script_exit", o.Exit); e != nil {
			return e
		}
		if o.Exit.ExitCode == 0 {
			result = "ok"
		}
	}
	for _, m := range o.Metrics {
		if e := record("metric", m); e != nil {
			return e
		}
	}
	for _, a := range o.Artifacts {
		if e := record("artifact", a); e != nil {
			return e
		}
	}
	return finish(result)
}

func (s *Store) integrate(ctx context.Context, tx pgx.Tx, c Case, b ExecutionBinding, g GitObservation) error {
	var id string
	for k, v := range c.Children {
		if b.ExternalID == "merge_"+k+"_"+v.Head {
			id = k
			break
		}
	}
	child, e := Load(ctx, tx, id, true)
	if e != nil {
		return e
	}
	if child.QueueReason != "awaiting_parent_merge" || child.ParentCaseID != c.ID {
		return conflict("Child no longer ready")
	}
	if len(g.ConflictFiles) > 0 || g.Failure != "" {
		reason := g.Failure
		if reason == "" {
			reason = "merge_conflict"
		}
		detail := MergeConflict{id, c.IntegrationHead, child.Candidate, g.ConflictFiles, reason}
		key := "conflict:" + b.ExternalID
		result, err := s.append(ctx, tx, child, system(id, "merge_conflicted", key, detail))
		if err != nil {
			return err
		}
		update := ChildSettled{ChildID: id, ChildSeq: result.Event.Seq, Status: "queued"}
		if result.Case.Status == "blocked" {
			update.Status, update.Head, update.Conflict = "conflict", child.Candidate, &detail
		}
		_, e = s.append(ctx, tx, c, system(c.ID, "child_settled", key, update))
		return e
	}
	last := true
	for k, v := range c.Children {
		if k != id && v.Status != "succeeded" && c.Facts["integration:"+k].Seq == 0 {
			last = false
		}
	}
	f := Fact{"integration", c.NodeID, b.ExecutionRef, "", raw(Integration{id, child.Candidate, c.IntegrationHead, g.Head, last})}
	out, e := s.append(ctx, tx, c, system(c.ID, "fact_recorded", "integrate:"+b.ExternalID, f))
	if e != nil {
		return e
	}
	_, e = s.append(ctx, tx, child, system(id, "child_integrated", "integrated:"+child.Candidate, ChildIntegrated{c.ID, out.Event.Seq, child.Candidate, g.Head}))
	return e
}
