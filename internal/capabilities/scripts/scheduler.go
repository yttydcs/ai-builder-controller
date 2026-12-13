package scripts

import (
	"context"
	"encoding/json"
	"log/slog"
	"maps"
	"time"

	"github.com/jackc/pgx/v5"
)

func ScriptExecutorHasCapacity(limit, occupied int, bulk bool) bool {
	if bulk && limit > 1 {
		limit--
	}
	return occupied < limit
}

func (s *Store) StartScriptScheduler(tickScripts func(context.Context) error) {
	d := s
	ctx, cancel := context.WithCancel(context.Background())
	d.cancel = cancel
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			if ctx.Err() != nil {
				return
			}
			attempt, stop := context.WithTimeout(ctx, 10*time.Second)
			err := tickScripts(attempt)
			stop()
			if err != nil && ctx.Err() == nil {
				slog.Warn("script scheduler could not advance PostgreSQL work")
			}
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			case <-d.wake:
			}
		}
	}()
}

func (s *Store) fireDueScripts(ctx context.Context, rt Runtime) error {
	var canceled ScriptCanceledRuns
	err := pgx.BeginFunc(ctx, s.pg, func(tx pgx.Tx) error {
		now := s.now().UTC()
		rows, err := tx.Query(ctx, "SELECT "+scriptFields+" FROM aib_scripts WHERE cron_enabled AND next_fire_at<=$1 ORDER BY next_fire_at,id LIMIT 32 FOR UPDATE SKIP LOCKED", now)
		if err != nil {
			return err
		}
		due, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (ScriptDetail, error) { return scanScript(r) })
		if err != nil {
			return err
		}
		for _, d := range due {
			run := ScriptRun{Scope: d.Scope, TriggeredByUser: d.AuthorizedBy, OwnerID: d.OwnerID, AuthorizedBy: d.AuthorizedBy, ProjectID: d.ProjectID}
			next, parseErr := nextScriptFire(d.CronExpr, d.CronTZ, now)
			if parseErr != nil || !rt.Authorized(run) {
				if _, err := tx.Exec(ctx, "UPDATE aib_scripts SET cron_enabled=false,next_fire_at=NULL WHERE id=$1", d.ID); err != nil {
					return err
				}
				continue
			}
			if _, err := s.EnqueueScript(ctx, tx, d, RunInput{}, Origin{User: d.AuthorizedBy, Kind: "cron"}, &canceled); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, "UPDATE aib_scripts SET next_fire_at=$2 WHERE id=$1", d.ID, next); err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil {
		canceled.Emit(s.control.Activity)
	}
	return err
}

type scriptReservation struct {
	id, script, scope, project, user, authority, owner, logical, worker, instance, status string
	deadline                                                                              *time.Time
	payloadSent                                                                           bool
	bulk                                                                                  bool
}

func (s *Store) scriptReservations(ctx context.Context) ([]scriptReservation, error) {
	rows, err := s.pg.Query(ctx, `SELECT id,script_id,scope,project_id,triggered_by_user,authorized_by,owner_id,
		machine_id,worker_machine_id,instance_id,status,deadline_at,payload_sent,`+scriptRunBulkPredicate+` FROM aib_script_runs WHERE status IN `+scriptActiveStates)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (r scriptReservation, err error) {
		err = row.Scan(&r.id, &r.script, &r.scope, &r.project, &r.user, &r.authority, &r.owner, &r.logical, &r.worker, &r.instance, &r.status, &r.deadline, &r.payloadSent, &r.bulk)
		return
	})
}

func (s *Store) RestoreScriptReservations(ctx context.Context) error {
	rows, err := s.scriptReservations(ctx)
	if err != nil {
		return err
	}
	s.slotsMu.Lock()
	defer s.slotsMu.Unlock()
	for _, r := range rows {
		s.active[r.worker]++
	}
	return nil
}

func (s *Store) AdvanceScripts(ctx context.Context, rt Runtime) error {
	d := s
	if err := s.fireDueScripts(ctx, rt); err != nil {
		return err
	}
	reservations, err := s.scriptReservations(ctx)
	if err != nil {
		return err
	}
	active := map[string]int{}
	byScript, bulkByScript := map[string]int{}, map[string]int{}
	now := s.now().UTC()
	for _, r := range reservations {
		lost, provenStopped := rt.ExecutorState(r.logical, r.worker, r.instance)
		if provenStopped || lost && !r.payloadSent {
			if err := s.finalizeStoppedScriptRun(ctx, rt, r.id); err != nil {
				return err
			}
			continue
		}
		active[r.worker]++
		byScript[r.script]++
		if r.bulk {
			bulkByScript[r.script]++
		}
		authorized := rt.Authorized(ScriptRun{Scope: r.scope, ProjectID: r.project, TriggeredByUser: r.user, OwnerID: r.owner, AuthorizedBy: r.authority}) &&
			rt.MachineAllowed(ScriptDetail{OwnerID: r.owner, ProjectID: r.project}, r.authority, r.logical)
		if r.status != "canceling" && (lost || !authorized || r.deadline != nil && !now.Before(*r.deadline)) {
			reason := "canceled"
			if !lost && authorized {
				reason = "timed_out"
			}
			if err = s.CancelScripts(ctx, d.pg, nil, "id=$2", reason, r.id); err != nil {
				return err
			}
		}
	}
	d.slotsMu.Lock()
	d.active = active
	d.slotsMu.Unlock()
	rows, err := d.pg.Query(ctx, "SELECT "+scriptRunFields+` FROM (
		SELECT DISTINCT ON(script_id) * FROM aib_script_runs WHERE status='queued' ORDER BY script_id,queue_priority DESC,enqueue_seq
	) head ORDER BY queue_priority DESC,enqueue_seq`)
	if err != nil {
		return err
	}
	queued, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (ScriptRun, error) { return scanRun(r) })
	if err != nil {
		return err
	}
	waiting := map[string]int{}
	for _, r := range queued {
		if !rt.Authorized(r) {
			var canceled ScriptCanceledRuns
			if err = s.CancelScripts(ctx, d.pg, &canceled, "id=$2", "canceled", r.ID); err != nil {
				return err
			}
			canceled.Emit(s.control.Activity)
			continue
		}
		var def ScriptDetail
		if err = json.Unmarshal(r.Definition, &def); err != nil {
			return err
		}
		limit := 1
		if def.ConcurrencyPolicy == "parallel" {
			limit = def.MaxParallel
		}
		bulk := r.queuePriority < 0 || r.TriggeredByKind == "batch" || r.TriggeredByKind == "bulk"
		if byScript[r.ScriptID] >= limit || bulk && limit > 1 && bulkByScript[r.ScriptID] >= limit-1 {
			continue
		}
		var logical, worker *Executor
		if b := r.binding; b != nil {
			// Case placement already selected and authorized the concrete worker.
			worker = &Executor{ID: b.MachineID, Instance: b.InstanceID}
			logical = worker
		} else {
			logical, worker = rt.Pick(def, r, bulk)
		}
		if logical == nil {
			continue
		}
		if worker == nil {
			waiting[logical.ID]++
			if r.MachineID != logical.ID {
				if _, err = d.pg.Exec(ctx, "UPDATE aib_script_runs SET machine_id=$2,machine_name=$3 WHERE id=$1 AND status='queued'", r.ID, logical.ID, logical.Name); err != nil {
					return err
				}
			}
			continue
		}
		deadline := now.Add(time.Duration(def.TimeoutSeconds) * time.Second)
		dispatched := false
		err := pgx.BeginFunc(ctx, d.pg, func(tx pgx.Tx) error {
			var capacity int
			err := tx.QueryRow(ctx, `SELECT (record#>>'{machine,capacity}')::integer FROM aib_cp_machines WHERE id=$1 AND instance_id=$2 AND NOT revoked FOR UPDATE`, worker.ID, worker.Instance).Scan(&capacity)
			if err == pgx.ErrNoRows {
				return nil
			}
			if err != nil {
				return err
			}
			var used int
			if err = tx.QueryRow(ctx, "SELECT aib_cp_occupied($1,$2)", worker.ID, r.ID).Scan(&used); err != nil {
				return err
			}
			if !ScriptExecutorHasCapacity(capacity, used, bulk) {
				return nil
			}
			if r.binding != nil {
				if err := currentCase(ctx, tx, r); err != nil {
					return err
				}
			}
			tag, err := tx.Exec(ctx, `UPDATE aib_script_runs SET status='starting',machine_id=$2,worker_machine_id=$3,machine_name=$4,
			instance_id=$5,dispatched_at=$6,deadline_at=$7 WHERE id=$1 AND status='queued'`,
				r.ID, logical.ID, worker.ID, logical.Name, worker.Instance, now, deadline)

			dispatched = tag.RowsAffected() > 0
			return err
		})
		if err != nil {
			return err
		}
		if dispatched {
			d.slotsMu.Lock()
			d.active[worker.ID]++
			d.slotsMu.Unlock()
			byScript[r.ScriptID]++
			if bulk {
				bulkByScript[r.ScriptID]++
			}
			rt.Touch(worker.ID, now)
		}
	}
	d.slotsMu.Lock()
	changed := !maps.Equal(waiting, d.waiting)
	d.waiting = waiting
	d.slotsMu.Unlock()
	if changed {
		s.control.DemandChanged()
	}
	return nil
}

func (s *Store) finalizeStoppedScriptRun(ctx context.Context, rt Runtime, id string) error {
	var activity ScriptRun
	err := pgx.BeginFunc(ctx, s.pg, func(tx pgx.Tx) error {
		run, err := LoadRun(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if !scriptExecutionsActive(run.Status) {
			return nil
		}
		final, reason := "failed", "The assigned Node stopped before confirming the script run."
		if run.Status == "canceling" {
			final, reason = "canceled", "The assigned Node stopped."
			if run.cancelReason == "timed_out" {
				final = "timed_out"
			}
		}
		if err := rt.Failure(ctx, tx, run, final, reason); err != nil {
			return err
		}
		now := s.now().UTC()
		run.Status, run.FinishedAt = final, &now
		run.Progress = finishScriptProgress(run.Progress, final, now)
		_, err = tx.Exec(ctx, "UPDATE aib_script_runs SET status=$2,error_message=$3,finished_at=$4,progress=$5,definition=NULL WHERE id=$1", run.ID, final, reason, now, run.Progress)
		activity = run
		return err
	})
	if err == nil {
		s.emitScriptRunActivity(activity)
		s.control.RunFinished()
	}
	return err
}

func (s *Store) SettleDeletedWorkerScripts(ctx context.Context, rt Runtime, worker string) error {
	rows, err := s.pg.Query(ctx, "SELECT id FROM aib_script_runs WHERE worker_machine_id=$1 AND status IN "+scriptActiveStates, worker)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err := s.finalizeStoppedScriptRun(ctx, rt, id); err != nil {
			return err
		}
	}
	s.slotsMu.Lock()
	delete(s.active, worker)
	s.slotsMu.Unlock()
	if len(ids) > 0 {
		s.Signal()
	}
	return nil
}

func (s *Store) SuspendMemberScripts(ctx context.Context, project, user string, machines []string) error {
	var canceled ScriptCanceledRuns
	err := pgx.BeginFunc(ctx, s.pg, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "UPDATE aib_scripts SET cron_enabled=false,next_fire_at=NULL,updated_at=$3 WHERE project_id=$1 AND authorized_by=$2 AND cron_enabled", project, user, s.now().UTC()); err != nil {
			return err
		}
		return s.CancelScripts(ctx, tx, &canceled, "project_id=$2 AND (triggered_by_user=$3 OR authorized_by=$3 OR machine_id=ANY($4) OR requested_machine=ANY($4))",
			"canceled", project, user, machines)
	})
	if err == nil {
		s.control.MemberSuspended(canceled)
		s.Signal()
	}
	return err
}
