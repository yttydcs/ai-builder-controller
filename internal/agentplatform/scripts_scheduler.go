package agentplatform

import (
	"context"
	"encoding/json"
	"log/slog"
	"maps"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

type scriptWorkspace struct {
	Cwd          string        `json:"cwd,omitempty"`
	LocationMode string        `json:"locationMode,omitempty"`
	RepoManifest *RepoManifest `json:"repoManifest,omitempty"`
}

func scriptMachineAllowed(st *state, d ScriptDetail, author, id string) bool {
	m := st.Machines[id]
	if m == nil || m.HiddenClusterID != "" || m.Machine.Revoked {
		return false
	}
	if d.ProjectID == "" {
		return m.Machine.OwnerID == d.OwnerID
	}
	if !editable(projectRole(st, author, d.ProjectID)) || projectRole(st, m.Machine.OwnerID, d.ProjectID) == "" {
		return false
	}
	for _, loc := range st.Locations {
		if loc.ProjectID == d.ProjectID && loc.MachineID == id {
			return true
		}
	}
	p := st.Projects[d.ProjectID]
	return p != nil && (p.Project.DefaultMachineID == id || m.Machine.OwnerID == author && manageable(projectRole(st, author, d.ProjectID)) && projectHasRepoManifest(p))
}

func scriptMachineWorkspace(st *state, d ScriptDetail, logical, worker *machineRecord) (scriptWorkspace, bool) {
	if d.ExecMode == "inline" {
		return scriptWorkspace{}, true
	}
	p := st.Projects[d.ProjectID]
	if p == nil {
		return scriptWorkspace{}, false
	}
	for _, id := range sortedKeys(st.Locations) {
		loc := st.Locations[id]
		if loc.ProjectID != d.ProjectID || loc.MachineID != logical.Machine.ID {
			continue
		}
		// Workers use their managed checkout. An attached directory on a
		// physical machine belongs to that machine only.
		if loc.Mode != "managed" && logical.Machine.Kind != "kubernetes_cluster" {
			if pathAllowed(loc.Cwd, worker.Machine) {
				return scriptWorkspace{Cwd: loc.Cwd, LocationMode: "attached", RepoManifest: p.Project.RepoManifest}, true
			}
			continue
		}
		if projectHasRepoManifest(p) && pathAllowed(loc.Cwd, worker.Machine) {
			return scriptWorkspace{Cwd: loc.Cwd, LocationMode: "managed", RepoManifest: p.Project.RepoManifest}, true
		}
	}
	if projectHasRepoManifest(p) {
		root := defaultManagedRoot(worker.Machine, d.ProjectID)
		if root != "" && pathAllowed(root, worker.Machine) {
			return scriptWorkspace{Cwd: root, LocationMode: "managed", RepoManifest: p.Project.RepoManifest}, true
		}
	}
	return scriptWorkspace{}, false
}

func scriptExecutorHasCapacity(limit, occupied int, bulk bool) bool {
	if bulk && limit > 1 {
		limit--
	}
	return occupied < limit
}

func (s *Server) pickScriptMachine(st *state, d ScriptDetail, run ScriptRun, bulk bool) (logical, worker *machineRecord) {
	ids := sortedKeys(st.Machines)
	if run.requestedMachine != "" {
		ids = []string{run.requestedMachine}
	} else if p := st.Projects[d.ProjectID]; p != nil && p.Project.DefaultMachineID != "" {
		defaultID := p.Project.DefaultMachineID
		ids = slices.DeleteFunc(ids, func(id string) bool { return id == defaultID })
		ids = append([]string{defaultID}, ids...)
	}
	var waiting *machineRecord
	for _, id := range ids {
		if !scriptMachineAllowed(st, d, run.authorizedBy, id) {
			continue
		}
		m := st.Machines[id]
		if run.requestedMachine == "" && scriptSensitive(st, d) && d.ProjectID != "" &&
			m.Machine.OwnerID != d.OwnerID && !manageable(projectRole(st, m.Machine.OwnerID, d.ProjectID)) {
			continue
		}
		if _, ok := scriptMachineWorkspace(st, d, m, m); !ok {
			continue
		}
		if m.Machine.Kind == "kubernetes_cluster" {
			if m.Machine.ClusterConfig == nil {
				continue
			}
			for _, workerID := range sortedKeys(st.Machines) {
				w := st.Machines[workerID]
				if w.HiddenClusterID != id || w.Draining || !w.Machine.ScriptExecution || !machineOnline(w.Machine, s.now()) ||
					w.CatalogProbeLease != nil || !scriptExecutorHasCapacity(w.Machine.Capacity, workerLiveSessions(st, workerID)+s.scriptActiveSlots(workerID), bulk) {
					continue
				}
				if _, ok := scriptMachineWorkspace(st, d, m, w); ok {
					return m, w
				}
			}
			if waiting == nil && (run.requestedMachine != "" || s.machineAvailable(st, m.Machine)) {
				waiting = m
			}
			continue
		}
		if !m.Machine.ScriptExecution || m.Draining {
			continue
		}
		if machineOnline(m.Machine, s.now()) &&
			scriptExecutorHasCapacity(m.Machine.Capacity, occupiedSessionSlots(st, id)+s.scriptActiveSlots(id), bulk) {
			return m, m
		}
		if waiting == nil {
			waiting = m
		}
	}
	return waiting, nil
}

func (s *Server) startScriptScheduler() {
	if s.scripts == nil {
		return
	}
	d := s.scripts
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
			err := s.advanceScripts(attempt)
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

func (s *Server) fireDueScripts(ctx context.Context, st *state) error {
	var canceled scriptCanceledRuns
	err := pgx.BeginFunc(ctx, s.scripts.pg, func(tx pgx.Tx) error {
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
			run := ScriptRun{TriggeredByUser: d.AuthorizedBy, ownerID: d.OwnerID, authorizedBy: d.AuthorizedBy, ProjectID: d.ProjectID}
			next, parseErr := nextScriptFire(d.CronExpr, d.CronTZ, now)
			if parseErr != nil || !scriptRunAuthority(st, run) {
				if _, err := tx.Exec(ctx, "UPDATE aib_scripts SET cron_enabled=false,next_fire_at=NULL WHERE id=$1", d.ID); err != nil {
					return err
				}
				continue
			}
			if _, err := s.enqueueScript(ctx, tx, d, scriptRunInput{}, scriptRunOrigin{user: d.AuthorizedBy, kind: "cron"}, "", "", &canceled); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, "UPDATE aib_scripts SET next_fire_at=$2 WHERE id=$1", d.ID, next); err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil {
		canceled.emit(s)
	}
	return err
}

type scriptReservation struct {
	id, script, project, user, authority, owner, logical, worker, instance, status string
	deadline                                                                       *time.Time
	payloadSent                                                                    bool
	bulk                                                                           bool
}

func (s *Server) scriptReservations(ctx context.Context) ([]scriptReservation, error) {
	rows, err := s.scripts.pg.Query(ctx, `SELECT id,script_id,project_id,triggered_by_user,authorized_by,owner_id,
		machine_id,worker_machine_id,instance_id,status,deadline_at,payload_sent,`+scriptRunBulkPredicate+` FROM aib_script_runs WHERE status IN `+scriptActiveStates)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (r scriptReservation, err error) {
		err = row.Scan(&r.id, &r.script, &r.project, &r.user, &r.authority, &r.owner, &r.logical, &r.worker, &r.instance, &r.status, &r.deadline, &r.payloadSent, &r.bulk)
		return
	})
}

func (s *Server) restoreScriptReservations(ctx context.Context) error {
	if s.scripts == nil {
		return nil
	}
	rows, err := s.scriptReservations(ctx)
	if err != nil {
		return err
	}
	for _, r := range rows {
		s.scripts.active[r.worker]++
	}
	return nil
}

func (s *Server) advanceScripts(ctx context.Context) error {
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	st := &s.store.state
	d := s.scripts
	if err := s.fireDueScripts(ctx, st); err != nil {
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
		w := st.Machines[r.worker]
		lost := w == nil || w.Machine.Revoked || w.Machine.InstanceID != r.instance
		provenStopped := w != nil && w.PodDeleted
		if w == nil {
			// A cluster worker record is only pruned after its Pod is gone.
			logical := st.Machines[r.logical]
			provenStopped = logical != nil && logical.Machine.Kind == "kubernetes_cluster"
		}
		if provenStopped || lost && !r.payloadSent {
			if err := s.finalizeStoppedScriptRun(ctx, st, r.id); err != nil {
				return err
			}
			continue
		}
		active[r.worker]++
		byScript[r.script]++
		if r.bulk {
			bulkByScript[r.script]++
		}
		authorized := scriptRunAuthority(st, ScriptRun{ProjectID: r.project, TriggeredByUser: r.user, ownerID: r.owner, authorizedBy: r.authority}) &&
			scriptMachineAllowed(st, ScriptDetail{OwnerID: r.owner, ProjectID: r.project}, r.authority, r.logical)
		if r.status != "canceling" && (lost || !authorized || r.deadline != nil && !now.Before(*r.deadline)) {
			reason := "canceled"
			if !lost && authorized {
				reason = "timed_out"
			}
			if err = s.cancelScripts(ctx, d.pg, nil, "id=$2", reason, r.id); err != nil {
				return err
			}
		}
	}
	d.active = active
	rows, err := d.pg.Query(ctx, "SELECT "+scriptRunFields+` FROM (
		SELECT DISTINCT ON(script_id) * FROM aib_script_runs WHERE status='queued' ORDER BY script_id,queue_priority DESC,enqueue_seq
	) head ORDER BY queue_priority DESC,enqueue_seq`)
	if err != nil {
		return err
	}
	queued, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (ScriptRun, error) { return scanScriptRun(r) })
	if err != nil {
		return err
	}
	waiting := map[string]int{}
	for _, r := range queued {
		if !scriptRunAuthority(st, r) {
			var canceled scriptCanceledRuns
			if err = s.cancelScripts(ctx, d.pg, &canceled, "id=$2", "canceled", r.ID); err != nil {
				return err
			}
			canceled.emit(s)
			continue
		}
		var def ScriptDetail
		if err = json.Unmarshal(r.definition, &def); err != nil {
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
		logical, worker := s.pickScriptMachine(st, def, r, bulk)
		if logical == nil {
			continue
		}
		if worker == nil {
			waiting[logical.Machine.ID]++
			if r.MachineID != logical.Machine.ID {
				if _, err = d.pg.Exec(ctx, "UPDATE aib_script_runs SET machine_id=$2,machine_name=$3 WHERE id=$1 AND status='queued'", r.ID, logical.Machine.ID, logical.Machine.Name); err != nil {
					return err
				}
			}
			continue
		}
		deadline := now.Add(time.Duration(def.TimeoutSeconds) * time.Second)
		tag, err := d.pg.Exec(ctx, `UPDATE aib_script_runs SET status='starting',machine_id=$2,worker_machine_id=$3,machine_name=$4,
			instance_id=$5,dispatched_at=$6,deadline_at=$7 WHERE id=$1 AND status='queued'`,
			r.ID, logical.Machine.ID, worker.Machine.ID, logical.Machine.Name, worker.Machine.InstanceID, now, deadline)
		if err != nil {
			return err
		}
		if tag.RowsAffected() > 0 {
			active[worker.Machine.ID]++
			byScript[r.ScriptID]++
			if bulk {
				bulkByScript[r.ScriptID]++
			}
			worker.LastActiveAt = now
		}
	}
	if !maps.Equal(waiting, d.waiting) {
		s.triggerClusterReconcile("")
	}
	d.waiting = waiting
	return nil
}

func (s *Server) finalizeStoppedScriptRun(ctx context.Context, st *state, id string) error {
	var activity ScriptRun
	err := pgx.BeginFunc(ctx, s.scripts.pg, func(tx pgx.Tx) error {
		run, err := loadScriptRun(ctx, tx, id, true)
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
		if err := s.emitScriptFailure(ctx, tx, st, run, final, reason); err != nil {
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
		if s.messages != nil {
			s.messages.signal()
		}
	}
	return err
}

func (s *Server) settleDeletedWorkerScripts(ctx context.Context, st *state, worker string) error {
	if s.scripts == nil {
		return nil
	}
	rows, err := s.scripts.pg.Query(ctx, "SELECT id FROM aib_script_runs WHERE worker_machine_id=$1 AND status IN "+scriptActiveStates, worker)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err := s.finalizeStoppedScriptRun(ctx, st, id); err != nil {
			return err
		}
	}
	delete(s.scripts.active, worker)
	if len(ids) > 0 {
		s.scripts.signal()
	}
	return nil
}

func (s *Server) suspendMemberScripts(ctx context.Context, st *state, project, user string) error {
	if s.scripts == nil {
		return nil
	}
	machines := map[string]bool{}
	for id, m := range st.Machines {
		if m.Machine.OwnerID == user {
			machines[id] = true
		}
	}
	var canceled scriptCanceledRuns
	err := pgx.BeginFunc(ctx, s.scripts.pg, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "UPDATE aib_scripts SET cron_enabled=false,next_fire_at=NULL,version=version+1,updated_at=$3 WHERE project_id=$1 AND authorized_by=$2 AND cron_enabled", project, user, s.now().UTC()); err != nil {
			return err
		}
		return s.cancelScripts(ctx, tx, &canceled, "project_id=$2 AND (triggered_by_user=$3 OR authorized_by=$3 OR machine_id=ANY($4) OR requested_machine=ANY($4))",
			"canceled", project, user, sortedKeys(machines))
	})
	if err == nil {
		canceled.emit(s)
		s.scripts.signal()
	}
	return err
}
