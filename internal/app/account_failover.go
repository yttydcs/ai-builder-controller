package app

import (
	"context"
	"errors"
	"time"

	"github.com/ai-builder/controller/internal/capabilities/resources"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control/fleet"
	"github.com/ai-builder/controller/internal/control/sessions"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

const continueAfterAccountSwitch = "刚才执行途中因上游账号配额或认证限制中断，平台已自动切换新账号并恢复当前原生线程。请结合当前线程上下文与工作区实际状态，直接继续完成刚才未收尾的任务，不要重复已完成的操作。"

func (a *App) reconcileAccountFailures(ctx context.Context, c Config) error {
	rows, err := a.state.Query(ctx, `SELECT command_id FROM aib_cp_account_failures WHERE NOT handled ORDER BY created_at,command_id LIMIT 32`)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	var failures error
	for _, id := range ids {
		err := a.switchFailedAccount(ctx, c, id)
		var problem *contract.Problem
		if errors.As(err, &problem) && problem.Status < 500 {
			if problem.Code == "VERSION_CONFLICT" || problem.Code == "ACCOUNT_BINDING_CHANGED" {
				continue
			}
			_, err = a.state.Exec(ctx, `UPDATE aib_cp_account_failures SET handled=true WHERE command_id=$1`, id)
		}
		failures = errors.Join(failures, err)
	}
	return failures
}

func (a *App) switchFailedAccount(ctx context.Context, c Config, id string) error {
	resourcesDB := a.resources
	resourcesDB.Lock()
	defer resourcesDB.Unlock()
	now := c.Now()
	return pgutil.WithTransaction(ctx, a.state, func(ctx context.Context, tx pgx.Tx) error {
		var sessionID, machine, instance, harness, project, sessionOwner, machineOwner, nativeID, kind string
		var epoch, retry int64
		var progress bool
		var command sessions.Command
		var attempt int
		var created time.Time
		err := tx.QueryRow(ctx, `SELECT f.session_id,f.machine_id,f.instance_id,f.execution_epoch,f.turn_had_progress,f.kind,f.retry_after_seconds,
            s.harness_id,s.project_id,s.owner_id,m.owner_id,coalesce(s.meta#>>'{session,nativeSessionId}',''),c.record->'command',f.created_at,
            (SELECT count(*) FROM aib_cp_account_failures x WHERE x.session_id=f.session_id AND x.created_at>f.created_at-interval '10 minutes'
            AND x.created_at<=f.created_at)
            FROM aib_cp_account_failures f JOIN aib_cp_sessions s ON s.id=f.session_id
            JOIN aib_cp_machines m ON m.id=f.machine_id JOIN aib_cp_commands c ON c.id=f.command_id
            WHERE f.command_id=$1 AND NOT f.handled FOR UPDATE OF f`, id).Scan(&sessionID, &machine, &instance, &epoch, &progress, &kind, &retry,
			&harness, &project, &sessionOwner, &machineOwner, &nativeID, &command, &created, &attempt)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		deferMark := func() error {
			_, err := tx.Exec(ctx, `UPDATE aib_cp_account_failures SET handled=true WHERE command_id=$1`, id)
			return err
		}
		if attempt > 3 || !created.Add(5*time.Minute).After(now) || progress && nativeID == "" {
			return deferMark()
		}
		if project != "" {
			if err := lockMessagingScope(ctx, tx, sessionOwner, "project", project); err != nil {
				return err
			}
			if sessionOwner != machineOwner {
				if err := lockMessagingScope(ctx, tx, machineOwner, "project", project); err != nil {
					return err
				}
			}
		} else if sessionOwner != machineOwner {
			return deferMark()
		}
		var newer bool
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_commands n JOIN aib_cp_commands c ON c.id=$1
            WHERE n.session_id=c.session_id AND n.ord>c.ord AND n.kind IN ('open','message','close') AND NOT n.retired)`, id).Scan(&newer)
		if err != nil || newer {
			if err != nil {
				return err
			}
			return deferMark()
		}
		node, err := a.control.Fleet.Machine(ctx, machineOwner, machine, now)
		if err != nil {
			return err
		}
		if node.InstanceID != instance || !node.AccountSync {
			return deferMark()
		}
		if !node.Online {
			return nil
		}
		var resume bool
		for _, h := range node.Harnesses {
			if h.ID == harness {
				resume = h.Capabilities.Resume
				break
			}
		}
		if nativeID != "" && !resume {
			return deferMark()
		}
		binding, err := a.control.Fleet.Binding(ctx, machineOwner, machine, harness, "default")
		if err != nil {
			return err
		}
		pool, err := resources.OwnedAccountPool(resourcesDB.Current(), machineOwner, binding.PoolID)
		if err != nil || !pool.AutoFailover || binding.AccountID == "" {
			return deferMark()
		}
		var busy bool
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_sessions WHERE coalesce(worker_machine_id,machine_id)=$1
            AND harness_id=$2 AND id<>$3 AND status IN ('opening','running','waiting_permission','closing') AND archived_at IS NULL)`,
			machine, harness, sessionID).Scan(&busy)
		if err != nil || busy {
			return err
		}
		key := fleet.SyncKey{Domain: fleet.AccountSync, MachineID: machine, HarnessID: harness, Purpose: "default"}
		target, err := a.control.Fleet.SyncState(ctx, machineOwner, key)
		if err != nil {
			return err
		}
		if target.PendingCommandID != "" {
			return nil
		}
		var in sessions.AccountSwitch
		in.SessionID, in.ExpectedEpoch, in.FailedCommandID = sessionID, epoch, id
		if node.AIBRuntime {
			in.RuntimeEndpoint = node.ControllerURL
			if in.RuntimeEndpoint == "" {
				in.RuntimeEndpoint = c.PublicOrigin
			}
		}
		in.ResumePayload = command.Payload
		if command.Type == "message" {
			in.Continuation = command.Payload
			if progress {
				in.Continuation = map[string]any{"text": continueAfterAccountSwitch, "controllerMessage": true}
				for _, k := range []string{"modelId", "configOptions", "autoApprove"} {
					if value, ok := command.Payload[k]; ok {
						in.Continuation[k] = value
					}
				}
			}
			err = tx.QueryRow(ctx, `SELECT record#>'{command,payload}' FROM aib_cp_commands WHERE session_id=$1 AND kind='open'
                AND session_epoch=$2 ORDER BY ord DESC LIMIT 1`, sessionID, epoch).Scan(&in.ResumePayload)
			if err != nil {
				return err
			}
		}
		if nativeID != "" {
			in.ResumePayload["resumeSessionId"] = nativeID
			delete(in.ResumePayload, "worktree")
			delete(in.ResumePayload, "worktreeIfGit")
		}
		failed := resourcesDB.Current().Records[binding.AccountID]
		if failed.Subscription == nil || failed.OwnerID != machineOwner {
			return deferMark()
		}
		req := fleet.AccountRequest{MachineID: machine, HarnessID: harness, InstanceID: instance, Purpose: "default", PoolID: pool.ID,
			Action: "push", Mode: "replace", Vendor: pool.Provider, ExpectedVersion: target.DesiredVersion,
			ExpectedBindingVersion: binding.Version, ExcludedAccounts: []string{binding.AccountID}, ExpiresAt: now.Add(10 * time.Minute)}
		_, err = a.control.QueueAccountSwitch(ctx, machineOwner, req, in, func(ctx context.Context, tx pgx.Tx, input fleet.PoolRequest) (fleet.AccountSelection, error) {
			return a.selectPoolAccount(ctx, tx, resourcesDB, input, now)
		}, now)
		if err != nil {
			return err
		}
		health := resources.AccountHealthState{Status: "auth_invalid", LastFailureKind: kind, LastFailedAt: &now}
		if kind == "quota_exhausted" {
			basedOn := now.Add(time.Duration(pool.CooldownMinutes) * time.Minute)
			if retry > 0 {
				basedOn = now.Add(time.Duration(retry) * time.Second)
			} else if reset := resources.FutureQuotaReset(failed.Subscription.LastQuota, now, true); reset != nil {
				basedOn = *reset
			}
			health.Status, health.CooldownUntil = "cooldown", &basedOn
		}
		if err := resourcesDB.RecordAccountHealthTx(ctx, tx, binding.AccountID, health, now); err != nil {
			return err
		}
		return deferMark()
	})
}
