package app

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/ai-builder/controller/internal/capabilities/resources"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control/fleet"
	"github.com/ai-builder/controller/internal/control/sessions"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

func (a *App) dispatchClusterSessions(ctx context.Context, now time.Time) error {
	a.resources.Lock()
	defer a.resources.Unlock()
	return a.control.DispatchClusterSessions(ctx, a.prepareClusterAccount, now)
}

func (a *App) prepareClusterAccount(ctx context.Context, tx pgx.Tx, w sessions.ClusterOpen, m fleet.Machine, now time.Time) (bool, error) {
	vendor := fleet.AccountVendor(m, w.HarnessID)
	if vendor == "" {
		return true, nil
	}
	var poolID string
	if w.ProjectID != "" {
		var configured string
		err := tx.QueryRow(ctx, `SELECT coalesce(record#>>ARRAY['accountPoolIds',$2],'') FROM aib_cp_projects WHERE id=$1 FOR SHARE`, w.ProjectID, vendor).Scan(&configured)
		if err != nil {
			return false, err
		}
		if configured != "" {
			var role string
			err := tx.QueryRow(ctx, `SELECT role FROM aib_cp_project_members WHERE project_id=$1 AND user_id=$2 FOR SHARE`, w.ProjectID, m.OwnerID).Scan(&role)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return false, err
			}
			if role == "owner" || role == "admin" {
				poolID = configured
			}
		}
	}
	if poolID == "" {
		if err := tx.QueryRow(ctx, `SELECT coalesce(record#>>ARRAY['machine','clusterConfig','accountPoolIds',$2],'')
            FROM aib_cp_machines WHERE id=$1 AND owner_id=$3 AND NOT revoked`, w.ClusterID, vendor, m.OwnerID).Scan(&poolID); err != nil {
			return false, err
		}
	}
	if poolID == "" {
		return true, nil
	}
	inventory := a.resources
	state := inventory.Current()
	pool, err := resources.OwnedAccountPool(state, m.OwnerID, poolID)
	if err != nil {
		return false, err
	}
	if pool.Provider != vendor || !m.AccountSync {
		return false, contract.NewProblem(409, "ACCOUNT_POOL_UNAVAILABLE", "The cluster account pool does not match the Worker Harness.")
	}
	repo := a.control.Fleet
	binding, err := repo.Binding(ctx, m.OwnerID, m.ID, w.HarnessID, "default")
	if err != nil {
		return false, err
	}
	if binding.PoolID == poolID && slices.Contains(pool.AccountIDs, binding.AccountID) {
		rec := state.Records[binding.AccountID]
		if rec.Subscription != nil && rec.Subscription.HasPayload && rec.OwnerID == m.OwnerID && int64(rec.Version) == binding.AccountVersion &&
			rec.Subscription.PayloadHash == binding.PayloadHash && resources.AccountHealthy(state.AccountHealth[rec.ID], now) &&
			!resources.QuotaExhausted(rec.Subscription.LastQuota, now) {
			var current bool
			err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_account_bindings b JOIN aib_cp_fleet_sync_intents i
                ON i.id=b.record->>'bindingGeneration' WHERE b.machine_id=$1 AND b.harness_id=$2 AND b.purpose='default'
                AND i.instance_id=$3 AND i.status='succeeded')`, m.ID, w.HarnessID, m.InstanceID).Scan(&current)
			if err != nil || current {
				return current, err
			}
		}
	}
	key := fleet.SyncKey{Domain: fleet.AccountSync, MachineID: m.ID, HarnessID: w.HarnessID, Purpose: "default"}
	target, err := repo.SyncState(ctx, m.OwnerID, key)
	var issue *contract.Problem
	if err != nil && (!errors.As(err, &issue) || issue.Status != 404) {
		return false, err
	}
	_, _, changes, err := repo.QueuePoolFailover(ctx, m.OwnerID, fleet.AccountRequest{MachineID: m.ID, HarnessID: w.HarnessID,
		Purpose: "default", InstanceID: m.InstanceID, PoolID: poolID, Action: "push", Mode: "replace", Vendor: vendor,
		ExpectedVersion: target.DesiredVersion, ExpectedBindingVersion: binding.Version, ExpiresAt: now.Add(10 * time.Minute)},
		func(ctx context.Context, tx pgx.Tx, request fleet.PoolRequest) (fleet.AccountSelection, error) {
			return a.selectPoolAccount(ctx, tx, inventory, request, now)
		}, now)
	if err != nil {
		if errors.As(err, &issue) && issue.Code == "ACCOUNT_UNAVAILABLE" {
			return false, nil
		}
		return false, err
	}
	pgutil.AfterCommit(ctx, func() { a.control.Publish(changes) })
	return false, nil
}
