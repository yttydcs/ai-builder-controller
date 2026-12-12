package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/api/controlhttp"
	"github.com/ai-builder/controller/internal/api/resourceshttp"
	"github.com/ai-builder/controller/internal/capabilities/resources"
	"github.com/ai-builder/controller/internal/control/fleet"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

func (a *App) registerPools(c Config, h *controlhttp.Handler, r api.Registrar, inventory *resources.Store, adapter *resourceshttp.Handler) {
	endpoint := func(write bool, dispatch func(resourceshttp.PoolScope, *http.Request, []byte) (int, any, error)) controlhttp.Endpoint {
		return func(req *http.Request, actor controlhttp.Actor, raw []byte) (int, any, error) {
			ctx, user := req.Context(), actor.Principal.UserID
			db := pgutil.Executor(ctx, a.state)
			rows, err := db.Query(ctx, `SELECT b.account_id,b.machine_id,coalesce(m.record#>>'{machine,name}',''),b.harness_id,
				EXISTS(SELECT 1 FROM aib_cp_sessions s WHERE coalesce(nullif(s.worker_machine_id,''),s.machine_id)=b.machine_id AND s.harness_id=b.harness_id
					AND s.status IN('opening','running','waiting_permission','closing') AND s.archived_at IS NULL)
				FROM aib_cp_account_bindings b JOIN aib_cp_machines m ON m.id=b.machine_id
				WHERE b.owner_id=$1 AND b.account_id<>'' AND NOT m.revoked ORDER BY b.machine_id,b.harness_id`, user)
			if err != nil {
				return 0, nil, err
			}
			byAccount := make(map[string][]resourceshttp.AccountLeaseRef)
			for rows.Next() {
				var id string
				var lease resourceshttp.AccountLeaseRef
				if err := rows.Scan(&id, &lease.MachineID, &lease.MachineName, &lease.HarnessID, &lease.Busy); err != nil {
					rows.Close()
					return 0, nil, err
				}
				byAccount[id] = append(byAccount[id], lease)
			}
			if err := rows.Err(); err != nil {
				return 0, nil, err
			}
			scope := resourceshttp.PoolScope{Owner: user, Leases: func(_, id string) []resourceshttp.AccountLeaseRef {
				if v := byAccount[id]; v != nil {
					return v
				}
				return []resourceshttp.AccountLeaseRef{}
			}}
			if write {
				tx := pgutil.CurrentTransaction(ctx, a.state)
				scope.Commit = func(next resources.State) error { return inventory.SaveInTransaction(ctx, tx, next) }
				scope.ClearReferences = func(id string) error {
					now := c.Now()
					_, err := tx.Exec(ctx, `WITH ended AS (
						UPDATE aib_cp_fleet_sync_intents SET status='superseded',secret=NULL,updated_at=$3
						WHERE owner_id=$1 AND record->>'poolId'=$2 AND domain='account' AND status='pending' RETURNING id
					), retired AS (
						UPDATE aib_cp_commands SET retired=true,updated_at=$3 WHERE id IN(SELECT id FROM ended) RETURNING id
					), cleared AS (
						UPDATE aib_cp_fleet_sync_targets SET pending_command_id=NULL,updated_at=$3 WHERE pending_command_id IN(SELECT id FROM retired)
					) UPDATE aib_cp_account_bindings SET pool_id='',updated_at=$3 WHERE owner_id=$1 AND pool_id=$2`, user, id, now)
					return err
				}
			}
			return dispatch(scope, req, raw)
		}
	}
	h.RegisterAccountPools(r, controlhttp.AccountPoolPorts{
		Lock: func() func() { inventory.Lock(); return inventory.Unlock },
		List: endpoint(false, adapter.ListAccountPools), Create: endpoint(true, adapter.CreateAccountPool),
		Patch: endpoint(true, adapter.PatchAccountPool), Delete: endpoint(true, adapter.DeleteAccountPool), Reset: endpoint(true, adapter.ResetPoolHealth),
		Provider: func(_ context.Context, user, id string) (string, error) {
			pool, err := resources.OwnedAccountPool(inventory.Current(), user, id)
			return pool.Provider, err
		},
		Select: func(ctx context.Context, tx pgx.Tx, request fleet.PoolRequest) (fleet.AccountSelection, error) {
			return a.selectPoolAccount(ctx, tx, inventory, request, c.Now())
		},
	})
}

func (a *App) selectPoolAccount(ctx context.Context, tx pgx.Tx, inventory *resources.Store, request fleet.PoolRequest, now time.Time) (fleet.AccountSelection, error) {
	current := inventory.Current()
	pool, err := resources.OwnedAccountPool(current, request.OwnerID, request.PoolID)
	if err != nil {
		return fleet.AccountSelection{}, err
	}
	cursor := pool.RoundRobinCursor
	var queryErr error
	selected := resources.SelectPoolCandidate(&pool, now, func(id string) (resources.PoolCandidate, bool) {
		rec := current.Records[id]
		if queryErr != nil || rec.OwnerID != request.OwnerID || rec.Subscription == nil || rec.Subscription.Provider != pool.Provider ||
			!rec.Subscription.HasPayload || slices.Contains(request.ExcludedAccounts, id) || !resources.AccountHealthy(current.AccountHealth[id], now) {
			return resources.PoolCandidate{}, false
		}
		var quota resources.AccountQuotaSummary
		err := tx.QueryRow(ctx, `SELECT q.record||jsonb_build_object('quotaStatus','available','machineId',q.machine_id)
			FROM aib_cp_account_quota q JOIN aib_cp_account_bindings b USING(machine_id,harness_id,purpose)
			WHERE b.account_id=$1 AND q.payload_hash=$2 AND q.record->>'bindingGeneration'=b.record->>'bindingGeneration'
			ORDER BY q.observed_at DESC LIMIT 1`, id, rec.Subscription.PayloadHash).Scan(&quota)
		latest := rec.Subscription.LastQuota
		if err == nil {
			latest = &quota
		} else if !errors.Is(err, pgx.ErrNoRows) {
			queryErr = err
			return resources.PoolCandidate{}, false
		}
		if resources.QuotaExhausted(latest, now) {
			return resources.PoolCandidate{}, false
		}
		var busy bool
		queryErr = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_account_bindings b
			WHERE b.account_id=$1 AND (b.machine_id,b.harness_id)<>($2,$3) AND (
				EXISTS(SELECT 1 FROM aib_cp_sessions s
					WHERE coalesce(s.worker_machine_id,s.machine_id)=b.machine_id AND s.harness_id=b.harness_id
					AND s.archived_at IS NULL AND s.status IN('opening','idle','running','waiting_permission','closing')
					AND NOT coalesce((s.meta->>'hibernated')::bool,false))
				OR EXISTS(SELECT 1 FROM aib_cp_cluster_workers w JOIN aib_cp_machines m ON m.id=w.machine_id
					JOIN aib_cp_fleet_sync_intents used ON used.id=b.record->>'bindingGeneration' AND used.instance_id=m.instance_id
					WHERE w.machine_id=b.machine_id AND w.phase='ready' AND NOT m.revoked AND used.status='succeeded'
					AND EXISTS(SELECT 1 FROM aib_cp_cluster_session_queue q WHERE q.cluster_id=w.cluster_id))))
			OR EXISTS(SELECT 1 FROM aib_cp_fleet_sync_intents i WHERE i.domain='account' AND i.status='pending' AND i.expires_at>$4
				AND i.record->>'accountId'=$1 AND (i.machine_id,i.harness_id)<>($2,$3))`, id, request.MachineID, request.HarnessID, now).Scan(&busy)
		return resources.PoolCandidate{Busy: busy, Quota: latest}, queryErr == nil
	})
	if queryErr != nil {
		return fleet.AccountSelection{}, queryErr
	}
	if selected == "" {
		return fleet.AccountSelection{}, nil
	}
	rec := current.Records[selected]
	content, err := inventory.ReadInventoryContent(rec)
	if err != nil {
		return fleet.AccountSelection{}, err
	}
	raw, err := json.Marshal(content.AccountPayload)
	if err != nil {
		return fleet.AccountSelection{}, err
	}
	hash := sha256.Sum256(raw)
	if cursor != pool.RoundRobinCursor {
		next := resources.CloneState(current)
		next.AccountPools[pool.ID] = pool
		if err := inventory.SaveInTransaction(ctx, tx, next); err != nil {
			return fleet.AccountSelection{}, err
		}
	}
	return fleet.AccountSelection{AccountID: rec.ID, AccountVersion: int64(rec.Version), Vendor: pool.Provider, PayloadHash: hex.EncodeToString(hash[:]), Secret: raw}, nil
}
