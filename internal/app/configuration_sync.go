package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/ai-builder/controller/internal/api/controlhttp"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control/fleet"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

func (a *App) reconcileConfigurations(ctx context.Context, c Config, load controlhttp.LoadResourceSnapshot) error {
	rows, err := a.state.Query(ctx, `SELECT p.owner_id,p.record->'policy' FROM aib_cp_configuration_sync p
        JOIN aib_res_records r ON r.id=p.id AND r.record->>'ownerId'=p.owner_id
        WHERE p.record#>>'{policy,autoSync}'='true' ORDER BY p.id`)
	if err != nil {
		return err
	}
	type task struct {
		owner  string
		policy fleet.ConfigurationPolicy
	}
	tasks, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (task, error) {
		var t task
		err := row.Scan(&t.owner, &t.policy)
		return t, err
	})
	if err != nil {
		return err
	}
	now := c.Now()
	var failures error
	for _, t := range tasks {
		machines, err := a.control.Fleet.List(ctx, t.owner, now)
		if err != nil {
			failures = errors.Join(failures, err)
			continue
		}
		limit := 256
		for _, m := range machines {
			if m.OwnerID != t.owner || !m.Online || !m.ResourceSync {
				continue
			}
			for _, h := range m.Harnesses {
				if limit == 0 {
					break
				}
				if !h.Available || !t.policy.Matches(m.ID, h.ID) {
					continue
				}
				limit--
				err := a.reconcileConfiguration(ctx, c.PublicOrigin, load, m, h.ID, t.policy, now)
				var p *contract.Problem
				if err != nil && !errors.As(err, &p) {
					failures = errors.Join(failures, err)
				}
			}
		}
	}
	return failures
}

func (a *App) reconcileConfiguration(ctx context.Context, origin string, load controlhttp.LoadResourceSnapshot,
	m fleet.Machine, harness string, policy fleet.ConfigurationPolicy, now time.Time) error {
	repo := a.control.Fleet
	return pgutil.WithTransaction(ctx, a.state, func(ctx context.Context, tx pgx.Tx) error {
		snapshot, err := load(ctx, m.OwnerID, policy.ResourceID, m, origin)
		if err != nil {
			return err
		}
		if snapshot.Category != "mcp" && snapshot.Category != "skill" {
			return nil
		}
		current, err := repo.ConfigurationProgress(ctx, m.OwnerID, policy.ResourceID, m.ID, harness)
		if err != nil {
			return err
		}
		op := current.Latest
		sum := sha256.Sum256(snapshot.Content)
		hash := hex.EncodeToString(sum[:])
		spec := fleet.ResourceIntent{ResourceName: snapshot.Name, ResourceKind: snapshot.Kind, Filename: snapshot.Filename, ResourceVersion: snapshot.Version, ContentHash: hash}
		action, expires := "targets", now.Add(10*time.Minute)
		var secret []byte
		if op.InstanceID == m.InstanceID && op.PolicyVersion != nil && *op.PolicyVersion == policy.Version &&
			current.Spec.ResourceVersion == snapshot.Version && current.Spec.ContentHash == hash {
			if op.Status != "succeeded" || !current.Result.Supported || !op.ExpiresAt.After(now) {
				return nil
			}
			switch op.Action {
			case "targets":
				suffix := "-user-skills"
				if snapshot.Category == "mcp" {
					suffix = "-user-mcp"
				}
				for _, target := range current.Result.Targets {
					if strings.HasSuffix(target.ID, suffix) && slices.Contains(target.Scopes, "user") &&
						slices.Contains(target.Kinds, snapshot.Kind) && len(snapshot.Content) <= min(64<<10, target.MaxBytes) {
						spec.TargetID, spec.Scope = target.ID, "user"
						break
					}
				}
				if spec.TargetID == "" {
					return nil
				}
				action, secret = "preview", snapshot.Content
			case "preview":
				if !current.CanApply() || current.Result.CurrentHash == current.Result.ResultHash {
					return nil
				}
				spec.TargetID, spec.Scope = current.Spec.TargetID, current.Spec.Scope
				spec.ExpectedTargetHash, spec.ExpectedResultHash = current.Result.CurrentHash, current.Result.ResultHash
				spec.SourceOperationID = op.ID
				action, secret, expires = "apply", snapshot.Content, op.ExpiresAt
			default:
				return nil
			}
		}
		if spec.TargetID != "" {
			if err := pgutil.LockTransactionKey(ctx, tx, "config-target", m.ID+":"+spec.TargetID); err != nil {
				return err
			}
			var busy bool
			err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_fleet_sync_intents WHERE machine_id=$1
                AND record->>'targetId'=$2 AND status='pending' AND expires_at>$3 AND id<>$4)`, m.ID, spec.TargetID, now, op.ID).Scan(&busy)
			if err != nil || busy {
				return err
			}
		}
		raw, err := json.Marshal(spec)
		if err != nil {
			return err
		}
		key := fleet.SyncKey{Domain: fleet.ConfigurationSync, MachineID: m.ID, HarnessID: harness, ResourceID: policy.ResourceID, Purpose: "automatic"}
		_, _, changes, err := repo.QueueSync(ctx, m.OwnerID, fleet.SyncRequest{Key: key, InstanceID: m.InstanceID, ExpectedVersion: op.Version,
			PolicyVersion: &policy.Version, Action: action, Desired: raw, Secret: secret, ExpiresAt: expires}, now)
		if err == nil {
			pgutil.AfterCommit(ctx, func() { a.control.Publish(changes) })
		}
		return err
	})
}
