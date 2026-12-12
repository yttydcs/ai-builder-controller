package fleet

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

type ConfigurationDeployment struct {
	MachineID       string    `json:"machineId"`
	HarnessID       string    `json:"harnessId"`
	TargetID        string    `json:"targetId,omitempty"`
	Status          string    `json:"status"`
	ResourceVersion int64     `json:"resourceVersion,omitempty"`
	SyncedVersion   int64     `json:"syncedVersion,omitempty"`
	OperationID     string    `json:"operationId,omitempty"`
	PathLabel       string    `json:"pathLabel,omitempty"`
	Error           string    `json:"error,omitempty"`
	Warnings        []string  `json:"warnings,omitempty"`
	UpdatedAt       time.Time `json:"updatedAt"`
}

type ConfigurationProgress struct {
	Latest        SyncIntent
	Spec          ResourceIntent
	Result        ResourceResult
	Applied       ResourceResult
	SyncedVersion int64
}

func (r *Repository) ConfigurationProgress(ctx context.Context, owner, resource, machine, harness string) (ConfigurationProgress, error) {
	var p ConfigurationProgress
	q := pgutil.Executor(ctx, r.pool)
	var id string
	err := q.QueryRow(ctx, `SELECT id FROM aib_cp_fleet_sync_intents WHERE domain='configuration' AND owner_id=$1 AND resource_id=$2 AND machine_id=$3 AND harness_id=$4 ORDER BY version DESC LIMIT 1`, owner, resource, machine, harness).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return p, nil
	}
	if err != nil {
		return p, err
	}
	p.Latest, err = r.SyncOperation(ctx, owner, id)
	if err != nil {
		return p, err
	}
	if err := json.Unmarshal(p.Latest.Desired, &p.Spec); err != nil {
		return p, err
	}
	if len(p.Latest.Result) > 0 {
		if err := json.Unmarshal(p.Latest.Result, &p.Result); err != nil {
			return p, err
		}
	}
	if p.Spec.TargetID == "" {
		return p, nil
	}
	var sealed []byte
	err = q.QueryRow(ctx, `SELECT id, result_cipher, (record->>'resourceVersion')::bigint FROM aib_cp_fleet_sync_intents
        WHERE domain IN ('configuration','resource') AND owner_id=$1 AND resource_id=$2 AND machine_id=$3
        AND record->>'targetId'=$4 AND record->>'scope'=$5 AND status='succeeded' AND action IN ('apply','rollback')
        ORDER BY updated_at DESC LIMIT 1`, owner, resource, machine, p.Spec.TargetID, p.Spec.Scope).Scan(&id, &sealed, &p.SyncedVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return p, nil
	}
	if err != nil {
		return p, err
	}
	raw, err := r.openSecret("result:"+id, sealed)
	if err != nil {
		return p, err
	}
	return p, json.Unmarshal(raw, &p.Applied)
}

func (r *Repository) ConfigurationDeployments(ctx context.Context, owner string, p ConfigurationPolicy, now time.Time) ([]ConfigurationDeployment, error) {
	machines, err := r.List(ctx, owner, now)
	out := []ConfigurationDeployment{}
	if err != nil || p.Version == 0 {
		return out, err
	}
	for _, m := range machines {
		if m.OwnerID != owner || m.Revoked {
			continue
		}
		for _, h := range m.Harnesses {
			if !p.Matches(m.ID, h.ID) {
				continue
			}
			progress, err := r.ConfigurationProgress(ctx, owner, p.ResourceID, m.ID, h.ID)
			if err != nil {
				return nil, err
			}
			op, spec, result := progress.Latest, progress.Spec, progress.Result
			d := ConfigurationDeployment{MachineID: m.ID, HarnessID: h.ID, TargetID: spec.TargetID, Status: "pending",
				OperationID: op.ID, ResourceVersion: spec.ResourceVersion, SyncedVersion: progress.SyncedVersion,
				PathLabel: result.PathLabel, Warnings: result.Warnings, Error: op.Error, UpdatedAt: pTime(p, op)}
			switch {
			case !p.AutoSync:
				d.Status = "disabled"
			case !m.Online:
				d.Status = "offline"
			case !h.Available || !m.ResourceSync:
				d.Status = "unsupported"
			case op.PolicyVersion == nil || *op.PolicyVersion != p.Version || op.InstanceID != m.InstanceID:
			case op.Status == "pending" && !op.ExpiresAt.After(now) || op.Status == "failed":
				d.Status = "failed"
			case op.Status == "pending":
				d.Status = map[string]string{"targets": "discovering", "preview": "previewing", "apply": "applying"}[op.Action]
			case op.Status == "succeeded":
				switch {
				case !result.Supported:
					d.Status = "unsupported"
				case op.Action == "apply" || op.Action == "preview" && result.CurrentHash != "" && result.CurrentHash == result.ResultHash:
					d.Status, d.SyncedVersion = "synced", spec.ResourceVersion
				case op.Action == "preview" && !configurationCanApply(result, progress.Applied):
					d.Status, d.Error = "conflict", "The native configuration must be reviewed before it can be updated."
				}
			}
			out = append(out, d)
			if len(out) == 256 {
				return out, nil
			}
		}
	}
	return out, nil
}

func pTime(p ConfigurationPolicy, op SyncIntent) time.Time {
	if op.ID != "" {
		return op.CreatedAt
	}
	if p.UpdatedAt != nil {
		return *p.UpdatedAt
	}
	return time.Time{}
}

func configurationCanApply(preview, applied ResourceResult) bool {
	return preview.CanApply && syncHash(preview.CurrentHash) && syncHash(preview.ResultHash) &&
		(preview.SafeToAutoApply || preview.CurrentHash == "absent" || preview.CurrentHash == applied.AppliedHash)
}

func (p ConfigurationProgress) CanApply() bool { return configurationCanApply(p.Result, p.Applied) }
