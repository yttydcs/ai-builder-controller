package fleet

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

type ConfigurationHarness struct {
	MachineID string `json:"machineId"`
	HarnessID string `json:"harnessId"`
}

type ConfigurationPolicy struct {
	ResourceID string                 `json:"resourceId"`
	Version    int64                  `json:"version"`
	AutoSync   bool                   `json:"autoSync"`
	Scope      string                 `json:"scope"`
	MachineIDs []string               `json:"machineIds"`
	Harnesses  []ConfigurationHarness `json:"harnesses"`
	UpdatedAt  *time.Time             `json:"updatedAt,omitempty"`
}

// ResourceAuthorization rechecks the authorized configuration in the same
// transaction as the policy write.
type ResourceAuthorization func(context.Context, pgx.Tx, string, string) error

func (r *Repository) SetConfigurationPolicy(ctx context.Context, owner string, p ConfigurationPolicy, authorize ResourceAuthorization, now time.Time) (ConfigurationPolicy, contract.CommittedChanges, error) {
	if !contract.EntityID(p.ResourceID).Valid() || p.Version < 0 || p.Version >= maxVersion ||
		len(p.MachineIDs)+len(p.Harnesses) > 256 || p.Scope != "all" && p.Scope != "machines" && p.Scope != "harnesses" {
		return ConfigurationPolicy{}, nil, invalid("Invalid configuration synchronization policy.")
	}
	for _, id := range p.MachineIDs {
		if !contract.EntityID(id).Valid() {
			return ConfigurationPolicy{}, nil, invalid("Invalid configuration machine ID.")
		}
	}
	for _, h := range p.Harnesses {
		if !contract.EntityID(h.MachineID).Valid() || !contract.EntityID(h.HarnessID).Valid() {
			return ConfigurationPolicy{}, nil, invalid("Invalid configuration harness target.")
		}
	}
	expected := p.Version
	p.Version++
	p.UpdatedAt = &now
	p.MachineIDs, p.Harnesses = nonNil(p.MachineIDs), nonNil(p.Harnesses)
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		if err := authorize(ctx, tx, owner, p.ResourceID); err != nil {
			return err
		}
		if expected == 0 {
			_, err := tx.Exec(ctx, `INSERT INTO aib_cp_configuration_sync(id,owner_id,version,record,updated_at)
                VALUES($1,$2,0,'{}',$3) ON CONFLICT(id) DO NOTHING`, p.ResourceID, owner, now)
			if err != nil {
				return err
			}
		}
		tag, err := tx.Exec(ctx, `UPDATE aib_cp_configuration_sync SET version=$3,record=jsonb_build_object('policy',$4::jsonb),
            updated_at=$5 WHERE id=$1 AND owner_id=$2 AND version=$6`, p.ResourceID, owner, p.Version, p, now, expected)
		if err == nil && tag.RowsAffected() == 0 {
			return conflict("VERSION_CONFLICT", "Configuration policy changed.")
		}
		return err
	})
	if err != nil {
		return ConfigurationPolicy{}, nil, err
	}
	return p, changes("", "configuration_policy", p.ResourceID), nil
}

func (r *Repository) ConfigurationPolicy(ctx context.Context, owner, resource string) (ConfigurationPolicy, error) {
	var p ConfigurationPolicy
	err := pgutil.Executor(ctx, r.pool).QueryRow(ctx, `SELECT record->'policy' FROM aib_cp_configuration_sync WHERE id=$1 AND owner_id=$2`, resource, owner).Scan(&p)
	if errors.Is(err, pgx.ErrNoRows) {
		return ConfigurationPolicy{ResourceID: resource, Scope: "all", MachineIDs: []string{}, Harnesses: []ConfigurationHarness{}}, nil
	}
	return p, err
}

func checkConfigurationPolicy(ctx context.Context, tx pgx.Tx, m Machine, req SyncRequest) error {
	if req.PolicyVersion == nil {
		return nil
	}
	var p ConfigurationPolicy
	err := tx.QueryRow(ctx, `SELECT record->'policy' FROM aib_cp_configuration_sync WHERE id=$1 AND owner_id=$2 AND version=$3 FOR SHARE`,
		req.Key.ResourceID, m.OwnerID, *req.PolicyVersion).Scan(&p)
	if errors.Is(err, pgx.ErrNoRows) {
		return staleACK()
	}
	if err != nil {
		return err
	}
	if !p.AutoSync || !p.Matches(m.ID, req.Key.HarnessID) {
		return staleACK()
	}
	return nil
}

func (p ConfigurationPolicy) Matches(machine, harness string) bool {
	return p.Scope == "all" || p.Scope == "machines" && slices.Contains(p.MachineIDs, machine) ||
		p.Scope == "harnesses" && slices.Contains(p.Harnesses, ConfigurationHarness{MachineID: machine, HarnessID: harness})
}

type ResourceIntent struct {
	TargetID           string `json:"targetId,omitempty"`
	Scope              string `json:"scope,omitempty"`
	ResourceVersion    int64  `json:"resourceVersion,omitempty"`
	ContentHash        string `json:"contentHash,omitempty"`
	ResourceName       string `json:"resourceName,omitempty"`
	ResourceKind       string `json:"resourceKind,omitempty"`
	Filename           string `json:"filename,omitempty"`
	ExpectedTargetHash string `json:"expectedTargetHash,omitempty"`
	ExpectedResultHash string `json:"expectedResultHash,omitempty"`
	SourceOperationID  string `json:"sourceOperationId,omitempty"`
	BackupID           string `json:"backupId,omitempty"`
}

type ResourceTarget struct {
	Label    string   `json:"label,omitempty"`
	ID       string   `json:"id"`
	Kinds    []string `json:"kinds"`
	Scopes   []string `json:"scopes"`
	MaxBytes int      `json:"maxBytes"`
}

type ResourceResult struct {
	SafeToAutoApply bool             `json:"safeToAutoApply,omitempty"`
	PathLabel       string           `json:"pathLabel,omitempty"`
	Warnings        []string         `json:"warnings,omitempty"`
	Targets         []ResourceTarget `json:"targets,omitempty"`
	Action          string           `json:"action"`
	Supported       bool             `json:"supported"`
	TargetID        string           `json:"targetId,omitempty"`
	Scope           string           `json:"scope,omitempty"`
	CurrentHash     string           `json:"currentHash,omitempty"`
	ResultHash      string           `json:"resultHash,omitempty"`
	AppliedHash     string           `json:"appliedHash,omitempty"`
	BackupID        string           `json:"backupId,omitempty"`
	RolledBack      bool             `json:"rolledBack,omitempty"`
	CanApply        bool             `json:"canApply,omitempty"`
}

func syncHash(s string) bool { return s == "absent" || validDigest(s) }

func resourceCommandPayload(req SyncRequest) (map[string]any, error) {
	var spec ResourceIntent
	if err := json.Unmarshal(req.Desired, &spec); err != nil {
		return nil, invalid("Invalid resource synchronization metadata.")
	}
	if len(req.Secret) > 64<<10 || len(req.Secret) > 0 && (!utf8.Valid(req.Secret) || spec.ContentHash != hashToken(string(req.Secret))) ||
		spec.TargetID != "" && !contract.EntityID(spec.TargetID).Valid() ||
		spec.Scope != "" && spec.Scope != "user" && spec.Scope != "workspace" ||
		spec.Filename != "" && !contract.ValidFilename(spec.Filename) ||
		spec.ExpectedTargetHash != "" && !syncHash(spec.ExpectedTargetHash) ||
		spec.ExpectedResultHash != "" && !syncHash(spec.ExpectedResultHash) {
		return nil, invalid("Invalid resource synchronization target, content hash or file name.")
	}
	payload := map[string]any{"operationId": "", "action": req.Action, "harnessId": req.Key.HarnessID}
	if req.Action == "targets" {
		return payload, nil
	}
	for key, value := range map[string]string{"targetId": spec.TargetID, "scope": spec.Scope, "contentHash": spec.ContentHash,
		"resourceName": spec.ResourceName, "resourceKind": spec.ResourceKind, "filename": spec.Filename,
		"expectedTargetHash": spec.ExpectedTargetHash, "expectedResultHash": spec.ExpectedResultHash,
		"sourceOperationId": spec.SourceOperationID, "backupId": spec.BackupID} {
		if value != "" {
			payload[key] = value
		}
	}
	return payload, nil
}

func validateResourceACK(op SyncIntent, result json.RawMessage) error {
	var spec ResourceIntent
	if err := json.Unmarshal(op.Desired, &spec); err != nil {
		return err
	}
	var ack ResourceResult
	if json.Unmarshal(result, &ack) != nil || ack.Action != op.Action || spec.TargetID != "" && ack.TargetID != spec.TargetID ||
		spec.Scope != "" && ack.Scope != spec.Scope {
		return invalid("The harness result does not match the queued sync action or target.")
	}
	if op.Action == "apply" && (!syncHash(ack.AppliedHash) || spec.ExpectedResultHash != "" && ack.AppliedHash != spec.ExpectedResultHash) ||
		op.Action == "rollback" && (!ack.RolledBack || !syncHash(ack.AppliedHash) || spec.ExpectedResultHash != "" && ack.AppliedHash != spec.ExpectedResultHash) {
		return invalid("The harness did not confirm the expected applied content hash.")
	}
	return nil
}

func claimResourceSource(ctx context.Context, tx pgx.Tx, owner string, op SyncIntent, now time.Time) error {
	var desired ResourceIntent
	if err := json.Unmarshal(op.Desired, &desired); err != nil {
		return err
	}
	if desired.SourceOperationID == "" {
		return nil
	}
	expected := "preview"
	if op.Action == "rollback" {
		expected = "apply"
	}
	tag, err := tx.Exec(ctx, `UPDATE aib_cp_fleet_sync_intents SET consumed_by=$1,updated_at=$2
        WHERE id=$3 AND owner_id=$4 AND machine_id=$5 AND harness_id=$6 AND resource_id=$7 AND instance_id=$8
          AND domain=$9 AND purpose=$10 AND action=$11 AND status='succeeded' AND consumed_by IS NULL AND expires_at>=$12`,
		op.ID, now, desired.SourceOperationID, owner, op.MachineID, op.HarnessID, op.ResourceID, op.InstanceID, op.Domain, op.Purpose, expected, op.ExpiresAt)
	if err == nil && tag.RowsAffected() == 0 {
		return staleACK()
	}
	return err
}

// ResourceCommand expands protected content only for the current trusted Node.
func (r *Repository) ResourceCommand(ctx context.Context, node Node, c Command, now time.Time) (Command, error) {
	if c.Type != "harness_sync" || c.MachineID != node.MachineID {
		return Command{}, staleACK()
	}
	delivery, err := r.SyncDelivery(ctx, node, c.ID, now)
	if err != nil {
		return Command{}, err
	}
	if len(delivery.Secret) != 0 {
		payload := make(map[string]any, len(c.Payload)+1)
		for key, value := range c.Payload {
			payload[key] = value
		}
		payload["content"] = string(delivery.Secret)
		c.Payload = payload
	}
	return c, nil
}

func (r *Repository) ResourceTargets(ctx context.Context, owner, machine, harness, instance string, now time.Time) ([]ResourceTarget, error) {
	var id string
	var sealed []byte
	err := pgutil.Executor(ctx, r.pool).QueryRow(ctx, `SELECT id,result_cipher FROM aib_cp_fleet_sync_intents
		WHERE owner_id=$1 AND machine_id=$2 AND harness_id=$3 AND instance_id=$4 AND domain='resource' AND action='targets' AND status='succeeded' AND expires_at>$5
		ORDER BY version DESC LIMIT 1`, owner, machine, harness, instance, now).Scan(&id, &sealed)
	if errors.Is(err, pgx.ErrNoRows) {
		return []ResourceTarget{}, nil
	}
	if err != nil {
		return nil, err
	}
	raw, err := r.openSecret("result:"+id, sealed)
	if err != nil {
		return nil, err
	}
	var outcome ResourceResult
	if err := json.Unmarshal(raw, &outcome); err != nil {
		return nil, err
	}
	if !outcome.Supported {
		return []ResourceTarget{}, nil
	}
	return outcome.Targets, nil
}
