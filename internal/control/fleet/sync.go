package fleet

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

type SyncDomain string

const (
	AccountSync         SyncDomain = "account"
	ConfigurationSync   SyncDomain = "configuration"
	ResourceSync        SyncDomain = "resource"
	MachineSettingsSync SyncDomain = "settings"
	NativeConfigSync    SyncDomain = "native"
)

type SyncKey struct {
	Domain     SyncDomain `json:"domain"`
	MachineID  string     `json:"machineId"`
	HarnessID  string     `json:"harnessId,omitempty"`
	Purpose    string     `json:"purpose"`
	ResourceID string     `json:"resourceId,omitempty"`
}

type SyncRequest struct {
	Key             SyncKey
	InstanceID      string
	ExpectedVersion int64
	PolicyVersion   *int64
	Action          string
	// Desired is public operation metadata. Secret is delivered separately.
	Desired   json.RawMessage
	Secret    []byte
	ExpiresAt time.Time
}

type SyncTarget struct {
	SyncKey
	InstanceID       string          `json:"instanceId"`
	DesiredVersion   int64           `json:"desiredVersion"`
	AppliedVersion   int64           `json:"appliedVersion"`
	PendingCommandID string          `json:"pendingCommandId,omitempty"`
	Desired          json.RawMessage `json:"desired"`
	Applied          json.RawMessage `json:"applied,omitempty"`
}

type SyncIntent struct {
	ID string `json:"id"`
	SyncKey
	InstanceID     string          `json:"instanceId"`
	Version        int64           `json:"version"`
	PolicyVersion  *int64          `json:"-"`
	Action         string          `json:"action"`
	Status         string          `json:"status"`
	ExpiresAt      time.Time       `json:"expiresAt"`
	CreatedAt      time.Time       `json:"createdAt"`
	Error          string          `json:"error,omitempty"`
	Desired        json.RawMessage `json:"desired,omitempty"`
	Result         json.RawMessage `json:"result,omitempty"`
	AccountID      string          `json:"-"`
	AccountVersion int64           `json:"-"`
}

type SyncACK struct {
	CommandID string
	Version   int64
	Outcome   CommandResult
	Result    json.RawMessage
}

func (k SyncKey) args() []any {
	return []any{k.Domain, k.MachineID, k.HarnessID, k.Purpose, k.ResourceID}
}

const targetWhere = `domain=$1 AND machine_id=$2 AND harness_id=$3 AND purpose=$4 AND resource_id=$5`
const targetFields = `instance_id,desired_version,applied_version,coalesce(pending_command_id,''),desired,applied`
const intentFields = `id,domain,machine_id,harness_id,purpose,resource_id,instance_id,version,action,status,expires_at,record,result,policy_version`

func scanTarget(row pgx.Row, key SyncKey) (SyncTarget, error) {
	t := SyncTarget{SyncKey: key}
	err := row.Scan(&t.InstanceID, &t.DesiredVersion, &t.AppliedVersion, &t.PendingCommandID, &t.Desired, &t.Applied)
	return t, err
}

func scanIntent(row pgx.Row) (SyncIntent, error) {
	var v SyncIntent
	err := row.Scan(&v.ID, &v.Domain, &v.MachineID, &v.HarnessID, &v.Purpose, &v.ResourceID,
		&v.InstanceID, &v.Version, &v.Action, &v.Status, &v.ExpiresAt, &v.Desired, &v.Result, &v.PolicyVersion)
	return v, err
}

func syncKind(domain SyncDomain) string {
	switch domain {
	case AccountSync:
		return "account_sync"
	case MachineSettingsSync:
		return "machine_settings"
	default:
		return "harness_sync"
	}
}

func validateSync(req SyncRequest, now time.Time) error {
	if !contract.EntityID(req.Key.MachineID).Valid() || !contract.EntityID(req.InstanceID).Valid() ||
		!contract.EntityID(req.Key.Purpose).Valid() || req.ExpectedVersion < 0 || req.ExpectedVersion >= maxVersion ||
		!req.ExpiresAt.After(now) || !jsonObject(req.Desired, 128<<10) || len(req.Secret) > 128<<10 {
		return invalid("Invalid sync target, expected version, expiry or payload.")
	}
	if req.Key.Domain != MachineSettingsSync && !contract.EntityID(req.Key.HarnessID).Valid() {
		return invalid("A sync target needs a valid harness.")
	}
	return nil
}

// QueueSync writes configuration or resource synchronization intent
// after the caller has authorized the resource and computed the desired payload.
func (r *Repository) QueueSync(ctx context.Context, owner string, req SyncRequest, now time.Time) (SyncIntent, Command, contract.CommittedChanges, error) {
	switch req.Key.Domain {
	case ConfigurationSync, ResourceSync:
	default:
		return SyncIntent{}, Command{}, nil, invalid("Use the domain-specific account or machine settings operation.")
	}
	switch req.Action {
	case "targets", "preview", "apply", "rollback":
	default:
		return SyncIntent{}, Command{}, nil, invalid("Unknown harness synchronization action.")
	}
	if err := validateSync(req, now); err != nil {
		return SyncIntent{}, Command{}, nil, err
	}
	var intent SyncIntent
	var cmd Command
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		m, err := syncMachine(ctx, tx, owner, req.Key, req.InstanceID, now)
		if err != nil {
			return err
		}
		if req.Key.Domain == ConfigurationSync {
			if err := checkConfigurationPolicy(ctx, tx, m, req); err != nil {
				return err
			}
		}
		payload, err := resourceCommandPayload(req)
		if err != nil {
			return err
		}
		intent, cmd, err = r.queueSyncTx(ctx, tx, m, req, payload, now)
		if err != nil {
			return err
		}
		return claimResourceSource(ctx, tx, m.OwnerID, intent, now)
	})
	return queuedSync(intent, cmd, err)
}

func syncMachine(ctx context.Context, tx pgx.Tx, owner string, k SyncKey, instance string, now time.Time) (Machine, error) {
	m, err := readOwner(ctx, tx, owner, k.MachineID, now, false)
	if err != nil {
		return Machine{}, err
	}
	if instance != m.InstanceID {
		return Machine{}, instanceChanged()
	}
	if !m.Online {
		return Machine{}, conflict("NODE_OFFLINE", "Wait for the Node to come online.")
	}
	if k.Domain != MachineSettingsSync {
		if err := supportsHarness(m, k.HarnessID, "sync"); err != nil {
			return Machine{}, err
		}
	}
	supported := m.ResourceSync
	switch k.Domain {
	case AccountSync:
		supported = m.AccountSync
	case MachineSettingsSync:
		supported = m.MachineSettings
	case NativeConfigSync:
		supported = m.SessionConfig
	}
	if !supported {
		return Machine{}, contract.NewProblem(422, "NODE_UPDATE_REQUIRED", "This Node does not support the requested synchronization.")
	}
	return m, nil
}

func queuedSync(intent SyncIntent, cmd Command, err error) (SyncIntent, Command, contract.CommittedChanges, error) {
	if err != nil {
		return SyncIntent{}, Command{}, nil, err
	}
	out := emit(changes(intent.MachineID, "command", cmd.ID), intent.MachineID, "sync_operation", intent.ID)
	return intent, cmd, out, nil
}

func lockSyncTarget(ctx context.Context, tx pgx.Tx, m Machine, k SyncKey, now time.Time) (SyncTarget, error) {
	_, err := tx.Exec(ctx, `INSERT INTO aib_cp_fleet_sync_targets(domain,machine_id,harness_id,purpose,resource_id,owner_id,instance_id,
        desired_version,applied_version,desired,updated_at)
        VALUES($1,$2,$3,$4,$5,$6,$7,0,0,'{}',$8) ON CONFLICT(domain,machine_id,harness_id,purpose,resource_id) DO NOTHING`,
		append(k.args(), m.OwnerID, m.InstanceID, now)...)
	if err != nil {
		return SyncTarget{}, err
	}
	return scanTarget(tx.QueryRow(ctx, `SELECT `+targetFields+` FROM aib_cp_fleet_sync_targets WHERE `+targetWhere+` FOR UPDATE`, k.args()...), k)
}

func (r *Repository) queueSyncTx(ctx context.Context, tx pgx.Tx, m Machine, req SyncRequest, commandPayload map[string]any, now time.Time) (SyncIntent, Command, error) {
	var empty SyncIntent
	var noCmd Command
	k := req.Key
	current, err := lockSyncTarget(ctx, tx, m, k, now)
	if err != nil {
		return empty, noCmd, err
	}
	if current.DesiredVersion != req.ExpectedVersion {
		return empty, noCmd, conflict("VERSION_CONFLICT", "The synchronization target changed.")
	}
	if current.PendingCommandID != "" && k.Domain == MachineSettingsSync {
		var pending bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_fleet_sync_intents WHERE id=$1 AND status='pending' AND expires_at>$2)`,
			current.PendingCommandID, now).Scan(&pending); err != nil {
			return empty, noCmd, err
		}
		if pending {
			return empty, noCmd, conflict("SETTINGS_PENDING", "A machine settings command is still pending.")
		}
	}
	if current.PendingCommandID != "" {
		if _, err := tx.Exec(ctx, `UPDATE aib_cp_fleet_sync_intents SET status='superseded',secret=NULL,updated_at=$2
            WHERE id=$1 AND status='pending'`, current.PendingCommandID, now); err != nil {
			return empty, noCmd, err
		}
		if _, err := tx.Exec(ctx, `UPDATE aib_cp_commands SET retired=true,updated_at=$2 WHERE id=$1 AND result IS NULL`,
			current.PendingCommandID, now); err != nil {
			return empty, noCmd, err
		}
	}
	intent := SyncIntent{ID: newID("command_"), SyncKey: k, InstanceID: m.InstanceID, Version: req.ExpectedVersion + 1,
		Action: req.Action, PolicyVersion: req.PolicyVersion, Status: "pending", ExpiresAt: req.ExpiresAt, CreatedAt: now, Desired: req.Desired}
	if _, hasOperation := commandPayload["operationId"]; hasOperation {
		commandPayload["operationId"] = intent.ID
	}
	c := commandFor(m.instance(), intent.ID, syncKind(k.Domain), commandPayload, now)
	if err := writeCommand(ctx, tx, m.instance(), c); err != nil {
		return empty, noCmd, err
	}
	if err := r.persistIntent(ctx, tx, m, intent, req.Secret, now); err != nil {
		return empty, noCmd, err
	}
	return intent, c, nil
}

func (r *Repository) persistIntent(ctx context.Context, tx pgx.Tx, m Machine, intent SyncIntent, secret []byte, now time.Time) error {
	k := intent.SyncKey
	sealed := r.sealSecret(intent.ID, secret)
	_, err := tx.Exec(ctx, `INSERT INTO aib_cp_fleet_sync_intents(id,domain,machine_id,harness_id,purpose,resource_id,owner_id,
        instance_id,version,action,status,expires_at,record,secret,updated_at,policy_version)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'pending',$11,$12,$13,$14,$15)`,
		intent.ID, k.Domain, k.MachineID, k.HarnessID, k.Purpose, k.ResourceID, m.OwnerID, m.InstanceID, intent.Version,
		intent.Action, intent.ExpiresAt, intent.Desired, sealed, now, intent.PolicyVersion)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE aib_cp_fleet_sync_targets SET instance_id=$6,desired_version=$7,pending_command_id=$8,
        desired=$9,updated_at=$10 WHERE `+targetWhere, append(k.args(), m.InstanceID, intent.Version, intent.ID, intent.Desired, now)...)
	return err
}

func (r *Repository) SyncState(ctx context.Context, owner string, key SyncKey) (SyncTarget, error) {
	v, err := scanTarget(pgutil.Executor(ctx, r.pool).QueryRow(ctx, `SELECT `+targetFields+` FROM aib_cp_fleet_sync_targets WHERE `+targetWhere+` AND owner_id=$6`,
		append(key.args(), owner)...), key)
	return v, missingRow(err)
}

func (r *Repository) SyncOperation(ctx context.Context, owner, id string) (SyncIntent, error) {
	var v SyncIntent
	var sealed []byte
	err := pgx.BeginTxFunc(ctx, r.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var err error
		v, err = scanIntent(tx.QueryRow(ctx, `SELECT `+intentFields+` FROM aib_cp_fleet_sync_intents WHERE id=$1 AND owner_id=$2`, id, owner))
		if err != nil {
			return missingRow(err)
		}
		return tx.QueryRow(ctx, `SELECT i.result_cipher,coalesce((c.record#>>'{command,createdAt}')::timestamptz,i.updated_at),coalesce(c.result->>'error',''),coalesce(i.captured_account_id,''),coalesce(i.captured_version,0)
			FROM aib_cp_fleet_sync_intents i LEFT JOIN aib_cp_commands c ON i.id=c.id WHERE i.id=$1`, id).Scan(&sealed, &v.CreatedAt, &v.Error, &v.AccountID, &v.AccountVersion)
	})
	if err != nil {
		return SyncIntent{}, err
	}
	if len(sealed) != 0 {
		v.Result, err = r.openSecret("result:"+id, sealed)
	}
	return v, err
}

type SyncSettlement func(context.Context, pgx.Tx, SyncIntent) (contract.CommittedChanges, error)

func (r *Repository) AcknowledgeSync(ctx context.Context, node Node, ack SyncACK, now time.Time) (SyncIntent, contract.CommittedChanges, error) {
	return r.AcknowledgeSyncWith(ctx, node, ack, nil, now)
}

func (r *Repository) AcknowledgeSyncWith(ctx context.Context, node Node, ack SyncACK, settle SyncSettlement, now time.Time) (SyncIntent, contract.CommittedChanges, error) {
	if ack.Outcome.OK && !jsonObject(ack.Result, 128<<10) || !ack.Outcome.OK && len(ack.Result) != 0 {
		return SyncIntent{}, nil, invalid("Invalid synchronization result.")
	}
	var completed SyncIntent
	var out contract.CommittedChanges
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		// Read the kind before taking the machine row lock; the target is
		// rechecked under lock below and intent identity fields are immutable.
		var domain SyncDomain
		if err := tx.QueryRow(ctx, `SELECT domain FROM aib_cp_fleet_sync_intents WHERE id=$1 AND machine_id=$2`,
			ack.CommandID, node.MachineID).Scan(&domain); err != nil {
			return ackRow(err)
		}
		if domain == NativeConfigSync {
			return staleACK()
		}
		m, err := requiredNode(ctx, tx, node, now, domain == MachineSettingsSync)
		if err != nil {
			return err
		}
		completed, err = scanIntent(tx.QueryRow(ctx, `SELECT `+intentFields+` FROM aib_cp_fleet_sync_intents
            WHERE id=$1 AND machine_id=$2 AND instance_id=$3 AND version=$4 AND status='pending' AND expires_at>$5
                AND EXISTS(SELECT 1 FROM aib_cp_commands c WHERE c.id=$1 AND NOT c.retired AND
                    (c.depends_on IS NULL OR EXISTS(SELECT 1 FROM aib_cp_commands d WHERE d.id=c.depends_on AND d.result->>'ok'='true')))`,
			ack.CommandID, m.ID, m.InstanceID, ack.Version, now))
		if err != nil {
			return ackRow(err)
		}
		if domain == ConfigurationSync {
			if err := checkConfigurationPolicy(ctx, tx, m, SyncRequest{Key: completed.SyncKey, PolicyVersion: completed.PolicyVersion}); err != nil {
				return err
			}
		}
		key := completed.SyncKey
		target, err := scanTarget(tx.QueryRow(ctx, `SELECT `+targetFields+` FROM aib_cp_fleet_sync_targets WHERE `+targetWhere+` FOR UPDATE`, key.args()...), key)
		if err != nil {
			return ackRow(err)
		}
		if target.InstanceID != m.InstanceID || target.PendingCommandID != completed.ID || target.DesiredVersion != completed.Version {
			return staleACK()
		}
		completed.Status = "failed"
		if ack.Outcome.OK {
			switch domain {
			case AccountSync:
				if err := applyAccount(ctx, tx, m, completed, ack.Result, now); err != nil {
					return err
				}
				out = emit(out, m.ID, "account_binding", key.HarnessID)
				if completed.Action != "inspect" {
					out = emit(out, m.ID, "catalog", key.HarnessID)
				}
			case ConfigurationSync, ResourceSync:

				if err := validateResourceACK(completed, ack.Result); err != nil {
					return err
				}
			case MachineSettingsSync:
				if err := applySettings(ctx, tx, m, completed, ack.Result, now); err != nil {
					return err
				}
				out = emit(out, m.ID, "machine", m.ID)
			}
			completed.Status, completed.Result = "succeeded", ack.Result
		}
		if settle != nil {
			committed, err := settle(ctx, tx, completed)
			if err != nil {
				return err
			}
			out = append(out, committed...)
		}
		if err := finishCommand(ctx, tx, node.Instance, completed.ID, syncKind(domain), ack.Outcome, now); err != nil {
			return err
		}
		public := completed.Result
		var sealed []byte
		if domain == ConfigurationSync || domain == ResourceSync {
			sealed = r.sealSecret("result:"+completed.ID, public)
			public = nil
		}
		return completeSync(ctx, tx, completed, public, sealed, now)

	})
	if err != nil {
		return SyncIntent{}, nil, err
	}
	return completed, emit(out, node.MachineID, "sync_operation", completed.ID), nil
}

func completeSync(ctx context.Context, tx pgx.Tx, op SyncIntent, public json.RawMessage, sealed []byte, now time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE aib_cp_fleet_sync_intents SET status=$2,result=$3,result_cipher=$4,secret=NULL,updated_at=$5
        WHERE id=$1`, op.ID, op.Status, public, sealed, now)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE aib_cp_fleet_sync_targets SET pending_command_id=NULL,
        applied_version=CASE WHEN $6 THEN desired_version ELSE applied_version END,
        applied=CASE WHEN $6 THEN $7::jsonb ELSE applied END,updated_at=$8 WHERE `+targetWhere,
		append(op.SyncKey.args(), appliedVersion(op), public, now)...)
	return err
}

func appliedVersion(op SyncIntent) bool {
	return op.Status == "succeeded" &&
		(op.Domain != ResourceSync && op.Domain != ConfigurationSync || op.Action == "apply" || op.Action == "rollback")
}

// SyncDelivery is process-local. Secret must never appear in generic command
// polling, change events, logs or an HTTP idempotency receipt.
type SyncDelivery struct {
	Intent SyncIntent
	Secret []byte `json:"-"`
}

func (r *Repository) SyncDelivery(ctx context.Context, node Node, commandID string, now time.Time) (SyncDelivery, error) {
	var d SyncDelivery
	var sealed []byte
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		m, err := requiredNode(ctx, tx, node, now, false)
		if err != nil {
			return err
		}
		d.Intent, err = scanIntent(tx.QueryRow(ctx, `SELECT `+intentFields+` FROM aib_cp_fleet_sync_intents
            WHERE id=$1 AND machine_id=$2 AND instance_id=$3 AND status='pending' AND expires_at>$4`,
			commandID, node.MachineID, node.InstanceID, now))
		if err != nil {
			return ackRow(err)
		}
		if d.Intent.Domain == ConfigurationSync {
			if err := checkConfigurationPolicy(ctx, tx, m, SyncRequest{Key: d.Intent.SyncKey, PolicyVersion: d.Intent.PolicyVersion}); err != nil {
				return err
			}
		}
		t, err := scanTarget(tx.QueryRow(ctx, `SELECT `+targetFields+` FROM aib_cp_fleet_sync_targets WHERE `+targetWhere+` FOR SHARE`, d.Intent.SyncKey.args()...), d.Intent.SyncKey)
		if err != nil {
			return ackRow(err)
		}
		if t.PendingCommandID != commandID {
			return staleACK()
		}
		return tx.QueryRow(ctx, `SELECT secret FROM aib_cp_fleet_sync_intents WHERE id=$1`, commandID).Scan(&sealed)
	})
	if err != nil {
		return SyncDelivery{}, err
	}
	d.Secret, err = r.openSecret(commandID, sealed)
	if err != nil {
		return SyncDelivery{}, err
	}
	return d, nil
}

func (r *Repository) sealSecret(id string, value []byte) []byte {
	if len(value) == 0 {
		return nil
	}
	nonce := make([]byte, r.secrets.NonceSize())
	rand.Read(nonce)
	return r.secrets.Seal(nonce, nonce, value, []byte(id))
}

func (r *Repository) openSecret(id string, sealed []byte) ([]byte, error) {
	if len(sealed) == 0 {
		return nil, nil
	}
	n := r.secrets.NonceSize()
	if len(sealed) < n+r.secrets.Overhead() {
		return nil, errors.New("invalid Fleet credential envelope")
	}
	return r.secrets.Open(nil, sealed[:n], sealed[n:], []byte(id))
}
