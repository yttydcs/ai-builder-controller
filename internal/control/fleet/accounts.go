package fleet

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

type Binding struct {
	MachineID      string          `json:"machineId"`
	HarnessID      string          `json:"harnessId"`
	Purpose        string          `json:"purpose"`
	Version        int64           `json:"version"`
	PoolID         string          `json:"poolId,omitempty"`
	AccountID      string          `json:"cloudAccountId,omitempty"`
	AccountVersion int64           `json:"cloudAccountVersion,omitempty"`
	PayloadHash    string          `json:"syncedPayloadHash,omitempty"`
	Details        json.RawMessage `json:"-"`
}

type AccountSelection struct {
	AccountID      string
	AccountVersion int64
	Vendor         string
	PayloadHash    string
	Secret         []byte `json:"-"`
}

type PoolRequest struct {
	OwnerID, MachineID, HarnessID, Purpose, PoolID string
	Current                                        Binding
	ExcludedAccounts                               []string
}

// SelectAccount reserves an eligible account using the same transaction as the
// switch intent. The caller adapts the Resources pool and its envelope key.
type SelectAccount func(context.Context, pgx.Tx, PoolRequest) (AccountSelection, error)

type CaptureTarget struct {
	AccountID string   `json:"targetAccountId,omitempty"`
	Version   int64    `json:"expectedAccountVersion,omitempty"`
	Name      string   `json:"name,omitempty"`
	Plan      string   `json:"plan,omitempty"`
	Notes     string   `json:"notes,omitempty"`
	Pool      string   `json:"pool,omitempty"`
	Tags      []string `json:"tags,omitempty"`
}

type AccountRequest struct {
	execution                                         *ExecutionRef
	Capture                                           *CaptureTarget
	MachineID, HarnessID, Purpose, InstanceID, PoolID string
	Action, Mode, Vendor                              string
	BackupID                                          string
	SelectedProviders                                 []string
	ExpectedVersion, ExpectedBindingVersion           int64
	ExcludedAccounts                                  []string
	Selection                                         AccountSelection
	ExpiresAt                                         time.Time
}

type accountIntent struct {
	Capture        *CaptureTarget `json:"capture,omitempty"`
	Action         string         `json:"action"`
	Vendor         string         `json:"vendor"`
	Mode           string         `json:"mode,omitempty"`
	PoolID         string         `json:"poolId,omitempty"`
	AccountID      string         `json:"accountId,omitempty"`
	AccountVersion int64          `json:"accountVersion,omitempty"`
	PayloadHash    string         `json:"payloadHash,omitempty"`
	BindingVersion int64          `json:"bindingVersion"`
}

func accountKey(machine, harness, purpose string) SyncKey {
	return SyncKey{Domain: AccountSync, MachineID: machine, HarnessID: harness, Purpose: purpose}
}

const bindingColumns = `version,pool_id,account_id,account_version,payload_hash,record`

func readBinding(ctx context.Context, db pgutil.DB, k SyncKey, lock bool) (Binding, error) {
	b := Binding{MachineID: k.MachineID, HarnessID: k.HarnessID, Purpose: k.Purpose}
	query := `SELECT ` + bindingColumns + ` FROM aib_cp_account_bindings WHERE machine_id=$1 AND harness_id=$2 AND purpose=$3`
	if lock {
		query += ` FOR UPDATE`
	}
	err := db.QueryRow(ctx, query, k.MachineID, k.HarnessID, k.Purpose).Scan(&b.Version, &b.PoolID, &b.AccountID, &b.AccountVersion, &b.PayloadHash, &b.Details)
	if errors.Is(err, pgx.ErrNoRows) {
		err = nil
	}
	return b, err
}

func (r *Repository) Binding(ctx context.Context, owner, machine, harness, purpose string) (Binding, error) {
	var b Binding
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		var found string
		err := tx.QueryRow(ctx, `SELECT id FROM aib_cp_machines WHERE id=$1 AND owner_id=$2 AND NOT revoked`, machine, owner).Scan(&found)
		if err != nil {
			return missingRow(err)
		}
		b, err = readBinding(ctx, tx, accountKey(machine, harness, purpose), false)
		return err
	})
	return b, err
}

func (r *Repository) QueueAccount(ctx context.Context, owner string, request AccountRequest, now time.Time) (SyncIntent, Command, contract.CommittedChanges, error) {
	switch request.Action {
	case "inspect", "pull", "push", "clear", "rollback":
	default:
		return SyncIntent{}, Command{}, nil, invalid("Unknown account synchronization action.")
	}
	if request.PoolID != "" {
		return SyncIntent{}, Command{}, nil, invalid("Pool switches require an account selector.")
	}
	return r.queueAccount(ctx, owner, request, func(context.Context, pgx.Tx, PoolRequest) (AccountSelection, error) {
		return request.Selection, nil
	}, nil, now)
}

type ReserveSwitch func(context.Context, pgx.Tx, SyncIntent) error

func (r *Repository) QueuePoolFailover(ctx context.Context, owner string, request AccountRequest, selectAccount SelectAccount, now time.Time) (SyncIntent, Command, contract.CommittedChanges, error) {
	return r.QueuePoolFailoverWith(ctx, owner, request, selectAccount, nil, now)
}

func (r *Repository) QueuePoolFailoverWith(ctx context.Context, owner string, request AccountRequest, selectAccount SelectAccount, reserve ReserveSwitch, now time.Time) (SyncIntent, Command, contract.CommittedChanges, error) {
	if !contract.EntityID(request.PoolID).Valid() || request.Action != "push" {
		return SyncIntent{}, Command{}, nil, invalid("Pool switching requires a pool and a push operation.")
	}
	return r.queueAccount(ctx, owner, request, selectAccount, reserve, now)
}

func (r *Repository) queueAccount(ctx context.Context, owner string, q AccountRequest, selectAccount SelectAccount, reserve ReserveSwitch, now time.Time) (SyncIntent, Command, contract.CommittedChanges, error) {
	var op SyncIntent
	var cmd Command
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		var err error
		op, cmd, _, err = r.queueAccountTx(ctx, tx, owner, q, selectAccount, reserve, now)
		return err
	})
	return queuedSync(op, cmd, err)
}

func (r *Repository) queueAccountTx(ctx context.Context, tx pgx.Tx, owner string, q AccountRequest, selectAccount SelectAccount, reserve ReserveSwitch, now time.Time) (SyncIntent, Command, contract.CommittedChanges, error) {
	k := accountKey(q.MachineID, q.HarnessID, q.Purpose)
	req := SyncRequest{Key: k, InstanceID: q.InstanceID, ExpectedVersion: q.ExpectedVersion, Action: q.Action, Desired: json.RawMessage("{}"), ExpiresAt: q.ExpiresAt}
	if err := validateSync(req, now); err != nil {
		return SyncIntent{}, Command{}, nil, err
	}
	if !label(q.Vendor, 64) || q.ExpectedBindingVersion < 0 {
		return SyncIntent{}, Command{}, nil, invalid("Invalid account vendor or binding revision.")
	}
	var op SyncIntent
	var cmd Command
	err := func() error {
		m, err := syncMachine(ctx, tx, owner, k, q.InstanceID, now)
		if err != nil {
			return err
		}
		if q.Action != "inspect" {
			var busy bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_case_placement WHERE machine_id=$1 AND harness_id=$2 AND purpose=$3)`, m.ID, k.HarnessID, k.Purpose).Scan(&busy); err != nil {
				return err
			}
			if busy {
				return conflict("ACCOUNT_BUSY", "Case execution owns this account binding.")
			}
		}
		target, err := lockSyncTarget(ctx, tx, m, k, now)
		if err != nil {
			return err
		}
		if target.DesiredVersion != q.ExpectedVersion {
			return conflict("VERSION_CONFLICT", "The synchronization target changed.")
		}
		current, err := readBinding(ctx, tx, k, true)
		if err != nil {
			return err
		}
		if current.Version != q.ExpectedBindingVersion {
			return conflict("ACCOUNT_BINDING_CHANGED", "The account binding has changed.")
		}
		desired := accountIntent{Action: q.Action, Vendor: q.Vendor, Mode: q.Mode, PoolID: q.PoolID, BindingVersion: q.ExpectedBindingVersion, Capture: q.Capture}
		if q.Action == "push" {
			selected, err := selectAccount(ctx, tx, PoolRequest{owner, m.ID, k.HarnessID, k.Purpose, q.PoolID, current, q.ExcludedAccounts})
			if err != nil {
				return err
			}
			if !contract.EntityID(selected.AccountID).Valid() || selected.AccountVersion <= 0 || selected.Vendor != q.Vendor ||
				!validDigest(selected.PayloadHash) || len(selected.Secret) == 0 || len(selected.Secret) > 128<<10 ||
				slices.Contains(q.ExcludedAccounts, selected.AccountID) {
				return conflict("ACCOUNT_UNAVAILABLE", "No eligible account is available for the requested binding.")
			}
			desired.AccountID, desired.AccountVersion, desired.PayloadHash = selected.AccountID, selected.AccountVersion, selected.PayloadHash
			req.Secret = selected.Secret
		}
		req.Desired, err = json.Marshal(desired)
		if err != nil {
			return err
		}
		payload := map[string]any{"operationId": "", "action": q.Action, "harnessId": q.HarnessID}
		if q.execution != nil {
			payload["caseExecution"] = q.execution
		}
		if desired.AccountID != "" {
			payload["accountId"], payload["accountVersion"] = desired.AccountID, desired.AccountVersion
		}
		if len(q.SelectedProviders) > 0 {
			payload["selectedProviders"] = q.SelectedProviders
		}
		if q.BackupID != "" {
			payload["backupId"] = q.BackupID
		}
		if q.Mode != "" {
			payload["pushMode"] = q.Mode
		}
		op, cmd, err = r.queueSyncTx(ctx, tx, m, req, payload, now)
		if err != nil {
			return err
		}
		if reserve != nil {
			return reserve(ctx, tx, op)
		}
		return nil
	}()
	return queuedSync(op, cmd, err)
}

type AccountResult struct {
	Action         string          `json:"action"`
	Vendor         string          `json:"vendor"`
	Supported      bool            `json:"supported"`
	Applied        bool            `json:"applied"`
	Cleared        bool            `json:"cleared"`
	RolledBack     bool            `json:"rolledBack"`
	AccountID      string          `json:"accountId,omitempty"`
	AccountVersion int64           `json:"accountVersion,omitempty"`
	BackupID       string          `json:"backupId,omitempty"`
	State          json.RawMessage `json:"state,omitempty"`
}

func applyAccount(ctx context.Context, tx pgx.Tx, m Machine, v SyncIntent, raw json.RawMessage, now time.Time) error {
	var desired accountIntent
	if err := json.Unmarshal(v.Desired, &desired); err != nil {
		return err
	}
	var ack AccountResult
	if json.Unmarshal(raw, &ack) != nil || ack.Action != desired.Action || ack.Vendor != desired.Vendor ||
		desired.Action == "push" && (!ack.Applied || ack.AccountID != desired.AccountID || ack.AccountVersion != desired.AccountVersion) ||
		desired.Action == "clear" && !ack.Cleared || desired.Action == "rollback" && !ack.RolledBack {
		return invalid("Account synchronization ACK does not match the reserved operation.")
	}
	k := v.SyncKey
	b, err := readBinding(ctx, tx, k, true)
	if err != nil {
		return err
	}
	if b.Version != desired.BindingVersion {
		return staleACK()
	}
	prior := b
	if desired.Action == "pull" {
		var received struct {
			AccountID      string
			AccountVersion int64
			PayloadHash    string
		}
		err := tx.QueryRow(ctx, `SELECT coalesce(captured_account_id,''),coalesce(captured_version,0),coalesce(captured_hash,'')
            FROM aib_cp_fleet_sync_intents WHERE id=$1`, v.ID).Scan(&received.AccountID, &received.AccountVersion, &received.PayloadHash)
		if err != nil {
			return err
		}
		if received.AccountID == "" {
			return staleACK()
		}
		b.AccountID, b.AccountVersion, b.PoolID, b.PayloadHash = received.AccountID, received.AccountVersion, "", received.PayloadHash
	} else if desired.Action == "push" {
		b.AccountID, b.AccountVersion, b.PoolID, b.PayloadHash = desired.AccountID, desired.AccountVersion, desired.PoolID, desired.PayloadHash
	} else if desired.Action == "clear" || desired.Action == "rollback" {
		b.AccountID, b.AccountVersion, b.PoolID, b.PayloadHash = "", 0, "", ""
	}
	var details struct {
		BindingGeneration string `json:"bindingGeneration"`
	}
	if err := json.Unmarshal(b.Details, &details); err != nil && b.Version != 0 {
		return err
	}
	switch desired.Action {
	case "push":
		details.BindingGeneration = v.ID
	case "pull", "clear", "rollback":
		details.BindingGeneration = ""
	}
	id := pgutil.EncodeTextKey(k.MachineID + "\x00" + k.HarnessID)
	if k.Purpose != "default" {
		id = pgutil.EncodeTextKey(k.MachineID + "\x00" + k.HarnessID + "\x00" + k.Purpose)
	}
	_, err = tx.Exec(ctx, `INSERT INTO aib_cp_account_bindings(id,machine_id,harness_id,purpose,owner_id,version,account_id,account_version,pool_id,payload_hash,record,updated_at)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,jsonb_build_object(
            'vendor',$11::text,'lastObserved',$12::jsonb,'lastOperationId',$13::text,'lastBackupId',$14::text,'lastAction',$15::text,'bindingGeneration',$16::text),$17)
        ON CONFLICT(machine_id,harness_id,purpose) DO UPDATE
        SET version=excluded.version,account_id=excluded.account_id,account_version=excluded.account_version,pool_id=excluded.pool_id,
            payload_hash=excluded.payload_hash,record=excluded.record,updated_at=excluded.updated_at`,
		id, m.ID, k.HarnessID, k.Purpose, m.OwnerID, b.Version+1, b.AccountID, b.AccountVersion, b.PoolID, b.PayloadHash,
		ack.Vendor, ack.State, v.ID, ack.BackupID, ack.Action, details.BindingGeneration, now)
	if err != nil {
		return err
	}
	if prior.AccountID != b.AccountID || prior.AccountVersion != b.AccountVersion || prior.PoolID != b.PoolID || prior.PayloadHash != b.PayloadHash {
		return invalidateCatalog(ctx, tx, m.ID, k.HarnessID, now)
	}
	return nil
}

// StoreAccountSnapshot commits a captured portable credential to Resources
// using its existing envelope format and the same authorized transaction.
type StoreAccountSnapshot func(context.Context, pgx.Tx, Machine, string, string, CaptureTarget) (AccountSelection, error)

func (r *Repository) CaptureAccount(ctx context.Context, node Node, id string, snapshot []byte, store StoreAccountSnapshot, now time.Time) (AccountSelection, error) {
	if len(snapshot) == 0 || len(snapshot) > 128<<10 {
		return AccountSelection{}, invalid("Invalid account snapshot size.")
	}
	var captured AccountSelection
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		m, err := requiredNode(ctx, tx, node, now, false)
		if err != nil {
			return err
		}
		op, err := scanIntent(tx.QueryRow(ctx, `SELECT `+intentFields+` FROM aib_cp_fleet_sync_intents
            WHERE id=$1 AND machine_id=$2 AND instance_id=$3 AND domain='account' AND action='pull' AND status='pending'
              AND expires_at>$4`, id, m.ID, m.InstanceID, now))
		if err != nil {
			return ackRow(err)
		}
		target, err := scanTarget(tx.QueryRow(ctx, `SELECT `+targetFields+` FROM aib_cp_fleet_sync_targets WHERE `+targetWhere+` FOR UPDATE`, op.SyncKey.args()...), op.SyncKey)
		if err != nil {
			return ackRow(err)
		}
		if target.PendingCommandID != id {
			return staleACK()
		}
		var previous *string
		var version *int64
		var hash *string
		err = tx.QueryRow(ctx, `SELECT captured_account_id,captured_version,captured_hash FROM aib_cp_fleet_sync_intents WHERE id=$1`, id).
			Scan(&previous, &version, &hash)
		if err != nil {
			return err
		}
		if previous != nil {
			if *hash != hashToken(string(snapshot)) {
				return conflict("ACCOUNT_SNAPSHOT_CONFLICT", "This command already captured a different account snapshot.")
			}
			captured = AccountSelection{AccountID: *previous, AccountVersion: *version, PayloadHash: *hash}
			return nil
		}
		var desired accountIntent
		if err := json.Unmarshal(op.Desired, &desired); err != nil {
			return err
		}
		var capture CaptureTarget
		if desired.Capture != nil {
			capture = *desired.Capture
		}
		captured, err = store(ctx, tx, m, op.HarnessID, desired.Vendor, capture)
		if err != nil {
			return err
		}
		if !contract.EntityID(captured.AccountID).Valid() || captured.AccountVersion < 1 || captured.PayloadHash != hashToken(string(snapshot)) {
			return invalid("Account storage did not confirm the captured credential.")
		}
		_, err = tx.Exec(ctx, `UPDATE aib_cp_fleet_sync_intents SET captured_account_id=$2,captured_version=$3,captured_hash=$4,
            updated_at=$5 WHERE id=$1`, id, captured.AccountID, captured.AccountVersion, captured.PayloadHash, now)
		return err
	})
	if err != nil {
		return AccountSelection{}, err
	}
	captured.Secret = nil
	return captured, nil
}

type QuotaObservation struct {
	HarnessID, AccountID, BindingGeneration, PayloadHash string
	ObservedAt                                           time.Time
	Summary                                              json.RawMessage
	Apply                                                func(context.Context, pgx.Tx, string) (bool, error)
}

// RecordQuota fences an observation by binding revision, payload identity and
// sample time, including when an account was replaced while a probe ran.
func (r *Repository) RecordQuota(ctx context.Context, node Node, q QuotaObservation, now time.Time) (contract.CommittedChanges, error) {
	if !contract.EntityID(q.HarnessID).Valid() || !contract.EntityID(q.AccountID).Valid() ||
		q.BindingGeneration != "" && !contract.EntityID(q.BindingGeneration).Valid() ||
		q.ObservedAt.IsZero() || q.ObservedAt.After(now.Add(5*time.Minute)) || !validDigest(q.PayloadHash) || !jsonObject(q.Summary, 64<<10) {
		return nil, invalid("Invalid account quota observation.")
	}
	if q.BindingGeneration == "" {
		return nil, nil
	}
	applied := false
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		m, err := requiredNode(ctx, tx, node, now, false)
		if err != nil {
			return err
		}
		b, err := readBinding(ctx, tx, accountKey(m.ID, q.HarnessID, "default"), true)
		if err != nil {
			return err
		}
		if b.AccountID != q.AccountID || b.PayloadHash != q.PayloadHash {
			return nil
		}
		var details struct {
			BindingGeneration string `json:"bindingGeneration"`
		}
		if err := json.Unmarshal(b.Details, &details); err != nil {
			return err
		}
		if details.BindingGeneration != q.BindingGeneration {
			return nil
		}
		if q.Apply != nil {
			matched, err := q.Apply(ctx, tx, m.OwnerID)
			if err != nil || !matched {
				return err
			}
		}
		tag, err := tx.Exec(ctx, `INSERT INTO aib_cp_account_quota(machine_id,harness_id,purpose,binding_version,payload_hash,observed_at,record)
            VALUES($1,$2,'default',$3,$4,$5,$6) ON CONFLICT(machine_id,harness_id,purpose) DO UPDATE SET
            binding_version=excluded.binding_version,payload_hash=excluded.payload_hash,observed_at=excluded.observed_at,record=excluded.record
            WHERE aib_cp_account_quota.observed_at<excluded.observed_at`, m.ID, q.HarnessID, b.Version, q.PayloadHash, q.ObservedAt, q.Summary)
		if err == nil {
			applied = tag.RowsAffected() != 0
		}
		return err
	})
	if err != nil || !applied {
		return nil, err
	}
	return changes(node.MachineID, "account_quota", q.HarnessID), nil
}

func validDigest(value string) bool {
	if len(value) != 64 || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func (r *Repository) SetBindingPool(ctx context.Context, owner string, key SyncKey, pool, vendor string, now time.Time) (Binding, bool, error) {
	var current Binding
	var active bool
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		m, err := readOwner(ctx, tx, owner, key.MachineID, now, false)
		if err != nil {
			return err
		}
		if err := supportsHarness(m, key.HarnessID, "sync"); err != nil {
			return err
		}
		target, err := lockSyncTarget(ctx, tx, m, key, now)
		if err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_sessions s WHERE coalesce(nullif(s.worker_machine_id,''),s.machine_id)=$1
			AND s.harness_id=$2 AND s.instance_id=$3 AND s.status IN ('opening','running','waiting_permission','closing') AND archived_at IS NULL)`,
			m.ID, key.HarnessID, m.InstanceID).Scan(&active); err != nil {
			return err
		}
		active = active || target.PendingCommandID != ""
		if target.PendingCommandID != "" {
			var pendingPool string
			if err := tx.QueryRow(ctx, `SELECT coalesce(record->>'poolId','') FROM aib_cp_fleet_sync_intents WHERE id=$1`, target.PendingCommandID).Scan(&pendingPool); err != nil {
				return err
			}
			if pendingPool != "" && pendingPool != pool {
				if _, err := tx.Exec(ctx, `UPDATE aib_cp_fleet_sync_intents SET status='superseded',secret=NULL,updated_at=$2 WHERE id=$1`, target.PendingCommandID, now); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `UPDATE aib_cp_commands SET retired=true,updated_at=$2 WHERE id=$1 AND result IS NULL`, target.PendingCommandID, now); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `UPDATE aib_cp_fleet_sync_targets SET pending_command_id=NULL,updated_at=$6 WHERE `+targetWhere, append(key.args(), now)...); err != nil {
					return err
				}
			}
		}
		id := pgutil.EncodeTextKey(m.ID + "\x00" + key.HarnessID)
		_, err = tx.Exec(ctx, `INSERT INTO aib_cp_account_bindings(id,machine_id,harness_id,purpose,owner_id,version,pool_id,record,updated_at)
			VALUES($1,$2,$3,$4,$5,1,$6,jsonb_build_object('vendor',$7::text),$8)
			ON CONFLICT(machine_id,harness_id,purpose) DO UPDATE SET pool_id=excluded.pool_id,updated_at=excluded.updated_at`,
			id, m.ID, key.HarnessID, key.Purpose, owner, pool, vendor, now)
		if err != nil {
			return err
		}
		current, err = readBinding(ctx, tx, key, false)
		return err
	})
	return current, active, err
}

func AccountVendor(machine Machine, id string) string {
	for _, h := range machine.Harnesses {
		if h.ID != id || !h.Available {
			continue
		}
		switch h.Protocol {
		case "codex-app-server":
			return "codex"
		case "pi-rpc":
			return "pi"
		}
		for _, vendor := range []string{"codex", "antigravity", "claude", "opencode", "copilot", "qwen"} {
			if strings.EqualFold(h.ID, vendor) || strings.Contains(strings.ToLower(h.Name), vendor) {
				return vendor
			}
		}
	}
	return ""
}
