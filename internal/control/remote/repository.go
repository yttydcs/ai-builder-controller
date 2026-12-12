// Package remote separates durable relay metadata from process-local streams.
package remote

import (
	"context"
	"errors"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const retention = 7 * 24 * time.Hour

type Repository struct{ pool *pgxpool.Pool }

func New(pool *pgxpool.Pool) *Repository { return &Repository{pool: pool} }

type Settings struct {
	DeviceID              string `json:"deviceId"`
	Version               int64  `json:"version"`
	ExecutorMachineID     string `json:"executorMachineId,omitempty"`
	SSHHostKeyFingerprint string `json:"sshHostKeyFingerprint,omitempty"`
}

// Relay identifies one authenticated Node connection. A reconnect uses a new generation.
type Relay struct{ MachineID, InstanceID, Generation string }

type Snapshot struct {
	SettingsVersion   int64  `json:"settingsVersion"`
	RelayGeneration   string `json:"relayGeneration"`
	OwnerID           string `json:"ownerId"`
	DeviceID          string `json:"deviceId"`
	DeviceVersion     int    `json:"deviceVersion"`
	CredentialID      string `json:"credentialId"`
	CredentialVersion int    `json:"credentialVersion"`
	MachineID         string `json:"machineId"`
	InstanceID        string `json:"instanceId"`
}

type PodTarget struct {
	Namespace string `json:"namespace"`
	PodName   string `json:"podName"`
	PodUID    string `json:"podUid"`
	Container string `json:"container"`
}

type HostKeyChallenge struct {
	ID                  string    `json:"id"`
	Fingerprint         string    `json:"fingerprint"`
	PreviousFingerprint string    `json:"previousFingerprint,omitempty"`
	Host                string    `json:"host"`
	Port                int       `json:"port"`
	ExpiresAt           time.Time `json:"expiresAt"`
}
type SessionDetails struct {
	HostKeyChallenge *HostKeyChallenge `json:"hostKeyChallenge,omitempty"`
	DeviceName       string            `json:"deviceName"`
	Kind             string            `json:"kind"`
	Title            string            `json:"title"`
	CreatedAt        time.Time         `json:"createdAt"`
	Target           *PodTarget        `json:"target,omitempty"`
	Error            string            `json:"error,omitempty"`
	ErrorCode        string            `json:"errorCode,omitempty"`
}

type Session struct {
	ID                string    `json:"id"`
	DeviceID          string    `json:"deviceId"`
	ExecutorMachineID string    `json:"executorMachineId"`
	InstanceID        string    `json:"instanceId"`
	Epoch             int64     `json:"epoch"`
	Version           int64     `json:"version"`
	Status            string    `json:"status"`
	UpdatedAt         time.Time `json:"updatedAt"`
	SessionDetails
	Snapshot  Snapshot  `json:"-"`
	ExpiresAt time.Time `json:"-"`
}

type sessionPayload struct {
	Session  SessionDetails `json:"session"`
	Snapshot Snapshot       `json:"snapshot"`
}

// Deletion is the tombstone available to the HTTP idempotency layer.
type Deletion struct {
	ID        string    `json:"id"`
	Epoch     int64     `json:"epoch"`
	DeletedAt time.Time `json:"deletedAt"`
}

func (r *Repository) Settings(ctx context.Context, owner, device string) (Settings, error) {
	s := Settings{DeviceID: device}
	var existingOwner string
	err := r.pool.QueryRow(ctx, `SELECT owner_id,version,executor_machine_id,ssh_host_key_fingerprint
        FROM aib_cp_remote_settings WHERE device_id=$1`, device).Scan(&existingOwner, &s.Version, &s.ExecutorMachineID, &s.SSHHostKeyFingerprint)
	if errors.Is(err, pgx.ErrNoRows) {
		return s, nil
	}
	if err == nil && existingOwner != owner {
		return Settings{}, missing()
	}
	return s, err
}

// UpdateSettings receives an owner and device already authorized by the caller.
func (r *Repository) UpdateSettings(ctx context.Context, owner string, s Settings) (Settings, error) {
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		if s.ExecutorMachineID != "" {
			var machine string
			err := tx.QueryRow(ctx, `SELECT id FROM aib_cp_machines WHERE id=$1 AND owner_id=$2 AND NOT revoked FOR SHARE`,
				s.ExecutorMachineID, owner).Scan(&machine)
			if errors.Is(err, pgx.ErrNoRows) {
				return missing()
			}
			if err != nil {
				return err
			}
		}
		if err := ensureSettings(ctx, tx, owner, s.DeviceID); err != nil {
			return err
		}

		err := tx.QueryRow(ctx, `UPDATE aib_cp_remote_settings SET version=version+1,executor_machine_id=$4,ssh_host_key_fingerprint=$5
            WHERE device_id=$1 AND owner_id=$2 AND version=$3 RETURNING version`,
			s.DeviceID, owner, s.Version, s.ExecutorMachineID, s.SSHHostKeyFingerprint).Scan(&s.Version)
		return settingsConflict(err)
	})
	if err != nil {
		return Settings{}, err
	}
	return s, nil
}

func lockRelay(ctx context.Context, tx pgx.Tx, owner string, relay Relay) error {
	var id string
	err := tx.QueryRow(ctx, `SELECT id FROM aib_cp_machines WHERE id=$1 AND instance_id=$2
        AND instance_id<>'' AND owner_id=$3 AND NOT revoked FOR SHARE`, relay.MachineID, relay.InstanceID, owner).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return unavailable()
	}
	return err
}

func ensureSettings(ctx context.Context, tx pgx.Tx, owner, device string) error {
	_, err := tx.Exec(ctx, `INSERT INTO aib_cp_remote_settings(device_id,owner_id,version,executor_machine_id,ssh_host_key_fingerprint)
        VALUES($1,$2,0,'','') ON CONFLICT (device_id) DO NOTHING`, device, owner)
	return err
}

func verifySettings(ctx context.Context, tx pgx.Tx, s Snapshot, expected int64) error {
	if expected == 0 {
		if err := ensureSettings(ctx, tx, s.OwnerID, s.DeviceID); err != nil {
			return err
		}
	}
	var version int64
	var owner, machine string
	err := tx.QueryRow(ctx, `SELECT owner_id,version,executor_machine_id FROM aib_cp_remote_settings
        WHERE device_id=$1 FOR SHARE`, s.DeviceID).Scan(&owner, &version, &machine)
	if err != nil {
		return settingsConflict(err)
	}
	if owner != s.OwnerID || version != expected || machine != "" && machine != s.MachineID {
		return settingsConflict(pgx.ErrNoRows)
	}
	return nil
}

func relayFor(s Snapshot) Relay { return Relay{s.MachineID, s.InstanceID, s.RelayGeneration} }

// OpenSession persists public metadata for one live relay. Transport grants
// contain secrets and are passed directly to the relay by the caller.
func (r *Repository) OpenSession(ctx context.Context, id string, snapshot Snapshot, settingsVersion int64, details SessionDetails, now, expires time.Time) (Session, error) {
	if !expires.After(now) || snapshot.RelayGeneration == "" ||
		details.Kind != "ssh" && details.Kind != "kubernetes_exec" && details.Kind != "kubernetes_logs" {
		return Session{}, contract.NewProblem(400, "INVALID_REQUEST", "Invalid remote session kind, relay or session expiry.")
	}
	details.CreatedAt, details.Error, details.ErrorCode = now, "", ""
	s := Session{ID: id, DeviceID: snapshot.DeviceID, ExecutorMachineID: snapshot.MachineID, InstanceID: snapshot.InstanceID,
		Epoch: 1, Version: 1, Status: "connecting", UpdatedAt: now, SessionDetails: details, Snapshot: snapshot, ExpiresAt: expires}
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		if err := lockRelay(ctx, tx, snapshot.OwnerID, relayFor(snapshot)); err != nil {
			return err
		}
		if err := verifySettings(ctx, tx, snapshot, settingsVersion); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO aib_cp_remote_sessions(id,owner_id,device_id,machine_id,instance_id,epoch,status,expires_at,record,updated_at)
            VALUES($1,$2,$3,$4,$5,1,'connecting',$6,$7,$8)`, id, snapshot.OwnerID, snapshot.DeviceID, snapshot.MachineID,
			snapshot.InstanceID, expires, sessionPayload{Session: details, Snapshot: snapshot}, now)
		return err
	})
	if err != nil {
		return Session{}, err
	}
	return s, nil
}

const sessionColumns = `id,device_id,machine_id,instance_id,epoch,version,status,expires_at,deleted_at,record,updated_at`

func readSession(row pgx.Row) (Session, *time.Time, error) {
	var s Session
	var deleted *time.Time
	var payload sessionPayload
	err := row.Scan(&s.ID, &s.DeviceID, &s.ExecutorMachineID, &s.InstanceID, &s.Epoch, &s.Version,
		&s.Status, &s.ExpiresAt, &deleted, &payload, &s.UpdatedAt)
	s.Snapshot, s.SessionDetails = payload.Snapshot, payload.Session
	if errors.Is(err, pgx.ErrNoRows) {
		err = missing()
	}
	return s, deleted, err
}

func (r *Repository) Session(ctx context.Context, owner, id string, now time.Time) (Session, error) {
	s, deleted, err := readSession(r.pool.QueryRow(ctx, `SELECT `+sessionColumns+` FROM aib_cp_remote_sessions
        WHERE id=$1 AND owner_id=$2 AND expires_at>$3`, id, owner, now))
	if err != nil {
		return Session{}, err
	}
	if deleted != nil {
		return Session{}, gone()
	}
	return s, nil
}

type SessionUpdate struct {
	HostKeyChallenge         *HostKeyChallenge
	ID, OwnerID              string
	Relay                    Relay
	Epoch, Version           int64
	Status, ErrorCode, Error string
}

func live(status string) bool { return status == "connecting" || status == "active" }

func (r *Repository) AdvanceSession(ctx context.Context, u SessionUpdate, now time.Time) (Session, error) {
	if u.Status != "active" && u.Status != "closed" && u.Status != "failed" && u.Status != "lost" {
		return Session{}, contract.NewProblem(400, "INVALID_REQUEST", "Invalid remote session status.")
	}
	var s Session
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		if err := lockRelay(ctx, tx, u.OwnerID, u.Relay); err != nil {
			return err
		}
		var err error
		s, _, err = readSession(tx.QueryRow(ctx, `UPDATE aib_cp_remote_sessions
            SET status=$7,version=version+1,updated_at=$8,
                expires_at=CASE WHEN $7 IN ('closed','failed','lost') THEN $9 ELSE expires_at END,
                record=jsonb_set(record,'{session}',record->'session' || jsonb_build_object('errorCode',$10::text,'error',$11::text,'hostKeyChallenge',$13::jsonb))
            WHERE id=$1 AND owner_id=$2 AND machine_id=$3 AND instance_id=$4 AND epoch=$5 AND version=$6
                AND record#>>'{snapshot,relayGeneration}'=$12 AND status IN ('connecting','active') AND deleted_at IS NULL AND expires_at>$8
            RETURNING `+sessionColumns, u.ID, u.OwnerID, u.Relay.MachineID, u.Relay.InstanceID, u.Epoch, u.Version,
			u.Status, now, now.Add(retention), u.ErrorCode, u.Error, u.Relay.Generation, u.HostKeyChallenge))
		var problem *contract.Problem
		if errors.As(err, &problem) && problem.Status == 404 {
			return epochChanged()
		}
		return err
	})
	if err != nil {
		return Session{}, err
	}
	return s, nil
}

func (r *Repository) DeleteSession(ctx context.Context, owner, id string, epoch int64, now time.Time) (Deletion, error) {
	var tombstone Deletion
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		s, deleted, err := readSession(tx.QueryRow(ctx, `SELECT `+sessionColumns+` FROM aib_cp_remote_sessions
            WHERE id=$1 AND owner_id=$2 AND expires_at>$3 FOR UPDATE`, id, owner, now))
		if err != nil {
			return err
		}
		if deleted != nil {
			return gone()
		}
		if s.Epoch != epoch {
			return epochChanged()
		}
		if live(s.Status) {
			return contract.NewProblem(409, "SESSION_UNAVAILABLE", "Close the remote session before deleting it.")
		}
		tombstone = Deletion{ID: id, Epoch: s.Epoch, DeletedAt: now}
		_, err = tx.Exec(ctx, `UPDATE aib_cp_remote_sessions SET deleted_at=$2,updated_at=$2,expires_at=$3,
            version=version+1 WHERE id=$1`, id, now, now.Add(retention))
		return err
	})
	if err != nil {
		return Deletion{}, err
	}
	return tombstone, nil
}

func gone() error {
	return contract.NewProblem(410, "REMOTE_SESSION_DELETED", "This remote session record was deleted; explicitly open a new session.")
}
func missing() error { return contract.NewProblem(404, "NOT_FOUND", "Remote record was not found.") }
func unavailable() error {
	return contract.NewProblem(409, "SESSION_UNAVAILABLE", "The remote relay or session is no longer available.")
}
func epochChanged() error {
	return contract.NewProblem(409, "EPOCH_CHANGED", "The remote session has changed. Read the current state.")
}
func settingsConflict(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return contract.NewProblem(409, "RESOURCE_CHANGED", "Reload the connection profile and relay settings.")
	}
	return err
}
