package resources

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"math"
	"strings"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

type AccountProvider struct {
	ID       string `json:"id"`
	AuthKind string `json:"authKind"`
	Portable bool   `json:"portable"`
	Note     string `json:"note,omitempty"`
}

type AccountSyncCapabilities struct {
	Vendor            string   `json:"vendor"`
	Strategy          string   `json:"strategy"`
	CanInspect        bool     `json:"canInspect"`
	CanInspectQuota   bool     `json:"canInspectQuota"`
	CanPull           bool     `json:"canPull"`
	CanPush           bool     `json:"canPush"`
	PushModes         []string `json:"pushModes,omitempty"`
	PullBlockedReason string   `json:"pullBlockedReason,omitempty"`
	PushBlockedReason string   `json:"pushBlockedReason,omitempty"`
}

type CapturedAccountState struct {
	Vendor           string                  `json:"vendor"`
	Status           string                  `json:"status"`
	AuthKind         string                  `json:"authKind,omitempty"`
	AuthType         string                  `json:"authType,omitempty"`
	StorageMode      string                  `json:"storageMode"`
	PathLabel        string                  `json:"pathLabel,omitempty"`
	Email            string                  `json:"email,omitempty"`
	AccountID        string                  `json:"accountId,omitempty"`
	Plan             string                  `json:"plan,omitempty"`
	Providers        []AccountProvider       `json:"providers,omitempty"`
	EnvOverrides     []string                `json:"envOverrides,omitempty"`
	LocalPayloadHash string                  `json:"localPayloadHash,omitempty"`
	QuotaStatus      string                  `json:"quotaStatus"`
	Quotas           []AccountQuota          `json:"quotas"`
	Capabilities     AccountSyncCapabilities `json:"capabilities"`
	Warnings         []string                `json:"warnings,omitempty"`
	CheckedAt        string                  `json:"checkedAt"`
}

func ValidateCapturedAccountState(a *CapturedAccountState) error {
	if a == nil {
		return invalidPayload("An account state is required.")
	}
	if a.Quotas == nil {
		a.Quotas = []AccountQuota{}
	}
	switch a.Status {
	case "authenticated", "signed_out", "not_required", "unavailable":
	default:
		return invalidPayload("Invalid account status.")
	}
	switch a.StorageMode {
	case "file", "keyring", "env", "managed_env", "none", "unknown":
	default:
		return invalidPayload("Invalid account storageMode.")
	}
	switch a.QuotaStatus {
	case "available", "unavailable", "not_applicable":
	default:
		return invalidPayload("Invalid quotaStatus.")
	}
	if (a.AuthKind != "" && !ValidAccountAuthKind(a.AuthKind)) || a.LocalPayloadHash != "" && !validHash(a.LocalPayloadHash) {
		return invalidPayload("Invalid account authKind or payload hash.")
	}
	if _, err := time.Parse(time.RFC3339Nano, a.CheckedAt); err != nil {
		return invalidPayload("Invalid account checkedAt.")
	}
	if len(a.Providers) > 256 || len(a.EnvOverrides) > 128 || len(a.Warnings) > 128 || len(a.Quotas) > 32 {
		return invalidPayload("Account metadata exceeds its limits.")
	}
	for _, v := range []string{a.AuthType, a.PathLabel, a.Email, a.AccountID, a.Plan, a.Capabilities.PullBlockedReason, a.Capabilities.PushBlockedReason} {
		if !bounded(v, 4096) {
			return invalidPayload("Account metadata exceeds its limits.")
		}
	}
	for _, q := range a.Quotas {
		if !label(q.ID, 256) || !bounded(q.Name, 256) || math.IsNaN(q.UsedPercent) || math.IsInf(q.UsedPercent, 0) || q.UsedPercent < 0 || q.UsedPercent > 100 || q.WindowMinutes < 0 {
			return invalidPayload("Invalid account quota.")
		}
		if _, err := time.Parse(time.RFC3339Nano, q.ResetsAt); err != nil {
			return invalidPayload("Invalid quota resetsAt.")
		}
	}
	raw, _ := json.Marshal(a)
	if len(raw) > 64<<10 {
		return invalidPayload("Account metadata exceeds 64 KiB.")
	}
	return nil
}

type AccountCapture struct {
	ID, Name, Plan, Notes, Pool string
	Version                     int64
	Tags                        []string
	MachineID, HarnessID        string
	Payload                     *AccountPayloadEnvelope
	Hash                        string
	State                       *CapturedAccountState
}

// SaveAccountCapture runs with the Resources lock held for the enclosing
// transaction updates and its commit callback.
func (s *Store) SaveAccountCapture(ctx context.Context, tx pgx.Tx, owner string, in AccountCapture, now time.Time) (Record, error) {
	record := s.state.Records[in.ID]
	content := InventoryContent{}
	if in.ID == "" {
		id, err := newID("resource_")
		if err != nil {
			return Record{}, err
		}
		record = Record{ID: id, OwnerID: owner, Kind: "subscription_account", Name: in.Name, CreatedAt: now, Subscription: &SubscriptionAccount{Provider: in.Payload.Vendor}}
		if record.Name == "" {
			record.Name = in.HarnessID + " account"
		}
	} else {
		if record.OwnerID != owner || record.Kind != "subscription_account" {
			return Record{}, contract.NewProblem(404, "NOT_FOUND", "The account was not found.")
		}
		if int64(record.Version) != in.Version || record.Subscription.Provider != in.Payload.Vendor {
			return Record{}, contract.NewProblem(409, "RESOURCE_CHANGED", "The account version or provider changed.")
		}
		var err error
		content, err = s.ReadInventoryContent(record)
		if err != nil {
			return Record{}, err
		}
		copy := *record.Subscription
		record.Subscription = &copy
		if in.Name != "" {
			record.Name = in.Name
		}
	}
	if in.Notes != "" {
		content.Notes = in.Notes
	}
	meta := record.Subscription
	meta.Email, meta.AccountID = in.State.Email, in.State.AccountID
	if in.Plan != "" {
		meta.Plan = in.Plan
	} else if in.State.Plan != "" {
		meta.Plan = in.State.Plan
	}
	if in.Pool != "" {
		meta.Pool = in.Pool
	}
	if len(in.Tags) != 0 {
		meta.Tags = in.Tags
	}
	meta.SourceKind, meta.SourceMachineID, meta.SourceHarnessID, meta.PulledAt = "pulled", in.MachineID, in.HarnessID, &now
	if in.State.QuotaStatus == "available" {
		meta.LastQuota = &AccountQuotaSummary{QuotaStatus: in.State.QuotaStatus, Quotas: in.State.Quotas, CheckedAt: in.State.CheckedAt, MachineID: in.MachineID}
	}
	applyAccountPayloadMetadata(meta, in.Payload, in.Hash)
	content.AccountPayload = in.Payload
	if err := ValidateInventoryContent(content, false, s.limits.MaxConfigurationBytes); err != nil {
		return Record{}, err
	}
	raw, err := json.Marshal(content)
	if err != nil {
		return Record{}, err
	}
	record.Size, record.Hash = int64(len(raw)), digest(raw)
	if err := ValidateInventoryMetadata(record); err != nil {
		return Record{}, err
	}
	if err := s.CheckQuota(s.state, record); err != nil {
		return Record{}, err
	}
	oldBlob := record.BlobID
	record.BlobID, err = newID("blob_")
	if err != nil {
		return Record{}, err
	}
	record.Version++
	record.UpdatedAt = now
	if err := s.writeBlobTx(ctx, tx, record.BlobID, raw, now); err != nil {
		return Record{}, err
	}
	if err := s.saveResourceRecord(ctx, tx, record, now); err != nil {
		return Record{}, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM aib_res_account_health WHERE id=$1`, record.ID); err != nil {
		return Record{}, err
	}
	if oldBlob != "" {
		if _, err := tx.Exec(ctx, `DELETE FROM aib_res_blobs WHERE id=$1 AND NOT EXISTS(SELECT 1 FROM aib_res_records WHERE record->>'blobId'=$1)`, oldBlob); err != nil {
			return Record{}, err
		}
	}
	pgutil.AfterCommit(ctx, func() {
		delete(s.state.AccountHealth, record.ID)
		delete(s.pgShadow.accountHealth, record.ID)
	})
	return record, nil
}

func (s *Store) writeBlobTx(ctx context.Context, tx pgx.Tx, id string, raw []byte, now time.Time) error {
	nonce := make([]byte, s.cipher.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	sealed := s.cipher.Seal(nonce, nonce, raw, []byte(id))
	if _, err := tx.Exec(ctx, `INSERT INTO aib_res_blobs(id,ciphertext,updated_at) VALUES($1,$2,$3)`, id, sealed, now); err != nil {
		return err
	}
	return nil
}

func (s *Store) saveResourceRecord(ctx context.Context, tx pgx.Tx, record Record, now time.Time) error {
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO aib_res_records(id,record,updated_at) VALUES($1,$2,$3)
		ON CONFLICT(id) DO UPDATE SET record=excluded.record,updated_at=excluded.updated_at`, record.ID, data, now); err != nil {
		return err
	}
	pgutil.AfterCommit(ctx, func() {
		s.state.Records[record.ID] = record
		s.pgShadow.records[record.ID] = sha256.Sum256(data)
	})
	return nil
}

func (s *Store) SaveAccountQuotaTx(ctx context.Context, tx pgx.Tx, owner, id, hash, plan string, quota AccountQuotaSummary, at, now time.Time) (bool, error) {
	record := s.state.Records[id]
	if record.OwnerID != owner || record.Subscription == nil || record.Subscription.PayloadHash != hash {
		return false, nil
	}
	current := *record.Subscription
	if current.QuotaCheckedAt != nil && !at.After(*current.QuotaCheckedAt) {
		return false, nil
	}
	current.LastQuota, current.QuotaCheckedAt = &quota, &at
	if plan != "" {
		current.Plan = plan
	}
	record.Subscription = &current
	err := s.saveResourceRecord(ctx, tx, record, now)
	return err == nil, err
}

// SaveCloudQuotaTx publishes an observation and optional rotated token against the account originally fetched.
func (s *Store) SaveCloudQuotaTx(ctx context.Context, tx pgx.Tx, expected Record, plan string, quotas []AccountQuota, updatedToken string, observed, now time.Time) (Record, InventoryContent, error) {
	record := s.state.Records[expected.ID]
	if record.Subscription == nil || record.OwnerID != expected.OwnerID {
		return Record{}, InventoryContent{}, contract.NewProblem(404, "NOT_FOUND", "The account was not found.")
	}
	if record.Version != expected.Version || record.Subscription.PayloadHash != expected.Subscription.PayloadHash {
		return Record{}, InventoryContent{}, contract.NewProblem(409, "RESOURCE_CHANGED", "The account changed during the quota check.")
	}
	content, err := s.ReadInventoryContent(record)
	if err != nil {
		return Record{}, InventoryContent{}, err
	}
	meta := *record.Subscription
	record.Subscription = &meta
	if meta.QuotaCheckedAt == nil || !observed.Before(*meta.QuotaCheckedAt) {
		meta.LastQuota = &AccountQuotaSummary{QuotaStatus: "available", Quotas: quotas, CheckedAt: observed.Format(time.RFC3339Nano), MachineID: "cloud"}
		meta.QuotaCheckedAt = &observed
		if plan != "" && (meta.Plan == "" || strings.HasPrefix(meta.Plan, "OAuth (")) {
			meta.Plan = plan
		}
	}
	oldBlob := record.BlobID
	if updatedToken != "" {
		payload := *content.AccountPayload
		payload.Token = updatedToken
		hash, err := NormalizeAccountPayload(&payload)
		if err != nil {
			return Record{}, InventoryContent{}, err
		}
		content.AccountPayload = &payload
		raw, err := json.Marshal(content)
		if err != nil {
			return Record{}, InventoryContent{}, err
		}
		record.BlobID, err = newID("blob_")
		if err != nil {
			return Record{}, InventoryContent{}, err
		}
		record.Size, record.Hash = int64(len(raw)), digest(raw)
		if err := s.CheckQuota(s.state, record); err != nil {
			return Record{}, InventoryContent{}, err
		}
		if err := s.writeBlobTx(ctx, tx, record.BlobID, raw, now); err != nil {
			return Record{}, InventoryContent{}, err
		}
		applyAccountPayloadMetadata(&meta, &payload, hash)
	}
	if err := s.saveResourceRecord(ctx, tx, record, now); err != nil {
		return Record{}, InventoryContent{}, err
	}
	if oldBlob != record.BlobID {
		if _, err := tx.Exec(ctx, `DELETE FROM aib_res_blobs WHERE id=$1 AND NOT EXISTS(SELECT 1 FROM aib_res_records WHERE record->>'blobId'=$1)`, oldBlob); err != nil {
			return Record{}, InventoryContent{}, err
		}
	}
	return record, content, nil
}

func (s *Store) RecordAccountHealthTx(ctx context.Context, tx pgx.Tx, id string, health AccountHealthState, now time.Time) error {
	data, err := json.Marshal(health)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO aib_res_account_health(id,record,updated_at) VALUES($1,$2,$3)
        ON CONFLICT(id) DO UPDATE SET record=excluded.record,updated_at=excluded.updated_at`, id, data, now); err != nil {
		return err
	}
	pgutil.AfterCommit(ctx, func() {
		s.state.AccountHealth[id] = health
		s.pgShadow.accountHealth[id] = sha256.Sum256(data)
	})
	return nil
}
