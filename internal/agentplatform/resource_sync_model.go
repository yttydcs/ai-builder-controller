package agentplatform

import (
	"encoding/json"
	"errors"
	"time"
)

const maximumSyncContent = 64 << 10
const maximumSyncOperations = 256

type HarnessSyncTarget struct {
	ID       string   `json:"id"`
	Label    string   `json:"label"`
	Scopes   []string `json:"scopes"`
	Kinds    []string `json:"kinds"`
	MaxBytes int      `json:"maxBytes"`
}

type HarnessSyncResult struct {
	SafeToAutoApply bool                `json:"safeToAutoApply,omitempty"`
	Action          string              `json:"action"`
	Supported       bool                `json:"supported"`
	Targets         []HarnessSyncTarget `json:"targets,omitempty"`
	TargetID        string              `json:"targetId,omitempty"`
	Scope           string              `json:"scope,omitempty"`
	PathLabel       string              `json:"pathLabel,omitempty"`
	CurrentHash     string              `json:"currentHash,omitempty"`
	ContentHash     string              `json:"contentHash,omitempty"`
	ResultHash      string              `json:"resultHash,omitempty"`
	CanApply        bool                `json:"canApply,omitempty"`
	Summary         string              `json:"summary,omitempty"`
	Diff            string              `json:"diff,omitempty"`
	Warnings        []string            `json:"warnings,omitempty"`
	AppliedHash     string              `json:"appliedHash,omitempty"`
	BackupID        string              `json:"backupId,omitempty"`
	RolledBack      bool                `json:"rolledBack,omitempty"`
}

type ResourceSyncOperation struct {
	ID                string             `json:"id"`
	Action            string             `json:"action"`
	Status            string             `json:"status"`
	MachineID         string             `json:"machineId"`
	HarnessID         string             `json:"harnessId"`
	TargetID          string             `json:"targetId,omitempty"`
	Scope             string             `json:"scope,omitempty"`
	ResourceID        string             `json:"resourceId,omitempty"`
	ResourceVersion   int                `json:"resourceVersion,omitempty"`
	SourceOperationID string             `json:"sourceOperationId,omitempty"`
	CreatedAt         time.Time          `json:"createdAt"`
	ExpiresAt         time.Time          `json:"expiresAt"`
	Result            *HarnessSyncResult `json:"result,omitempty"`
	Error             string             `json:"error,omitempty"`
}

type resourceSyncRecord struct {
	// Preserve the request origin for manual previews when no public origin is configured.
	PlatformOrigin     string                `json:"platformOrigin,omitempty"`
	AutoResourceID     string                `json:"autoResourceId,omitempty"`
	AutoPolicyVersion  int                   `json:"autoPolicyVersion,omitempty"`
	AutoDeploymentKey  string                `json:"autoDeploymentKey,omitempty"`
	Operation          ResourceSyncOperation `json:"operation"`
	OwnerID            string                `json:"ownerId"`
	InstanceID         string                `json:"instanceId"`
	ResourceHash       string                `json:"resourceHash,omitempty"`
	SnapshotHash       string                `json:"snapshotHash,omitempty"`
	EncryptedSnapshot  []byte                `json:"snapshot,omitempty"`
	EncryptedResult    []byte                `json:"result,omitempty"`
	ResourceName       string                `json:"resourceName,omitempty"`
	Filename           string                `json:"filename,omitempty"`
	ResourceKind       string                `json:"resourceKind,omitempty"`
	ExpectedTargetHash string                `json:"expectedTargetHash,omitempty"`
	ExpectedResultHash string                `json:"expectedResultHash,omitempty"`
	BackupID           string                `json:"backupId,omitempty"`
	ConsumedBy         string                `json:"consumedBy,omitempty"`
}

type syncResultEnvelope struct {
	Result *HarnessSyncResult `json:"result,omitempty"`
	Error  string             `json:"error,omitempty"`
}

func (record *resourceSyncRecord) snapshotHash() string {
	if record.SnapshotHash != "" {
		return record.SnapshotHash
	}
	return record.ResourceHash
}

func syncAction(value string) bool {
	return value == "targets" || value == "preview" || value == "apply" || value == "rollback"
}
func syncScope(value string) bool { return value == "user" || value == "workspace" }
func syncHash(value string) bool  { return value == "absent" || validHash(value) }

func validateSyncResult(result *HarnessSyncResult) error {
	if result == nil || !syncAction(result.Action) || len(result.Targets) > 32 || len(result.Warnings) > 20 || !bounded(result.PathLabel, 1024) || !bounded(result.Summary, 1024) || !bounded(result.Diff, 16384) {
		return errors.New("invalid or oversized Harness sync result")
	}
	raw, err := json.Marshal(result)
	if err != nil || len(raw) > 64<<10 {
		return errors.New("Harness sync result exceeds 64KiB")
	}
	for _, warning := range result.Warnings {
		if !label(warning, 1024) {
			return errors.New("invalid sync warning")
		}
	}
	if !result.Supported && (len(result.Warnings) == 0 || result.CanApply || result.AppliedHash != "" || len(result.Targets) > 0) {
		return errors.New("unsupported sync requires an explicit warning and no write claims")
	}
	if result.SafeToAutoApply && (result.Action != "preview" || !result.Supported || !result.CanApply) {
		return errors.New("automatic apply safety belongs only to an applicable preview")
	}
	for _, target := range result.Targets {
		if !safeID(target.ID) || !label(target.Label, 256) || len(target.Scopes) < 1 || len(target.Scopes) > 2 || len(target.Kinds) < 1 || len(target.Kinds) > 3 || target.MaxBytes < 1 || target.MaxBytes > maximumSyncContent {
			return errors.New("invalid sync target")
		}
		for _, scope := range target.Scopes {
			if !syncScope(scope) {
				return errors.New("invalid sync target scope")
			}
		}
		for _, kind := range target.Kinds {
			if !validConfigurationKind(kind) {
				return errors.New("invalid sync target resource kind")
			}
		}
	}
	if result.TargetID != "" && !safeID(result.TargetID) || result.Scope != "" && !syncScope(result.Scope) || result.BackupID != "" && !safeID(result.BackupID) || result.CurrentHash != "" && !syncHash(result.CurrentHash) || result.ContentHash != "" && !validHash(result.ContentHash) || result.ResultHash != "" && !validHash(result.ResultHash) || result.AppliedHash != "" && !syncHash(result.AppliedHash) {
		return errors.New("invalid sync target, handle or hash")
	}
	if result.Action != "targets" && len(result.Targets) != 0 {
		return errors.New("sync targets belong only to discovery")
	}
	return nil
}

func validateSyncState(st state) error {
	if len(st.ResourceSync) > maximumSyncOperations {
		return errors.New("too many resource sync operations")
	}
	for id, record := range st.ResourceSync {
		if record == nil || record.Operation.ID != id || !safeID(id) || st.Users[record.OwnerID] == nil || st.Machines[record.Operation.MachineID] == nil || !safeID(record.InstanceID) || !safeID(record.Operation.HarnessID) || !syncAction(record.Operation.Action) || record.Operation.CreatedAt.IsZero() || !record.Operation.ExpiresAt.After(record.Operation.CreatedAt) || record.Operation.Result != nil || len(record.EncryptedResult) > (64<<10)+4096 {
			return errors.New("invalid resource sync ownership or result")
		}
		if record.AutoResourceID != "" {
			if !safeID(record.AutoResourceID) || record.AutoPolicyVersion < 1 || record.AutoPolicyVersion > 1<<53-1 || record.AutoDeploymentKey != configurationSyncKey(record.Operation.MachineID, record.Operation.HarnessID) || record.Operation.Action == "rollback" {
				return errors.New("invalid automatic resource synchronization binding")
			}
		} else if record.AutoPolicyVersion != 0 || record.AutoDeploymentKey != "" {
			return errors.New("automatic synchronization metadata requires its resource identity")
		}
		if record.Operation.Action != "targets" && (!safeID(record.Operation.TargetID) || !syncScope(record.Operation.Scope)) {
			return errors.New("invalid resource sync target scope")
		}
		if record.ExpectedResultHash != "" && !validHash(record.ExpectedResultHash) {
			return errors.New("invalid previewed final resource hash")
		}
		if record.SnapshotHash != "" && !validHash(record.SnapshotHash) || !validControllerURL(record.PlatformOrigin) {
			return errors.New("invalid rendered snapshot hash or platform origin")
		}
		if record.Operation.Action == "preview" || record.Operation.Action == "apply" {
			if !safeID(record.Operation.ResourceID) || record.Operation.ResourceVersion < 1 || !validHash(record.ResourceHash) || len(record.EncryptedSnapshot) < 28 || len(record.EncryptedSnapshot) > maximumSyncContent+28 || !validConfigurationKind(record.ResourceKind) || !resourceFilename(record.Filename) {
				return errors.New("invalid encrypted resource sync snapshot")
			}
		}
		switch record.Operation.Status {
		case "pending", "succeeded", "failed", "expired":
		default:
			return errors.New("invalid resource sync status")
		}
	}
	return nil
}
