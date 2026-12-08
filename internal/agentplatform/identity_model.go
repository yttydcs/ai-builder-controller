package agentplatform

import (
	"encoding/json"
	"errors"
	"time"
)

const legacyOwnerID = "user_legacy_owner"

type User struct {
	ID          string `json:"id"`
	Email       string `json:"email"`
	Name        string `json:"name"`
	Avatar      string `json:"avatar,omitempty"`
	IsSiteAdmin bool   `json:"isSiteAdmin,omitempty"`
}
type userRecord struct {
	User         User      `json:"user"`
	PasswordHash string    `json:"passwordHash"`
	CreatedAt    time.Time `json:"createdAt"`
}
type accountSession struct {
	UserID    string    `json:"userId"`
	ExpiresAt time.Time `json:"expiresAt"`
}
type Project struct {
	GitPushPolicy       string            `json:"gitPushPolicy,omitempty"`
	AccountPoolIDs      map[string]string `json:"accountPoolIds,omitempty"`
	DefaultAutoApprove  bool              `json:"defaultAutoApprove,omitempty"`
	DefaultWorktree     bool              `json:"defaultWorktree,omitempty"`
	MemoryLibraryIDs    []string          `json:"memoryLibraryIds,omitempty"`
	GitCredentialID     string            `json:"gitCredentialId,omitempty"`
	GitCredentialIDs    map[string]string `json:"gitCredentialIds,omitempty"`
	Description         string            `json:"description,omitempty"`
	DefaultMachineID    string            `json:"defaultMachineId,omitempty"`
	DefaultHarnessID    string            `json:"defaultHarnessId,omitempty"`
	DefaultModelID      string            `json:"defaultModelId,omitempty"`
	SuperAgentSessionID string            `json:"superAgentSessionId,omitempty"`
	RepoManifest        *RepoManifest     `json:"repoManifest,omitempty"`
	ID                  string            `json:"id"`
	Name                string            `json:"name"`
	OwnerID             string            `json:"ownerId"`
	CreatedAt           time.Time         `json:"createdAt"`
	UpdatedAt           time.Time         `json:"updatedAt"`
	MyRole              string            `json:"myRole,omitempty"`
}
type membership struct {
	Role     string    `json:"role"`
	JoinedAt time.Time `json:"joinedAt"`
}
type projectRecord struct {
	BoundDevices []ProjectDeviceBinding `json:"boundDevices,omitempty"`
	Project      Project                `json:"project"`
	Members      map[string]membership  `json:"members"`
}
type ProjectLocation struct {
	MachineName          string     `json:"machineName,omitempty"`
	MachineOwnerID       string     `json:"machineOwnerId,omitempty"`
	MachineOwnerName     string     `json:"machineOwnerName,omitempty"`
	SyncStatus           string     `json:"syncStatus,omitempty"`
	LastSyncedAt         *time.Time `json:"lastSyncedAt,omitempty"`
	SyncError            string     `json:"syncError,omitempty"`
	Mode                 string     `json:"mode,omitempty"`
	GitRemoteFingerprint string     `json:"gitRemoteFingerprint,omitempty"`
	ID                   string     `json:"id"`
	ProjectID            string     `json:"projectId"`
	MachineID            string     `json:"machineId"`
	Cwd                  string     `json:"cwd"`
	Name                 string     `json:"name,omitempty"`
	CreatedAt            time.Time  `json:"createdAt"`
}
type Invitation struct {
	ID            string     `json:"id"`
	ProjectID     string     `json:"projectId"`
	Role          string     `json:"role"`
	Email         string     `json:"email,omitempty"`
	CreatedAt     time.Time  `json:"createdAt"`
	ExpiresAt     *time.Time `json:"expiresAt,omitempty"`
	Permanent     bool       `json:"permanent,omitempty"`
	MaxUses       int        `json:"maxUses,omitempty"`
	UnlimitedUses bool       `json:"unlimitedUses,omitempty"`
	UsedCount     int        `json:"usedCount"`
	UsedAt        *time.Time `json:"usedAt,omitempty"`
	RevokedAt     *time.Time `json:"revokedAt,omitempty"`
}
type invitationRecord struct {
	Invitation  Invitation `json:"invitation"`
	TokenHash   string     `json:"tokenHash"`
	TokenCipher []byte     `json:"tokenCipher,omitempty"`
}
type invitationView struct {
	Invitation
	InviteToken string `json:"inviteToken,omitempty"`
}

type InspectCapabilities struct {
	Account        bool `json:"account,omitempty"`
	Models         bool `json:"models"`
	Skills         bool `json:"skills"`
	Commands       bool `json:"commands"`
	NativeSessions bool `json:"nativeSessions"`
	NativeHistory  bool `json:"nativeHistory"`
	ModelSelection bool `json:"modelSelection"`
}
type InspectModel struct {
	ConfigOptionsLoaded bool                  `json:"configOptionsLoaded,omitempty"`
	ID                  string                `json:"id"`
	Name                string                `json:"name"`
	Description         string                `json:"description,omitempty"`
	IsDefault           bool                  `json:"isDefault,omitempty"`
	Hidden              bool                  `json:"hidden,omitempty"`
	ConfigOptions       []InspectConfigOption `json:"configOptions,omitzero"`
}
type InspectToken struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"`
	Prefix      string `json:"prefix"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	InsertText  string `json:"insertText"`
}
type NativeSession struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	Cwd       string `json:"cwd"`
	UpdatedAt string `json:"updatedAt,omitempty"`
}
type NativeMessage struct {
	Role string `json:"role"`
	Text string `json:"text"`
}
type NativeSessionDetail struct {
	ID        string          `json:"id"`
	Title     string          `json:"title"`
	Cwd       string          `json:"cwd"`
	UpdatedAt string          `json:"updatedAt,omitempty"`
	Messages  []NativeMessage `json:"messages"`
}
type InspectResult struct {
	DefaultModelID string                `json:"defaultModelId,omitempty"`
	Kind           string                `json:"kind"`
	Capabilities   InspectCapabilities   `json:"capabilities"`
	Models         []InspectModel        `json:"models,omitzero"`
	Tokens         []InspectToken        `json:"tokens,omitempty"`
	NativeSessions []NativeSession       `json:"nativeSessions,omitempty"`
	NativeSession  *NativeSessionDetail  `json:"nativeSession,omitempty"`
	NextCursor     string                `json:"nextCursor,omitempty"`
	Warnings       []string              `json:"warnings,omitempty"`
	ConfigOptions  []InspectConfigOption `json:"configOptions,omitzero"`
	Catalog        *InspectCatalogState  `json:"catalog,omitempty"`
	HarnessKey     string                `json:"harnessKey,omitempty"`
	Account        *NativeAccount        `json:"account,omitempty"`
}

func (result *InspectResult) UnmarshalJSON(raw []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return err
	}
	if value, ok := fields["capabilities"]; !ok || string(value) == "null" {
		return errors.New("inspection capabilities are required")
	}
	type wire InspectResult
	var decoded wire
	if err := strictDecode(raw, &decoded); err != nil {
		return err
	}
	*result = InspectResult(decoded)
	return nil
}

type Operation struct {
	ID        string         `json:"id"`
	MachineID string         `json:"machineId"`
	HarnessID string         `json:"harnessId"`
	ProjectID string         `json:"projectId,omitempty"`
	Kind      string         `json:"kind"`
	Status    string         `json:"status"`
	CreatedAt time.Time      `json:"createdAt"`
	ExpiresAt time.Time      `json:"expiresAt"`
	Result    *InspectResult `json:"result,omitempty"`
	Error     string         `json:"error,omitempty"`
}
type operationRecord struct {
	CatalogDirectoryRead bool      `json:"catalogDirectoryRead,omitempty"`
	CatalogGen           uint64    `json:"catalogGen,omitempty"`
	CatalogForce         bool      `json:"catalogForce,omitempty"`
	CatalogOpenID        string    `json:"catalogOpenId,omitempty"`
	CatalogModelID       string    `json:"catalogModelId,omitempty"`
	CatalogSessionID     string    `json:"catalogSessionId,omitempty"`
	CatalogSeq           uint64    `json:"catalogSeq,omitempty"`
	CatalogWarmCluster   bool      `json:"catalogWarmCluster,omitempty"`
	CatalogRevision      uint64    `json:"catalogRevision,omitempty"`
	Operation            Operation `json:"operation"`
	OwnerID              string    `json:"ownerId"`
	Cwd                  string    `json:"cwd"`
	CursorCipher         []byte    `json:"cursorCipher,omitempty"`
}
