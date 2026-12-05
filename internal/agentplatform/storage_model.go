package agentplatform

import "time"

type NodeStorageReport struct {
	DataRoot     string   `json:"dataRoot"`
	WorkspaceDir string   `json:"workspaceDir"`
	StorageDir   string   `json:"storageDir"`
	CacheDir     string   `json:"cacheDir"`
	AllowedRoots []string `json:"allowedRoots"`
	TotalBytes   uint64   `json:"totalBytes"`
	FreeBytes    uint64   `json:"freeBytes"`
}

type StorageRelayStatus struct {
	Connected bool `json:"connected"`
}

func validateNodeStorageReport(report *NodeStorageReport) error {
	if report == nil {
		return nil
	}
	if len(report.AllowedRoots) > 256 || report.FreeBytes > report.TotalBytes {
		return invalid("Invalid Node storage roots or disk capacity.")
	}
	for _, value := range append([]string{report.DataRoot, report.WorkspaceDir, report.StorageDir, report.CacheDir}, report.AllowedRoots...) {
		if value != "" && !label(value, 4096) {
			return invalid("Node storage paths must be at most 4096 characters.")
		}
	}
	return nil
}

type StorageScope string

const (
	storageGlobal   StorageScope = "global"
	storagePersonal StorageScope = "personal"
	storageProject  StorageScope = "project"
)

type StorageQuota struct {
	TotalBytes uint64 `json:"totalBytes,omitempty"`
	FreeBytes  uint64 `json:"freeBytes,omitempty"`
	UsedBytes  uint64 `json:"usedBytes,omitempty"`
}

type storageOwnership struct {
	ID              string       `json:"id"`
	Scope           StorageScope `json:"scope"`
	OwnerID         string       `json:"ownerId,omitempty"`
	Name            string       `json:"name"`
	Description     string       `json:"description,omitempty"`
	IsSystemDefault bool         `json:"isSystemDefault,omitempty"`
	CreatedAt       time.Time    `json:"createdAt"`
	UpdatedAt       time.Time    `json:"updatedAt"`
}

type StorageDevice struct {
	storageOwnership
	Driver        string          `json:"driver"`
	Config        map[string]any  `json:"config"`
	SecretStatus  map[string]bool `json:"secretSet"`
	Status        string          `json:"status"`
	StatusMessage string          `json:"statusMessage,omitempty"`
	Quota         *StorageQuota   `json:"quota,omitempty"`
}

type storedStorageDevice struct {
	StorageDevice
	SecretCipher []byte `json:"secretCipher,omitempty"`
}

type ReplicaRule struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	DeviceIDs   []string `json:"deviceIds"`
	MinReplicas int      `json:"minReplicas"`
	WriteMode   string   `json:"writeMode"`
}

type StoragePolicyHealth struct {
	OnlineDevices   int `json:"onlineDevices"`
	TotalDevices    int `json:"totalDevices"`
	PendingReplicas int `json:"pendingReplicas"`
	FailedReplicas  int `json:"failedReplicas"`
}

type StoragePolicy struct {
	storageOwnership
	DeviceIDs        []string             `json:"deviceIds"`
	Aggregation      string               `json:"aggregation"`
	MinTotalReplicas int                  `json:"minTotalReplicas"`
	Rules            []ReplicaRule        `json:"rules"`
	Health           *StoragePolicyHealth `json:"health,omitempty"`
}

type StorageImplementation struct {
	storageOwnership
	PolicyID string `json:"policyId"`
	DirMode  string `json:"dirMode"`
}

type VolumeMount struct {
	ID        string `json:"id"`
	MountPath string `json:"mountPath"`
	ImplID    string `json:"implId"`
	Subpath   string `json:"subpath"`
}

type StorageVolume struct {
	storageOwnership
	Kind        string        `json:"kind"`
	ProjectID   string        `json:"projectId,omitempty"`
	Slug        string        `json:"slug"`
	RootImplID  string        `json:"rootImplId"`
	RootSubpath string        `json:"rootSubpath"`
	Mounts      []VolumeMount `json:"mounts"`
	Writable    bool          `json:"writable"`
	WebDAVPath  string        `json:"webdavPath"`
	Quota       *StorageQuota `json:"quota,omitempty"`
}

type StorageMirror struct {
	storageOwnership
	Slug       string `json:"slug"`
	Title      string `json:"title"`
	VolumeID   string `json:"volumeId"`
	BasePath   string `json:"basePath"`
	Visibility string `json:"visibility"`
	Enabled    bool   `json:"enabled"`
}

type RawEntryInfo struct {
	Name          string `json:"name"`
	IsDir         bool   `json:"isDir"`
	Size          int64  `json:"size"`
	ModTimeUnixMS int64  `json:"mtimeUnixMs"`
	ETag          string `json:"etag,omitempty"`
	SHA256        string `json:"sha256,omitempty"`
}

type StorageEntry struct {
	Name           string          `json:"name"`
	Path           string          `json:"path"`
	IsDir          bool            `json:"isDir"`
	IsMountPoint   bool            `json:"isMountPoint,omitempty"`
	MountImplID    string          `json:"mountImplId,omitempty"`
	Size           int64           `json:"size"`
	MediaType      string          `json:"mediaType,omitempty"`
	Mtime          time.Time       `json:"mtime"`
	ETag           string          `json:"etag,omitempty"`
	PreviewKind    string          `json:"previewKind"`
	EditableText   bool            `json:"editableText"`
	ReplicaSummary *ReplicaSummary `json:"replicaSummary,omitempty"`
	SkillBinding   *storageSkill   `json:"skillBinding,omitempty"`
}

type ReplicaSummary struct {
	Synced int    `json:"synced"`
	Target int    `json:"target"`
	Status string `json:"status"`
}

type ReplicaJob struct {
	ImplID         string `json:"implId"`
	SourceDeviceID string `json:"sourceDeviceId,omitempty"`
	TargetDeviceID string `json:"targetDeviceId"`
	ObjectOrPath   string `json:"objectOrRelPath"`
	ToPath         string `json:"toPath,omitempty"`
	Operation      string `json:"operation"`
	ExpectedSHA256 string `json:"expectedSha256,omitempty"`
	Size           int64  `json:"size,omitempty"`
	Recursive      bool   `json:"recursive,omitempty"`
	Failed         bool   `json:"failed,omitempty"`
}

type CloudSkillStorageBinding struct {
	VolumeID string `json:"volumeId"`
	Path     string `json:"path"`
}

type storageSkill struct {
	SkillID string `json:"skillId"`
	Slug    string `json:"slug"`
	Name    string `json:"name"`
}
