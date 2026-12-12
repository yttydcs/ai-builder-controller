package resources

import (
	"time"
)

type OfficialSkillMeta struct {
	Key           string     `json:"key"`
	Repo          string     `json:"repo"`
	Branch        string     `json:"branch"`
	Path          string     `json:"path"`
	Protected     bool       `json:"protected"`
	AutoUpdate    bool       `json:"autoUpdate"`
	SyncToNode    bool       `json:"syncToNode"`
	SyncedHash    string     `json:"syncedHash,omitempty"`
	AvailableHash string     `json:"availableHash,omitempty"`
	LastCheckedAt *time.Time `json:"lastCheckedAt,omitempty"`
	LastSyncedAt  *time.Time `json:"lastSyncedAt,omitempty"`
	LastError     string     `json:"lastError,omitempty"`
}

func CloneOfficialSkillMeta(src *OfficialSkillMeta) *OfficialSkillMeta {
	if src == nil {
		return nil
	}
	cp := *src
	if src.LastCheckedAt != nil {
		t := *src.LastCheckedAt
		cp.LastCheckedAt = &t
	}
	if src.LastSyncedAt != nil {
		t := *src.LastSyncedAt
		cp.LastSyncedAt = &t
	}
	return &cp
}

func OfficialSkillDTO(record Record) map[string]any {
	meta := record.OfficialSkill
	if meta == nil {
		return nil
	}
	locallyModified := meta.SyncedHash != "" && record.Hash != "" && record.Hash != meta.SyncedHash
	updateAvailable := meta.AvailableHash != "" && meta.AvailableHash != record.Hash
	out := map[string]any{
		"key":             meta.Key,
		"repo":            meta.Repo,
		"branch":          meta.Branch,
		"path":            meta.Path,
		"protected":       meta.Protected,
		"autoUpdate":      meta.AutoUpdate,
		"syncToNode":      meta.SyncToNode,
		"locallyModified": locallyModified,
		"updateAvailable": updateAvailable,
	}
	if meta.LastCheckedAt != nil {
		out["lastCheckedAt"] = meta.LastCheckedAt
	}
	if meta.LastSyncedAt != nil {
		out["lastSyncedAt"] = meta.LastSyncedAt
	}
	if meta.LastError != "" {
		out["lastError"] = meta.LastError
	}
	return out
}
