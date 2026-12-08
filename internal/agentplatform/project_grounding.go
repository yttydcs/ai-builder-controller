package agentplatform

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"
	"unicode/utf8"
)

func parseDriveFileReference(value string) (string, string, error) {
	volumeID, name, ok := strings.Cut(value, ":")
	p, err := storagePath(name)
	if !ok || !safeID(volumeID) || err != nil || p == "/" {
		return "", "", invalid("Drive file references must use volumeId:/path/to/file.")
	}
	return volumeID, p, nil
}

func (s *Server) resolveDriveFile(ctx context.Context, st *state, userID, id string) (StorageVolume, StorageEntry, error) {
	volumeID, p, err := parseDriveFileReference(id)
	if err != nil {
		return StorageVolume{}, StorageEntry{}, err
	}
	if err := s.storage.reconcileStorageWithState(st); err != nil {
		return StorageVolume{}, StorageEntry{}, err
	}
	volume, err := s.storage.authorizedVolume(st, assetAccess{userID: userID}, volumeID, false)
	if err != nil {
		return StorageVolume{}, StorageEntry{}, err
	}
	entry, err := s.storage.stat(ctx, volume, p)
	if err == nil && entry.IsDir {
		err = invalid("A drive file reference must point to a file.")
	}
	return volume, entry, err
}

func (s *Server) driveFileGrounding(ctx context.Context, st *state, userID, id string, budget int) (map[string]any, int) {
	volume, entry, err := s.resolveDriveFile(ctx, st, userID, id)
	if err != nil {
		return nil, 0
	}
	contentURL := storageAPI + "/volumes/" + volume.ID + "/content?" + url.Values{"path": {entry.Path}}.Encode()
	out := map[string]any{"kind": "drive_file", "id": id, "path": entry.Path, "label": entry.Name, "size": entry.Size,
		"mediaType": entry.MediaType, "downloadPath": contentURL,
		"shellCommand": "aib file pull " + volume.ID + " " + shellQuoteDriveReference(entry.Path) + " --out " + shellQuoteDriveReference("./"+entry.Name)}
	if budget <= 0 || entry.Size <= 0 {
		return out, 0
	}
	limit := min(int64(budget), entry.Size, 8192)
	body, _, _, err := s.storage.open(ctx, volume, entry.Path, 0, limit)
	if err != nil {
		return out, 0
	}
	data, err := io.ReadAll(io.LimitReader(body, limit))
	body.Close()
	if err != nil {
		return out, 0
	}
	if entry.Size > limit {
		// A bounded read can end within a UTF-8 code point.
		for i := 0; i < utf8.UTFMax-1 && len(data) > 0 && !utf8.Valid(data); i++ {
			data = data[:len(data)-1]
		}
	}
	if isLikelyUTF8Text(data) && (entry.EditableText || strings.HasPrefix(http.DetectContentType(data), "text/plain")) {
		out["content"] = string(data)
		out["truncated"] = int64(len(data)) < entry.Size
		return out, len(data)
	}
	return out, 0
}

func shellQuoteDriveReference(id string) string {
	return "'" + strings.ReplaceAll(id, "'", "'\"'\"'") + "'"
}

type RepoManifest struct {
	PrimaryRemoteURL string              `json:"primaryRemoteUrl,omitempty"`
	DefaultBranch    string              `json:"defaultBranch,omitempty"`
	Subrepos         []RepoManifestEntry `json:"subrepos,omitempty"`
}
type RepoManifestEntry struct {
	RelPath       string `json:"relPath"`
	RemoteURL     string `json:"remoteUrl"`
	DefaultBranch string `json:"defaultBranch,omitempty"`
}
type ProjectDeviceBinding struct {
	DeviceID  string    `json:"deviceId"`
	OwnerID   string    `json:"ownerId,omitempty"`
	OwnerName string    `json:"ownerName,omitempty"`
	Name      string    `json:"name,omitempty"`
	Type      string    `json:"type,omitempty"`
	Endpoint  string    `json:"endpoint,omitempty"`
	Namespace string    `json:"namespace,omitempty"`
	Mode      string    `json:"mode"`
	AddedAt   time.Time `json:"addedAt,omitempty"`
}
type ProjectDetail struct {
	MemoryLibraries []MemoryScopeInfo      `json:"memoryLibraries,omitempty"`
	Project         Project                `json:"project"`
	Members         []any                  `json:"members"`
	Locations       []ProjectLocation      `json:"locations"`
	Invitations     []invitationView       `json:"invitations"`
	BoundDevices    []ProjectDeviceBinding `json:"boundDevices,omitempty"`
}
type locationInput struct {
	MachineID            string `json:"machineId"`
	Cwd                  string `json:"cwd"`
	Name                 string `json:"name,omitempty"`
	Mode                 string `json:"mode,omitempty"`
	GitRemoteFingerprint string `json:"gitRemoteFingerprint,omitempty"`
}

// Remotes are metadata, never a place to store embedded credentials.
func validRepoRemote(remote string) bool {
	if remote == "" {
		return true
	}
	if !label(remote, 4096) {
		return false
	}
	if strings.HasPrefix(remote, "/") || len(remote) > 2 && remote[1] == ':' && (remote[2] == '\\' || remote[2] == '/') {
		return !strings.ContainsAny(remote, "\x00\r\n")
	}
	if strings.Contains(remote, "://") {
		u, err := url.Parse(remote)
		if err == nil && u.Scheme == "file" {
			return u.User == nil && (u.Host == "" || u.Host == "localhost") && strings.HasPrefix(u.Path, "/") && u.RawQuery == "" && u.Fragment == ""
		}
		return err == nil && u.Host != "" && u.RawQuery == "" && u.Fragment == "" && (u.User == nil || u.Scheme == "ssh" && u.User.Username() == "git" && u.User.String() == "git") && (u.Scheme == "https" || u.Scheme == "http" || u.Scheme == "ssh" || u.Scheme == "git")
	}
	// Git's scp-style SSH syntax uses a login, not a password.
	host, repo, ok := strings.Cut(remote, ":")
	return ok && repo != "" && strings.HasPrefix(host, "git@") && !strings.ContainsAny(host, "/\\")
}
func validateRepoManifest(m *RepoManifest) error {
	if m == nil {
		return nil
	}
	if !validRepoRemote(m.PrimaryRemoteURL) || !bounded(m.DefaultBranch, 256) || len(m.Subrepos) > 256 {
		return invalid("Invalid repository manifest; use credential-free Git URLs and at most 256 subrepos.")
	}
	seen := map[string]bool{}
	for _, repo := range m.Subrepos {
		p := repo.RelPath
		if p == "" || p == "." || path.IsAbs(p) || path.Clean(p) != p || strings.ContainsAny(p, "\\:") || p == ".." || strings.HasPrefix(p, "../") || !label(p, 4096) || seen[p] || repo.RemoteURL == "" || !validRepoRemote(repo.RemoteURL) || !bounded(repo.DefaultBranch, 256) {
			return invalid("Subrepos need unique relative paths and credential-free remote URLs.")
		}
		seen[p] = true
	}
	return nil
}
func validateLocation(st *state, userID string, input locationInput) error {
	m := st.Machines[input.MachineID]
	if m == nil || m.Machine.OwnerID != userID {
		return missing()
	}
	if !pathAllowed(input.Cwd, m.Machine) || !bounded(input.Name, 128) || !bounded(input.GitRemoteFingerprint, 4096) || input.Mode != "" && input.Mode != "attached" && input.Mode != "managed" {
		return invalid("Choose an allowed directory, attached/managed mode and bounded metadata.")
	}
	return nil
}
func (s *Server) insertLocation(st *state, projectID string, input locationInput) (*ProjectLocation, error) {
	if len(st.Locations) >= 10000 {
		return nil, errStateLimit
	}
	for _, loc := range st.Locations {
		if loc.ProjectID == projectID && loc.MachineID == input.MachineID && sameDirectory(loc.Cwd, input.Cwd, st.Machines[input.MachineID].Machine) {
			return nil, conflict("This execution environment is already bound to the project.")
		}
	}
	id, err := newID("location_")
	if err != nil {
		return nil, err
	}
	loc := &ProjectLocation{ID: id, ProjectID: projectID, MachineID: input.MachineID, Cwd: input.Cwd, Name: input.Name, Mode: input.Mode, GitRemoteFingerprint: input.GitRemoteFingerprint, CreatedAt: s.now().UTC()}
	st.Locations[id] = loc
	if loc.Mode == "managed" {
		loc.SyncStatus = "idle"
		m := st.Machines[loc.MachineID]
		if st.Projects[projectID].Project.RepoManifest != nil && machineOnline(m.Machine, s.now()) && m.Machine.AIBRuntime {
			if _, err := s.queueRepoSync(st, loc); err != nil {
				return nil, err
			}
		}
	}
	return loc, nil
}
func (s *Server) patchProject(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct {
		AccountPoolIDs      *map[string]string      `json:"accountPoolIds"`
		DefaultAutoApprove  *bool                   `json:"defaultAutoApprove,omitempty"`
		DefaultWorktree     *bool                   `json:"defaultWorktree,omitempty"`
		MemoryLibraryIDs    *[]string               `json:"memoryLibraryIds"`
		GitPushPolicy       *string                 `json:"gitPushPolicy"`
		GitCredentialID     *string                 `json:"gitCredentialId"`
		GitCredentialIDs    *map[string]string      `json:"gitCredentialIds"`
		Name                *string                 `json:"name"`
		Description         *string                 `json:"description"`
		DefaultMachineID    *string                 `json:"defaultMachineId"`
		DefaultHarnessID    *string                 `json:"defaultHarnessId"`
		DefaultModelID      *string                 `json:"defaultModelId"`
		SuperAgentSessionID *string                 `json:"superAgentSessionId"`
		RepoManifest        *RepoManifest           `json:"repoManifest"`
		BoundDevices        *[]ProjectDeviceBinding `json:"boundDevices"`
	}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	p := st.Projects[r.PathValue("id")]
	if p == nil {
		return 0, nil, missing()
	}
	role := projectRole(st, actor(r).UserID, p.Project.ID)
	if !manageable(role) {
		return 0, nil, problem(403, "PROJECT_READ_ONLY", "This role cannot edit the project.")
	}
	if input.MemoryLibraryIDs != nil {
		ids, err := s.validateProjectMemoryLibraries(actor(r).UserID, *input.MemoryLibraryIDs, p.Project.MemoryLibraryIDs)
		if err != nil {
			return 0, nil, err
		}
		p.Project.MemoryLibraryIDs = ids
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(raw, &fields)
	if fields["accountPoolIds"] != nil {
		if input.AccountPoolIDs == nil {
			return 0, nil, invalid("accountPoolIds must be an object.")
		}
		s.resources.mu.Lock()
		err := validateProjectAccountPools(s.resources.state, p.Project.OwnerID, *input.AccountPoolIDs, actor(r).UserID)
		s.resources.mu.Unlock()
		if err != nil {
			return 0, nil, err
		}
		p.Project.AccountPoolIDs = map[string]string{}
		for provider, id := range *input.AccountPoolIDs {
			if id != "" {
				p.Project.AccountPoolIDs[provider] = id
			}
		}
	}
	if input.GitPushPolicy != nil {
		if !validGitPushPolicy(*input.GitPushPolicy) {
			return 0, nil, invalid("Invalid gitPushPolicy.")
		}
		p.Project.GitPushPolicy = *input.GitPushPolicy
	}
	if input.GitCredentialID != nil {
		if err := s.validateGitCredential(p.Project.OwnerID, *input.GitCredentialID, actor(r).UserID); err != nil {
			return 0, nil, err
		}
		p.Project.GitCredentialID = *input.GitCredentialID
	}
	if fields["gitCredentialIds"] != nil {
		if input.GitCredentialIDs == nil {
			return 0, nil, invalid("gitCredentialIds must be an object.")
		}
		normalized, err := s.validateGitCredentialMap(p.Project.OwnerID, *input.GitCredentialIDs, actor(r).UserID)
		if err != nil {
			return 0, nil, err
		}
		p.Project.GitCredentialIDs = normalized
	}
	if input.Name != nil {
		if !label(strings.TrimSpace(*input.Name), 128) {
			return 0, nil, invalid("Enter a project name of at most 128 characters.")
		}
		p.Project.Name = strings.TrimSpace(*input.Name)
	}
	if input.Description != nil {
		if !bounded(*input.Description, 4096) {
			return 0, nil, invalid("description exceeds 4096 characters.")
		}
		p.Project.Description = *input.Description
	}
	if input.DefaultAutoApprove != nil {
		p.Project.DefaultAutoApprove = *input.DefaultAutoApprove
	}
	if input.DefaultWorktree != nil {
		p.Project.DefaultWorktree = *input.DefaultWorktree
	}
	if input.DefaultMachineID != nil {
		id := *input.DefaultMachineID
		if id != "" {
			found := false
			if m := st.Machines[id]; m != nil && m.Machine.OwnerID == p.Project.OwnerID && !m.Machine.Revoked {
				found = true
			}
			for _, l := range st.Locations {
				if l.ProjectID == p.Project.ID && l.MachineID == id {
					found = true
				}
			}
			if !found {
				return 0, nil, invalid("defaultMachineId must be an owned or project-bound machine.")
			}
		}
		p.Project.DefaultMachineID = id
	}
	for _, item := range []struct {
		value  *string
		target *string
	}{{input.DefaultHarnessID, &p.Project.DefaultHarnessID}, {input.DefaultModelID, &p.Project.DefaultModelID}} {
		if item.value != nil {
			if *item.value != "" && !label(*item.value, 256) {
				return 0, nil, invalid("Invalid default Harness or model identity.")
			}
			*item.target = *item.value
		}
	}
	if input.SuperAgentSessionID != nil {
		id := *input.SuperAgentSessionID
		if id != "" {
			record := st.Sessions[id]
			if record == nil || !s.canReadSession(st, actor(r).UserID, record.Session) || record.Session.ProjectID != p.Project.ID || record.Session.ArchivedAt != nil {
				return 0, nil, invalid("superAgentSessionId must be an unarchived session in this project.")
			}
		}
		if old := st.Sessions[p.Project.SuperAgentSessionID]; old != nil && old.Session.Role == "superagent" {
			old.Session.Role = ""
		}
		p.Project.SuperAgentSessionID = id
		if id != "" {
			st.Sessions[id].Session.Role = "superagent"
		}
	}
	if _, exists := fields["repoManifest"]; exists {
		if input.RepoManifest != nil && input.RepoManifest.PrimaryRemoteURL == "" && len(input.RepoManifest.Subrepos) == 0 {
			input.RepoManifest = nil
		}
		if err := validateRepoManifest(input.RepoManifest); err != nil {
			return 0, nil, err
		}
		p.Project.RepoManifest = input.RepoManifest
	}
	if input.BoundDevices != nil {
		bindings, err := s.replaceProjectDevices(p, actor(r).UserID, *input.BoundDevices)
		if err != nil {
			return 0, nil, err
		}
		p.BoundDevices = bindings
	}
	p.Project.UpdatedAt = s.now().UTC()
	return s.getProject(st, r, nil)
}
