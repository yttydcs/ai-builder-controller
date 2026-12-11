package agentplatform

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const maxStateBytes = 64 << 20

type store struct {
	mu       sync.Mutex
	path     string
	lock     *os.File
	state    state
	cipher   cipher.AEAD
	keyring  *masterKeyring
	pg       *pgControlStore
	onCommit func(previous, next state)
}

func openStore(path, adminToken string) (*store, error) {
	return openStoreWithConfig(Config{StateFile: path, AdminToken: adminToken})
}

func openStoreWithConfig(cfg Config) (*store, error) {
	path := cfg.StateFile
	if !filepath.IsAbs(path) {
		return nil, errors.New("AI_BUILDER_STATE_FILE must be an absolute path")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, fmt.Errorf("create state directory: %w", err)
	}
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, fmt.Errorf("open state lock: %w", err)
	}
	if err := lockFile(lock); err != nil {
		lock.Close()
		return nil, fmt.Errorf("state already owned by another controller: %w", err)
	}
	var pg *pgControlStore
	success := false
	defer func() {
		if !success {
			if pg != nil {
				pg.close()
			}
			lock.Close()
		}
	}()

	now := time.Now
	if cfg.Now != nil {
		now = cfg.Now
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	if cfg.PostgresDSN != "" {
		pg, err = openPGControlStore(ctx, cfg.PostgresDSN)
		if err != nil {
			return nil, err
		}
	}

	var pgPool = (*pgControlStore)(nil)
	if pg != nil {
		pgPool = pg
	}
	var pool = func() *pgControlStore { return pgPool }()
	var kr *masterKeyring
	if pool != nil {
		kr, err = openMasterKeyring(ctx, pool.pool, path, cfg.AdminToken, cfg.PreviousAdminToken, now())
	} else {
		kr, err = openMasterKeyring(ctx, nil, path, cfg.AdminToken, cfg.PreviousAdminToken, now())
	}
	if err != nil {
		return nil, err
	}
	aead, err := kr.DomainAEAD("ai-builder-idempotency-v1:")
	if err != nil {
		return nil, err
	}

	s := &store{path: path, lock: lock, state: emptyState(), cipher: aead, keyring: kr, pg: pg}

	loadLegacyFile := func() (state, []byte, bool, error) {
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			return emptyState(), nil, false, nil
		}
		if err != nil {
			return state{}, nil, false, fmt.Errorf("inspect state: %w", err)
		}
		if !info.Mode().IsRegular() || info.Size() > maxStateBytes {
			return state{}, nil, false, errors.New("state must be a regular file at most 64 MiB; existing data was not changed")
		}
		if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
			return state{}, nil, false, errors.New("state file permissions must be 0600; existing data was not changed")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return state{}, nil, false, fmt.Errorf("read state: %w", err)
		}
		var loaded state
		if err := json.Unmarshal(data, &loaded); err != nil {
			return state{}, nil, false, fmt.Errorf("invalid state; existing data was not changed: %w", err)
		}
		rewrite := false
		for _, c := range loaded.Commands {
			if repairWorkspaceCommand(c) {
				rewrite = true
			}
		}
		if err := validateState(loaded); err != nil {
			return state{}, nil, false, fmt.Errorf("invalid state; existing data was not changed: %w", err)
		}
		if loaded.Version < 3 {
			next := loaded
			if loaded.Version == 1 {
				next, err = migrateLegacy(loaded)
				if err != nil {
					return state{}, nil, false, fmt.Errorf("migrate legacy state: %w", err)
				}
			}
			next.Version = 3
			if err := validateState(next); err != nil {
				return state{}, nil, false, fmt.Errorf("invalid migrated state: %w", err)
			}
			if err := backupStateVersion(path, data, loaded.Version); err != nil {
				return state{}, nil, false, err
			}
			loaded = next
			rewrite = true
		}
		if pg == nil && rewrite {
			encoded, err := json.Marshal(loaded)
			if err != nil {
				return state{}, nil, false, err
			}
			if err := s.saveFile(loaded, encoded); err != nil {
				return state{}, nil, false, fmt.Errorf("persist recovered state: %w", err)
			}
		}
		if loaded.SessionShares == nil {
			loaded.SessionShares = map[string]*sessionShareRecord{}
		}
		for _, inv := range loaded.Invitations {
			if !inv.Invitation.UnlimitedUses && inv.Invitation.MaxUses == 0 {
				inv.Invitation.MaxUses = 1
				if inv.Invitation.UsedAt != nil && inv.Invitation.UsedCount == 0 {
					inv.Invitation.UsedCount = 1
				}
			}
		}
		return loaded, data, true, nil
	}

	if pg != nil {
		loaded, err := pg.loadOrMigrate(ctx, path, loadLegacyFile)
		if err != nil {
			return nil, err
		}
		s.state = loaded
	} else {
		loaded, _, found, err := loadLegacyFile()
		if err != nil {
			return nil, err
		}
		if found {
			s.state = loaded
		}
	}
	success = true
	return s, nil
}

func workspaceProbeCommandType(kind string) bool {
	return kind == "workspace_probe" || kind == "workspace_files" || kind == "repo_sync" || kind == "git_diff"
}

func repairWorkspaceCommand(c *commandRecord) bool {
	if c == nil || c.Command.SessionID == "" || !workspaceProbeCommandType(c.Command.Type) {
		return false
	}
	slog.Warn("retiring persisted machine command with a session ID", "commandId", c.Command.ID, "commandType", c.Command.Type)
	c.Command.SessionID = ""
	c.Retired = true
	return true
}

func validateState(s state) error {
	if cfg := s.SystemSettings; cfg != nil && (cfg.Version < 1 || validateNodeUpdateSettings(cfg.NodeUpdate) != nil) {
		return errors.New("invalid persisted system settings")
	}
	if err := validateCatalogRecords(s); err != nil {
		return err
	}
	if err := validateAccountSyncState(s); err != nil {
		return err
	}
	if err := validateRemoteState(s); err != nil {
		return err
	}
	if (s.Version != 1 && s.Version != 2 && s.Version != 3) || s.Machines == nil || s.Sessions == nil || s.Commands == nil || s.Enrollments == nil || s.Replays == nil {
		return errors.New("unsupported or incomplete state schema")
	}
	for id, m := range s.Machines {
		if m != nil {
			if err := validateCatalogProbe(s, m); err != nil {
				return err
			}
			if m.CatalogWarmupUntil != nil && (m.Machine.Kind != "kubernetes_cluster" || m.CatalogWarmupUntil.IsZero()) {
				return errors.New("invalid catalog warmup")
			}
			if m.Machine.Kind != "" && m.Machine.Kind != "node" && m.Machine.Kind != "kubernetes_cluster" {
				return errors.New("invalid machine kind")
			}
			if m.Machine.Kind == "kubernetes_cluster" && validateClusterConfig(m.Machine.ClusterConfig) != nil {
				return errors.New("invalid persisted cluster configuration")
			}
			if m.Machine.K8sNodeConfig != nil {
				if m.Machine.Kind == "kubernetes_cluster" || m.HiddenClusterID != "" || validateK8sNodeConfig(m.Machine.K8sNodeConfig) != nil {
					return errors.New("invalid persisted K8s node configuration")
				}
			}
			if m.HiddenClusterID != "" {
				parent := s.Machines[m.HiddenClusterID]
				if parent == nil || parent.Machine.Kind != "kubernetes_cluster" || m.Machine.OwnerID != parent.Machine.OwnerID || m.Machine.Capacity != 1 || !safeID(m.WorkerID) {
					return errors.New("invalid cluster worker")
				}
			}
		}

		if m != nil && (m.Machine.SettingsVersion < 0 || m.Machine.SettingsVersion > maximumMachineMetadataVersion || validateMachineResources(m.Machine.Resources) != nil || validateNodeStorageReport(m.Machine.Storage) != nil) {
			return errors.New("invalid persisted machine resources/settings")
		}
		if m == nil || m.Machine.ID != id || !safeID(id) || !validHash(m.TokenHash) || !label(m.Machine.Name, 128) || m.Machine.LastSeen.IsZero() {
			return errors.New("invalid machine record")
		}
		if !bounded(m.Machine.Description, 1024) || m.Machine.MetadataVersion < 0 || m.Machine.MetadataVersion > maximumMachineMetadataVersion {
			return errors.New("invalid machine description or metadata version")
		}
		if err := validateReport(report{ControllerURL: m.Machine.ControllerURL, OS: m.Machine.OS, Arch: m.Machine.Arch, Version: m.Machine.Version, InstanceID: m.Machine.InstanceID, Capacity: m.Machine.Capacity, Roots: m.Machine.Roots, Harnesses: m.Machine.Harnesses}); err != nil {
			return errors.New("invalid persisted machine report")
		}
	}
	for id, agent := range s.ResidentAgents {
		if agent == nil || agent.ID != id || !strings.HasPrefix(id, "agt_") || !safeID(id) || s.Users[agent.OwnerID] == nil ||
			agent.Epoch < 0 || agent.CreatedAt.IsZero() || agent.UpdatedAt.IsZero() {
			return errors.New("invalid resident agent record")
		}
		if scope, err := messageScope(agent.Scope, agent.ProjectID); err != nil || scope != agent.Scope ||
			scope == "project" && s.Projects[agent.ProjectID] == nil {
			return errors.New("invalid resident agent scope")
		}
		if agent.ActiveSessionID != "" {
			rec := s.Sessions[agent.ActiveSessionID]
			if rec == nil || rec.Session.ResidentAgentID != id || rec.Session.ResidentEpoch != agent.Epoch ||
				rec.Session.OwnerID != agent.OwnerID || rec.Session.ProjectID != agent.ProjectID {
				return errors.New("invalid resident agent session binding")
			}
			// Older system sessions get their scope from the bound slot.
			if sessionMessageScope(rec) != agent.Scope && !(agent.Scope == "system" && rec.Session.ResidentScope == "") {
				return errors.New("invalid resident agent session binding")
			}
		}
	}
	for id, r := range s.Sessions {
		if r != nil {
			if r.WorkerMachineID != "" {
				worker := s.Machines[r.WorkerMachineID]
				if worker == nil || worker.HiddenClusterID != r.Session.MachineID {
					return errors.New("invalid session worker binding")
				}
			}
			if r.Session.DelegationDepth < 0 || r.Session.DelegationDepth > 3 {
				return errors.New("invalid delegation depth")
			}
			if len(r.PendingUncommittedPatch) > 512<<10 {
				return errors.New("invalid pending uncommitted patch")
			}
			if parentID := r.Session.ParentSessionID; parentID != "" {
				parent := s.Sessions[parentID]
				if parent == nil || parentID == id || r.Session.DelegationDepth != parent.Session.DelegationDepth+1 {
					return errors.New("invalid delegation parent")
				}
			}
			if r.Session.HandoffFromSessionID != "" && !safeID(r.Session.HandoffFromSessionID) {
				return errors.New("invalid handoff source")
			}
			if err := validateConfirmedChoices(r.Session.ConfigOptions); err != nil {
				return err
			}
			if r.Session.ConfigState != "" && r.Session.ConfigState != "confirmed" && r.Session.ConfigState != "unknown" {
				return errors.New("invalid persisted native configuration state")
			}
		}
		if r == nil || r.Session.ID != id || !safeID(id) || s.Machines[r.Session.MachineID] == nil || !validStatus(r.Session.Status) || !safeID(r.Session.HarnessID) || !safeID(r.InstanceID) || !label(r.Session.Title, 256) || !label(r.Session.Cwd, 4096) || r.Session.CreatedAt.IsZero() || r.Session.UpdatedAt.IsZero() || r.Events == nil || r.EventHashes == nil || r.PendingPermissions == nil {
			return errors.New("invalid session record")
		}
		if r.eventsLazy {
			if len(r.Events) != 0 || r.lazyEventCount < 0 || len(r.EventHashes) > maxCatalogEventsPerSession {
				return errors.New("invalid lazy session record")
			}
		} else if len(r.EventHashes) < len(r.Events) || len(r.EventHashes)-len(r.Events) > maxCatalogEventsPerSession {
			return errors.New("invalid session record")
		}
		if r.CatalogOpenID != "" && !safeID(r.CatalogOpenID) || r.CatalogGen > catalogGeneration(&s, r.Session.MachineID, r.Session.HarnessID) {
			return errors.New("invalid persisted session catalog environment")
		}
		for eventID, hash := range r.EventHashes {
			if !safeID(eventID) || !validHash(hash) {
				return errors.New("invalid event receipt")
			}
		}
		seenEvents := map[string]bool{}
		for i, event := range r.Events {
			if event.Sequence != int64(i+1) || event.SessionID != id || !safeID(event.EventID) || seenEvents[event.EventID] || !validHash(r.EventHashes[event.EventID]) {
				return errors.New("invalid event sequence")
			}
			seenEvents[event.EventID] = true
		}
	}
	for id, w := range s.Workspaces {
		if w == nil || !workspaceIDPattern.MatchString(id) || w.Workspace.ID != id || w.Workspace.MachineID == "" || w.Workspace.Path == "" || w.Workspace.Kind != "main" && w.Workspace.Kind != "branch" {
			return errors.New("invalid workspace record")
		}
		if w.Workspace.Kind == "branch" && (!workspaceIDPattern.MatchString(w.Workspace.ParentWorkspaceID) || w.Workspace.OriginPath == "" || !validWorkspaceGitBranch(w.Workspace.BranchName)) {
			return errors.New("invalid workspace lineage")
		}
	}
	seen := map[string]bool{}
	for _, c := range s.Commands {
		if c == nil || !safeID(c.Command.ID) || seen[c.Command.ID] || s.Machines[c.Command.MachineID] == nil {
			return errors.New("invalid command record")
		}
		if c.Command.Type == "harness_sync" {
			record := s.ResourceSync[c.Command.ID]
			compactReceipt := c.ReceiptOnly && c.Retired && record == nil && len(c.Command.Payload) == 1 && c.Command.Payload["operationId"] == c.Command.ID
			if s.Version < 2 || c.Command.SessionID != "" || !compactReceipt && (record == nil || record.Operation.MachineID != c.Command.MachineID) || c.ReceiptOnly && !compactReceipt {
				return errors.New("invalid personal-resource sync command")
			}
		} else if c.Command.Type == "account_sync" {
			op := s.AccountSync[c.Command.ID]
			if s.Version != 3 || c.ReceiptOnly || c.Command.SessionID != "" || op == nil || op.Operation.MachineID != c.Command.MachineID || c.InstanceID != op.InstanceID || len(c.Command.Payload) != 1 || c.Command.Payload["operationId"] != c.Command.ID {
				return errors.New("invalid account synchronization command")
			}
		} else if c.ReceiptOnly {
			return errors.New("compact receipts are only supported for resource synchronization")
		} else if c.Command.Type == "machine_settings" {
			if c.Command.SessionID != "" || s.MachineSettings[c.Command.ID] == nil && !c.Retired {
				return errors.New("invalid machine settings command")
			}
		} else if workspaceCommandType(c.Command.Type) {
			logical := s.Machines[c.WorkspaceMachineID]
			if c.Command.SessionID != "" || !workspaceIDPattern.MatchString(c.WorkspaceID) || logical == nil || c.Command.MachineID != c.WorkspaceMachineID && s.Machines[c.Command.MachineID].HiddenClusterID != c.WorkspaceMachineID || len(c.WorkspaceResult) > 768<<10 {
				return errors.New("invalid first-class workspace command")
			}
		} else if c.Command.Type == "self_update" {
			payload := c.Command.Payload
			version, _ := payload["version"].(string)
			checksum, _ := payload["sha256"].(string)
			size, _ := payload["size"].(float64)
			osName, _ := payload["os"].(string)
			arch, _ := payload["arch"].(string)
			_, idle := payload["requireIdle"].(bool)
			_, force := payload["force"].(bool)
			sig, hasSig := payload["signature"]
			sigValid := !hasSig
			if hasSig {
				sigStr, ok := sig.(string)
				sigValid = ok && validEd25519Signature(sigStr)
			}
			expectedLen := 7
			if hasSig {
				expectedLen = 8
			}
			if c.Command.SessionID != "" || len(payload) != expectedLen || !sigValid || !validNodeReleaseVersion(version) || !validHash(checksum) ||
				nodeBinaryNames[osName+"/"+arch] == "" || size <= 0 || size > maxNodeBinaryBytes || size != float64(int64(size)) || !idle || !force {
				return errors.New("invalid self-update command")
			}
		} else if workspaceProbeCommandType(c.Command.Type) {
			if c.Command.SessionID != "" {
				return errors.New("invalid workspace probe command")
			}
		} else if c.Command.Type == "inspect_cancel" {
			inspectionID, ok := c.Command.Payload["inspectionId"].(string)
			if s.Version != 3 || c.Command.SessionID != "" || !ok || !safeID(inspectionID) {
				return errors.New("invalid native inspection cancellation command")
			}
		} else if c.Command.Type == "inspect" {
			if s.Version < 2 || c.Command.SessionID != "" || s.Operations[c.Command.ID] == nil && !c.Retired {
				return errors.New("invalid inspection command")
			}
		} else if s.Sessions[c.Command.SessionID] == nil || !persistedSessionCommandMatches(s, s.Sessions[c.Command.SessionID], c.Command.MachineID) {
			return errors.New("invalid command session")
		}
		seen[c.Command.ID] = true
	}
	for key, e := range s.Enrollments {
		if e == nil || !validHash(e.Hash) || key != e.Hash || e.ExpiresAt.IsZero() {
			return errors.New("invalid enrollment record")
		}
	}
	for key, r := range s.Replays {
		// Remote-session deletion permanently replaces its original open receipt
		// with an owner-scoped 410, preventing a stale retry from reopening it.
		validStatus := r.Status >= 200 && r.Status < 300 || s.Version >= 3 && r.Status == 410 && safeID(r.OwnerID) && strings.HasPrefix(key, r.OwnerID+":")
		if !validReplayKey(key, s.Version) || !validHash(r.RequestHash) || !validStatus || len(r.Response) < 28 {
			return errors.New("invalid idempotency record")
		}
	}
	if s.Version >= 2 {
		if err := validateMachineSettingsState(s); err != nil {
			return err
		}
		if err := validateSyncState(s); err != nil {
			return err
		}
		if err := validateConfigurationSyncState(s); err != nil {
			return err
		}
		return validateIdentityState(s)
	}
	return nil
}

func (s *store) close() error {
	if s.pg != nil {
		s.pg.close()
	}
	return s.lock.Close()
}

func (s *store) isPG() bool {
	return s != nil && s.pg != nil
}

func (s *store) commit(next state, reserveControl bool) error {
	if err := validateState(next); err != nil {
		return err
	}
	if s.pg != nil {
		return s.savePG(next)
	}
	limit := 60 << 20
	if reserveControl {
		limit = maxStateBytes
	}
	encoded, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if len(encoded) > limit {
		return errStateLimit
	}
	return s.saveFile(next, encoded)
}

func (s *store) save(next state, data []byte) error {
	if s.pg != nil {
		return s.savePG(next)
	}
	return s.saveFile(next, data)
}

func (s *store) savePG(next state) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := s.pg.commitDiff(ctx, next); err != nil {
		return err
	}
	previous := s.state
	s.state = next
	if s.onCommit != nil {
		s.onCommit(previous, next)
	}
	evictNewlyArchivedSessions(previous, s.state)
	return s.cleanupRemovedSessionArchives(previous, next)
}

// evictNewlyArchivedSessions releases in-memory event slices for sessions that
// just transitioned to archived in PostgreSQL mode, keeping them cold until
// explicitly read via ensureSessionEventsLoaded.
func evictNewlyArchivedSessions(previous, current state) {
	for id, rec := range current.Sessions {
		if rec == nil || rec.Session.ArchivedAt == nil || rec.eventsLazy || len(rec.Events) == 0 {
			continue
		}
		prev := previous.Sessions[id]
		if prev != nil && prev.Session.ArchivedAt != nil {
			continue
		}
		var lastResultSeq int64
		for i := len(rec.Events) - 1; i >= 0; i-- {
			if isResultEvent(rec.Events[i].Type) {
				lastResultSeq = rec.Events[i].Sequence
				break
			}
		}
		extraHashes := map[string]string{}
		if len(rec.EventHashes) > len(rec.Events) {
			eventIDs := make(map[string]struct{}, len(rec.Events))
			for _, ev := range rec.Events {
				eventIDs[ev.EventID] = struct{}{}
			}
			for eid, h := range rec.EventHashes {
				if _, ok := eventIDs[eid]; !ok {
					extraHashes[eid] = h
				}
			}
		}
		rec.lazyEventCount = len(rec.Events)
		rec.lazyLastResultSeq = lastResultSeq
		rec.Events = []Event{}
		rec.EventHashes = extraHashes
		rec.eventsLazy = true
	}
}

func (s *store) cleanupRemovedSessionArchives(previous, next state) error {
	for id, record := range previous.Sessions {
		if next.Sessions[id] == nil || record.Session.ProjectID != "" && previous.Projects[record.Session.ProjectID] != nil && next.Projects[record.Session.ProjectID] == nil {
			root := s.path + ".sessions"
			if info, err := os.Lstat(root); err == nil {
				if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
					return errors.New("archive cleanup refused linked/non-directory root after state commit")
				}
				if err := os.RemoveAll(filepath.Join(root, id)); err != nil {
					return fmt.Errorf("state committed; archive cleanup failed: %w", err)
				}
			}
		}
	}
	return nil
}

func (s *store) saveFile(next state, data []byte) error {
	if len(data) > maxStateBytes {
		return errStateLimit
	}
	file, err := os.CreateTemp(filepath.Dir(s.path), ".agent-state-*")
	if err != nil {
		return fmt.Errorf("create state replacement: %w", err)
	}
	tempPath := file.Name()
	defer os.Remove(tempPath)
	if err = file.Chmod(0600); err != nil {
		file.Close()
		return err
	}
	if _, err = file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err = file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	if err = os.Rename(tempPath, s.path); err != nil {
		return fmt.Errorf("replace state: %w", err)
	}
	// The rename committed the transaction. Keep memory consistent even when the
	// subsequent directory durability barrier reports an I/O failure.
	previous := s.state
	s.state = next
	if s.onCommit != nil {
		s.onCommit(previous, next)
	}
	if err := s.cleanupRemovedSessionArchives(previous, next); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		dir, err := os.Open(filepath.Dir(s.path))
		if err != nil {
			return err
		}
		defer dir.Close()
		if err = dir.Sync(); err != nil {
			return fmt.Errorf("sync state directory: %w", err)
		}
	}
	return nil
}

func (s *store) seal(data []byte) ([]byte, error) {
	nonce := make([]byte, s.cipher.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return s.cipher.Seal(nonce, nonce, data, nil), nil
}

func (s *store) unseal(data []byte) ([]byte, error) {
	n := s.cipher.NonceSize()
	if len(data) < n {
		return nil, errors.New("invalid idempotency record")
	}
	return s.cipher.Open(nil, data[:n], data[n:], nil)
}

func strictDecode(data []byte, target any) error {
	if len(bytes.TrimSpace(data)) == 0 || bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		return errors.New("a JSON object is required")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return errors.New("exactly one JSON value is required")
	}
	return nil
}

func digest(value []byte) string {
	result := sha256.Sum256(value)
	return hex.EncodeToString(result[:])
}
func validHash(value string) bool {
	if len(value) != 64 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func newID(prefix string) (string, error) {
	value := make([]byte, 16)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(value), nil
}
