package agentplatform

import (
	"crypto/subtle"
	"encoding/json"
	"maps"
	"net/http"
	"reflect"
	"strings"
	"time"
	"unicode"
)

const maxNodeCommandResponseBytes = 1 << 20

func sanitizeCommandError(s string) string {
	s = strings.ToValidUTF8(s, "\ufffd")
	s = strings.Map(func(r rune) rune {
		if r != 0 && unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t' {
			return -1
		}
		return r
	}, s)
	out, _ := truncateRunes(s, 2048)
	return out
}

// Liveness is ephemeral. Avoid rewriting all session history for an unchanged
// heartbeat; the next substantive transaction includes the refreshed timestamp.
func (s *Server) refreshUnchangedHeartbeat(st *state, r *http.Request, raw []byte) (bool, error) {
	var input report
	if err := decodeBody(raw, &input); err != nil {
		return false, err
	}
	if err := validateReport(input); err != nil {
		return false, invalid(err.Error())
	}
	m := st.Machines[r.PathValue("id")]
	for _, id := range input.ActiveSessionIDs {
		record := st.Sessions[id]
		if record == nil || !sessionRunsOn(record, m.Machine.ID) {
			return false, problem(403, "SESSION_FORBIDDEN", "activeSessionIds contains a foreign or unknown session.")
		}
	}
	if hasMachineInbox(st, m.Machine.ID) {
		return false, nil
	}
	old := m.Machine
	capacity, version, err := reconcileMachineSettings(st, old, input, s.now())
	if err != nil {
		return false, err
	}
	if !input.nodeBuildReport.matches(old) || old.GitProxyRuntime != input.GitProxyRuntime || old.WorkspaceRuntime != input.WorkspaceRuntime || old.WorktreeIfGit != input.WorktreeIfGit || old.WorkspaceProbe != input.WorkspaceProbe || old.AIBRuntime != input.AIBRuntime || old.CloudSkills != input.CloudSkills || old.ScriptExecution != input.ScriptExecution || old.ControllerURL != strings.TrimSuffix(input.ControllerURL, "/") || old.OS != input.OS || old.Arch != input.Arch || old.Version != input.Version || old.InstanceID != input.InstanceID || old.Capacity != capacity || old.SettingsVersion != version || old.MachineSettings != input.MachineSettings || old.ResourceSync != input.ResourceSync || old.AccountSync != input.AccountSync || old.SessionConfig != input.SessionConfig || old.CatalogProbe != input.CatalogProbe || !reflect.DeepEqual(old.Roots, input.Roots) || !reflect.DeepEqual(old.Harnesses, input.Harnesses) {
		return false, nil
	}
	if _, eligible := s.autoNodeUpdate(st, m, input); eligible {
		return false, nil
	}
	m.Machine.LastSeen = s.now().UTC()
	m.Machine.Resources = input.Resources
	m.Machine.NodeStorage, m.Machine.Storage = input.NodeStorage, input.Storage
	m.Machine.Online = true
	if m.HiddenClusterID == "" {
		s.machineRecovered(old, m.Machine)
	}
	return true, nil
}

func (s *Server) listMachines(st *state, r *http.Request, raw []byte) (int, any, error) {
	items := make([]Machine, 0, len(st.Machines))
	for _, id := range sortedKeys(st.Machines) {
		if !canReadMachine(st, actor(r).UserID, id) {
			continue
		}
		if st.Machines[id].HiddenClusterID != "" {
			continue
		}
		m := st.Machines[id].Machine
		m.Online = s.machineAvailable(st, m)
		if m.Kind == "kubernetes_cluster" {
			m = s.clusterMachineView(st, st.Machines[id])
		} else if m.K8sNodeConfig != nil {
			m = s.k8sNodeMachineView(st, st.Machines[id])
		}
		if m.OwnerID == actor(r).UserID && !actor(r).Legacy {
			m.RemoteRelay = &RemoteRelayStatus{Connected: s.remote.connected(id, m.InstanceID), ProtocolVersion: remoteProtocolVersion}
		}
		items = append(items, s.publicMachine(st, actor(r).UserID, m))
	}
	return 200, map[string]any{"machines": items}, nil
}

func (s *Server) issueEnrollment(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct {
		Name             string `json:"name"`
		ExpiresInSeconds int    `json:"expiresInSeconds,omitempty"`
	}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	if !label(input.Name, 128) {
		return 0, nil, invalid("A machine enrollment name of at most 128 characters is required.")
	}
	if input.ExpiresInSeconds == 0 {
		input.ExpiresInSeconds = 900
	}
	if input.ExpiresInSeconds < 1 || input.ExpiresInSeconds > 86400 {
		return 0, nil, invalid("expiresInSeconds must be between 1 and 86400.")
	}
	if len(st.Enrollments) >= 10000 {
		return 0, nil, errStateLimit
	}
	token, err := newID("enroll_")
	if err != nil {
		return 0, nil, err
	}
	expires := s.now().UTC().Add(time.Duration(input.ExpiresInSeconds) * time.Second)
	hash := digest([]byte(token))
	st.Enrollments[hash] = &enrollment{OwnerID: actor(r).UserID, Name: input.Name, Hash: hash, ExpiresAt: expires}
	return 201, map[string]any{"enrollmentToken": token, "expiresAt": expires}, nil
}

func (s *Server) enroll(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct {
		nodeBuildReport
		NodeStorage      bool               `json:"nodeStorage,omitempty"`
		Storage          *NodeStorageReport `json:"storage,omitempty"`
		WorkspaceRuntime bool               `json:"workspaceRuntime,omitempty"`
		GitProxyRuntime  bool               `json:"gitProxyRuntime,omitempty"`
		WorkspaceProbe   bool               `json:"workspaceProbe,omitempty"`
		WorktreeIfGit    bool               `json:"worktreeIfGit,omitempty"`
		ScriptExecution  bool               `json:"scriptExecution,omitempty"`
		AIBRuntime       bool               `json:"aibRuntime,omitempty"`
		CloudSkills      bool               `json:"cloudSkills,omitempty"`
		ControllerURL    string             `json:"controllerUrl,omitempty"`
		MachineSettings  bool               `json:"machineSettings,omitempty"`
		SettingsVersion  int64              `json:"settingsVersion,omitempty"`
		Resources        *MachineResources  `json:"resources,omitempty"`
		Name             string             `json:"name"`
		OS               string             `json:"os"`
		Arch             string             `json:"arch"`
		Version          string             `json:"version"`
		InstanceID       string             `json:"instanceId"`
		Capacity         int                `json:"capacity"`
		Roots            []string           `json:"roots"`
		Harnesses        []Harness          `json:"harnesses"`
		ResourceSync     bool               `json:"resourceSync,omitempty"`
		AccountSync      bool               `json:"accountSync,omitempty"`
		SessionConfig    bool               `json:"sessionConfig,omitempty"`
		CatalogProbe     bool               `json:"catalogProbe,omitempty"`
	}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	if !label(input.Name, 128) {
		return 0, nil, invalid("A bounded machine name is required.")
	}
	report := report{nodeBuildReport: input.nodeBuildReport, GitProxyRuntime: input.GitProxyRuntime, WorkspaceRuntime: input.WorkspaceRuntime, ScriptExecution: input.ScriptExecution, WorkspaceProbe: input.WorkspaceProbe, WorktreeIfGit: input.WorktreeIfGit, AIBRuntime: input.AIBRuntime, CloudSkills: input.CloudSkills, ControllerURL: input.ControllerURL, OS: input.OS, Arch: input.Arch, Version: input.Version, InstanceID: input.InstanceID, Capacity: input.Capacity, Roots: input.Roots, Harnesses: input.Harnesses, ResourceSync: input.ResourceSync, AccountSync: input.AccountSync, SessionConfig: input.SessionConfig, CatalogProbe: input.CatalogProbe, MachineSettings: input.MachineSettings, SettingsVersion: input.SettingsVersion, Resources: input.Resources}
	report.NodeStorage, report.Storage = input.NodeStorage, input.Storage
	if err := validateReport(report); err != nil {
		return 0, nil, invalid(err.Error())
	}
	hash := digest([]byte(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")))
	e := st.Enrollments[hash]
	if e == nil || subtle.ConstantTimeCompare([]byte(e.Hash), []byte(hash)) != 1 || e.Used || !s.now().Before(e.ExpiresAt) {
		return 0, nil, problem(401, "ENROLLMENT_INVALID", "The enrollment credential is invalid, expired or already used; request a fresh one from the owner.")
	}
	token, err := newID("node_")
	if err != nil {
		return 0, nil, err
	}
	if e.TargetMachineID != "" {
		rec := st.Machines[e.TargetMachineID]
		if rec == nil || rec.Machine.Revoked || rec.Machine.K8sNodeConfig == nil {
			return 0, nil, conflict("This K8s node enrollment is no longer active.")
		}
		rec.TokenHash = digest([]byte(token))
		rec.Machine.ControllerURL = strings.TrimSuffix(input.ControllerURL, "/")
		rec.Machine.OS = input.OS
		rec.Machine.Arch = input.Arch
		rec.Machine.Version = input.Version
		input.nodeBuildReport.apply(&rec.Machine)
		rec.Machine.InstanceID = input.InstanceID
		rec.Machine.Capacity = input.Capacity
		rec.Machine.Roots = input.Roots
		rec.Machine.Harnesses = input.Harnesses
		rec.Machine.WorkspaceRuntime = input.WorkspaceRuntime
		rec.Machine.GitProxyRuntime = input.GitProxyRuntime
		rec.Machine.WorkspaceProbe, rec.Machine.WorktreeIfGit = input.WorkspaceProbe, input.WorktreeIfGit
		rec.Machine.AIBRuntime = input.AIBRuntime
		rec.Machine.CloudSkills = input.CloudSkills
		rec.Machine.ScriptExecution = input.ScriptExecution
		rec.Machine.ResourceSync = input.ResourceSync
		rec.Machine.AccountSync = input.AccountSync
		rec.Machine.SessionConfig = input.SessionConfig
		rec.Machine.CatalogProbe = input.CatalogProbe
		rec.Machine.MachineSettings = input.MachineSettings
		rec.Machine.SettingsVersion = input.SettingsVersion
		rec.Machine.Resources = input.Resources
		rec.Machine.NodeStorage, rec.Machine.Storage = input.NodeStorage, input.Storage
		rec.Machine.LastSeen = s.now().UTC()
		rec.Machine.Online = true
		rec.K8sNodeTokenCipher = nil
		rec.K8sNodeEnrollmentHash = ""
		rec.K8sNodeNeedsReconcile = true
		e.Used = true
		s.triggerClusterReconcile(rec.Machine.ID)
		return 201, map[string]string{"machineId": rec.Machine.ID, "nodeToken": token}, nil
	}
	if len(st.Machines) >= 1024 {
		return 0, nil, errStateLimit
	}
	id, err := newID("machine_")
	if err != nil {
		return 0, nil, err
	}
	m := Machine{ControllerURL: strings.TrimSuffix(input.ControllerURL, "/"), OwnerID: e.OwnerID, ID: id, Name: input.Name, OS: input.OS, Arch: input.Arch, Version: input.Version, InstanceID: input.InstanceID, Capacity: input.Capacity, Roots: input.Roots, Harnesses: input.Harnesses, LastSeen: s.now().UTC(), Online: true}
	input.nodeBuildReport.apply(&m)
	st.Machines[id] = &machineRecord{Machine: m, TokenHash: digest([]byte(token))}
	st.Machines[id].Machine.WorkspaceRuntime = input.WorkspaceRuntime
	st.Machines[id].Machine.GitProxyRuntime = input.GitProxyRuntime
	st.Machines[id].Machine.WorkspaceProbe, st.Machines[id].Machine.WorktreeIfGit = input.WorkspaceProbe, input.WorktreeIfGit
	st.Machines[id].Machine.AIBRuntime = input.AIBRuntime
	st.Machines[id].Machine.CloudSkills = input.CloudSkills
	st.Machines[id].Machine.ScriptExecution = input.ScriptExecution
	st.Machines[id].Machine.ResourceSync = input.ResourceSync
	st.Machines[id].Machine.AccountSync = input.AccountSync
	st.Machines[id].Machine.SessionConfig = input.SessionConfig
	st.Machines[id].Machine.CatalogProbe = input.CatalogProbe
	st.Machines[id].Machine.MachineSettings = input.MachineSettings
	st.Machines[id].Machine.SettingsVersion = input.SettingsVersion
	st.Machines[id].Machine.Resources = input.Resources
	st.Machines[id].Machine.NodeStorage, st.Machines[id].Machine.Storage = input.NodeStorage, input.Storage
	if e.ClusterMachineID != "" {
		parent := st.Machines[e.ClusterMachineID]
		if parent == nil || parent.Machine.Revoked || parent.Machine.Kind != "kubernetes_cluster" || parent.ClusterProvisioning[e.WorkerID] == nil || parent.ClusterProvisioning[e.WorkerID].Failed {
			return 0, nil, conflict("This cluster worker enrollment is no longer active.")
		}
		if input.Capacity != 1 || !input.AccountSync || !input.AIBRuntime {
			return 0, nil, invalid("Cluster workers require capacity 1, accountSync and aibRuntime.")
		}
		worker := st.Machines[id]
		worker.HiddenClusterID = e.ClusterMachineID
		worker.WorkerID = e.WorkerID
		worker.PodName = parent.ClusterProvisioning[e.WorkerID].PodName
		worker.LastActiveAt = s.now().UTC()
		worker.WorkerCreatedAt = worker.LastActiveAt
		delete(parent.ClusterProvisioning, e.WorkerID)
		refreshClusterHarnesses(st, parent.Machine.ID)
	}
	e.Used = true
	return 201, map[string]string{"machineId": id, "nodeToken": token}, nil
}

func (s *Server) heartbeat(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input report
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	if err := validateReport(input); err != nil {
		return 0, nil, invalid(err.Error())
	}
	m := st.Machines[r.PathValue("id")]
	capacity, settingsVersion, err := reconcileMachineSettings(st, m.Machine, input, s.now())
	if err != nil {
		return 0, nil, err
	}
	for _, id := range input.ActiveSessionIDs {
		session := st.Sessions[id]
		if session == nil || !sessionRunsOn(session, m.Machine.ID) {
			return 0, nil, problem(403, "SESSION_FORBIDDEN", "activeSessionIds contains a session owned by another machine or unknown to the controller.")
		}
	}
	if input.InstanceID != m.Machine.InstanceID {
		if err := s.denyMachineDevicePermissions(st, m.Machine.ID); err != nil {
			return 0, nil, err
		}
		retireAccountSync(st, m.Machine.ID, "The Node restarted before account synchronization completed.")
		retireMachineSettings(st, m.Machine.ID, "INSTANCE_CHANGED", "The Node restarted; reload its current settings.", s.now())
		for _, op := range st.ResourceSync {
			if op.Operation.MachineID == m.Machine.ID && op.Operation.Status == "pending" {
				op.Operation.Status, op.Operation.Error = "failed", "The Node restarted; request a new sync preview."
			}
		}
		for _, op := range st.Operations {
			if op.Operation.MachineID == m.Machine.ID && op.Operation.Status == "pending" {
				op.Operation.Status = "failed"
				op.Operation.Error = "The Node restarted before inspection completed."
			}
		}
		for _, record := range st.Sessions {
			if sessionRunsOn(record, m.Machine.ID) {
				record.PendingPoolSwitch = nil
			}
			if sessionRunsOn(record, m.Machine.ID) && !terminal(record.Session.Status) {
				if record.Session.Status == "idle" && record.Session.NativeSessionID != "" && record.Session.Capabilities.Resume {
					record.Hibernated = true
					record.Session.UpdatedAt = s.now().UTC()
					continue
				}
				s.appendSessionCancellation(record)
				if err := s.denyDevicePermissions(st, record); err != nil {
					return 0, nil, err
				}
				record.PendingPermissions = map[string][]string{}
				record.Session.Status = "interrupted"
				record.Session.Error = "The Node restarted; this process is no longer owned. Send a message to resume native history if supported."
				record.Session.UpdatedAt = s.now().UTC()
				if err := s.systemEvent(record, "status", record.Session.Error, map[string]any{"status": "interrupted"}); err != nil {
					return 0, nil, err
				}
			}
		}
		for _, record := range st.Commands {
			if record.Command.MachineID == m.Machine.ID && record.Result == nil {
				record.Retired = true
			}
		}
		if err := s.deliverSessionWatches(st); err != nil {
			return 0, nil, err
		}
	}
	reconcileNodeUpdate(m, input)
	input.nodeBuildReport.apply(&m.Machine)
	m.Machine.ControllerURL = strings.TrimSuffix(input.ControllerURL, "/")
	m.Machine.OS = input.OS
	m.Machine.Arch = input.Arch
	m.Machine.Version = input.Version
	m.Machine.InstanceID = input.InstanceID
	m.Machine.Capacity = capacity
	m.Machine.SettingsVersion = settingsVersion
	m.Machine.MachineSettings = input.MachineSettings
	m.Machine.Resources = input.Resources
	m.Machine.Roots = input.Roots
	m.Machine.NodeStorage, m.Machine.Storage = input.NodeStorage, input.Storage
	m.Machine.Harnesses = input.Harnesses
	m.Machine.WorkspaceRuntime = input.WorkspaceRuntime
	m.Machine.GitProxyRuntime = input.GitProxyRuntime
	m.Machine.WorkspaceProbe, m.Machine.AIBRuntime, m.Machine.CloudSkills = input.WorkspaceProbe, input.AIBRuntime, input.CloudSkills
	m.Machine.WorktreeIfGit = input.WorktreeIfGit
	m.Machine.ScriptExecution = input.ScriptExecution
	s.scripts.signal()
	m.Machine.ResourceSync = input.ResourceSync
	m.Machine.AccountSync = input.AccountSync
	m.Machine.SessionConfig = input.SessionConfig
	m.Machine.CatalogProbe = input.CatalogProbe
	m.Machine.LastSeen = s.now().UTC()
	m.Machine.Online = true
	if m.HiddenClusterID != "" {
		m.Machine.Capacity = 1
		refreshClusterHarnesses(st, m.HiddenClusterID)
		s.triggerClusterReconcile(m.HiddenClusterID)
	}
	if err := s.advanceExpiredPoolSwitches(st, m.Machine.ID); err != nil {
		return 0, nil, err
	}
	if err := s.pumpMachineInboxes(st, m.Machine.ID); err != nil {
		return 0, nil, err
	}
	if err := s.reconcileConfigurationSync(st, m.Machine.ID); err != nil {
		return 0, nil, err
	}
	if artifact, eligible := s.autoNodeUpdate(st, m, input); eligible {
		in := nodeUpdateRequest{Version: st.systemSettings().NodeUpdate.TargetVersion}
		if _, err := s.appendNodeUpdate(st, m, in, artifact); err != nil {
			return 0, nil, err
		}
	}
	return 200, map[string]bool{"ok": true}, nil
}

func (s *Server) revoke(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct{}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	m := st.Machines[r.PathValue("id")]
	if m == nil {
		return 0, nil, missing()
	}
	m.Machine.Revoked = true
	if m.Machine.Kind == "kubernetes_cluster" {
		for _, worker := range st.Machines {
			if worker.HiddenClusterID == m.Machine.ID {
				worker.Machine.Revoked = true
				worker.Machine.Online = false
				retireAccountSync(st, worker.Machine.ID, "Cluster access revoked.")
			}
		}
		for _, session := range st.Sessions {
			if session.Session.MachineID == m.Machine.ID {
				session.WaitingClusterWorker = false
				session.PendingPoolSwitch = nil
				session.Session.Status = "error"
				session.Session.Error = "K8s 集群已撤销，任务已停止调度。"
				s.appendSessionCancellation(session)
				s.appendSessionLifecycle(session, m.Machine.ID, "session.failed", "Session failed")
			}
		}
		s.triggerClusterReconcile(m.Machine.ID)
	} else if m.Machine.K8sNodeConfig != nil {
		if m.K8sNodeEnrollmentHash != "" {
			if e := st.Enrollments[m.K8sNodeEnrollmentHash]; e != nil {
				e.Used = true
			}
		}
		m.K8sNodeNeedsReconcile = true
		s.triggerClusterReconcile(m.Machine.ID)
	}
	if err := s.denyMachineDevicePermissions(st, m.Machine.ID); err != nil {
		return 0, nil, err
	}
	retireAccountSync(st, m.Machine.ID, "Device access was revoked before account synchronization completed.")
	retireMachineSettings(st, m.Machine.ID, "NODE_REVOKED", "Device access was revoked before the setting was confirmed.", s.now())
	m.Machine.Online = false
	for _, op := range st.ResourceSync {
		if op.Operation.MachineID == m.Machine.ID && op.Operation.Status == "pending" {
			op.Operation.Status, op.Operation.Error = "failed", "Device access was revoked before sync completed."
		}
	}
	for _, op := range st.Operations {
		if op.Operation.MachineID == m.Machine.ID && op.Operation.Status == "pending" {
			op.Operation.Status = "failed"
			op.Operation.Error = "Machine access was revoked before inspection completed."
		}
	}
	for _, record := range st.Sessions {
		if sessionRunsOn(record, m.Machine.ID) && !terminal(record.Session.Status) {
			record.PendingPoolSwitch = nil
			s.appendSessionCancellation(record)
			if err := s.denyDevicePermissions(st, record); err != nil {
				return 0, nil, err
			}
			record.PendingPermissions = map[string][]string{}
			record.Session.Status = "disconnected"
			record.Session.Error = "Machine access revoked; remote process termination has not been confirmed."
			if m.HiddenClusterID != "" {
				record.Hibernated = true
				record.Session.Status = "interrupted"
				record.Session.Error = "K8s Worker 已撤销；发送消息可从平台归档恢复。"
			}
			record.Session.UpdatedAt = s.now().UTC()
			if err := s.systemEvent(record, "status", record.Session.Error, map[string]any{"status": record.Session.Status}); err != nil {
				return 0, nil, err
			}
		}
	}
	if err := s.deliverSessionWatches(st); err != nil {
		return 0, nil, err
	}
	return 200, map[string]bool{"ok": true}, nil
}

func (s *Server) commands(st *state, r *http.Request, raw []byte) (int, any, error) {
	items := make([]Command, 0)
	m := st.Machines[r.PathValue("id")]
	scripts, scriptErr := s.scriptCommands(r.Context(), m)
	items = append(items, scripts...)
	for _, record := range st.Commands {
		if len(items) == 256 {
			break
		}
		if record.Command.MachineID == m.Machine.ID && record.InstanceID == m.Machine.InstanceID && !record.Retired && record.Result == nil {
			if record.Command.Type == "account_sync" {
				if command := s.accountSyncDelivery(st, record); command != nil {
					items = append(items, *command)
				}
				if len(items) == 256 {
					break
				}
				continue
			}
			if record.Command.Type == "machine_settings" {
				op := st.MachineSettings[record.Command.ID]
				if op == nil || op.Operation.Status != "pending" || !s.now().Before(op.Operation.ExpiresAt) {
					continue
				}
			}
			if record.Command.Type == "harness_sync" {
				command, err := s.syncDelivery(st, record)
				if err != nil {
					return 0, nil, err
				}
				if command != nil {
					items = append(items, *command)
				}
				if len(items) == 256 {
					break
				}
				continue
			}
			if record.Command.Type == "inspect" {
				op := st.Operations[record.Command.ID]
				if op == nil || op.Operation.Status != "pending" || !s.now().Before(op.Operation.ExpiresAt) {
					continue
				}
			}
			if record.Command.Type == "workspace_delete" && len(workspaceSessions(st, record.WorkspaceID)) != 0 {
				continue
			}
			command := record.Command
			if command.Type == "self_update" && !supportsNodeUpdate(m) {
				continue
			}
			legacyGit := !m.Machine.WorkspaceRuntime && (command.Type == "open" || command.Type == "repo_sync")
			if _, hasCredentials := command.Payload["gitCredentials"]; legacyGit && hasCredentials {
				command.Payload = maps.Clone(command.Payload)
				delete(command.Payload, "gitCredentials")
			}
			if len(record.GitCredentialCipher) > 0 {
				raw, err := s.store.unseal(record.GitCredentialCipher)
				if err != nil {
					return 0, nil, err
				}
				var credential any
				if err := json.Unmarshal(raw, &credential); err != nil {
					return 0, nil, err
				}
				command.Payload = maps.Clone(command.Payload)
				command.Payload["gitCredential"] = credential
			}
			if !legacyGit && len(record.GitCredentialsCipher) > 0 {
				raw, err := s.store.unseal(record.GitCredentialsCipher)
				if err != nil {
					return 0, nil, err
				}
				var credentials any
				if err := json.Unmarshal(raw, &credentials); err != nil {
					return 0, nil, err
				}
				command.Payload = maps.Clone(command.Payload)
				command.Payload["gitCredentials"] = credentials
			}
			if len(record.RuntimeTokenCipher) > 0 {
				secret, err := s.store.unseal(record.RuntimeTokenCipher)
				if err != nil {
					return 0, nil, err
				}
				command.Payload = maps.Clone(command.Payload)
				command.Payload["sessionToken"] = string(secret)
			}
			items = append(items, command)
			if len(items) == 256 {
				break
			}
		}
	}
	// The Node reads at most 1 MiB per poll. Preserve FIFO while bounding the
	// whole response, including batches of otherwise valid large messages.
	used, count := len(`{"commands":[]}`), 0
	for _, command := range items {
		raw, err := json.Marshal(command)
		if err != nil {
			return 0, nil, err
		}
		if used+len(raw)+1 > maxNodeCommandResponseBytes {
			break
		}
		used += len(raw) + 1
		count++
	}
	if count == 0 && len(items) > 0 {
		return 0, nil, problem(413, "COMMAND_TOO_LARGE", "The next queued command exceeds the Node's 1 MiB response budget.")
	}
	result := map[string]any{"commands": items[:count]}
	if scriptErr != nil {
		result["scriptDispatchUnavailable"] = true
	}
	return 200, result, nil
}

func (s *Server) result(st *state, r *http.Request, raw []byte) (int, any, error) {
	if run, ok := scriptCommandRunID(r.PathValue("commandId")); ok {
		return s.scriptCommandResult(r.Context(), r.PathValue("id"), run, r.PathValue("commandId"), raw)
	}
	var input struct {
		Restarting        bool                   `json:"restarting,omitempty"`
		Version           string                 `json:"version,omitempty"`
		WorkspaceResult   json.RawMessage        `json:"workspaceResult,omitempty"`
		GitDiff           json.RawMessage        `json:"gitDiff,omitempty"`
		WorkspaceProbe    json.RawMessage        `json:"workspaceProbe,omitempty"`
		WorkspaceFiles    json.RawMessage        `json:"workspaceFiles,omitempty"`
		SettingsResult    *MachineSettingsResult `json:"settingsResult,omitempty"`
		SettingsErrorCode string                 `json:"settingsErrorCode,omitempty"`
		OK                *bool                  `json:"ok"`
		Error             string                 `json:"error,omitempty"`
		Data              *InspectResult         `json:"data,omitempty"`
		SyncResult        *HarnessSyncResult     `json:"syncResult,omitempty"`
		AccountFailure    *AccountFailureInfo    `json:"accountFailure,omitempty"`
		AccountSyncResult *AccountSyncResult     `json:"accountSyncResult,omitempty"`
		ConfigResult      *NativeConfigResult    `json:"configResult,omitempty"`
	}
	if err := strictDecode(raw, &input); err != nil {
		return 0, nil, invalid("Invalid command result JSON.")
	}
	if input.OK != nil && !*input.OK && input.Error != "" {
		input.Error = sanitizeCommandError(input.Error)
	}
	if input.OK == nil || !bounded(input.Error, 2048) || (*input.OK && input.Error != "") {
		return 0, nil, invalid("A boolean ok and an optional error of at most 2048 characters are required.")
	}
	if err := validateAccountFailure(input.AccountFailure); err != nil {
		return 0, nil, err
	}
	for _, record := range st.Commands {
		if record.Command.ID != r.PathValue("commandId") {
			continue
		}
		if record.Command.MachineID != r.PathValue("id") {
			return 0, nil, problem(403, "COMMAND_FORBIDDEN", "This command belongs to another machine.")
		}
		if input.Data != nil && record.Command.Type != "inspect" {
			return 0, nil, invalid("Result data is only supported for inspection commands.")
		}
		if (input.SettingsResult != nil || input.SettingsErrorCode != "") && record.Command.Type != "machine_settings" {
			return 0, nil, invalid("Machine settings results require a machine_settings command.")
		}
		if input.SettingsResult != nil && !validSettingsResult(input.SettingsResult) || !bounded(input.SettingsErrorCode, 128) {
			return 0, nil, invalid("Invalid machine settings result.")
		}
		if input.AccountSyncResult != nil && record.Command.Type != "account_sync" {
			return 0, nil, invalid("accountSyncResult requires an account_sync command.")
		}
		if record.Command.Type == "workspace_probe" {
			if *input.OK && (len(input.WorkspaceProbe) == 0 || len(input.WorkspaceProbe) > 768<<10 || !json.Valid(input.WorkspaceProbe) || input.WorkspaceProbe[0] != '{') {
				return 0, nil, invalid("Successful workspace probe requires a JSON object up to 768 KiB.")
			}
		} else if len(input.WorkspaceProbe) > 0 {
			return 0, nil, invalid("workspaceProbe requires a workspace_probe command.")
		}
		if record.Command.Type == "workspace_files" {
			if *input.OK && (len(input.WorkspaceFiles) == 0 || len(input.WorkspaceFiles) > 768<<10 || !json.Valid(input.WorkspaceFiles) || input.WorkspaceFiles[0] != '{') {
				return 0, nil, invalid("Successful workspace_files requires a JSON object up to 768 KiB.")
			}
		} else if len(input.WorkspaceFiles) > 0 {
			return 0, nil, invalid("workspaceFiles requires a workspace_files command.")
		}
		if record.Command.Type == "git_diff" {
			if *input.OK && (len(input.GitDiff) == 0 || len(input.GitDiff) > 768<<10 || input.GitDiff[0] != '{' || !json.Valid(input.GitDiff)) {
				return 0, nil, invalid("Successful git_diff requires a bounded JSON object.")
			}
		} else if len(input.GitDiff) > 0 {
			return 0, nil, invalid("gitDiff requires a git_diff command.")
		}
		if input.AccountFailure != nil && (*input.OK || record.Command.Type != "open" && record.Command.Type != "message") {
			return 0, nil, invalid("accountFailure requires a failed open or message command.")
		}
		result := commandResult{OK: *input.OK, Error: input.Error}
		if record.Command.Type == "self_update" {
			if result.OK && (!input.Restarting || input.Version != record.Command.Payload["version"]) ||
				!result.OK && (input.Restarting || input.Version != "") {
				return 0, nil, invalid("Successful self_update results require restarting and the target version.")
			}
		} else if input.Restarting || input.Version != "" {
			return 0, nil, invalid("Restarting and version require a self_update command.")
		}
		if workspaceCommandType(record.Command.Type) {
			result.DataHash = digest(input.WorkspaceResult)
		} else if len(input.WorkspaceResult) > 0 {
			return 0, nil, invalid("workspaceResult requires a workspace command.")
		}
		if record.Command.Type == "workspace_files" {
			result.DataHash = digest(input.WorkspaceFiles)
		}
		if record.Command.Type == "git_diff" {
			result.DataHash = digest(input.GitDiff)
		}
		if record.Command.Type == "repo_sync" && result.Error != "" {
			result.Error = "Repository synchronization failed; check the remote, access and Node Git configuration."
		}
		if record.Command.Type == "workspace_probe" {
			result.DataHash = digest(input.WorkspaceProbe)
		}
		if record.Command.Type == "account_sync" {
			encoded, _ := json.Marshal(input)
			result.DataHash = digest(encoded)
			if result.Error != "" {
				result.Error = "The Node could not complete account synchronization."
			}
		}
		if record.Command.Type == "machine_settings" {
			result.DataHash = settingsResultHash(input.SettingsResult, input.SettingsErrorCode)
		}
		if input.ConfigResult != nil {
			if (record.Command.Type != "open" && record.Command.Type != "message") || !st.Machines[r.PathValue("id")].Machine.SessionConfig {
				return 0, nil, invalid("configResult requires a new Node's native open/message command.")
			}
			encoded, _ := json.Marshal(input.ConfigResult)
			result.DataHash = digest(encoded)
		}
		if input.SyncResult != nil && record.Command.Type != "harness_sync" {
			return 0, nil, invalid("syncResult is only supported for personal-resource sync commands.")
		}
		if record.Command.Type == "harness_sync" {
			encoded, _ := json.Marshal(input)
			result.DataHash = digest(encoded)
			if result.Error != "" {
				result.Error = "The device could not complete this personal-resource sync."
			}
		}
		if input.Data != nil {
			if err := validateInspection(input.Data.Kind, input.Data); err != nil {
				return 0, nil, invalid(err.Error())
			}
			encoded, _ := json.Marshal(input.Data)
			result.DataHash = digest(encoded)
		}
		if input.AccountFailure != nil {
			encoded, _ := json.Marshal(input)
			result.DataHash = digest(encoded)
		}
		if record.Result != nil {
			if *record.Result != result {
				return 0, nil, conflict("This command already has a different result.")
			}
			return 200, map[string]bool{"ok": true}, nil
		}
		if record.Retired || record.InstanceID != st.Machines[r.PathValue("id")].Machine.InstanceID {
			record.Result = &result
			return 200, map[string]bool{"ok": true}, nil
		}
		if record.Command.Type == "self_update" {
			record.Result = &result
			m := st.Machines[record.Command.MachineID]
			if result.OK {
				m.Machine.UpdateStatus = "restarting"
			} else {
				message := result.Error
				if message == "" {
					message = "Node self-update failed."
				}
				failNodeUpdate(m, message)
			}
			return 200, map[string]bool{"ok": true}, nil
		}
		if workspaceCommandType(record.Command.Type) {
			if err := s.applyWorkspaceResult(st, record, result, input.WorkspaceResult); err != nil {
				return 0, nil, err
			}
			return 200, map[string]bool{"ok": true}, nil
		}
		if record.Command.Type == "machine_settings" {
			if err := s.publishMachineSettings(st, record, *input.OK, input.SettingsResult, input.SettingsErrorCode); err != nil {
				return 0, nil, err
			}
			record.Result = &result
			return 200, map[string]bool{"ok": true}, nil
		}
		if record.Command.Type == "account_sync" {
			if err := s.publishAccountSyncResult(st, record, *input.OK, input.AccountSyncResult); err != nil {
				return 0, nil, err
			}
			record.Result = &result
			op := st.AccountSync[record.Command.ID]
			if op != nil && op.Operation.Status == "failed" {
				s.machineHealth(st.Machines[record.Command.MachineID].Machine, "machine.sync.failed", "warning", record.Command.ID)
			}
			ok := op != nil && op.Operation.Status == "succeeded" && op.Operation.Result != nil && op.Operation.Result.Supported && op.Operation.Result.Applied
			if err := s.advanceCatalogProbe(st, record, ok); err != nil {
				return 0, nil, err
			}
			if err := s.advancePendingPoolSwitches(st, record.Command.ID, ok); err != nil {
				return 0, nil, err
			}
			return 200, map[string]bool{"ok": true}, nil
		}
		if record.Command.Type == "inspect" {
			op := st.Operations[record.Command.ID]
			if op == nil || op.Operation.Status != "pending" || !s.now().Before(op.Operation.ExpiresAt) {
				record.Result = &result
				s.expireCatalogProbes(st)
				return 200, map[string]bool{"ok": true}, nil
			}
			if worker := st.Machines[record.Command.MachineID]; op.Operation.Kind == "catalog" && worker.Draining {
				op.Operation.Status, op.Operation.Error = "failed", "The Worker was rotated before the catalog inspection finished."
			} else if result.OK {
				if input.Data == nil {
					return 0, nil, invalid("Successful inspection requires typed result data.")
				}
				if err := validateInspection(op.Operation.Kind, input.Data); err != nil {
					return 0, nil, invalid(err.Error())
				}
				if err := s.publishInspection(st, op, input.Data); err != nil {
					return 0, nil, err
				}
			} else if op.Operation.Kind == "catalog" {
				warning := "The Node could not complete this catalog inspection."
				data := &InspectResult{Kind: "catalog", Catalog: &InspectCatalogState{State: "unloaded", Error: warning}, Warnings: []string{warning}}
				if err := s.publishInspection(st, op, data); err != nil {
					return 0, nil, err
				}
			} else {
				op.Operation.Status = "failed"
				op.Operation.Error = result.Error
				if op.Operation.Error == "" {
					op.Operation.Error = "The Node could not complete this inspection."
				}
			}
			record.Result = &result
			s.releaseInspectionProbe(st, op.Operation.ID)
			return 200, map[string]bool{"ok": true}, nil
		}
		if record.Command.Type == "harness_sync" {
			if err := s.publishSyncResult(st, record, *input.OK, input.Error, input.SyncResult); err != nil {
				return 0, nil, err
			}
			record.Result = &result
			if sync := st.ResourceSync[record.Command.ID]; sync != nil {
				if sync.Operation.Status == "succeeded" {
					invalidateAccountCatalog(st, sync.Operation.MachineID, sync.Operation.HarnessID)
				} else if sync.Operation.Status == "failed" {
					s.machineHealth(st.Machines[record.Command.MachineID].Machine, "machine.sync.failed", "warning", record.Command.ID)
				}
			}
			if err := s.advanceConfigurationSync(st, st.ResourceSync[record.Command.ID]); err != nil {
				return 0, nil, err
			}
			if err := s.reconcileConfigurationSync(st, record.Command.MachineID); err != nil {
				return 0, nil, err
			}
			return 200, map[string]bool{"ok": true}, nil
		}
		if record.Command.Type == "repo_sync" {
			locationID, _ := record.Command.Payload["locationId"].(string)
			loc := st.Locations[locationID]
			if loc != nil {
				loc.SyncError = result.Error
				if result.OK {
					now := s.now().UTC()
					loc.SyncStatus, loc.LastSyncedAt = "ready", &now
				} else {
					loc.SyncStatus = "failed"
					if loc.Mode == "managed" {
						s.projectHealth(loc.ProjectID, "project.repo.sync_failed", "error", "location", loc.ID, record.Command.ID)
					}
				}
			}
			record.Result = &result
			return 200, map[string]bool{"ok": true}, nil
		}
		if record.Command.Type == "worktree_cleanup" && result.OK {
			if session := st.Sessions[record.Command.SessionID]; session != nil {
				session.WorktreeCleaned = true
				session.Session.WorktreeBranch = ""
				session.Session.Capabilities.Resume = false
				session.Session.NativeSessionID = ""
			}
		}
		if record.Command.Type == "worktree_cleanup" {
			record.Result = &result
			return 200, map[string]bool{"ok": true}, nil
		}
		if record.Command.Type == "inspect_cancel" || record.Command.Type == "workspace_files" || record.Command.Type == "workspace_probe" || record.Command.Type == "git_diff" {
			record.Result = &result
			return 200, map[string]bool{"ok": true}, nil
		}
		if record.Command.Type == "reclaim" {
			if session := st.Sessions[record.Command.SessionID]; session != nil && session.ClusterReclaimCommandID == record.Command.ID {
				session.ClusterReclaimCommandID = ""
				if result.OK {
					session.Hibernated = true
				} else {
					session.Hibernated = false
					worker := st.Machines[executionMachineID(session)]
					if worker != nil {
						if !worker.RotateOut {
							worker.Draining = false
						} else {
							retryAt := s.now().UTC().Add(time.Minute)
							worker.RotateReclaimAfter = &retryAt
						}
						worker.LastActiveAt = s.now().UTC()
					}
				}
				s.triggerClusterReconcile(session.Session.MachineID)
			}
		}
		if record.Command.Type == "message" || record.Command.Type == "close" || record.Command.Type == "reclaim" {
			if worker := st.Machines[record.Command.MachineID]; worker != nil && worker.HiddenClusterID != "" {
				worker.LastActiveAt = s.now().UTC()
				s.triggerClusterReconcile(worker.HiddenClusterID)
			}
		}
		if record.Command.Type == "close" {
			record.Result = &result
			handled, err := s.completePoolSwitchClose(st, record.Command.ID, result.OK)
			if err != nil {
				return 0, nil, err
			}
			if session := st.Sessions[record.Command.SessionID]; handled || session != nil && session.PendingPoolSwitch != nil {
				return 200, map[string]bool{"ok": true}, nil
			}
		}
		if (record.Command.Type == "open" || record.Command.Type == "message") && !result.OK {
			failure := input.AccountFailure
			if failure == nil {
				failure = classifyAccountFailureText(result.Error)
			}
			handled, err := s.tryAccountFailover(st, record, failure)
			if err != nil {
				return 0, nil, err
			}
			if handled {
				record.Result = &result
				return 200, map[string]bool{"ok": true}, nil
			}
			session := st.Sessions[record.Command.SessionID]
			if record.Command.Type == "open" && session.PendingPoolSwitch != nil && session.PendingPoolSwitch.OpenCommandID == record.Command.ID {
				session.PendingPoolSwitch = nil
				for _, c := range st.Commands {
					if c.Command.SessionID == session.Session.ID && c.Command.Type == "message" && c.Result == nil {
						c.Retired = true
					}
				}
			}
			if failure != nil {
				session.Session.Status = "error"
				s.appendSessionCancellation(session)
				if _, err := s.queue(st, session, "close", map[string]any{}); err != nil {
					return 0, nil, err
				}
			}
		}
		if record.Command.Type == "open" && result.OK {
			session := st.Sessions[record.Command.SessionID]
			if session.PendingPoolSwitch != nil && session.PendingPoolSwitch.OpenCommandID == record.Command.ID {
				if session.PendingPoolSwitch.MessagePayload == nil {
					session.Session.Status = "idle"
				}
				session.PendingPoolSwitch = nil
			}
		}
		if record.Command.Type == "message" && result.OK {
			session := st.Sessions[record.Command.SessionID]
			session.FailoverAttemptsInTurn = 0
			session.FailoverHadProgressInTurn = false
			session.TurnTriedAccounts = nil
		}
		if record.Command.Type == "message" || record.Command.Type == "open" && result.OK {
			_, requestedOptions := record.Command.Payload["configOptions"]
			_, requestedModel := record.Command.Payload["modelId"]
			if result.OK || input.ConfigResult != nil || st.Machines[r.PathValue("id")].Machine.SessionConfig && (requestedOptions || requestedModel) {
				if err := applyNativeConfigResult(&st.Sessions[record.Command.SessionID].Session, input.ConfigResult, record.Command.Payload, result.OK); err != nil {
					return 0, nil, invalid("The acknowledged native choices do not match the queued request.")
				}
				if !result.OK && input.ConfigResult == nil {
					if _, err := s.queue(st, st.Sessions[record.Command.SessionID], "close", map[string]any{}); err != nil {
						return 0, nil, err
					}
				}
			}
		}
		record.Result = &result
		if !result.OK {
			session := st.Sessions[record.Command.SessionID]
			session.Session.Error = result.Error
			if session.Session.Error == "" {
				session.Session.Error = "The Node rejected the " + record.Command.Type + " operation."
			}
			if record.Command.Type == "open" && !terminal(session.Session.Status) {
				session.Session.Status = "error"
			}
			session.Session.UpdatedAt = s.now().UTC()
			if err := s.systemEvent(session, "error", session.Session.Error, map[string]any{"commandId": record.Command.ID, "commandType": record.Command.Type}); err != nil {
				return 0, nil, err
			}
		}
		return 200, map[string]bool{"ok": true}, nil
	}
	return 0, nil, missing()
}
