package agentplatform

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

type ClusterMachineConfig struct {
	WorkspaceStorageAccessMode string            `json:"workspaceStorageAccessMode,omitempty"`
	ExistingPVCName            string            `json:"existingPvcName,omitempty"`
	DeviceResourceID           string            `json:"deviceResourceId"`
	Namespace                  string            `json:"namespace"`
	Image                      string            `json:"image"`
	ImagePullPolicy            string            `json:"imagePullPolicy,omitempty"`
	ControllerURL              string            `json:"controllerUrl"`
	Env                        map[string]string `json:"env,omitempty"`
	MinReplicas                int               `json:"minReplicas"`
	MaxReplicas                int               `json:"maxReplicas"`
	IdleTTLSeconds             int               `json:"idleTtlSeconds"`
	WorkspaceStorage           string            `json:"workspaceStorage"`
	StorageClassName           string            `json:"storageClassName,omitempty"`
	StorageSizeGiB             int               `json:"storageSizeGiB,omitempty"`
	AccountPoolIDs             map[string]string `json:"accountPoolIds,omitempty"`
}
type ClusterWorkerSummary struct {
	WorkerID           string            `json:"workerId"`
	MachineID          string            `json:"machineId,omitempty"`
	PodName            string            `json:"podName"`
	Phase              string            `json:"phase"`
	Online             bool              `json:"online"`
	ActiveSessionCount int               `json:"activeSessionCount"`
	BoundAccounts      map[string]string `json:"boundAccounts"`
	CreatedAt          time.Time         `json:"createdAt"`
	LastActiveAt       time.Time         `json:"lastActiveAt"`
	Error              string            `json:"error,omitempty"`
}
type ClusterMachineStatus struct {
	DesiredReplicas      int                    `json:"desiredReplicas"`
	ReadyReplicas        int                    `json:"readyReplicas"`
	BusyReplicas         int                    `json:"busyReplicas"`
	ProvisioningReplicas int                    `json:"provisioningReplicas"`
	RelayConnected       bool                   `json:"relayConnected"`
	LastReconciledAt     *time.Time             `json:"lastReconciledAt,omitempty"`
	LastError            string                 `json:"lastError,omitempty"`
	Workers              []ClusterWorkerSummary `json:"workers"`
}
type clusterWorkerProvision struct {
	FailedAttempts int       `json:"failedAttempts,omitempty"`
	Failed         bool      `json:"failed,omitempty"`
	WorkerID       string    `json:"workerId"`
	PodName        string    `json:"podName"`
	EnrollmentHash string    `json:"enrollmentHash"`
	CreatedAt      time.Time `json:"createdAt"`
	LastError      string    `json:"lastError,omitempty"`
	TokenCipher    []byte    `json:"tokenCipher"`
}

var clusterDNSLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
var clusterEnvKeyRegex = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

func validateClusterEnvMap(env map[string]string) error {
	if len(env) > 64 {
		return invalid("At most 64 container environment variables are supported.")
	}
	for k, v := range env {
		if !clusterEnvKeyRegex.MatchString(k) {
			return invalid("Environment variable keys must match [A-Za-z_][A-Za-z0-9_]*.")
		}
		upper := strings.ToUpper(k)
		if strings.HasPrefix(upper, "AI_BUILDER_") || strings.HasPrefix(upper, "AIB_") {
			return invalid("Environment variable keys starting with AI_BUILDER_ or AIB_ are reserved.")
		}
		switch upper {
		case "HOME", "PATH", "USER", "LOGNAME", "PWD", "SHLVL", "_":
			return invalid("Environment variable key " + k + " is reserved by the container runtime.")
		}
		if len(v) > 4096 || !utf8.ValidString(v) || strings.ContainsRune(v, 0) {
			return invalid("Environment variable values must be valid UTF-8 up to 4096 bytes.")
		}
	}
	return nil
}

func (s *Server) resolveClusterEnvLocked(owner, machineID, controllerURL string, env map[string]string) (map[string]string, error) {
	if len(env) == 0 {
		return nil, nil
	}
	origin := strings.TrimSuffix(controllerURL, "/")
	if origin == "" {
		origin = s.auth.publicOrigin
	}
	if origin == "" {
		origin = "http://127.0.0.1:24000"
	}
	set := s.resources.state.ConfigVariables[owner]
	var secrets configurationSecretPayload
	hasTemplate := false
	for _, v := range env {
		if strings.Contains(v, "{{") {
			hasTemplate = true
			break
		}
	}
	if hasTemplate {
		var err error
		secrets, err = s.resources.readConfigurationSecrets(set)
		if err != nil {
			return nil, err
		}
	}
	resolved := make(map[string]string, len(env))
	for k, v := range env {
		if !strings.Contains(v, "{{") {
			resolved[k] = v
			continue
		}
		rendered, err := renderConfigurationTemplate("text", []byte(v), set, secrets, machineID, origin)
		if err != nil {
			return nil, invalid("Environment variable " + k + ": " + err.Error())
		}
		if len(rendered) > 4096 {
			return nil, invalid("Resolved environment variable " + k + " exceeds 4096 bytes.")
		}
		resolved[k] = string(rendered)
	}
	return resolved, nil
}

func normalizeClusterConfig(c *ClusterMachineConfig) {
	if c.Namespace == "" {
		c.Namespace = "ai-builder-agents"
	}
	if c.Image == "" {
		c.Image = "ai-builder-agent-worker:latest"
	}
	if c.ImagePullPolicy == "" {
		c.ImagePullPolicy = "IfNotPresent"
	}
	if c.IdleTTLSeconds == 0 {
		c.IdleTTLSeconds = 600
	}
	if c.WorkspaceStorage == "" {
		c.WorkspaceStorage = "platform"
	}
	if c.WorkspaceStorage == "emptyDir" {
		c.WorkspaceStorage = "platform"
	}
	if c.WorkspaceStorage == "pvc" && c.WorkspaceStorageAccessMode == "" {
		c.WorkspaceStorageAccessMode = "rwo"
	}
	if c.WorkspaceStorage == "pvc" && c.StorageSizeGiB == 0 {
		c.StorageSizeGiB = 20
	}
	if len(c.Env) == 0 {
		c.Env = nil
	}
}
func validateClusterConfig(c *ClusterMachineConfig) error {
	if c == nil {
		return invalid("clusterConfig is required.")
	}
	u, err := url.Parse(c.ControllerURL)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" || u.Scheme != "http" && u.Scheme != "https" {
		return invalid("controllerUrl must be an HTTP/HTTPS root URL without credentials, query or fragment.")
	}
	if err := validateClusterEnvMap(c.Env); err != nil {
		return err
	}
	if !safeID(c.DeviceResourceID) || !clusterDNSLabel.MatchString(c.Namespace) || !label(c.Image, 512) || strings.ContainsAny(c.Image, " \t\r\n") || c.ImagePullPolicy != "IfNotPresent" && c.ImagePullPolicy != "Always" && c.ImagePullPolicy != "Never" || c.MinReplicas < 0 || c.MinReplicas > 32 || c.MaxReplicas < 1 || c.MaxReplicas > 64 || c.MaxReplicas < c.MinReplicas || c.IdleTTLSeconds < 60 || c.IdleTTLSeconds > 86400 {
		return invalid("Invalid cluster namespace, image, policy, replica bounds or idle TTL.")
	}
	if c.WorkspaceStorage != "platform" && c.WorkspaceStorage != "pvc" || c.WorkspaceStorage == "pvc" && (c.StorageSizeGiB < 1 || c.StorageSizeGiB > 1024) || c.StorageClassName != "" && !validDNSSubdomain(c.StorageClassName) {
		return invalid("Use platform or pvc storage and a valid storage class/size.")
	}
	if c.WorkspaceStorageAccessMode != "" && c.WorkspaceStorageAccessMode != "rwo" && c.WorkspaceStorageAccessMode != "rwx" || c.ExistingPVCName != "" && !validDNSSubdomain(c.ExistingPVCName) || c.WorkspaceStorage != "pvc" && (c.WorkspaceStorageAccessMode != "" || c.ExistingPVCName != "") {
		return invalid("PVC access mode must be rwo or rwx, and existingPvcName must be a valid PVC name.")
	}
	return nil
}
func validDNSSubdomain(value string) bool {
	if len(value) > 253 {
		return false
	}
	for _, part := range strings.Split(value, ".") {
		if !clusterDNSLabel.MatchString(part) {
			return false
		}
	}
	return true
}
func (s *Server) validateOwnedClusterConfig(owner, machineID string, c *ClusterMachineConfig) error {
	if err := validateClusterConfig(c); err != nil {
		return err
	}
	s.resources.mu.Lock()
	defer s.resources.mu.Unlock()
	d := s.resources.state.Records[c.DeviceResourceID]
	if d.Kind != "device_resource" || d.OwnerID != owner || d.Connection == nil || d.Connection.Type != "kubernetes" {
		return invalid("deviceResourceId must reference an owned Kubernetes device resource.")
	}
	if _, err := s.resolveClusterEnvLocked(owner, machineID, c.ControllerURL, c.Env); err != nil {
		return err
	}
	return validateProjectAccountPools(s.resources.state, owner, c.AccountPoolIDs)
}
func defaultClusterHarnesses() []Harness {
	result := []Harness{}
	for _, id := range []string{"codex", "antigravity", "claude", "opencode", "copilot", "qwen", "pi"} {
		protocol := "acp"
		if id == "codex" {
			protocol = "codex-app-server"
		}
		if id == "pi" {
			protocol = "pi-rpc"
		}
		result = append(result, Harness{ID: id, Name: id, Protocol: protocol, Available: true, Capabilities: Capabilities{Prompt: true, Interrupt: true, Permissions: id != "pi", Resume: id == "codex" || id == "pi", Inspect: true}})
	}
	return result
}
func (s *Server) clusterRoutes() {
	s.route("POST /api/v1/machines/clusters", "admin", true, s.createClusterMachine)
	s.route("PATCH /api/v1/machines/{id}/cluster-config", "admin", true, s.patchClusterMachine)
	s.route("POST /api/v1/machines/k8s-nodes", "admin", true, s.createK8sNodeMachine)
	s.route("PATCH /api/v1/machines/{id}/k8s-node", "admin", true, s.patchK8sNodeMachine)
	s.route("POST /api/v1/machines/{id}/k8s-node/delete", "admin", true, s.deleteK8sNodeMachine)
	s.mux.HandleFunc("POST /api/v1/machines/{id}/reconcile", s.reconcileClusterHTTP)
	s.sessionArchiveRoutes()
}
func (s *Server) createClusterMachine(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct {
		Name          string                `json:"name"`
		Description   string                `json:"description"`
		Harnesses     []Harness             `json:"harnesses"`
		ClusterConfig *ClusterMachineConfig `json:"clusterConfig"`
	}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	if !label(input.Name, 128) || !bounded(input.Description, 1024) || input.ClusterConfig == nil {
		return 0, nil, invalid("A bounded name, description and clusterConfig are required.")
	}
	if input.ClusterConfig.Image == "" {
		input.ClusterConfig.Image = st.systemSettings().NodeUpdate.DefaultWorkerImage
	}
	normalizeClusterConfig(input.ClusterConfig)
	if len(st.Machines) >= 1024 {
		return 0, nil, errStateLimit
	}
	if input.Harnesses == nil {
		input.Harnesses = defaultClusterHarnesses()
	}
	id, err := newID("machine_")
	if err != nil {
		return 0, nil, err
	}
	if err := s.validateOwnedClusterConfig(actor(r).UserID, id, input.ClusterConfig); err != nil {
		return 0, nil, err
	}
	instance, err := newID("cluster_")
	if err != nil {
		return 0, nil, err
	}
	now := s.now().UTC()
	m := Machine{ID: id, Kind: "kubernetes_cluster", ClusterConfig: input.ClusterConfig, OwnerID: actor(r).UserID, Name: input.Name, Description: input.Description, MetadataVersion: 1, OS: "linux", Arch: "amd64", Version: "cluster-v1", InstanceID: instance, Capacity: input.ClusterConfig.MaxReplicas, Roots: []string{"/workspace"}, Harnesses: input.Harnesses, LastSeen: now, AIBRuntime: true, CloudSkills: true, WorkspaceProbe: true, WorkspaceRuntime: true, AccountSync: true, ResourceSync: true, SessionConfig: true}
	if err := validateReport(report{OS: m.OS, Arch: m.Arch, Version: m.Version, InstanceID: m.InstanceID, Capacity: m.Capacity, Roots: m.Roots, Harnesses: m.Harnesses}); err != nil {
		return 0, nil, invalid(err.Error())
	}
	st.Machines[id] = &machineRecord{Machine: m, TokenHash: digest([]byte(instance)), ClusterProvisioning: map[string]*clusterWorkerProvision{}}
	s.triggerClusterReconcile(id)
	return 201, map[string]any{"machine": s.clusterMachineView(st, st.Machines[id])}, nil
}
func (s *Server) patchClusterMachine(st *state, r *http.Request, raw []byte) (int, any, error) {
	m := st.Machines[r.PathValue("id")]
	if m == nil || m.Machine.Kind != "kubernetes_cluster" || m.Machine.OwnerID != actor(r).UserID {
		return 0, nil, missing()
	}
	var input struct {
		Name          *string         `json:"name"`
		Description   *string         `json:"description"`
		Harnesses     *[]Harness      `json:"harnesses"`
		ClusterConfig json.RawMessage `json:"clusterConfig"`
	}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	cfg := *m.Machine.ClusterConfig
	if len(input.ClusterConfig) > 0 {
		if string(input.ClusterConfig) == "null" {
			return 0, nil, invalid("clusterConfig must be an object.")
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(input.ClusterConfig, &fields); err != nil {
			return 0, nil, invalid("Invalid clusterConfig.")
		}
		if _, present := fields["accountPoolIds"]; present {
			cfg.AccountPoolIDs = nil
		}
		if _, present := fields["env"]; present {
			cfg.Env = nil
		}
		if err := strictDecode(input.ClusterConfig, &cfg); err != nil {
			return 0, nil, invalid("Invalid clusterConfig.")
		}
		if _, explicit := fields["workspaceStorageAccessMode"]; !explicit && cfg.WorkspaceStorage == "pvc" && m.Machine.ClusterConfig.WorkspaceStorage == "pvc" && cfg.WorkspaceStorageAccessMode == "" && m.Machine.ClusterConfig.MaxReplicas > 1 {
			// Older shared claims were created as RWX before the access mode was stored.
			cfg.WorkspaceStorageAccessMode = "rwx"
		}
		if cfg.WorkspaceStorage != "pvc" && m.Machine.ClusterConfig.WorkspaceStorage == "pvc" {
			if _, explicit := fields["workspaceStorageAccessMode"]; !explicit {
				cfg.WorkspaceStorageAccessMode = ""
			}
			if _, explicit := fields["existingPvcName"]; !explicit {
				cfg.ExistingPVCName = ""
			}
		}
		normalizeClusterConfig(&cfg)
		if err := s.validateOwnedClusterConfig(m.Machine.OwnerID, m.Machine.ID, &cfg); err != nil {
			return 0, nil, err
		}
	}
	if input.Name != nil {
		if !label(*input.Name, 128) {
			return 0, nil, invalid("Invalid machine name.")
		}
		m.Machine.Name = *input.Name
	}
	if input.Description != nil {
		if !bounded(*input.Description, 1024) {
			return 0, nil, invalid("Invalid description.")
		}
		m.Machine.Description = *input.Description
	}
	if input.Harnesses != nil {
		m.Machine.Harnesses = *input.Harnesses
	}
	if err := validateReport(report{OS: m.Machine.OS, Arch: m.Machine.Arch, Version: m.Machine.Version, InstanceID: m.Machine.InstanceID, Capacity: cfg.MaxReplicas, Roots: m.Machine.Roots, Harnesses: m.Machine.Harnesses}); err != nil {
		return 0, nil, invalid(err.Error())
	}
	// Existing Pods must be cleaned through the same Kubernetes endpoint/namespace.
	if (cfg.DeviceResourceID != m.Machine.ClusterConfig.DeviceResourceID || cfg.Namespace != m.Machine.ClusterConfig.Namespace) && s.clusterWorkerCount(st, m.Machine.ID) > 0 {
		return 0, nil, conflict("Drain existing workers before changing cluster device or namespace.")
	}
	previous := m.Machine.ClusterConfig
	if cfg.WorkspaceStorage != previous.WorkspaceStorage || cfg.ExistingPVCName != previous.ExistingPVCName || cfg.Namespace != previous.Namespace || cfg.DeviceResourceID != previous.DeviceResourceID {
		for _, w := range st.Workspaces {
			if !w.Deleted && w.Workspace.MachineID == m.Machine.ID {
				return 0, nil, problem(409, "CLUSTER_WORKSPACES_EXIST", "Remove or migrate the cluster's workspace bindings before changing its backing storage.")
			}
		}
		for _, session := range st.Sessions {
			if session.Session.MachineID == m.Machine.ID && !terminal(session.Session.Status) {
				return 0, nil, problem(409, "CLUSTER_SESSIONS_EXIST", "Close cluster sessions before changing their backing storage.")
			}
		}
	}
	storageChanged := cfg.WorkspaceStorage != previous.WorkspaceStorage || cfg.ExistingPVCName != previous.ExistingPVCName || cfg.WorkspaceStorageAccessMode != previous.WorkspaceStorageAccessMode || cfg.StorageClassName != previous.StorageClassName || cfg.StorageSizeGiB != previous.StorageSizeGiB
	rotatePods := storageChanged || !maps.Equal(cfg.Env, previous.Env) || cfg.Image != previous.Image || cfg.ControllerURL != previous.ControllerURL
	if cfg.Image != m.Machine.ClusterConfig.Image {
		invalidateCatalog(st, m.Machine.ID, "")
	}
	m.Machine.ClusterConfig = &cfg
	m.Machine.Capacity = cfg.MaxReplicas
	m.Machine.MetadataVersion++
	if rotatePods {
		for _, w := range st.Machines {
			if w.HiddenClusterID == m.Machine.ID && !w.Machine.Revoked {
				w.Draining = true
				w.RotateOut = true
				w.RotateReclaimAfter = nil
			}
		}
	}
	s.triggerClusterReconcile(m.Machine.ID)
	return 200, map[string]any{"machine": s.clusterMachineView(st, m)}, nil
}
func executionMachineID(r *sessionRecord) string {
	if r.WorkerMachineID != "" {
		return r.WorkerMachineID
	}
	return r.Session.MachineID
}
func sessionRunsOn(r *sessionRecord, id string) bool { return r != nil && executionMachineID(r) == id }
func (s *Server) machineAvailable(st *state, m Machine) bool {
	if m.Kind == "kubernetes_cluster" {
		return !m.Revoked && (hasOnlineClusterWorker(st, m.ID, s.now()) || s.hasConnectedClusterRelayLocked(st, st.Machines[m.ID]))
	}
	return machineOnline(m, s.now())
}
func hasOnlineClusterWorker(st *state, id string, now time.Time) bool {
	for _, w := range st.Machines {
		if w.HiddenClusterID == id && !w.Draining && machineOnline(w.Machine, now) {
			return true
		}
	}
	return false
}
func workerLiveSessions(st *state, id string) int {
	n := 0
	for _, r := range st.Sessions {
		if !sessionRunsOn(r, id) {
			continue
		}
		live := !terminal(r.Session.Status) && !r.Hibernated && !r.WaitingClusterWorker
		if !live {
			for _, c := range st.Commands {
				if c.Command.MachineID == id && c.Command.SessionID == r.Session.ID && !c.Retired && c.Result == nil && (c.Command.Type == "open" || c.Command.Type == "message" || c.Command.Type == "close" || c.Command.Type == "reclaim") {
					live = true
					break
				}
			}
		}
		if live {
			n++
		}
	}
	return n
}
func workerBusySessions(st *state, id string) int {
	n := 0
	for _, r := range st.Sessions {
		if sessionRunsOn(r, id) && !r.Hibernated && (r.Session.Status == "opening" || r.Session.Status == "running" || r.Session.Status == "waiting_permission" || r.Session.Status == "closing") {
			n++
		}
	}
	return n
}
func (s *Server) clusterWorkerCount(st *state, id string) int {
	n := len(st.Machines[id].ClusterProvisioning)
	for _, w := range st.Machines {
		if w.HiddenClusterID == id && (!w.Machine.Revoked || !w.PodDeleted) {
			n++
		}
	}
	return n
}
func (s *Server) clusterMachineView(st *state, m *machineRecord) Machine {
	view := machineCatalogRevisions(st, m.Machine)
	status := ClusterMachineStatus{Workers: []ClusterWorkerSummary{}, RelayConnected: s.hasConnectedClusterRelayLocked(st, m)}
	if m.Machine.ClusterStatus != nil {
		status.LastError = m.Machine.ClusterStatus.LastError
		status.LastReconciledAt = m.Machine.ClusterStatus.LastReconciledAt
	}
	assigned, waiting := 0, 0
	s.resources.mu.Lock()
	defer s.resources.mu.Unlock()
	for _, id := range sortedKeys(st.Machines) {
		w := st.Machines[id]
		if w.HiddenClusterID != m.Machine.ID || w.Machine.Revoked {
			continue
		}
		online := machineOnline(w.Machine, s.now())
		active := workerBusySessions(st, id) + s.scriptActiveSlots(id)
		if w.CatalogProbeLease != nil {
			active++
		}
		phase := "ready"
		if !online {
			phase = "error"
		}
		if active > 0 {
			phase = "busy"
			status.BusyReplicas++
		}
		if w.Draining {
			phase = "draining"
		}
		if online && !w.Draining {
			status.ReadyReplicas++
		}
		if w.CatalogProbeLease != nil || workerLiveSessions(st, id)+s.scriptActiveSlots(id) > 0 {
			assigned++
		}
		accounts := map[string]string{}
		for _, b := range st.AccountBindings {
			if b.MachineID == id {
				a := s.resources.state.Records[b.CloudAccountID]
				if a.OwnerID == m.Machine.OwnerID && a.Subscription != nil {
					label := a.Subscription.Email
					if label == "" {
						label = a.Name
					}
					accounts[b.HarnessID] = label
					accounts[b.Vendor] = label
				}
			}
		}
		status.Workers = append(status.Workers, ClusterWorkerSummary{WorkerID: w.WorkerID, MachineID: id, PodName: w.PodName, Phase: phase, Online: online, ActiveSessionCount: active, BoundAccounts: accounts, CreatedAt: w.WorkerCreatedAt, LastActiveAt: w.LastActiveAt})
	}
	for _, id := range sortedKeys(m.ClusterProvisioning) {
		p := m.ClusterProvisioning[id]
		phase := "provisioning"
		if p.LastError != "" {
			phase = "error"
		}
		status.Workers = append(status.Workers, ClusterWorkerSummary{WorkerID: p.WorkerID, PodName: p.PodName, Phase: phase, CreatedAt: p.CreatedAt, LastActiveAt: p.CreatedAt, BoundAccounts: map[string]string{}, Error: p.LastError})
		status.ProvisioningReplicas++
	}
	for _, r := range st.Sessions {
		if r.Session.MachineID == m.Machine.ID && r.WaitingClusterWorker {
			waiting++
		}
	}
	status.DesiredReplicas = clusterCatalogDesired(m, assigned+waiting+s.scriptPendingSlots(m.Machine.ID), s.now())
	for i := range view.Harnesses {
		h := &view.Harnesses[i]
		fingerprint := sha256.New()
		for _, worker := range status.Workers {
			w := st.Machines[worker.MachineID]
			if w == nil || !catalogWorkerTransportReady(st, w, h.ID, s.now()) {
				continue
			}
			fingerprint.Write([]byte(w.Machine.ID + "\x00" + w.Machine.InstanceID + "\x00"))
			if b := st.AccountBindings[w.Machine.ID+":"+h.ID]; b != nil {
				fingerprint.Write([]byte(b.CloudAccountID + "\x00" + b.SyncedPayloadHash + "\x00" + b.BindingGeneration + "\x00"))
				if s.hasUsablePoolBinding(b, w.Machine.OwnerID, accountVendor(*h)) {
					fingerprint.Write([]byte{1})
				} else {
					fingerprint.Write([]byte{0})
				}
			}
			if hasPendingPoolSwitch(st, w.Machine.ID) {
				fingerprint.Write([]byte{1})
			} else {
				fingerprint.Write([]byte{0})
			}
		}
		h.ReadinessRevision = binary.BigEndian.Uint64(fingerprint.Sum(nil)) & maxCatalogRevision
	}
	view.ClusterStatus = &status
	view.Online = !view.Revoked && (status.ReadyReplicas > 0 || status.RelayConnected)
	return view
}
func (s *Server) bindClusterWorker(st *state, r *sessionRecord) bool {
	return s.bindClusterWorkerForMessage(st, r, r.PendingClusterMessage)
}

func (s *Server) bindClusterWorkerForMessage(st *state, r *sessionRecord, message map[string]any) bool {
	needsCloudSkills := message["cloudSkills"] != nil
	cluster := st.Machines[r.Session.MachineID]
	if cluster == nil || cluster.Machine.Kind != "kubernetes_cluster" {
		return true
	}
	ids := sortedKeys(st.Machines)
	if r.WorkerMachineID != "" {
		ids = slices.DeleteFunc(ids, func(id string) bool { return id == r.WorkerMachineID })
		ids = append([]string{r.WorkerMachineID}, ids...)
	}
	workspace := workspaceByID(st, r.Session.WorkspaceID)
	if workspace != nil && workspace.Workspace.NeedsRebuild {
		return false
	}
	for _, id := range ids {
		w := st.Machines[id]
		if workspace != nil && workspace.WorkerMachineID != "" && workspace.WorkerMachineID != id {
			continue
		}
		if r.ExplicitWorkspace && w != nil && !w.Machine.WorkspaceRuntime {
			continue
		}
		if w == nil || w.HiddenClusterID != cluster.Machine.ID || w.RotateOut || (w.Draining && (workspace == nil || workspace.WorkerMachineID != id)) || w.CatalogProbeLease != nil || !machineOnline(w.Machine, s.now()) {
			continue
		}
		limit := 1
		if workspace != nil && workspace.WorkerMachineID == id {
			limit = max(1, w.Machine.Capacity)
		}
		if workerLiveSessions(st, id)+s.scriptActiveSlots(id) >= limit {
			continue
		}
		if needsCloudSkills && !w.Machine.CloudSkills {
			continue
		}
		h, available := findHarness(w.Machine, r.Session.HarnessID)
		if !available || !h.Available || !h.Capabilities.Prompt {
			continue
		}
		previous := r.WorkerMachineID
		if previous == "" {
			previous = r.LastWorkerMachineID
		}
		if previous != id {
			for _, command := range st.Commands {
				if command.Command.SessionID == r.Session.ID && command.Result == nil {
					command.Retired = true
				}
			}
			r.PendingPoolSwitch = nil
			r.ClusterReclaimCommandID = ""
		}
		r.WorkerMachineID = id
		r.LastWorkerMachineID = id
		r.InstanceID = w.Machine.InstanceID
		r.WaitingClusterWorker = false
		r.Hibernated = false
		w.LastActiveAt = s.now().UTC()
		if previous != "" && previous != id && r.Session.PlatformArchived {
			r.NeedsArchiveRestore = true
			r.AllowNativeIDReset = true
		}
		return true
	}
	return false
}
func (s *Server) waitForClusterWorker(st *state, r *sessionRecord, resume string, message map[string]any) error {
	cluster := st.Machines[r.Session.MachineID]
	waiting := 0
	for _, other := range st.Sessions {
		if other != r && other.Session.MachineID == cluster.Machine.ID && other.WaitingClusterWorker {
			waiting++
		}
	}
	if waiting >= cluster.Machine.ClusterConfig.MaxReplicas*2 {
		return conflict("K8s 集群等待队列已满，请等待正在运行的任务完成。")
	}
	if r.WorkerMachineID != "" {
		r.LastWorkerMachineID = r.WorkerMachineID
		r.WorkerMachineID = ""
	}
	r.WaitingClusterWorker = true
	r.Hibernated = true
	r.PendingClusterMessage = message
	r.PendingClusterResumeID = resume
	r.Session.Status = "opening"
	if message != nil {
		r.Session.Status = "running"
	}
	s.triggerClusterReconcile(cluster.Machine.ID)
	return s.systemEvent(r, "notice", "正在拉起 K8s 弹性 Worker 节点，就绪后将自动分配账号并开始执行...", map[string]any{"kind": "cluster_worker_wait"})
}
func harnessDiscoveryPending(h Harness) bool {
	return !h.Available && strings.HasPrefix(h.Reason, "Executable discovery pending")
}
func clusterWorkersDiscoveryPending(st *state, clusterID, harnessID string, now time.Time) bool {
	for _, workerID := range sortedKeys(st.Machines) {
		worker := st.Machines[workerID]
		if worker.HiddenClusterID != clusterID || worker.Draining || !machineOnline(worker.Machine, now) {
			continue
		}
		if h, ok := findHarness(worker.Machine, harnessID); ok && harnessDiscoveryPending(h) {
			return true
		}
	}
	return false
}
func (s *Server) assignWaitingClusterSessions(st *state, clusterID string) error {
	for _, id := range sortedKeys(st.Sessions) {
		r := st.Sessions[id]
		if r.Session.MachineID == clusterID && r.WaitingClusterWorker && r.PendingClusterMessage != nil && r.Session.Status == "error" && strings.HasPrefix(r.Session.Error, "K8s Worker") {
			if r.WorkerMachineID != "" {
				r.LastWorkerMachineID = r.WorkerMachineID
				r.WorkerMachineID = ""
			}
			r.Session.Status = "running"
			r.Session.Error = ""
		}
		if r.Session.MachineID != clusterID || !r.WaitingClusterWorker || r.Session.ArchivedAt != nil || terminal(r.Session.Status) {
			continue
		}
		if w := workspaceByID(st, r.Session.WorkspaceID); w != nil && w.Workspace.NeedsRebuild {
			if w.PendingCommandID == "" && w.Workspace.Error == "" {
				if _, err := s.ensureWorkspaceRebuild(st, w); err != nil {
					if declared, ok := err.(*apiError); ok {
						w.Workspace.Error = declared.message
					} else {
						return err
					}
				}
			}
			if w.PendingCommandID == "" && w.Workspace.Error != "" {
				r.WaitingClusterWorker = false
				r.PendingClusterMessage, r.PendingClusterResumeID = nil, ""
				r.Session.Status, r.Session.Error = "error", w.Workspace.Error
				if err := s.systemEvent(r, "error", r.Session.Error, nil); err != nil {
					return err
				}
			}
			continue
		}
		if h, ok := findHarness(st.Machines[clusterID].Machine, r.Session.HarnessID); !ok || !h.Available {
			if ok && (harnessDiscoveryPending(h) || clusterWorkersDiscoveryPending(st, clusterID, r.Session.HarnessID, s.now())) {
				continue
			}
			r.WaitingClusterWorker = false
			r.PendingClusterMessage = nil
			r.Session.Status = "error"
			r.Session.Error = "集群 Worker 未提供可用的 " + r.Session.HarnessID + "，请检查 Worker 镜像中的 CLI 安装与配置。"
			if err := s.systemEvent(r, "error", r.Session.Error, nil); err != nil {
				return err
			}
			continue
		}
		if !s.bindClusterWorker(st, r) {
			continue
		}
		message, resume := r.PendingClusterMessage, r.PendingClusterResumeID
		prepareClusterMessage(r, message)
		r.PendingClusterMessage = nil
		r.PendingClusterResumeID = ""
		allocated, err := s.provisionSessionPool(st, r, false, resume, message)
		if err != nil {
			return err
		}
		if allocated {
			continue
		}
		if _, err := s.queueRuntimeOpen(st, r, resume); err != nil {
			return err
		}
		if message != nil {
			if _, err := s.queue(st, r, "message", message); err != nil {
				return err
			}
		}
	}
	return nil
}

func persistedSessionCommandMatches(st state, r *sessionRecord, id string) bool {
	if executionMachineID(r) == id {
		return true
	}
	worker := st.Machines[id]
	return worker != nil && worker.HiddenClusterID == r.Session.MachineID
}
func refreshClusterHarnesses(st *state, id string) {
	parent := st.Machines[id]
	if parent == nil {
		return
	}
	reported := map[string]Harness{}
	for _, workerID := range sortedKeys(st.Machines) {
		worker := st.Machines[workerID]
		if worker.HiddenClusterID != id || worker.Machine.Revoked {
			continue
		}
		for _, h := range worker.Machine.Harnesses {
			if harnessDiscoveryPending(h) {
				continue
			}
			previous, exists := reported[h.ID]
			if !exists || h.Available && !previous.Available {
				reported[h.ID] = h
			}
		}
	}
	for _, id := range sortedKeys(reported) {
		h := reported[id]
		index := slices.IndexFunc(parent.Machine.Harnesses, func(old Harness) bool { return old.ID == h.ID })
		if index < 0 {
			parent.Machine.Harnesses = append(parent.Machine.Harnesses, h)
		} else {
			parent.Machine.Harnesses[index] = h
		}
	}
}
func (s *Server) advanceClusterSessions(st *state) error {
	s.expireCatalogProbes(st)
	for _, id := range sortedKeys(st.Machines) {
		m := st.Machines[id]
		if m.Machine.Kind != "kubernetes_cluster" || m.Machine.Revoked {
			continue
		}
		if err := s.assignWaitingClusterSessions(st, id); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) clusterQueryWorker(st *state, cluster, cwd string) *machineRecord {
	for _, id := range sortedKeys(st.Sessions) {
		r := st.Sessions[id]
		worker := st.Machines[r.WorkerMachineID]
		if r.Session.MachineID == cluster && r.Session.Cwd == cwd && s.liveCatalogSession(st, r) && worker != nil && worker.CatalogProbeLease == nil {
			return worker
		}
	}
	for _, id := range sortedKeys(st.Machines) {
		w := st.Machines[id]
		if w.HiddenClusterID == cluster && !w.Draining && w.CatalogProbeLease == nil && machineOnline(w.Machine, s.now()) {
			return w
		}
	}
	return nil
}

func prepareClusterMessage(r *sessionRecord, payload map[string]any) {
	if r.NeedsArchiveRestore && payload != nil && r.ClusterRestoreContext != "" {
		text, _ := payload["text"].(string)
		payload["text"] = r.ClusterRestoreContext + text
		if r.LastTurnPrompt != nil {
			r.LastTurnPrompt.Text = payload["text"].(string)
		}
		r.ClusterRestoreContext = ""
	}
}
