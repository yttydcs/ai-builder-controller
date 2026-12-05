package agentplatform

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type K8sNodeConfig struct {
	DeviceResourceID string            `json:"deviceResourceId"`
	Namespace        string            `json:"namespace"`
	Image            string            `json:"image"`
	ImagePullPolicy  string            `json:"imagePullPolicy,omitempty"`
	ControllerURL    string            `json:"controllerUrl"`
	Capacity         int               `json:"capacity"`
	StorageClassName string            `json:"storageClassName,omitempty"`
	StorageSizeGiB   int               `json:"storageSizeGiB"`
	Env              map[string]string `json:"env,omitempty"`
	Generation       int64             `json:"generation,omitempty"`
}

type K8sNodeStatus struct {
	WorkloadName     string     `json:"workloadName"`
	Phase            string     `json:"phase"`
	RelayConnected   bool       `json:"relayConnected"`
	LastReconciledAt *time.Time `json:"lastReconciledAt,omitempty"`
	LastError        string     `json:"lastError,omitempty"`
}

func k8sNodeWorkloadName(machineID string) string {
	slug := strings.TrimPrefix(strings.ToLower(machineID), "machine_")
	slug = strings.ReplaceAll(slug, "_", "-")
	if len(slug) > 42 {
		slug = slug[:42]
	}
	slug = strings.Trim(slug, "-")
	if slug == "" {
		return ""
	}
	return "aib-node-" + slug
}

func normalizeK8sNodeConfig(c *K8sNodeConfig) {
	if c.Namespace == "" {
		c.Namespace = "ai-builder-agents"
	}
	if c.Image == "" {
		c.Image = "ai-builder-agent-worker:latest"
	}
	if c.ImagePullPolicy == "" {
		c.ImagePullPolicy = "IfNotPresent"
	}
	if c.Capacity == 0 {
		c.Capacity = 6
	}
	if c.StorageSizeGiB == 0 {
		c.StorageSizeGiB = 20
	}
	if c.Generation < 1 {
		c.Generation = 1
	}
	if len(c.Env) == 0 {
		c.Env = nil
	}
}

func validateK8sNodeConfig(c *K8sNodeConfig) error {
	if c == nil {
		return invalid("k8sNodeConfig is required.")
	}
	u, err := url.Parse(c.ControllerURL)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" || u.Scheme != "http" && u.Scheme != "https" {
		return invalid("controllerUrl must be an HTTP/HTTPS root URL without credentials, query or fragment.")
	}
	if err := validateClusterEnvMap(c.Env); err != nil {
		return err
	}
	if !safeID(c.DeviceResourceID) || !clusterDNSLabel.MatchString(c.Namespace) || !label(c.Image, 512) || strings.ContainsAny(c.Image, " \t\r\n") || c.ImagePullPolicy != "IfNotPresent" && c.ImagePullPolicy != "Always" && c.ImagePullPolicy != "Never" || c.Capacity < 1 || c.Capacity > 64 || c.StorageSizeGiB < 1 || c.StorageSizeGiB > 1024 || c.StorageClassName != "" && !validDNSSubdomain(c.StorageClassName) || c.Generation < 1 {
		return invalid("Invalid K8s node namespace, image, policy, capacity or storage settings.")
	}
	return nil
}

func (s *Server) validateOwnedK8sNodeConfig(owner, machineID string, c *K8sNodeConfig) error {
	if err := validateK8sNodeConfig(c); err != nil {
		return err
	}
	s.resources.mu.Lock()
	defer s.resources.mu.Unlock()
	d := s.resources.state.Records[c.DeviceResourceID]
	if d.Kind != "device_resource" || d.OwnerID != owner || d.Connection == nil || d.Connection.Type != "kubernetes" {
		return invalid("deviceResourceId must reference an owned Kubernetes device resource.")
	}
	_, err := s.resolveClusterEnvLocked(owner, machineID, c.ControllerURL, c.Env)
	return err
}

func (s *Server) k8sNodeMachineView(st *state, m *machineRecord) Machine {
	view := m.Machine
	online := machineOnline(m.Machine, s.now()) && !m.Machine.Revoked
	relayConnected := false
	if m.Machine.K8sNodeConfig != nil {
		relayConnected = s.connectedDeviceExecutor(st, m.Machine.OwnerID, m.Machine.K8sNodeConfig.DeviceResourceID, m.Machine.ID) != ""
	}
	phase := "ready"
	if m.Machine.Revoked {
		phase = "revoked"
	} else if !online {
		if len(m.K8sNodeTokenCipher) > 0 || m.K8sNodeNeedsReconcile {
			phase = "provisioning"
		} else {
			phase = "offline"
		}
	}
	status := K8sNodeStatus{
		WorkloadName:   k8sNodeWorkloadName(m.Machine.ID),
		Phase:          phase,
		RelayConnected: relayConnected,
	}
	if m.Machine.K8sNodeStatus != nil {
		status.LastReconciledAt = m.Machine.K8sNodeStatus.LastReconciledAt
		status.LastError = m.Machine.K8sNodeStatus.LastError
		if status.LastError != "" && !online && !m.Machine.Revoked {
			status.Phase = "error"
		}
	}
	view.K8sNodeStatus = &status
	view.Online = online
	return view
}

func (s *Server) createK8sNodeMachine(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct {
		Name          string         `json:"name"`
		Description   string         `json:"description"`
		K8sNodeConfig *K8sNodeConfig `json:"k8sNodeConfig"`
	}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	if !label(input.Name, 128) || !bounded(input.Description, 1024) || input.K8sNodeConfig == nil {
		return 0, nil, invalid("A bounded name, description and k8sNodeConfig are required.")
	}
	normalizeK8sNodeConfig(input.K8sNodeConfig)
	if len(st.Machines) >= 1024 || len(st.Enrollments) >= 10000 {
		return 0, nil, errStateLimit
	}
	id, err := newID("machine_")
	if err != nil {
		return 0, nil, err
	}
	if err := s.validateOwnedK8sNodeConfig(actor(r).UserID, id, input.K8sNodeConfig); err != nil {
		return 0, nil, err
	}
	instance, err := newID("k8snode_")
	if err != nil {
		return 0, nil, err
	}
	pendingSecret, err := newID("pending_")
	if err != nil {
		return 0, nil, err
	}
	enrollToken, err := newID("enroll_")
	if err != nil {
		return 0, nil, err
	}
	cipher, err := s.store.seal([]byte(enrollToken))
	if err != nil {
		return 0, nil, err
	}
	now := s.now().UTC()
	enrollHash := digest([]byte(enrollToken))
	st.Enrollments[enrollHash] = &enrollment{
		TargetMachineID: id,
		OwnerID:         actor(r).UserID,
		Name:            input.Name,
		Hash:            enrollHash,
		ExpiresAt:       now.Add(24 * time.Hour),
	}
	m := Machine{
		ID:              id,
		K8sNodeConfig:   input.K8sNodeConfig,
		OwnerID:         actor(r).UserID,
		Name:            input.Name,
		Description:     input.Description,
		ControllerURL:   strings.TrimSuffix(input.K8sNodeConfig.ControllerURL, "/"),
		MetadataVersion: 1,
		OS:              "linux",
		Arch:            "amd64",
		Version:         "1",
		InstanceID:      instance,
		Capacity:        input.K8sNodeConfig.Capacity,
		Roots:           []string{"/workspace"},
		Harnesses:       defaultClusterHarnesses(),
		LastSeen:        now.Add(-2 * time.Minute),
		Online:          false,
		AIBRuntime:      true,
		CloudSkills:     true,
		WorkspaceProbe:  true,
		AccountSync:     true,
		ResourceSync:    true,
		SessionConfig:   true,
	}
	if err := validateReport(report{ControllerURL: m.ControllerURL, OS: m.OS, Arch: m.Arch, Version: m.Version, InstanceID: m.InstanceID, Capacity: m.Capacity, Roots: m.Roots, Harnesses: m.Harnesses}); err != nil {
		return 0, nil, invalid(err.Error())
	}
	st.Machines[id] = &machineRecord{
		Machine:               m,
		TokenHash:             digest([]byte(pendingSecret)),
		K8sNodeTokenCipher:    cipher,
		K8sNodeEnrollmentHash: enrollHash,
		K8sNodeNeedsReconcile: true,
	}
	s.triggerClusterReconcile(id)
	return 201, map[string]any{"machine": s.k8sNodeMachineView(st, st.Machines[id])}, nil
}

func (s *Server) patchK8sNodeMachine(st *state, r *http.Request, raw []byte) (int, any, error) {
	m := st.Machines[r.PathValue("id")]
	if m == nil || m.Machine.K8sNodeConfig == nil || m.Machine.Revoked || m.Machine.OwnerID != actor(r).UserID {
		return 0, nil, missing()
	}
	var input struct {
		Name          *string         `json:"name"`
		Description   *string         `json:"description"`
		Restart       bool            `json:"restart,omitempty"`
		K8sNodeConfig json.RawMessage `json:"k8sNodeConfig"`
	}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	oldCfg := *m.Machine.K8sNodeConfig
	cfg := oldCfg
	if len(input.K8sNodeConfig) > 0 {
		if string(input.K8sNodeConfig) == "null" {
			return 0, nil, invalid("k8sNodeConfig must be an object.")
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(input.K8sNodeConfig, &fields); err != nil {
			return 0, nil, invalid("Invalid k8sNodeConfig.")
		}
		if _, present := fields["env"]; present {
			cfg.Env = nil
		}
		if err := strictDecode(input.K8sNodeConfig, &cfg); err != nil {
			return 0, nil, invalid("Invalid k8sNodeConfig.")
		}
		cfg.Generation = oldCfg.Generation
		normalizeK8sNodeConfig(&cfg)
		if cfg.DeviceResourceID != oldCfg.DeviceResourceID || cfg.Namespace != oldCfg.Namespace {
			return 0, nil, conflict("创建后不可直接迁移 K8s 常用节点所属集群或 Namespace。")
		}
		if cfg.StorageClassName != oldCfg.StorageClassName || cfg.StorageSizeGiB != oldCfg.StorageSizeGiB {
			return 0, nil, conflict("创建后不可修改已有持久卷 StorageClass 或容量。")
		}
		if err := s.validateOwnedK8sNodeConfig(m.Machine.OwnerID, m.Machine.ID, &cfg); err != nil {
			return 0, nil, err
		}
	}
	nameChanged := false
	if input.Name != nil {
		if !label(*input.Name, 128) {
			return 0, nil, invalid("Invalid machine name.")
		}
		if *input.Name != m.Machine.Name {
			nameChanged = true
		}
		m.Machine.Name = *input.Name
	}
	if input.Description != nil {
		if !bounded(*input.Description, 1024) {
			return 0, nil, invalid("Invalid description.")
		}
		m.Machine.Description = *input.Description
	}
	specChanged := input.Restart || nameChanged ||
		cfg.Image != oldCfg.Image ||
		cfg.ImagePullPolicy != oldCfg.ImagePullPolicy ||
		cfg.ControllerURL != oldCfg.ControllerURL ||
		cfg.Capacity != oldCfg.Capacity ||
		!maps.Equal(cfg.Env, oldCfg.Env)
	if specChanged {
		cfg.Generation = oldCfg.Generation + 1
	}
	m.Machine.K8sNodeConfig = &cfg
	m.Machine.ControllerURL = strings.TrimSuffix(cfg.ControllerURL, "/")
	if cfg.Capacity != oldCfg.Capacity {
		m.Machine.Capacity = cfg.Capacity
		retireMachineSettings(st, m.Machine.ID, "K8S_NODE_UPDATED", "K8s node capacity updated via cluster configuration.", s.now())
	}
	m.Machine.MetadataVersion++
	m.K8sNodeNeedsReconcile = true
	if m.Machine.K8sNodeStatus != nil {
		m.Machine.K8sNodeStatus.LastError = ""
	}
	s.triggerClusterReconcile(m.Machine.ID)
	return 200, map[string]any{"machine": s.k8sNodeMachineView(st, m)}, nil
}

func (s *Server) deleteK8sNodeMachine(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct {
		DeleteStorage bool `json:"deleteStorage,omitempty"`
	}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	m := st.Machines[r.PathValue("id")]
	if m == nil || m.Machine.K8sNodeConfig == nil || m.Machine.OwnerID != actor(r).UserID {
		return 0, nil, missing()
	}
	m.Machine.Revoked = true
	m.Machine.Online = false
	m.K8sNodeDeleteStorage = m.K8sNodeDeleteStorage || input.DeleteStorage
	m.K8sNodeNeedsReconcile = true
	m.K8sNodeWorkloadDeleted = false
	if m.K8sNodeEnrollmentHash != "" {
		if e := st.Enrollments[m.K8sNodeEnrollmentHash]; e != nil {
			e.Used = true
		}
	}
	if err := s.denyMachineDevicePermissions(st, m.Machine.ID); err != nil {
		return 0, nil, err
	}
	retireAccountSync(st, m.Machine.ID, "K8s node was deleted before account synchronization completed.")
	retireMachineSettings(st, m.Machine.ID, "NODE_REVOKED", "K8s node was deleted before setting confirmation.", s.now())
	for _, op := range st.ResourceSync {
		if op.Operation.MachineID == m.Machine.ID && op.Operation.Status == "pending" {
			op.Operation.Status, op.Operation.Error = "failed", "K8s node was deleted before sync completed."
		}
	}
	for _, op := range st.Operations {
		if op.Operation.MachineID == m.Machine.ID && op.Operation.Status == "pending" {
			op.Operation.Status, op.Operation.Error = "failed", "K8s node was deleted before inspection completed."
		}
	}
	for _, record := range st.Sessions {
		if sessionRunsOn(record, m.Machine.ID) && !terminal(record.Session.Status) {
			record.PendingPoolSwitch = nil
			if err := s.denyDevicePermissions(st, record); err != nil {
				return 0, nil, err
			}
			record.PendingPermissions = map[string][]string{}
			record.Session.Status = "disconnected"
			record.Session.Error = "K8s 常用节点已移除。"
			record.Session.UpdatedAt = s.now().UTC()
			if err := s.systemEvent(record, "status", record.Session.Error, map[string]any{"status": record.Session.Status}); err != nil {
				return 0, nil, err
			}
		}
	}
	if err := s.deliverSessionWatches(st); err != nil {
		return 0, nil, err
	}
	s.triggerClusterReconcile(m.Machine.ID)
	return 200, map[string]any{"ok": true, "machine": s.k8sNodeMachineView(st, m)}, nil
}

func (s *Server) reconcileK8sNode(ctx context.Context, id string) error {
	s.clusterMu.Lock()
	defer s.clusterMu.Unlock()

	var spec RemoteClusterNodeSpec
	var remove bool
	skip := false

	prepErr := func() error {
		s.store.mu.Lock()
		defer s.store.mu.Unlock()
		m := s.store.state.Machines[id]
		if m == nil || m.Machine.K8sNodeConfig == nil {
			skip = true
			return nil
		}
		cfg := m.Machine.K8sNodeConfig
		if m.Machine.Revoked && m.K8sNodeWorkloadDeleted && !m.K8sNodeNeedsReconcile {
			skip = true
			return nil
		}
		remove = m.Machine.Revoked
		spec = RemoteClusterNodeSpec{
			MachineID:        m.Machine.ID,
			WorkloadName:     k8sNodeWorkloadName(m.Machine.ID),
			Namespace:        cfg.Namespace,
			Image:            cfg.Image,
			ImagePullPolicy:  cfg.ImagePullPolicy,
			ControllerURL:    cfg.ControllerURL,
			MachineName:      m.Machine.Name,
			Capacity:         cfg.Capacity,
			StorageClassName: cfg.StorageClassName,
			StorageSizeGiB:   cfg.StorageSizeGiB,
			ConfigGeneration: fmt.Sprintf("gen-%d", cfg.Generation),
			DeleteStorage:    m.K8sNodeDeleteStorage,
		}
		if !remove {
			if len(cfg.Env) > 0 {
				s.resources.mu.Lock()
				resolved, err := s.resolveClusterEnvLocked(m.Machine.OwnerID, m.Machine.ID, cfg.ControllerURL, cfg.Env)
				s.resources.mu.Unlock()
				if err != nil {
					return err
				}
				spec.Env = resolved
			}
			if len(m.K8sNodeTokenCipher) > 0 {
				rawTok, err := s.store.unseal(m.K8sNodeTokenCipher)
				if err != nil {
					return err
				}
				spec.EnrollmentToken = string(rawTok)
			}
		}
		return nil
	}()
	if prepErr != nil {
		s.store.mu.Lock()
		if next, err := cloneState(s.store.state); err == nil {
			if m := next.Machines[id]; m != nil && m.Machine.K8sNodeConfig != nil {
				now := s.now().UTC()
				if m.Machine.K8sNodeStatus == nil {
					m.Machine.K8sNodeStatus = &K8sNodeStatus{}
				}
				m.Machine.K8sNodeStatus.LastReconciledAt = &now
				m.Machine.K8sNodeStatus.LastError = prepErr.Error()
				_ = s.saveRuntimeState(next)
			}
		}
		s.store.mu.Unlock()
		return prepErr
	}
	if skip {
		return nil
	}

	kind := "kubernetes_node_ensure"
	if remove {
		kind = "kubernetes_node_delete"
	}
	opCtx, cancel := context.WithTimeout(ctx, 65*time.Second)
	_, opErr := s.runK8sRemote(opCtx, id, kind, nil, &spec)
	cancel()

	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	next, err := cloneState(s.store.state)
	if err != nil {
		return err
	}
	m := next.Machines[id]
	if m == nil || m.Machine.K8sNodeConfig == nil {
		return nil
	}
	now := s.now().UTC()
	if m.Machine.K8sNodeStatus == nil {
		m.Machine.K8sNodeStatus = &K8sNodeStatus{}
	}
	m.Machine.K8sNodeStatus.WorkloadName = spec.WorkloadName
	m.Machine.K8sNodeStatus.LastReconciledAt = &now
	if opErr != nil {
		m.Machine.K8sNodeStatus.LastError = opErr.Error()
		_ = s.saveRuntimeState(next)
		return opErr
	}
	m.Machine.K8sNodeStatus.LastError = ""
	m.K8sNodeNeedsReconcile = false
	if remove {
		m.K8sNodeWorkloadDeleted = true
		m.K8sNodeTokenCipher = nil
		if m.K8sNodeEnrollmentHash != "" {
			delete(next.Enrollments, m.K8sNodeEnrollmentHash)
			m.K8sNodeEnrollmentHash = ""
		}
	}
	return s.saveRuntimeState(next)
}
