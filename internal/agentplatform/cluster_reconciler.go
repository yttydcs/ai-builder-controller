package agentplatform

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

func (s *Server) initClusters() {
	s.clusterContext, s.clusterCancel = context.WithCancel(context.Background())
	s.clusterWake = make(chan struct{}, 1)
	s.clusterWG.Add(1)
	go func() {
		defer s.clusterWG.Done()
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-s.clusterContext.Done():
				return
			case <-ticker.C:
			case <-s.clusterWake:
			}
			s.store.mu.Lock()
			clusterIDs := []string{}
			var offline []Machine
			nodeIDs := []string{}
			for _, id := range sortedKeys(s.store.state.Machines) {
				rec := s.store.state.Machines[id]
				if rec.HiddenClusterID == "" && rec.Machine.Kind != "kubernetes_cluster" && rec.Machine.Online && !rec.Machine.Revoked && !machineOnline(rec.Machine, s.now()) {
					rec.Machine.Online = false
					if s.messages.observesMachine(rec.Machine, "machine.offline") {
						offline = append(offline, rec.Machine)
					}
				}
				if rec.Machine.Kind == "kubernetes_cluster" {
					clusterIDs = append(clusterIDs, id)
				} else if rec.Machine.K8sNodeConfig != nil && (rec.K8sNodeNeedsReconcile || len(rec.K8sNodeTokenCipher) > 0 || (rec.Machine.Revoked && !rec.K8sNodeWorkloadDeleted)) {
					nodeIDs = append(nodeIDs, id)
				}
			}
			s.store.mu.Unlock()
			for _, m := range offline {
				s.machineHealth(m, "machine.offline", "error", "offline:"+m.LastSeen.Format(time.RFC3339Nano))
			}
			for _, id := range clusterIDs {
				if s.clusterContext.Err() != nil {
					return
				}
				_ = s.reconcileCluster(s.clusterContext, id)
			}
			for _, id := range nodeIDs {
				if s.clusterContext.Err() != nil {
					return
				}
				_ = s.reconcileK8sNode(s.clusterContext, id)
			}
		}
	}()
}
func (s *Server) triggerClusterReconcile(_ string) {
	if s.clusterWake != nil {
		select {
		case s.clusterWake <- struct{}{}:
		default:
		}
	}
}
func (s *Server) connectedDeviceExecutor(st *state, owner, deviceResourceID, excludeMachineID string) string {
	settings := remoteSettingsFor(st, deviceResourceID)
	fallback := ""
	for _, id := range sortedKeys(st.Machines) {
		candidate := st.Machines[id]
		if settings.ExecutorMachineID != "" && settings.ExecutorMachineID != id {
			continue
		}
		if candidate.HiddenClusterID == "" && candidate.Machine.Kind != "kubernetes_cluster" && candidate.Machine.OwnerID == owner && machineOnline(candidate.Machine, s.now()) && s.remote.connected(id, candidate.Machine.InstanceID) {
			if id == excludeMachineID {
				fallback = id
				continue
			}
			return id
		}
	}
	return fallback
}
func (s *Server) connectedClusterExecutor(st *state, m *machineRecord) string {
	if m == nil || m.Machine.ClusterConfig == nil {
		return ""
	}
	return s.connectedDeviceExecutor(st, m.Machine.OwnerID, m.Machine.ClusterConfig.DeviceResourceID, "")
}
func (s *Server) hasConnectedClusterRelayLocked(st *state, m *machineRecord) bool {
	return s.connectedClusterExecutor(st, m) != ""
}
func (s *Server) runClusterRemote(ctx context.Context, clusterID, kind string, pod *RemoteClusterPodSpec) (json.RawMessage, error) {
	return s.runK8sRemote(ctx, clusterID, kind, pod, nil)
}
func (s *Server) runK8sRemote(ctx context.Context, machineID, kind string, pod *RemoteClusterPodSpec, node *RemoteClusterNodeSpec) (json.RawMessage, error) {
	id, err := newID("devop_")
	if err != nil {
		return nil, err
	}
	waiter := make(chan RemoteEnvelope, 1)
	s.store.mu.Lock()
	m := s.store.state.Machines[machineID]
	deviceID := ""
	excludeID := ""
	if m != nil && m.Machine.ClusterConfig != nil {
		deviceID = m.Machine.ClusterConfig.DeviceResourceID
	} else if m != nil && m.Machine.K8sNodeConfig != nil {
		deviceID = m.Machine.K8sNodeConfig.DeviceResourceID
		excludeID = machineID
	}
	executor := ""
	if m != nil && deviceID != "" {
		executor = s.connectedDeviceExecutor(&s.store.state, m.Machine.OwnerID, deviceID, excludeID)
	}
	if executor == "" {
		s.store.mu.Unlock()
		return nil, conflict("K8s relay executor is offline.")
	}
	s.resources.mu.Lock()
	device, err := s.remoteDeviceLocked(m.Machine.OwnerID, deviceID)
	var snapshot remoteSnapshot
	var grant RemoteGrant
	if err == nil {
		settings := remoteSettingsFor(&s.store.state, device.ID)
		snapshot, grant, err = s.remoteSnapshotLocked(m.Machine.OwnerID, device.ID, remoteExecutionInput{ExpectedDeviceVersion: device.Version, ExpectedSettingsVersion: &settings.Version, ExecutorMachineID: executor, ExpectedInstanceID: s.store.state.Machines[executor].Machine.InstanceID})
	}
	s.resources.mu.Unlock()
	peer := s.remote.peer(executor, s.store.state.Machines[executor].Machine.InstanceID)
	if err == nil {
		s.remote.mu.Lock()
		if s.remote.runtimeOperations == nil {
			s.remote.runtimeOperations = map[string]runtimeRemoteOperation{}
		}
		if len(s.remote.runtimeOperations) >= 128 {
			err = conflict("Remote relay operation capacity is full.")
		} else {
			s.remote.runtimeOperations[id] = runtimeRemoteOperation{snapshot: snapshot, result: waiter}
		}
		s.remote.mu.Unlock()
	}
	if err == nil && (peer == nil || !peer.send(RemoteEnvelope{Type: "run_operation", OperationID: id, Request: &RemoteRequest{RemoteGrant: grant, Kind: kind, ClusterPod: pod, ClusterNode: node}})) {
		err = conflict("K8s relay disconnected.")
	}
	s.store.mu.Unlock()
	defer func() {
		s.remote.mu.Lock()
		delete(s.remote.runtimeOperations, id)
		s.remote.mu.Unlock()
		if peer != nil {
			peer.send(RemoteEnvelope{Type: "cancel_operation", OperationID: id})
		}
	}()
	if err != nil {
		return nil, err
	}
	timeout, cancel := context.WithTimeout(ctx, 65*time.Second)
	defer cancel()
	select {
	case value := <-waiter:
		s.store.mu.Lock()
		s.resources.mu.Lock()
		fresh := s.remoteSnapshotFreshLocked(snapshot)
		s.resources.mu.Unlock()
		s.store.mu.Unlock()
		if !fresh {
			return nil, conflict("Cluster device or relay changed during reconciliation.")
		}
		if value.ErrorCode != "" {
			return nil, problem(422, value.ErrorCode, "Kubernetes worker reconciliation failed: "+value.ErrorCode)
		}
		return value.Result, nil
	case <-timeout.Done():
		return nil, conflict("Kubernetes worker reconciliation timed out or was canceled.")
	case <-peer.ctx.Done():
		return nil, conflict("K8s relay disconnected.")
	}
}

type clusterPodTask struct {
	createdAt       time.Time
	spec            RemoteClusterPodSpec
	workerMachineID string
	remove          bool
}

func (s *Server) clusterPodSpec(m *machineRecord, worker, pod string, resolvedEnv map[string]string) RemoteClusterPodSpec {
	c := m.Machine.ClusterConfig
	return RemoteClusterPodSpec{ClusterMachineID: m.Machine.ID, WorkerID: worker, PodName: pod, Namespace: c.Namespace, Image: c.Image, ImagePullPolicy: c.ImagePullPolicy, ControllerURL: c.ControllerURL, Env: resolvedEnv, WorkspaceStorage: c.WorkspaceStorage, WorkspaceStorageAccessMode: c.WorkspaceStorageAccessMode, ExistingPVCName: c.ExistingPVCName, StorageClassName: c.StorageClassName, StorageSizeGiB: c.StorageSizeGiB, SharedWorkspace: c.MaxReplicas > 1}
}

func clusterReclaimPayload(worker *machineRecord) map[string]any {
	payload := map[string]any{}
	if worker.Machine.WorkspaceRuntime {
		payload["allowArchiveFailure"] = true
	}
	return payload
}

func workerHasPendingCommand(st *state, worker string, now time.Time) bool {
	for _, c := range st.Commands {
		if c.Command.MachineID != worker || c.Retired || c.Result != nil {
			continue
		}
		if c.Command.Type == "inspect" {
			op := st.Operations[c.Command.ID]
			if op == nil || op.Operation.Status != "pending" || !now.Before(op.Operation.ExpiresAt) {
				continue
			}
		}
		return true
	}
	return false
}

func (s *Server) reconcileCluster(ctx context.Context, id string) (resultErr error) {
	defer func() {
		if resultErr != nil && ctx.Err() == nil {
			s.systemHealth("system.cluster.error", "machine", id, "")
		}
	}()

	s.clusterMu.Lock()
	defer s.clusterMu.Unlock()
	tasks := []clusterPodTask{}
	err := func() error {
		s.store.mu.Lock()
		defer s.store.mu.Unlock()
		next, err := cloneState(s.store.state)
		if err != nil {
			return err
		}
		m := next.Machines[id]
		if m == nil || m.Machine.Kind != "kubernetes_cluster" {
			return missing()
		}
		now := s.now().UTC()
		if m.Machine.ClusterStatus == nil {
			m.Machine.ClusterStatus = &ClusterMachineStatus{}
		}
		m.Machine.ClusterStatus.LastReconciledAt = &now
		m.Machine.ClusterStatus.LastError = ""
		m.Machine.LastSeen = now
		m.Machine.Online = s.machineAvailable(&next, m.Machine)
		if m.ClusterProvisioning == nil {
			m.ClusterProvisioning = map[string]*clusterWorkerProvision{}
		}
		var resolvedEnv map[string]string
		if !m.Machine.Revoked && len(m.Machine.ClusterConfig.Env) > 0 {
			s.resources.mu.Lock()
			var envErr error
			resolvedEnv, envErr = s.resolveClusterEnvLocked(m.Machine.OwnerID, m.Machine.ID, m.Machine.ClusterConfig.ControllerURL, m.Machine.ClusterConfig.Env)
			s.resources.mu.Unlock()
			if envErr != nil {
				m.Machine.ClusterStatus.LastError = envErr.Error()
				return envErr
			}
		}
		for _, workerID := range sortedKeys(m.ClusterProvisioning) {
			p := m.ClusterProvisioning[workerID]
			spec := s.clusterPodSpec(m, p.WorkerID, p.PodName, resolvedEnv)
			if !p.Failed && now.Sub(p.CreatedAt) >= 90*time.Second {
				p.Failed, p.LastError = true, "Worker Pod 在 90 秒内未注册就绪"
				s.systemHealth("system.cluster.error", "machine", id, "worker-timeout:"+workerID)
			}
			if m.Machine.Revoked || p.Failed {
				if e := next.Enrollments[p.EnrollmentHash]; e != nil {
					e.Used = true
				}
				tasks = append(tasks, clusterPodTask{spec: spec, remove: true})
				continue
			}
			raw, err := s.store.unseal(p.TokenCipher)
			if err != nil {
				return err
			}
			spec.EnrollmentToken = string(raw)
			tasks = append(tasks, clusterPodTask{spec: spec, createdAt: p.CreatedAt})
		}
		s.expireCatalogProbes(&next)
		live, assigned, waiting := 0, 0, 0
		for _, r := range next.Sessions {
			if r.Session.MachineID == id && r.WaitingClusterWorker {
				waiting++
			}
		}
		for _, workerID := range sortedKeys(next.Machines) {
			w := next.Machines[workerID]
			if w.HiddenClusterID != id {
				continue
			}
			if !machineOnline(w.Machine, now) && now.Sub(w.Machine.LastSeen) > 2*time.Minute && !w.Machine.Revoked {
				finishCatalogProbe(&next, w, "failed", "Catalog probe Worker went offline.", now)
				w.Machine.Revoked = true
				w.Machine.Online = false
				for _, r := range next.Sessions {
					if sessionRunsOn(r, workerID) && !r.WaitingClusterWorker && !terminal(r.Session.Status) {
						r.Hibernated = true
						r.PendingPoolSwitch = nil
						r.RuntimeTokenHash = ""
						r.Session.Status = "error"
						r.Session.Error = "K8s Worker 已离线；可从最后一次平台归档恢复。"
						s.appendSessionCancellation(r)
						s.appendSessionLifecycle(r, workerID, "session.failed", "Session failed")
					}
				}
				for _, c := range next.Commands {
					if c.Command.MachineID == workerID && c.Result == nil {
						c.Retired = true
					}
				}
			}
			if m.Machine.Revoked {
				finishCatalogProbe(&next, w, "cancelled", "Catalog probe cluster was revoked.", now)
				w.Machine.Revoked = true
				w.Machine.Online = false
				w.Draining = true
			}
			if !w.Machine.Revoked {
				live++
				if w.CatalogProbeLease != nil || workerLiveSessions(&next, workerID)+s.scriptActiveSlots(workerID) > 0 {
					assigned++
				}
			}
			if !w.Machine.Revoked && !w.RotateOut && live+len(m.ClusterProvisioning) <= m.Machine.ClusterConfig.MinReplicas {
				w.Draining = false
			}
			scriptWaiting := s.scriptPendingSlots(id) > 0 && w.Machine.ScriptExecution && !w.Draining
			shouldReclaim := w.RotateOut || ((w.Draining || now.Sub(w.LastActiveAt) >= time.Duration(m.Machine.ClusterConfig.IdleTTLSeconds)*time.Second) && live+len(m.ClusterProvisioning) > clusterCatalogDesired(m, 0, now))
			if !w.Machine.Revoked && w.CatalogProbeLease == nil && !scriptWaiting && !workspaceWorkerInUse(&next, workerID) && workerBusySessions(&next, workerID)+s.scriptActiveSlots(workerID) == 0 && shouldReclaim {
				w.Draining = true
				canQueueReclaim := !w.RotateOut || w.RotateReclaimAfter == nil || !now.Before(*w.RotateReclaimAfter)
				if canQueueReclaim {
					for _, r := range next.Sessions {
						if sessionRunsOn(r, workerID) && r.Session.Status == "idle" && !r.Hibernated && r.ClusterReclaimCommandID == "" {
							c, err := s.queue(&next, r, "reclaim", clusterReclaimPayload(w))
							if err != nil {
								return err
							}
							r.ClusterReclaimCommandID = c.ID
						}
					}
				}
				pending := false
				for _, r := range next.Sessions {
					if sessionRunsOn(r, workerID) && r.ClusterReclaimCommandID != "" {
						pending = true
					}
				}
				if workerLiveSessions(&next, workerID)+s.scriptActiveSlots(workerID) == 0 && !pending && !workerHasPendingCommand(&next, workerID, now) {
					w.Machine.Revoked = true
					w.Machine.Online = false
					live--
				}
			}
			if w.Machine.Revoked && !w.PodDeleted {
				for _, workspace := range next.Workspaces {
					if workspace.WorkerMachineID == workerID {
						s.detachUnavailableWorkspace(&next, workspace)
					}
				}
				finishCatalogProbe(&next, w, "failed", "Catalog probe Worker was revoked.", now)
				for _, r := range next.Sessions {
					if sessionRunsOn(r, workerID) {
						r.RuntimeTokenHash = ""
					}
				}
				for key, b := range next.AccountBindings {
					if b.MachineID == workerID {
						delete(next.AccountBindings, key)
					}
				}
				tasks = append(tasks, clusterPodTask{spec: s.clusterPodSpec(m, w.WorkerID, w.PodName, nil), workerMachineID: workerID, remove: true})
			}
		}
		if err := s.failUnavailableClusterSessions(&next, id); err != nil {
			return err
		}
		s.advanceWorkspaceCommands(&next)
		waiting = s.scriptPendingSlots(id)
		for _, c := range next.Commands {
			if workspacePending(c) && c.WorkspaceMachineID == id && c.Command.MachineID == id {
				waiting = max(1, waiting)
			}
		}
		for _, r := range next.Sessions {
			if r.Session.MachineID == id && r.WaitingClusterWorker {
				waiting++
			}
		}
		if !m.Machine.Revoked {
			desired := clusterCatalogDesired(m, assigned+waiting, now)
			for live+len(m.ClusterProvisioning) < desired {
				worker, err := newID("w-")
				if err != nil {
					return err
				}
				token, err := newID("enroll_")
				if err != nil {
					return err
				}
				cipher, err := s.store.seal([]byte(token))
				if err != nil {
					return err
				}
				hash := digest([]byte(token))
				pod := "aib-worker-" + worker
				next.Enrollments[hash] = &enrollment{ClusterMachineID: id, WorkerID: worker, OwnerID: m.Machine.OwnerID, Name: pod, Hash: hash, ExpiresAt: now.Add(10 * time.Minute)}
				m.ClusterProvisioning[worker] = &clusterWorkerProvision{WorkerID: worker, PodName: pod, EnrollmentHash: hash, CreatedAt: now, TokenCipher: cipher}
				spec := s.clusterPodSpec(m, worker, pod, resolvedEnv)
				spec.EnrollmentToken = token
				tasks = append(tasks, clusterPodTask{spec: spec, createdAt: now})
			}
			if waiting > 0 && live >= m.Machine.ClusterConfig.MaxReplicas {
				for _, r := range next.Sessions {
					w := next.Machines[r.WorkerMachineID]
					if r.Session.MachineID == id && r.Session.Status == "idle" && !r.Hibernated && r.ClusterReclaimCommandID == "" && w != nil && !w.Draining {
						c, err := s.queue(&next, r, "reclaim", clusterReclaimPayload(w))
						if err != nil {
							return err
						}
						r.ClusterReclaimCommandID = c.ID
						break
					}
				}
			}
		}
		if err := s.pruneStoppedClusterWorkers(ctx, &next, id); err != nil {
			return err
		}
		return s.saveRuntimeState(next)
	}()
	if err != nil {
		return err
	}
	var lastErr error
	for _, task := range tasks {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		kind := "kubernetes_cluster_ensure_pod"
		if task.remove {
			kind = "kubernetes_cluster_delete_pod"
		}
		operationTimeout := 65 * time.Second
		if !task.remove {
			operationTimeout = min(operationTimeout, task.createdAt.Add(90*time.Second).Sub(s.now()))
		}
		operationContext, cancel := context.WithTimeout(ctx, operationTimeout)
		result, opErr := s.runClusterRemote(operationContext, id, kind, &task.spec)
		cancel()
		if opErr == nil && !task.remove {
			var pod struct {
				Phase string `json:"phase"`
			}
			if json.Unmarshal(result, &pod) != nil {
				opErr = problem(422, "INVALID_CLUSTER_RESULT", "Kubernetes returned an invalid worker result.")
			} else if pod.Phase == "Failed" || pod.Phase == "Succeeded" {
				opErr = problem(422, "WORKER_POD_TERMINATED", "Worker Pod 已退出，未完成注册。")
			}
		}
		s.store.mu.Lock()
		next, err := cloneState(s.store.state)
		if err == nil {
			m := next.Machines[id]
			if m != nil {
				if opErr != nil {
					lastErr = opErr
					m.Machine.ClusterStatus.LastError = opErr.Error()
					if p := m.ClusterProvisioning[task.spec.WorkerID]; p != nil {
						p.LastError = opErr.Error()
						if !task.remove {
							p.FailedAttempts++
							p.Failed = p.FailedAttempts >= 2 || terminalClusterProvisionError(opErr) || s.now().Sub(p.CreatedAt) >= 90*time.Second
							if p.Failed {
								if enrollment := next.Enrollments[p.EnrollmentHash]; enrollment != nil {
									enrollment.Used = true
								}
							}
						}
					}
				} else if task.remove {
					if p := m.ClusterProvisioning[task.spec.WorkerID]; p != nil {
						// Project the failure before removing its last provisioning record.
						err = s.failUnavailableClusterSessions(&next, id)
						delete(next.Enrollments, p.EnrollmentHash)
					}
					delete(m.ClusterProvisioning, task.spec.WorkerID)
					if w := next.Machines[task.workerMachineID]; w != nil {
						var receipt struct {
							PodStopped bool `json:"podStopped"`
						}
						_ = json.Unmarshal(result, &receipt)
						if s.scriptActiveSlots(task.workerMachineID) != 0 && !receipt.PodStopped {
							err = problem(409, "WORKER_EXIT_UNCONFIRMED", "The relay must confirm the worker Pod has stopped before its script slots can be released.")
						} else {
							w.PodDeleted = true
						}
					}
				} else if p := m.ClusterProvisioning[task.spec.WorkerID]; p != nil {
					p.LastError = ""
				}
				if err == nil {
					err = s.failUnavailableClusterSessions(&next, id)
				}
				if err == nil {
					err = s.assignWaitingClusterSessions(&next, id)
				}
				if err == nil {
					err = s.pruneStoppedClusterWorkers(ctx, &next, id)
				}
				if err == nil {
					err = s.saveRuntimeState(next)
				}
			}
		}
		s.store.mu.Unlock()
		if err != nil {
			return err
		}
	}
	return lastErr
}
func (s *Server) reconcileClusterHTTP(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8192))
	if err != nil {
		writeError(w, invalid("Invalid reconcile request."))
		return
	}
	var input struct{}
	if err := decodeBody(raw, &input); err != nil {
		writeError(w, err)
		return
	}
	s.store.mu.Lock()
	err = s.authorize(&s.store.state, r, "admin")
	m := s.store.state.Machines[r.PathValue("id")]
	isCluster := false
	isK8sNode := false
	if err == nil {
		if m == nil || m.Machine.OwnerID != actor(r).UserID {
			err = missing()
		} else if m.Machine.Kind == "kubernetes_cluster" {
			isCluster = true
		} else if m.Machine.K8sNodeConfig != nil {
			isK8sNode = true
		} else {
			err = missing()
		}
	}
	s.store.mu.Unlock()
	if err != nil {
		writeError(w, err)
		return
	}
	if isCluster {
		if err := s.reconcileCluster(r.Context(), r.PathValue("id")); err != nil {
			writeError(w, err)
			return
		}
	} else if isK8sNode {
		if err := s.reconcileK8sNode(r.Context(), r.PathValue("id")); err != nil {
			writeError(w, err)
			return
		}
	}
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	if err := s.authorize(&s.store.state, r, "admin"); err != nil {
		writeError(w, err)
		return
	}
	m = s.store.state.Machines[r.PathValue("id")]
	if m == nil {
		writeError(w, missing())
		return
	}
	if isCluster {
		writeJSON(w, 200, map[string]any{"machine": s.clusterMachineView(&s.store.state, m)})
		return
	}
	writeJSON(w, 200, map[string]any{"machine": s.k8sNodeMachineView(&s.store.state, m)})
}

func terminalClusterProvisionError(err error) bool {
	var api *apiError
	if !errors.As(err, &api) || api.status != 400 && api.status != 401 && api.status != 403 && api.status != 404 && api.status != 422 {
		return false
	}
	switch api.code {
	case "TIMEOUT", "CONNECTION_FAILED", "CONFLICT", "UNKNOWN_OUTCOME", "RELAY_OFFLINE", "PROFILE_CHANGED", "EXPIRED":
		return false
	default:
		return true
	}
}

func (s *Server) failUnavailableClusterSessions(st *state, id string) error {
	m := st.Machines[id]
	reason := ""
	for _, worker := range m.ClusterProvisioning {
		if !worker.Failed {
			return nil
		}
		if reason == "" {
			reason = worker.LastError
		}
	}
	if reason == "" {
		return nil
	}
	m.Machine.ClusterStatus.LastError = reason
	for workerID, worker := range st.Machines {
		if worker.HiddenClusterID == id && !worker.Draining && machineOnline(worker.Machine, s.now()) && workerLiveSessions(st, workerID)+s.scriptActiveSlots(workerID) == 0 {
			return nil
		}
	}
	for _, record := range st.Sessions {
		if record.Session.MachineID != id || !record.WaitingClusterWorker {
			continue
		}
		record.WaitingClusterWorker = false
		record.PendingClusterMessage = nil
		record.PendingClusterResumeID = ""
		record.PendingPoolSwitch = nil
		record.Hibernated = true
		record.Session.Status = "error"
		if record.Session.NativeSessionID != "" || record.Session.PlatformArchived {
			record.Session.Status = "interrupted"
		}
		s.appendSessionCancellation(record)
		record.Session.Error = "K8s 弹性节点拉起失败：" + reason
		record.Session.UpdatedAt = s.now().UTC()
		if err := s.systemEvent(record, "error", record.Session.Error, nil); err != nil {
			return err
		}
		if err := s.systemEvent(record, "status", record.Session.Error, map[string]any{"status": record.Session.Status}); err != nil {
			return err
		}
	}
	return s.deliverSessionWatches(st)
}

func (s *Server) pruneStoppedClusterWorkers(ctx context.Context, st *state, clusterID string) error {
	for id, worker := range st.Machines {
		if worker.HiddenClusterID == clusterID && worker.Machine.Revoked && worker.PodDeleted {
			if err := s.settleDeletedWorkerScripts(ctx, st, id); err != nil {
				return err
			}
		}
	}
	pruneDeletedClusterWorkers(st, clusterID)
	return nil
}

func pruneDeletedClusterWorkers(st *state, clusterID string) {
	for id, worker := range st.Machines {
		if worker.HiddenClusterID != clusterID || !worker.Machine.Revoked || !worker.PodDeleted {
			continue
		}
		live := false
		for _, r := range st.Sessions {
			if r.WorkerMachineID == id && !r.Hibernated && !terminal(r.Session.Status) {
				live = true
				break
			}
		}
		if live {
			continue
		}
		for _, r := range st.Sessions {
			if r.WorkerMachineID == id {
				r.LastWorkerMachineID, r.WorkerMachineID = id, ""
				r.PendingPoolSwitch = nil
				r.ClusterReclaimCommandID = ""
				r.RuntimeTokenHash = ""
			}
		}
		finishCatalogProbe(st, worker, "failed", "Cluster Worker was deleted.", worker.LastActiveAt)
		commands := st.Commands[:0]
		for _, command := range st.Commands {
			if command.Command.MachineID == id {
				if workspaceCommandType(command.Command.Type) && command.WorkspaceMachineID == clusterID && st.Machines[clusterID] != nil {
					if command.Result == nil {
						command.Retired = true
					}
					command.Command.MachineID, command.InstanceID = clusterID, st.Machines[clusterID].Machine.InstanceID
					commands = append(commands, command)
					continue
				}
				if operation := st.Operations[command.Command.ID]; operation != nil && operation.Operation.Status == "pending" {
					operation.Operation.Status, operation.Operation.Error = "failed", "Cluster Worker was deleted."
				}
			} else {
				commands = append(commands, command)
			}
		}
		clear(st.Commands[len(commands):])
		st.Commands = commands
		for key := range st.AccountBindings {
			if strings.HasPrefix(key, id+":") {
				delete(st.AccountBindings, key)
			}
		}
		for key, op := range st.AccountSync {
			if op.Operation.MachineID == id {
				delete(st.AccountSync, key)
			}
		}
		for key, op := range st.ResourceSync {
			if op.Operation.MachineID == id {
				delete(st.ResourceSync, key)
			}
		}
		for key, op := range st.MachineSettings {
			if op.Operation.MachineID == id {
				delete(st.MachineSettings, key)
			}
		}
		for key, op := range st.Operations {
			if op.Operation.MachineID == id {
				delete(st.Operations, key)
			}
		}
		for _, policy := range st.ConfigurationSync {
			for key, target := range policy.Deployments {
				if target.MachineID == id {
					delete(policy.Deployments, key)
				}
			}
		}
		for hash, enrollment := range st.Enrollments {
			if enrollment.ClusterMachineID == clusterID && enrollment.WorkerID == worker.WorkerID {
				delete(st.Enrollments, hash)
			}
		}
		for key := range st.CatalogRecords {
			if strings.HasPrefix(key, id+"\x00") {
				delete(st.CatalogRecords, key)
			}
		}
		delete(st.Machines, id)
	}
}
