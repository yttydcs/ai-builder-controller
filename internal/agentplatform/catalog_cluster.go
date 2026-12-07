package agentplatform

import (
	"errors"
	"time"
)

type catalogProbeLease struct {
	InspectionID string         `json:"inspectionId"`
	SyncID       string         `json:"syncId"`
	InstanceID   string         `json:"instanceId"`
	ExpiresAt    time.Time      `json:"expiresAt"`
	Payload      map[string]any `json:"payload,omitempty"`
}

func (s *Server) catalogSessionAccess(st *state, user, machine, harness, project, cwd, id string) bool {
	r := st.Sessions[id]
	m := st.Machines[machine]
	return r != nil && m != nil && r.Session.MachineID == machine && r.Session.HarnessID == harness &&
		r.Session.ProjectID == project && sameDirectory(r.Session.Cwd, cwd, m.Machine) && s.canReadSession(st, user, r.Session)
}

func (s *Server) liveCatalogSession(st *state, r *sessionRecord) bool {
	if r == nil || terminal(r.Session.Status) || r.Session.Status == "closing" || r.Session.Status == "opening" ||
		r.Session.ArchivedAt != nil || r.Hibernated || r.WaitingClusterWorker || r.PendingPoolSwitch != nil || r.Session.NativeSessionID == "" {
		return false
	}
	w := st.Machines[executionMachineID(r)]
	return w != nil && !w.Draining && w.Machine.InstanceID == r.InstanceID && machineOnline(w.Machine, s.now())
}

func catalogWorkerEligible(w *machineRecord, harness string) bool {
	h, ok := findHarness(w.Machine, harness)
	return ok && h.Available && h.Capabilities.Inspect
}

func (s *Server) clusterHasOnlineWorker(st *state, cluster string) bool {
	for _, w := range st.Machines {
		if w.HiddenClusterID == cluster && machineOnline(w.Machine, s.now()) {
			return true
		}
	}
	return false
}

func (s *Server) catalogQueryWorker(st *state, cluster *machineRecord, harness Harness, project, session string) (*machineRecord, bool) {
	clusterID := cluster.Machine.ID
	eligible := func(w *machineRecord) bool {
		return w != nil && w.HiddenClusterID == clusterID && w.CatalogProbeLease == nil && catalogWorkerTransportReady(st, w, harness.ID, s.now())
	}
	if r := st.Sessions[session]; s.liveCatalogSession(st, r) {
		if w := st.Machines[r.WorkerMachineID]; eligible(w) {
			return w, true
		}
	}
	for _, id := range sortedKeys(st.Sessions) {
		r := st.Sessions[id]
		if r.Session.MachineID == clusterID && r.Session.HarnessID == harness.ID && s.liveCatalogSession(st, r) {
			if w := st.Machines[r.WorkerMachineID]; eligible(w) {
				return w, true
			}
		}
	}
	for _, id := range sortedKeys(st.Machines) {
		w := st.Machines[id]
		if !eligible(w) {
			continue
		}
		target := catalogPoolTarget(clusterID, id, harness.ID, project)
		if pool := s.effectiveSessionPool(st, target); pool == nil {
			if !catalogConfiguredPool(st, cluster, w, harness, project) {
				return w, false
			}
		} else if !hasPendingPoolSwitch(st, id) && s.reusablePoolAccount(st, target, pool, nil).ID != "" {
			return w, false
		}
	}
	return nil, false
}

func catalogConfiguredPool(st *state, cluster, worker *machineRecord, harness Harness, project string) bool {
	vendor := accountVendor(harness)
	if p := st.Projects[project]; p != nil && p.Project.AccountPoolIDs[vendor] != "" {
		return true
	}
	return cluster.Machine.ClusterConfig.AccountPoolIDs[vendor] != "" || poolBindingID(st, worker.Machine.ID, harness.ID) != ""
}

func catalogPoolTarget(cluster, worker, harness, project string) *sessionRecord {
	return &sessionRecord{WorkerMachineID: worker, Session: Session{MachineID: cluster, HarnessID: harness, ProjectID: project}}
}

// Probe transfers are accounted for by the lease itself. Ignoring them here
// keeps the readiness revision stable while the existing inspection is pending.
func catalogWorkerTransportReady(st *state, w *machineRecord, harness string, now time.Time) bool {
	return !w.Draining && machineOnline(w.Machine, now) && catalogWorkerEligible(w, harness) && !catalogAccountTransfer(st, w.Machine.ID, now)
}

func catalogAccountTransfer(st *state, machine string, now time.Time) bool {
	probeSync := ""
	if w := st.Machines[machine]; w != nil && w.CatalogProbeLease != nil {
		probeSync = w.CatalogProbeLease.SyncID
	}
	for _, op := range st.AccountSync {
		if op.Operation.ID != probeSync && op.Operation.MachineID == machine && op.Operation.Status == "pending" && now.Before(op.Operation.ExpiresAt) &&
			(op.Operation.Action == "push" || op.Operation.Action == "clear" || op.Operation.Action == "rollback") {
			return true
		}
	}
	return false
}

func (s *Server) startCatalogProbe(st *state, cluster *machineRecord, h Harness, op *operationRecord, payload map[string]any) (bool, error) {
	if op.OwnerID != cluster.Machine.OwnerID {
		return false, nil
	}
	for _, id := range sortedKeys(st.Machines) {
		w := st.Machines[id]
		if w.HiddenClusterID != cluster.Machine.ID || w.Draining || !machineOnline(w.Machine, s.now()) ||
			!w.Machine.AccountSync || !catalogWorkerEligible(w, h.ID) || w.CatalogProbeLease != nil ||
			workerLiveSessions(st, id)+s.scriptActiveSlots(id) != 0 || hasPendingPoolSwitch(st, id) || catalogAccountTransfer(st, id, s.now()) {
			continue
		}
		target := catalogPoolTarget(cluster.Machine.ID, id, h.ID, op.Operation.ProjectID)
		pool := s.effectiveSessionPool(st, target)
		if pool == nil || s.reusablePoolAccount(st, target, pool, nil).ID != "" {
			continue
		}
		s.resources.mu.Lock()
		account := s.selectPoolAccount(st, op.OwnerID, pool, id, h.ID, nil, s.now())
		s.resources.mu.Unlock()
		if account.ID == "" {
			continue
		}
		sync, err := s.queuePoolAccountPush(st, w, h.ID, account)
		if err != nil {
			return false, err
		}
		st.AccountSync[sync.ID].PoolID = pool.ID
		st.AccountSync[sync.ID].Operation.ExpiresAt = op.Operation.ExpiresAt
		st.Operations[op.Operation.ID] = op
		w.CatalogProbeLease = &catalogProbeLease{InspectionID: op.Operation.ID, SyncID: sync.ID, InstanceID: w.Machine.InstanceID, ExpiresAt: op.Operation.ExpiresAt, Payload: payload}
		w.LastActiveAt = s.now().UTC()
		return true, nil
	}
	return false, nil
}

func (s *Server) advanceCatalogProbe(st *state, cmd *commandRecord, ok bool) error {
	w := st.Machines[cmd.Command.MachineID]
	lease := w.CatalogProbeLease
	if lease == nil || lease.SyncID != cmd.Command.ID {
		return nil
	}
	op := st.Operations[lease.InspectionID]
	if op == nil || op.Operation.Status != "pending" || !s.now().Before(lease.ExpiresAt) {
		s.expireCatalogProbes(st)
		return nil
	}
	if op.CatalogGen != catalogGeneration(st, op.Operation.MachineID, op.Operation.HarnessID) {
		s.endCatalogProbe(st, w, "failed", "The catalog environment changed while preparing credentials.")
		return nil
	}
	if !s.inspectionPublicationAllowed(st, op) {
		s.releaseInspectionProbe(st, lease.InspectionID)
		return nil
	}
	if !ok || !verifiedProbeBinding(st, w, lease) || w.Draining || w.Machine.Revoked {
		warning := "Worker credentials could not be prepared for catalog inspection."
		data := &InspectResult{Kind: "catalog", Catalog: &InspectCatalogState{State: "unloaded", ErrorCode: "auth_required", Error: warning}}
		if err := s.publishInspection(st, op, data); err != nil {
			return err
		}
		s.releaseInspectionProbe(st, lease.InspectionID)
		return nil
	}
	st.Commands = append(st.Commands, &commandRecord{Command: Command{
		ID: lease.InspectionID, MachineID: w.Machine.ID, Type: "inspect", Payload: lease.Payload, CreatedAt: s.now().UTC(),
	}, InstanceID: lease.InstanceID})
	lease.Payload = nil
	return nil
}

// An ACK is safe for reuse only if the current Worker instance still owns
// the credentials established by this exact push and any inspection exited.
func verifiedProbeBinding(st *state, w *machineRecord, lease *catalogProbeLease) bool {
	sync := st.AccountSync[lease.SyncID]
	if sync == nil || sync.InstanceID != w.Machine.InstanceID || lease.InstanceID != w.Machine.InstanceID ||
		sync.Operation.Status != "succeeded" || sync.Operation.Result == nil || !sync.Operation.Result.Supported || !sync.Operation.Result.Applied ||
		sync.Operation.Result.State == nil || sync.Operation.Result.State.LocalPayloadHash != sync.PayloadHash {
		return false
	}
	b := st.AccountBindings[w.Machine.ID+":"+sync.Operation.HarnessID]
	return b != nil && b.BindingGeneration == lease.SyncID && b.CloudAccountID == sync.Operation.AccountID &&
		b.CloudAccountVersion == sync.Operation.AccountVersion && b.SyncedPayloadHash == sync.PayloadHash && validHash(sync.PayloadHash)
}

func finishCatalogProbe(st *state, w *machineRecord, status, message string, now time.Time) {
	lease := w.CatalogProbeLease
	if lease == nil {
		return
	}
	if op := st.Operations[lease.InspectionID]; op != nil && op.Operation.Status == "pending" {
		op.Operation.Status, op.Operation.Error = status, message
	}
	safe := verifiedProbeBinding(st, w, lease)
	inspectExited := lease.Payload != nil
	for _, cmd := range st.Commands {
		if cmd.Command.ID == lease.InspectionID {
			inspectExited = cmd.Result != nil && cmd.InstanceID == lease.InstanceID
		}
		if cmd.Result == nil && (cmd.Command.ID == lease.InspectionID || cmd.Command.ID == lease.SyncID) {
			cmd.Retired = true
		}
	}
	if sync := st.AccountSync[lease.SyncID]; sync != nil && sync.Operation.Status == "pending" {
		sync.Operation.Status, sync.Operation.Error = "failed", "Catalog probe ended before credentials were confirmed."
	}
	if !safe || !inspectExited {
		w.Draining, w.Machine.Revoked, w.Machine.Online = true, true, false
	}
	w.CatalogProbeLease = nil
	w.LastActiveAt = now
}

func (s *Server) endCatalogProbe(st *state, w *machineRecord, status, message string) {
	finishCatalogProbe(st, w, status, message, s.now().UTC())
	s.triggerClusterReconcile(w.HiddenClusterID)
}

func (s *Server) releaseInspectionProbe(st *state, inspection string) {
	for _, w := range st.Machines {
		if lease := w.CatalogProbeLease; lease != nil && lease.InspectionID == inspection {
			s.endCatalogProbe(st, w, "failed", "Catalog probe ended before inspection completed.")
			return
		}
	}
}

func (s *Server) expireCatalogProbes(st *state) {
	for _, w := range st.Machines {
		lease := w.CatalogProbeLease
		if lease == nil {
			continue
		}
		cluster := st.Machines[w.HiddenClusterID]
		op, sync := st.Operations[lease.InspectionID], st.AccountSync[lease.SyncID]
		switch {
		case !s.now().Before(lease.ExpiresAt):
			s.endCatalogProbe(st, w, "expired", "Catalog inspection expired.")
		case w.Draining || w.Machine.Revoked || cluster == nil || cluster.Machine.Revoked || w.Machine.InstanceID != lease.InstanceID ||
			op == nil || op.Operation.Status != "pending" || sync == nil ||
			sync.Operation.Status != "pending" && !verifiedProbeBinding(st, w, lease):
			s.endCatalogProbe(st, w, "failed", "The Worker or its credentials changed before catalog inspection finished.")
		}
	}
}

func clusterCatalogDesired(m *machineRecord, demand int, now time.Time) int {
	if m.CatalogWarmupUntil != nil && now.Before(*m.CatalogWarmupUntil) {
		demand = max(1, demand)
	}
	return max(m.Machine.ClusterConfig.MinReplicas, min(m.Machine.ClusterConfig.MaxReplicas, demand))
}

func validateCatalogProbe(st state, w *machineRecord) error {
	lease := w.CatalogProbeLease
	if lease == nil {
		return nil
	}
	op, sync := st.Operations[lease.InspectionID], st.AccountSync[lease.SyncID]
	if w.HiddenClusterID == "" || !safeID(lease.InstanceID) || w.Machine.InstanceID != lease.InstanceID ||
		!safeID(lease.InspectionID) || !safeID(lease.SyncID) || op == nil || sync == nil ||
		op.Operation.Status != "pending" || sync.InstanceID != lease.InstanceID || !lease.ExpiresAt.Equal(sync.Operation.ExpiresAt) ||
		lease.ExpiresAt.Sub(op.Operation.CreatedAt) > 210*time.Second || !lease.ExpiresAt.After(op.Operation.CreatedAt) ||
		op.Operation.Kind != "catalog" || op.Operation.MachineID != w.HiddenClusterID || sync.Operation.MachineID != w.Machine.ID ||
		sync.Operation.HarnessID != op.Operation.HarnessID || sync.Operation.Action != "push" || !op.Operation.ExpiresAt.Equal(lease.ExpiresAt) {
		return errors.New("invalid catalog probe lease")
	}
	var inspect, push *commandRecord
	for _, cmd := range st.Commands {
		if cmd == nil {
			continue
		}
		if cmd.Command.ID == lease.InspectionID {
			inspect = cmd
		}
		if cmd.Command.ID == lease.SyncID {
			push = cmd
		}
	}
	if push == nil || push.Command.Type != "account_sync" || push.Command.MachineID != w.Machine.ID || push.InstanceID != lease.InstanceID || push.Retired {
		return errors.New("invalid catalog probe push command")
	}
	if lease.Payload != nil {
		if sync.Operation.Status != "pending" || push.Result != nil || inspect != nil {
			return errors.New("invalid catalog probe push phase")
		}
		_, size := catalogDigest(lease.Payload)
		if size > 32<<10 || lease.Payload["kind"] != "catalog" || lease.Payload["forceRefresh"] != true || lease.Payload["harnessId"] != op.Operation.HarnessID {
			return errors.New("invalid catalog probe request")
		}
	} else if !verifiedProbeBinding(&st, w, lease) || push.Result == nil || !push.Result.OK || inspect == nil ||
		inspect.Command.Type != "inspect" || inspect.Command.MachineID != w.Machine.ID || inspect.InstanceID != lease.InstanceID ||
		inspect.Retired || inspect.Result != nil || inspect.Command.Payload["kind"] != "catalog" ||
		inspect.Command.Payload["harnessId"] != op.Operation.HarnessID {
		return errors.New("invalid catalog probe inspection phase")
	}
	return nil
}
