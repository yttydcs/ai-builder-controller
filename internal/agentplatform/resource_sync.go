package agentplatform

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"time"
)

func (s *Server) resourceSyncRoutes() {
	for _, action := range []string{"targets", "preview", "apply", "rollback"} {
		s.route("POST /api/v1/resource-sync/"+action, "admin", true, s.startResourceSync)
	}
	s.route("GET /api/v1/resource-sync/operations/{id}", "admin", false, s.getResourceSync)
}

func (s *Server) syncMachine(st *state, owner, machineID, harnessID string) (*machineRecord, error) {
	machine := st.Machines[machineID]
	if !safeID(machineID) || !safeID(harnessID) || machine == nil || machine.Machine.OwnerID != owner {
		return nil, missing()
	}
	if !machineOnline(machine.Machine, s.now()) {
		return nil, conflict("Wait for the selected owned device to reconnect before syncing.")
	}
	if !machine.Machine.ResourceSync {
		return nil, problem(422, "NODE_UPDATE_REQUIRED", "This Node does not advertise personal-resource sync; upgrade it before using this control.")
	}
	for _, harness := range machine.Machine.Harnesses {
		if harness.ID == harnessID {
			if !harness.Available {
				return nil, problem(422, "HARNESS_UNAVAILABLE", "The selected Harness is unavailable on this device.")
			}
			return machine, nil
		}
	}
	return nil, problem(422, "HARNESS_UNAVAILABLE", "The selected device does not advertise that Harness.")
}

func (s *Server) syncResult(record *resourceSyncRecord) (*HarnessSyncResult, string, error) {
	if len(record.EncryptedResult) == 0 {
		return nil, "", nil
	}
	raw, err := s.store.unseal(record.EncryptedResult)
	if err != nil {
		return nil, "", err
	}
	var envelope syncResultEnvelope
	if err := strictDecode(raw, &envelope); err != nil {
		return nil, "", err
	}
	return envelope.Result, envelope.Error, nil
}

func (s *Server) syncFresh(st *state, record *resourceSyncRecord) error {
	if err := s.autoSyncFresh(st, record); err != nil {
		return err
	}
	machine := st.Machines[record.Operation.MachineID]
	if machine == nil || machine.Machine.OwnerID != record.OwnerID || machine.Machine.Revoked || machine.Machine.InstanceID != record.InstanceID || !machine.Machine.ResourceSync {
		return conflict("The device environment changed; reconnect and request a new sync preview.")
	}
	if record.Operation.Action == "preview" || record.Operation.Action == "apply" {
		s.resources.mu.Lock()
		defer s.resources.mu.Unlock()
		resource, ok := s.resources.state.Records[record.Operation.ResourceID]
		if !ok || resource.OwnerID != record.OwnerID || resource.Version != record.Operation.ResourceVersion || resource.Hash != record.ResourceHash {
			return problem(409, "RESOURCE_CHANGED", "The saved configuration changed or was deleted; request a new sync preview.")
		}
		if record.SnapshotHash != "" {
			origin := record.PlatformOrigin
			if s.auth.publicOrigin != "" {
				origin = s.auth.publicOrigin
			}
			if record.AutoResourceID != "" {
				origin = s.automaticConfigurationOrigin(machine.Machine)
			}
			content, err := s.renderConfigurationLocked(resource, machine.Machine, configurationOrigin(machine.Machine, origin))
			if err != nil || digest(content) != record.SnapshotHash {
				return problem(409, "RESOURCE_CHANGED", "Configuration variables or target origin changed; request a new sync preview.")
			}
		}
	}
	return nil
}

func (s *Server) syncTarget(st *state, owner, machineID, instance, harnessID, targetID, scope, kind string) (*HarnessSyncTarget, error) {
	for _, record := range st.ResourceSync {
		if record.OwnerID != owner || record.InstanceID != instance || record.Operation.Action != "targets" || record.Operation.Status != "succeeded" || record.Operation.MachineID != machineID || record.Operation.HarnessID != harnessID || !s.now().Before(record.Operation.ExpiresAt) {
			continue
		}
		result, _, err := s.syncResult(record)
		if err != nil {
			return nil, err
		}
		if result == nil || !result.Supported {
			continue
		}
		for _, target := range result.Targets {
			if target.ID == targetID && slices.Contains(target.Scopes, scope) && slices.Contains(target.Kinds, kind) {
				copy := target
				return &copy, nil
			}
		}
	}
	return nil, problem(422, "SYNC_TARGET_UNSUPPORTED", "Discover the device's supported sync targets before selecting a compatible resource and scope.")
}

func (s *Server) startResourceSync(st *state, r *http.Request, raw []byte) (int, any, error) {
	owner := actor(r).UserID
	action := r.URL.Path[len("/api/v1/resource-sync/"):]
	if st.ResourceSync == nil {
		st.ResourceSync = map[string]*resourceSyncRecord{}
	}
	// Retain completed apply receipts for explicit rollback; prune only expired sync-owned commands.
	for id, record := range st.ResourceSync {
		if !s.now().Before(record.Operation.ExpiresAt) {
			delete(st.ResourceSync, id)
		}
	}
	commands := st.Commands[:0]
	for _, command := range st.Commands {
		if command.Command.Type != "harness_sync" || st.ResourceSync[command.Command.ID] != nil || command.ReceiptOnly {
			commands = append(commands, command)
		}
	}
	st.Commands = commands
	if len(st.ResourceSync) >= maximumSyncOperations || len(st.Commands) >= 100000 {
		return 0, nil, errStateLimit
	}
	var record resourceSyncRecord
	var machine *machineRecord
	var err error
	if action == "targets" || action == "preview" {
		var input struct {
			MachineID       string `json:"machineId"`
			HarnessID       string `json:"harnessId"`
			ResourceID      string `json:"resourceId,omitempty"`
			ExpectedVersion int    `json:"expectedVersion,omitempty"`
			TargetID        string `json:"targetId,omitempty"`
			Scope           string `json:"scope,omitempty"`
		}
		if err := decodeBody(raw, &input); err != nil {
			return 0, nil, err
		}
		if action == "targets" && (input.ResourceID != "" || input.ExpectedVersion != 0 || input.TargetID != "" || input.Scope != "") {
			return 0, nil, invalid("Target discovery accepts only machineId and harnessId.")
		}
		machine, err = s.syncMachine(st, owner, input.MachineID, input.HarnessID)
		if err != nil {
			return 0, nil, err
		}
		record.Operation = ResourceSyncOperation{Action: action, MachineID: input.MachineID, HarnessID: input.HarnessID, TargetID: input.TargetID, Scope: input.Scope}
		if action == "preview" {
			if !safeID(input.ResourceID) || !safeID(input.TargetID) || !syncScope(input.Scope) {
				return 0, nil, invalid("Choose a saved configuration, advertised target ID and supported scope.")
			}
			s.resources.mu.Lock()
			resource, ok := s.resources.state.Records[input.ResourceID]
			var content []byte
			if ok && resource.OwnerID == owner && validConfigurationKind(resource.Kind) {
				content, err = s.renderConfigurationLocked(resource, machine.Machine, configurationOrigin(machine.Machine, s.platformOrigin(r)))
				if err != nil {
					err = problem(422, "UNRESOLVED_CONFIGURATION_VARIABLE", err.Error())
				}
			} else {
				err = missing()
			}
			s.resources.mu.Unlock()
			if err != nil {
				return 0, nil, err
			}
			if err := versionMatches(resource, input.ExpectedVersion); err != nil {
				return 0, nil, err
			}
			target, err := s.syncTarget(st, owner, input.MachineID, machine.Machine.InstanceID, input.HarnessID, input.TargetID, input.Scope, resource.Kind)
			if err != nil {
				return 0, nil, err
			}
			if len(content) > maximumSyncContent || len(content) > target.MaxBytes {
				return 0, nil, problem(413, "SYNC_CONTENT_TOO_LARGE", "This configuration is saved in the cloud but exceeds the selected device sync limit (at most 64KiB).")
			}
			record.Operation.ResourceID, record.Operation.ResourceVersion = resource.ID, resource.Version
			record.ResourceHash, record.ResourceName, record.ResourceKind, record.Filename = resource.Hash, resource.Name, resource.Kind, resource.Filename
			record.SnapshotHash, record.PlatformOrigin = digest(content), s.platformOrigin(r)
			record.EncryptedSnapshot, err = s.store.seal(content)
			if err != nil {
				return 0, nil, err
			}
		}
	} else {
		var sourceID string
		if action == "apply" {
			var input struct {
				PreviewID string `json:"previewId"`
			}
			if err := decodeBody(raw, &input); err != nil {
				return 0, nil, err
			}
			sourceID = input.PreviewID
		} else {
			var input struct {
				OperationID string `json:"operationId"`
			}
			if err := decodeBody(raw, &input); err != nil {
				return 0, nil, err
			}
			sourceID = input.OperationID
		}
		source := st.ResourceSync[sourceID]
		if source == nil || source.OwnerID != owner {
			return 0, nil, missing()
		}
		if source.Operation.Status != "succeeded" || !s.now().Before(source.Operation.ExpiresAt) || source.ConsumedBy != "" {
			return 0, nil, conflict("This sync receipt is incomplete, expired or already used; request a fresh preview.")
		}
		if action == "apply" && source.Operation.Action != "preview" || action == "rollback" && source.Operation.Action != "apply" {
			return 0, nil, invalid("Apply requires a successful preview; rollback requires a successful apply receipt.")
		}
		machine, err = s.syncMachine(st, owner, source.Operation.MachineID, source.Operation.HarnessID)
		if err != nil {
			return 0, nil, err
		}
		if action == "apply" {
			manualSource := *source
			manualSource.AutoResourceID, manualSource.AutoPolicyVersion, manualSource.AutoDeploymentKey = "", 0, ""
			if err := s.syncFresh(st, &manualSource); err != nil {
				return 0, nil, err
			}
		} else if machine.Machine.InstanceID != source.InstanceID {
			return 0, nil, conflict("The Node restarted; this backup belongs to the previous device instance.")
		}
		result, _, err := s.syncResult(source)
		if err != nil {
			return 0, nil, err
		}
		if result == nil || !result.Supported || action == "apply" && !result.CanApply || action == "rollback" && result.BackupID == "" {
			return 0, nil, conflict("The device did not authorize a compatible write/backup; request a new preview.")
		}
		record = *source
		record.AutoResourceID, record.AutoPolicyVersion, record.AutoDeploymentKey = "", 0, ""
		record.EncryptedResult, record.ConsumedBy = nil, ""
		record.Operation = source.Operation
		record.Operation.Action, record.Operation.SourceOperationID = action, sourceID
		record.Operation.Result, record.Operation.Error = nil, ""
		if action == "apply" {
			record.ExpectedTargetHash = result.CurrentHash
			record.ExpectedResultHash = result.ResultHash
		} else {
			record.ExpectedTargetHash, record.BackupID, record.EncryptedSnapshot = result.AppliedHash, result.BackupID, nil
		}
	}
	id, err := newID("sync_")
	if err != nil {
		return 0, nil, err
	}
	now := s.now().UTC()
	record.OwnerID, record.InstanceID = owner, machine.Machine.InstanceID
	record.Operation.ID, record.Operation.Status, record.Operation.CreatedAt, record.Operation.ExpiresAt = id, "pending", now, now.Add(10*time.Minute)
	if source := st.ResourceSync[record.Operation.SourceOperationID]; source != nil && record.Operation.ExpiresAt.After(source.Operation.ExpiresAt) {
		record.Operation.ExpiresAt = source.Operation.ExpiresAt
	}
	if source := st.ResourceSync[record.Operation.SourceOperationID]; source != nil {
		source.ConsumedBy = id
	}
	st.ResourceSync[id] = &record
	st.Commands = append(st.Commands, &commandRecord{Command: Command{ID: id, MachineID: machine.Machine.ID, Type: "harness_sync", Payload: map[string]any{"operationId": id}, CreatedAt: now}, InstanceID: record.InstanceID})
	return 202, map[string]any{"operation": record.Operation}, nil
}

func (s *Server) getResourceSync(st *state, r *http.Request, _ []byte) (int, any, error) {
	record := st.ResourceSync[r.PathValue("id")]
	if record == nil || record.OwnerID != actor(r).UserID {
		return 0, nil, missing()
	}
	operation := record.Operation
	if !s.now().Before(operation.ExpiresAt) {
		operation.Status, operation.Error = "expired", "This sync receipt expired; request a new preview."
	} else if operation.Status == "pending" || operation.Action == "targets" || operation.Action == "preview" {
		if err := s.syncFresh(st, record); err != nil {
			operation.Status, operation.Error = "failed", err.Error()
		}
	}
	if operation.Status != "expired" && operation.Status != "pending" && operation.Error == "" {
		var err error
		operation.Result, operation.Error, err = s.syncResult(record)
		if err != nil {
			return 0, nil, err
		}
	}
	return 200, map[string]any{"operation": operation}, nil
}

func (s *Server) syncDelivery(st *state, command *commandRecord) (*Command, error) {
	record := st.ResourceSync[command.Command.ID]
	if record == nil || record.Operation.Status != "pending" || !s.now().Before(record.Operation.ExpiresAt) {
		return nil, nil
	}
	if err := s.syncFresh(st, record); err != nil {
		return nil, nil
	}
	payload := map[string]any{"operationId": record.Operation.ID, "action": record.Operation.Action, "harnessId": record.Operation.HarnessID}
	if record.Operation.TargetID != "" {
		payload["targetId"], payload["scope"] = record.Operation.TargetID, record.Operation.Scope
	}
	if len(record.EncryptedSnapshot) > 0 {
		content, err := s.store.unseal(record.EncryptedSnapshot)
		if err != nil {
			return nil, err
		}
		if len(content) > maximumSyncContent || digest(content) != record.snapshotHash() {
			return nil, errors.New("invalid encrypted sync snapshot")
		}
		payload["content"], payload["contentHash"], payload["resourceName"], payload["resourceKind"], payload["filename"] = string(content), record.snapshotHash(), record.ResourceName, record.ResourceKind, record.Filename
	}
	if record.ExpectedTargetHash != "" {
		payload["expectedTargetHash"] = record.ExpectedTargetHash
	}
	if record.Operation.SourceOperationID != "" {
		payload["sourceOperationId"] = record.Operation.SourceOperationID
	}
	if record.BackupID != "" {
		payload["backupId"] = record.BackupID
	}
	copy := command.Command
	copy.Payload = payload
	return &copy, nil
}

func (s *Server) publishSyncResult(st *state, command *commandRecord, ok bool, message string, result *HarnessSyncResult) error {
	if !ok && message == "" {
		message = "The device could not complete this resource sync."
	}
	record := st.ResourceSync[command.Command.ID]
	if record == nil || record.Operation.Status != "pending" || !s.now().Before(record.Operation.ExpiresAt) {
		return nil
	}
	if err := s.syncFresh(st, record); err != nil {
		record.Operation.Status, record.Operation.Error = "failed", err.Error()
		return nil
	}
	if ok {
		if err := validateSyncResult(result); err != nil {
			return invalid(err.Error())
		}
		if result.Action != record.Operation.Action {
			return invalid("The sync result action does not match its operation.")
		}
		if result.Action != "targets" && result.Supported {
			if result.TargetID != record.Operation.TargetID || result.Scope != record.Operation.Scope {
				return invalid("The sync result changed target or scope.")
			}
			if result.Action == "preview" && (!syncHash(result.CurrentHash) || result.ContentHash != record.snapshotHash()) {
				return invalid("The preview must confirm the requested snapshot and current target hash.")
			}
			expectedResultHash := record.ExpectedResultHash
			if expectedResultHash == "" {
				expectedResultHash = record.snapshotHash()
			}
			if result.Action == "apply" && (result.AppliedHash != expectedResultHash || result.BackupID == "") {
				return invalid("Apply must confirm the exact snapshot hash and an opaque backup handle.")
			}
			if result.Action == "rollback" && (!result.RolledBack || !syncHash(result.AppliedHash)) {
				return invalid("Rollback must confirm its resulting target hash.")
			}
			if result.Action == "rollback" {
				source := st.ResourceSync[record.Operation.SourceOperationID]
				if source == nil || result.AppliedHash != source.ExpectedTargetHash {
					return invalid("Rollback must restore the hash recorded before the original apply.")
				}
			}
		}
	}
	if !ok && result != nil {
		return invalid("A failed sync ACK cannot also publish a success result.")
	}
	encoded, err := json.Marshal(syncResultEnvelope{Result: result, Error: message})
	if err != nil {
		return err
	}
	record.EncryptedResult, err = s.store.seal(encoded)
	if err != nil {
		return err
	}
	record.Operation.Status = "succeeded"
	if !ok {
		record.Operation.Status = "failed"
	}
	if record.Operation.Action == "apply" || record.Operation.Action == "rollback" {
		record.Operation.ExpiresAt = s.now().UTC().Add(7 * 24 * time.Hour)
	}
	return nil
}
