package agentplatform

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
)

const maximumConfigurationSyncTargets = 256

type ConfigurationSyncHarness struct {
	MachineID string `json:"machineId"`
	HarnessID string `json:"harnessId"`
}

type ConfigurationSyncPolicy struct {
	ResourceID string                     `json:"resourceId"`
	Version    int                        `json:"version"`
	AutoSync   bool                       `json:"autoSync"`
	Scope      string                     `json:"scope"`
	MachineIDs []string                   `json:"machineIds"`
	Harnesses  []ConfigurationSyncHarness `json:"harnesses"`
	UpdatedAt  *time.Time                 `json:"updatedAt,omitempty"`
	Error      string                     `json:"error,omitempty"`
}

type ConfigurationSyncDeployment struct {
	MachineID           string    `json:"machineId"`
	HarnessID           string    `json:"harnessId"`
	TargetID            string    `json:"targetId,omitempty"`
	Status              string    `json:"status"`
	ResourceVersion     int       `json:"resourceVersion,omitempty"`
	SyncedVersion       int       `json:"syncedVersion,omitempty"`
	OperationID         string    `json:"operationId,omitempty"`
	PathLabel           string    `json:"pathLabel,omitempty"`
	Error               string    `json:"error,omitempty"`
	Warnings            []string  `json:"warnings,omitempty"`
	SharedWithHarnessID string    `json:"sharedWithHarnessId,omitempty"`
	UpdatedAt           time.Time `json:"updatedAt"`
}

type configurationSyncDeployment struct {
	ConfigurationSyncDeployment
	VariablesVersion       int    `json:"variablesVersion,omitempty"`
	PlatformOrigin         string `json:"platformOrigin,omitempty"`
	RenderedHash           string `json:"renderedHash,omitempty"`
	InstanceID             string `json:"instanceId"`
	PolicyVersion          int    `json:"policyVersion"`
	AppliedHash            string `json:"appliedHash,omitempty"`
	NativeEntryName        string `json:"nativeEntryName,omitempty"`
	ManualPauseVersion     int    `json:"manualPauseVersion,omitempty"`
	LastAppliedOperationID string `json:"lastAppliedOperationId,omitempty"`
}

type configurationSyncRecord struct {
	OwnerID     string                                  `json:"ownerId"`
	Policy      ConfigurationSyncPolicy                 `json:"policy"`
	Deployments map[string]*configurationSyncDeployment `json:"deployments"`
}

func (s *Server) configurationSyncRoutes() {
	s.route("GET /api/v1/configurations/{id}/sync-policy", "admin", false, s.getConfigurationSyncPolicy)
	s.route("POST /api/v1/configurations/{id}/sync-policy", "admin", true, s.setConfigurationSyncPolicy)
}

func defaultConfigurationSyncPolicy(id string) ConfigurationSyncPolicy {
	return ConfigurationSyncPolicy{ResourceID: id, Scope: "all", MachineIDs: []string{}, Harnesses: []ConfigurationSyncHarness{}}
}

func configurationSyncSupported(resource personalResource) bool {
	if resource.ProjectID != "" || resource.SkillBundle {
		return false
	}
	category := configurationCategory(resource)
	return resource.Kind == "skill" && category == "skill" || resource.Kind == "json" && category == "mcp"
}

func (s *Server) syncPolicyResource(r *http.Request) (personalResource, error) {
	if len(r.URL.Query()) != 0 {
		return personalResource{}, invalid("Configuration synchronization policies do not accept query parameters.")
	}
	p := actor(r)
	if p.Legacy || p.CookieToken == "" {
		return personalResource{}, problem(403, "ACCOUNT_REQUIRED", "Configuration synchronization requires an account sign-in.")
	}
	s.resources.mu.Lock()
	defer s.resources.mu.Unlock()
	resource, ok := s.resources.state.Records[r.PathValue("id")]
	if !ok || resource.ProjectID != "" || resource.OwnerID != p.UserID || !validConfigurationKind(resource.Kind) {
		return personalResource{}, missing()
	}
	return resource, nil
}

func (s *Server) configurationSyncResponse(st *state, resource personalResource) any {
	policy := defaultConfigurationSyncPolicy(resource.ID)
	deployments := []ConfigurationSyncDeployment{}
	if record := st.ConfigurationSync[resource.ID]; record != nil && record.OwnerID == resource.OwnerID {
		policy = record.Policy
		for _, key := range sortedKeys(record.Deployments) {
			deployment := record.Deployments[key].ConfigurationSyncDeployment
			machine := st.Machines[deployment.MachineID]
			if machine == nil || machine.Machine.OwnerID != resource.OwnerID {
				continue
			}
			if !policy.AutoSync {
				deployment.Status = "disabled"
			} else if !machineOnline(machine.Machine, s.now()) {
				deployment.Status = "offline"
			}
			deployments = append(deployments, deployment)
		}
	}
	return map[string]any{"policy": policy, "deployments": deployments}
}

func (s *Server) getConfigurationSyncPolicy(st *state, r *http.Request, _ []byte) (int, any, error) {
	resource, err := s.syncPolicyResource(r)
	if err != nil {
		return 0, nil, err
	}
	return 200, s.configurationSyncResponse(st, resource), nil
}

func validateConfigurationSyncPolicy(policy ConfigurationSyncPolicy) error {
	if !safeID(policy.ResourceID) || policy.Version < 0 || policy.Version > 1<<53-1 || len(policy.MachineIDs) > maximumConfigurationSyncTargets || len(policy.Harnesses) > maximumConfigurationSyncTargets || !bounded(policy.Error, 2048) {
		return invalid("Configuration synchronization requires a valid resource, version and bounded target list.")
	}
	seen := map[string]bool{}
	for _, id := range policy.MachineIDs {
		if !safeID(id) || seen[id] {
			return invalid("Choose unique valid device identifiers.")
		}
		seen[id] = true
	}
	seen = map[string]bool{}
	for _, target := range policy.Harnesses {
		key := configurationSyncKey(target.MachineID, target.HarnessID)
		if !safeID(target.MachineID) || !safeID(target.HarnessID) || seen[key] {
			return invalid("Choose unique valid device and Agent pairs.")
		}
		seen[key] = true
	}
	switch policy.Scope {
	case "all":
		if len(policy.MachineIDs) != 0 || len(policy.Harnesses) != 0 {
			return invalid("The all-devices scope cannot include narrower target lists.")
		}
	case "machines":
		if len(policy.MachineIDs) == 0 || len(policy.Harnesses) != 0 {
			return invalid("Select at least one device and no individual Agent targets.")
		}
	case "harnesses":
		if len(policy.Harnesses) == 0 || len(policy.MachineIDs) != 0 {
			return invalid("Select at least one device Agent and no whole-device targets.")
		}
	default:
		return invalid("Synchronization scope must be all, machines or harnesses.")
	}
	return nil
}

func (s *Server) setConfigurationSyncPolicy(st *state, r *http.Request, raw []byte) (int, any, error) {
	resource, err := s.syncPolicyResource(r)
	if err != nil {
		return 0, nil, err
	}
	var input struct {
		ExpectedVersion *int                       `json:"expectedVersion"`
		AutoSync        *bool                      `json:"autoSync"`
		Scope           string                     `json:"scope"`
		MachineIDs      []string                   `json:"machineIds"`
		Harnesses       []ConfigurationSyncHarness `json:"harnesses"`
	}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	if input.ExpectedVersion == nil || *input.ExpectedVersion < 0 || *input.ExpectedVersion > 1<<53-1 || input.AutoSync == nil {
		return 0, nil, invalid("expectedVersion and the autoSync boolean are required.")
	}
	s.pruneMissingConfigurationPolicies(st)
	previous := st.ConfigurationSync[resource.ID]
	version := 0
	if previous != nil {
		version = previous.Policy.Version
	}
	if *input.ExpectedVersion != version {
		return 0, nil, problem(409, "RESOURCE_CHANGED", "The synchronization policy changed; reload it before saving.")
	}
	if version >= 1<<53-1 {
		return 0, nil, conflict("The synchronization policy version cannot be incremented.")
	}
	policy := ConfigurationSyncPolicy{ResourceID: resource.ID, Version: version + 1, AutoSync: *input.AutoSync, Scope: input.Scope, MachineIDs: input.MachineIDs, Harnesses: input.Harnesses}
	if policy.MachineIDs == nil {
		policy.MachineIDs = []string{}
	}
	if policy.Harnesses == nil {
		policy.Harnesses = []ConfigurationSyncHarness{}
	}
	if err := validateConfigurationSyncPolicy(policy); err != nil {
		return 0, nil, err
	}
	if policy.AutoSync && !configurationSyncSupported(resource) {
		return 0, nil, problem(422, "SYNC_CATEGORY_UNSUPPORTED", "Automatic synchronization currently supports Skill and MCP configurations.")
	}
	if policy.AutoSync && resource.Size > maximumSyncContent {
		return 0, nil, problem(413, "SYNC_CONTENT_TOO_LARGE", "This saved configuration exceeds the 64KiB device synchronization limit.")
	}
	// Stopping an unchanged rule must remain possible after a target was
	// revoked or an Agent disappeared. This does not grant new target rights.
	stoppingPreviousTargets := !policy.AutoSync && previous != nil && configurationSyncSameTargets(previous.Policy, policy)
	for _, id := range policy.MachineIDs {
		if stoppingPreviousTargets {
			continue
		}
		if machine := st.Machines[id]; machine == nil || machine.Machine.OwnerID != resource.OwnerID || machine.Machine.Revoked {
			return 0, nil, missing()
		}
	}
	for _, target := range policy.Harnesses {
		if stoppingPreviousTargets {
			continue
		}
		machine := st.Machines[target.MachineID]
		if machine == nil || machine.Machine.OwnerID != resource.OwnerID || machine.Machine.Revoked {
			return 0, nil, missing()
		}
		found := false
		for _, harness := range machine.Machine.Harnesses {
			found = found || harness.ID == target.HarnessID
		}
		if !found {
			return 0, nil, invalid("The selected device does not advertise that Agent.")
		}
	}
	now := s.now().UTC()
	policy.UpdatedAt = &now
	record := &configurationSyncRecord{OwnerID: resource.OwnerID, Policy: policy, Deployments: map[string]*configurationSyncDeployment{}}
	if previous != nil {
		record.Deployments = previous.Deployments
	}
	if st.ConfigurationSync == nil {
		st.ConfigurationSync = map[string]*configurationSyncRecord{}
	}
	if len(st.ConfigurationSync) >= maximumConfigurations && previous == nil {
		return 0, nil, errStateLimit
	}
	st.ConfigurationSync[resource.ID] = record
	for key, deployment := range record.Deployments {
		if !configurationSyncMatches(policy, deployment.MachineID, deployment.HarnessID) {
			delete(record.Deployments, key)
		}
	}
	s.retireConfigurationSync(st, resource.ID)
	for _, id := range sortedKeys(st.Machines) {
		if st.Machines[id].Machine.OwnerID == resource.OwnerID {
			if err := s.reconcileConfigurationSync(st, id); err != nil {
				return 0, nil, err
			}
		}
	}
	return 200, s.configurationSyncResponse(st, resource), nil
}

func configurationSyncKey(machine, harness string) string { return machine + ":" + harness }

func configurationSyncSameTargets(left, right ConfigurationSyncPolicy) bool {
	if left.Scope != right.Scope || len(left.MachineIDs) != len(right.MachineIDs) || len(left.Harnesses) != len(right.Harnesses) {
		return false
	}
	machines := make(map[string]bool, len(left.MachineIDs))
	for _, id := range left.MachineIDs {
		machines[id] = true
	}
	for _, id := range right.MachineIDs {
		if !machines[id] {
			return false
		}
	}
	harnesses := make(map[ConfigurationSyncHarness]bool, len(left.Harnesses))
	for _, target := range left.Harnesses {
		harnesses[target] = true
	}
	for _, target := range right.Harnesses {
		if !harnesses[target] {
			return false
		}
	}
	return true
}

func configurationSyncMatches(policy ConfigurationSyncPolicy, machineID, harnessID string) bool {
	switch policy.Scope {
	case "all":
		return true
	case "machines":
		return slices.Contains(policy.MachineIDs, machineID)
	case "harnesses":
		return slices.Contains(policy.Harnesses, ConfigurationSyncHarness{MachineID: machineID, HarnessID: harnessID})
	}
	return false
}

func (s *Server) retireConfigurationSync(st *state, resourceID string) {
	retired := map[string]bool{}
	for _, operation := range st.ResourceSync {
		if operation.AutoResourceID != resourceID || operation.Operation.Status != "pending" {
			continue
		}
		operation.Operation.Status, operation.Operation.Error = "failed", "The automatic synchronization policy changed before completion."
		retired[operation.Operation.ID] = true
	}
	for _, command := range st.Commands {
		if retired[command.Command.ID] {
			command.Retired = true
		}
	}
}

func configurationSyncStatus(value string) bool {
	return slices.Contains([]string{"pending", "discovering", "previewing", "applying", "synced", "conflict", "failed", "unsupported", "offline", "disabled"}, value)
}

func validateConfigurationSyncState(st state) error {
	if len(st.ConfigurationSync) > maximumConfigurations {
		return errors.New("too many configuration synchronization policies")
	}
	for id, record := range st.ConfigurationSync {
		if record == nil || record.Policy.ResourceID != id || st.Users[record.OwnerID] == nil || record.Policy.Version < 1 || record.Policy.UpdatedAt == nil || record.Policy.UpdatedAt.IsZero() || validateConfigurationSyncPolicy(record.Policy) != nil || record.Deployments == nil || len(record.Deployments) > maximumConfigurationSyncTargets {
			return errors.New("invalid configuration synchronization policy")
		}
		for key, deployment := range record.Deployments {
			if deployment != nil && (deployment.VariablesVersion < 0 || deployment.VariablesVersion > 1<<53-1 || !validControllerURL(deployment.PlatformOrigin) || deployment.RenderedHash != "" && !validHash(deployment.RenderedHash)) {
				return errors.New("invalid configuration synchronization variables, origin or rendered hash")
			}
			if deployment == nil || key != configurationSyncKey(deployment.MachineID, deployment.HarnessID) || st.Machines[deployment.MachineID] == nil || !safeID(deployment.HarnessID) || !safeID(deployment.InstanceID) || !configurationSyncStatus(deployment.Status) || deployment.UpdatedAt.IsZero() || deployment.PolicyVersion < 0 || deployment.PolicyVersion > record.Policy.Version || deployment.ManualPauseVersion < 0 || deployment.ManualPauseVersion > record.Policy.Version || deployment.ResourceVersion < 0 || deployment.SyncedVersion < 0 || !bounded(deployment.Error, 2048) || !bounded(deployment.PathLabel, 1024) || !bounded(deployment.NativeEntryName, 64) || len(deployment.Warnings) > 20 || deployment.AppliedHash != "" && !syncHash(deployment.AppliedHash) || deployment.OperationID != "" && !safeID(deployment.OperationID) || deployment.TargetID != "" && !safeID(deployment.TargetID) || deployment.SharedWithHarnessID != "" && (!safeID(deployment.SharedWithHarnessID) || deployment.SharedWithHarnessID == deployment.HarnessID) {
				return errors.New("invalid configuration synchronization deployment")
			}
			for _, warning := range deployment.Warnings {
				if !label(warning, 1024) {
					return errors.New("invalid native synchronization warning")
				}
			}
			if deployment.LastAppliedOperationID != "" {
				if !safeID(deployment.LastAppliedOperationID) {
					return errors.New("invalid last applied synchronization receipt")
				}
				if receipt := st.ResourceSync[deployment.LastAppliedOperationID]; receipt != nil && (receipt.OwnerID != record.OwnerID || receipt.Operation.ResourceID != id || receipt.Operation.MachineID != deployment.MachineID || receipt.Operation.Action != "apply" || receipt.Operation.Status != "succeeded") {
					return errors.New("last applied synchronization receipt changed owner, resource, device or action")
				}
			}
		}
	}
	return nil
}

// Reconciliation runs inside the same durable transaction as policy changes,
// heartbeats and ACKs. Browser reads never drive delivery or advance a phase.
func (s *Server) reconcileConfigurationSync(st *state, machineID string) error {
	machine := st.Machines[machineID]
	if machine == nil || machine.Machine.Revoked {
		return nil
	}
	advertised := make(map[string]bool, len(machine.Machine.Harnesses))
	for _, harness := range machine.Machine.Harnesses {
		advertised[harness.ID] = true
	}
	for _, resourceID := range sortedKeys(st.ConfigurationSync) {
		record := st.ConfigurationSync[resourceID]
		if record.OwnerID != machine.Machine.OwnerID || !record.Policy.AutoSync {
			continue
		}
		if record.Policy.Scope == "all" || record.Policy.Scope == "machines" {
			for key, deployment := range record.Deployments {
				if deployment.MachineID != machineID {
					continue
				}
				if !advertised[deployment.HarnessID] {
					delete(record.Deployments, key)
					continue
				}
				if deployment.SharedWithHarnessID != "" && !advertised[deployment.SharedWithHarnessID] {
					// Rediscover the remaining profile's target without reusing the removed writer's operation.
					deployment.SharedWithHarnessID, deployment.OperationID, deployment.TargetID = "", "", ""
					if deployment.ManualPauseVersion != record.Policy.Version {
						deployment.Status, deployment.Error = "pending", ""
					}
					deployment.UpdatedAt = s.now().UTC()
				}
			}
		}
		s.resources.mu.Lock()
		resource, exists := s.resources.state.Records[resourceID]
		varsVersion := s.resources.state.ConfigVariables[record.OwnerID].Version
		s.resources.mu.Unlock()
		targetOrigin := s.automaticConfigurationOrigin(machine.Machine)
		if !exists || resource.OwnerID != record.OwnerID || !configurationSyncSupported(resource) {
			s.retireConfigurationSync(st, resourceID)
			if !exists || resource.OwnerID != record.OwnerID {
				delete(st.ConfigurationSync, resourceID)
				continue
			}
			for _, deployment := range record.Deployments {
				deployment.Status, deployment.Error = "failed", "The configuration was deleted or no longer supports automatic synchronization."
			}
			continue
		}
		for _, harness := range machine.Machine.Harnesses {
			if !configurationSyncMatches(record.Policy, machineID, harness.ID) {
				continue
			}
			key := configurationSyncKey(machineID, harness.ID)
			deployment := record.Deployments[key]
			if deployment == nil {
				if len(record.Deployments) >= maximumConfigurationSyncTargets {
					record.Policy.Error = "This synchronization scope exceeds 256 Agent targets; narrow the scope to manage the remaining targets."
					continue
				}
				deployment = &configurationSyncDeployment{ConfigurationSyncDeployment: ConfigurationSyncDeployment{MachineID: machineID, HarnessID: harness.ID, Status: "pending", UpdatedAt: s.now().UTC()}, InstanceID: machine.Machine.InstanceID}
				record.Deployments[key] = deployment
			}
			if deployment.ManualPauseVersion == record.Policy.Version {
				continue
			}
			deployment.ManualPauseVersion = 0
			changed := deployment.InstanceID != machine.Machine.InstanceID || deployment.PolicyVersion != record.Policy.Version || deployment.ResourceVersion != resource.Version
			variablesChanged := deployment.VariablesVersion != varsVersion || deployment.PlatformOrigin != targetOrigin
			if variablesChanged && !changed {
				s.resources.mu.Lock()
				rendered, err := s.renderConfigurationLocked(resource, machine.Machine, targetOrigin)
				s.resources.mu.Unlock()
				deployment.VariablesVersion, deployment.PlatformOrigin = varsVersion, targetOrigin
				deployment.UpdatedAt = s.now().UTC()
				if err != nil {
					s.retireConfigurationDeployment(st, deployment)
					deployment.Status, deployment.Error = "failed", err.Error()
					continue
				}
				if deployment.Status == "synced" && digest(rendered) == deployment.RenderedHash {
					continue
				}
			}
			if changed || variablesChanged {
				s.retireConfigurationDeployment(st, deployment)
				deployment.InstanceID, deployment.PolicyVersion, deployment.ResourceVersion = machine.Machine.InstanceID, record.Policy.Version, resource.Version
				deployment.VariablesVersion, deployment.PlatformOrigin = varsVersion, targetOrigin
				deployment.Status, deployment.Error, deployment.OperationID, deployment.SharedWithHarnessID = "pending", "", "", ""
				deployment.TargetID = ""
			}
			if !machineOnline(machine.Machine, s.now()) {
				continue
			}
			if !machine.Machine.ResourceSync || !harness.Available {
				deployment.Status, deployment.Error = "unsupported", "This device or Agent does not currently advertise resource synchronization."
				continue
			}
			if deployment.SharedWithHarnessID != "" {
				if shared := record.Deployments[configurationSyncKey(machineID, deployment.SharedWithHarnessID)]; shared != nil {
					deployment.Status, deployment.OperationID, deployment.PathLabel, deployment.Error = shared.Status, shared.OperationID, shared.PathLabel, shared.Error
					deployment.SyncedVersion, deployment.AppliedHash, deployment.Warnings = shared.SyncedVersion, shared.AppliedHash, shared.Warnings
					deployment.LastAppliedOperationID = shared.LastAppliedOperationID
					deployment.RenderedHash = shared.RenderedHash
				}
				continue
			}
			if deployment.Status == "unsupported" && deployment.OperationID == "" {
				deployment.Status, deployment.Error = "pending", ""
			}
			if deployment.OperationID != "" && slices.Contains([]string{"discovering", "previewing", "applying"}, deployment.Status) {
				operation := st.ResourceSync[deployment.OperationID]
				if operation == nil || !s.now().Before(operation.Operation.ExpiresAt) || operation.Operation.Status == "failed" || operation.Operation.Status == "expired" {
					deployment.Status, deployment.Error = "failed", "Automatic synchronization did not receive a confirmed result; retry by saving the policy or synchronize manually."
				}
			}
			if deployment.Status != "pending" {
				continue
			}
			if deployment.TargetID != "" {
				if s.configurationTargetBusy(st, machineID, deployment.TargetID) {
					continue
				}
				if err := s.queueConfigurationSync(st, record, deployment, resource, "preview", nil); err != nil {
					deployment.Status, deployment.Error = "failed", "The Controller could not queue synchronization; narrow the scope or retry the policy."
					if !errors.Is(err, errStateLimit) {
						return err
					}
				}
			} else if err := s.queueConfigurationSync(st, record, deployment, resource, "targets", nil); err != nil {
				deployment.Status, deployment.Error = "failed", "The Controller synchronization queue is full; retry after earlier operations settle."
				if !errors.Is(err, errStateLimit) {
					return err
				}
			}
		}
	}
	return nil
}

func (s *Server) pruneMissingConfigurationPolicies(st *state) {
	s.resources.mu.Lock()
	defer s.resources.mu.Unlock()
	for id, policy := range st.ConfigurationSync {
		resource, exists := s.resources.state.Records[id]
		if !exists || resource.OwnerID != policy.OwnerID {
			s.retireConfigurationSync(st, id)
			delete(st.ConfigurationSync, id)
		}
	}
}

func (s *Server) configurationTargetBusy(st *state, machineID, targetID string) bool {
	for _, operation := range st.ResourceSync {
		if operation.Operation.MachineID == machineID && operation.Operation.TargetID == targetID && operation.Operation.Status == "pending" && s.now().Before(operation.Operation.ExpiresAt) && (operation.Operation.Action == "preview" || operation.Operation.Action == "apply") {
			return true
		}
	}
	return false
}

func (s *Server) retireConfigurationDeployment(st *state, deployment *configurationSyncDeployment) {
	operation := st.ResourceSync[deployment.OperationID]
	if operation == nil || operation.Operation.Status != "pending" {
		return
	}
	operation.Operation.Status, operation.Operation.Error = "failed", "The automatic synchronization inputs changed before completion."
	for _, command := range st.Commands {
		if command.Command.ID == operation.Operation.ID {
			command.Retired = true
		}
	}
}

func (s *Server) queueConfigurationSync(st *state, policy *configurationSyncRecord, deployment *configurationSyncDeployment, resource personalResource, action string, source *resourceSyncRecord) error {
	if st.ResourceSync == nil {
		st.ResourceSync = map[string]*resourceSyncRecord{}
	}
	s.pruneAutomaticSync(st)
	if len(st.ResourceSync) >= maximumSyncOperations || len(st.Commands) >= 100000 {
		return errStateLimit
	}
	id, err := newID("sync_")
	if err != nil {
		return err
	}
	now := s.now().UTC()
	record := &resourceSyncRecord{OwnerID: policy.OwnerID, InstanceID: deployment.InstanceID, AutoResourceID: resource.ID, AutoPolicyVersion: policy.Policy.Version, AutoDeploymentKey: configurationSyncKey(deployment.MachineID, deployment.HarnessID), Operation: ResourceSyncOperation{ID: id, Action: action, Status: "pending", MachineID: deployment.MachineID, HarnessID: deployment.HarnessID, CreatedAt: now, ExpiresAt: now.Add(10 * time.Minute)}}
	if action != "targets" {
		record.Operation.TargetID, record.Operation.Scope, record.Operation.ResourceID, record.Operation.ResourceVersion = deployment.TargetID, "user", resource.ID, resource.Version
		record.ResourceHash, record.ResourceName, record.ResourceKind, record.Filename = resource.Hash, resource.Name, resource.Kind, resource.Filename
		if source != nil {
			record.EncryptedSnapshot = source.EncryptedSnapshot
			record.SnapshotHash, record.PlatformOrigin = source.SnapshotHash, source.PlatformOrigin
			record.Operation.SourceOperationID = source.Operation.ID
			result, _, err := s.syncResult(source)
			if err != nil {
				return err
			}
			if result == nil || !result.CanApply {
				return errors.New("automatic apply requires an applicable preview")
			}
			record.ExpectedTargetHash, record.ExpectedResultHash = result.CurrentHash, result.ResultHash
			source.ConsumedBy = id
		} else {
			s.resources.mu.Lock()
			current, found := s.resources.state.Records[resource.ID]
			var content []byte
			if !found || current.Version != resource.Version || current.Hash != resource.Hash {
				err = conflict("The configuration changed before automatic synchronization could snapshot it.")
			} else {
				content, err = s.renderConfigurationLocked(resource, st.Machines[deployment.MachineID].Machine, deployment.PlatformOrigin)
			}
			s.resources.mu.Unlock()
			if err != nil {
				deployment.Status, deployment.Error = "failed", err.Error()
				return nil
			}
			if len(content) > maximumSyncContent {
				deployment.Status, deployment.Error = "failed", "This saved configuration exceeds the 64KiB device synchronization limit."
				return nil
			}
			record.SnapshotHash, record.PlatformOrigin = digest(content), s.automaticConfigurationOrigin(Machine{})
			deployment.RenderedHash = record.SnapshotHash
			if configurationCategory(resource) == "mcp" {
				var entry struct {
					Name string `json:"name"`
				}
				if json.Unmarshal(content, &entry) == nil && label(entry.Name, 64) {
					deployment.NativeEntryName = entry.Name
				}
			}
			record.EncryptedSnapshot, err = s.store.seal(content)
			if err != nil {
				return err
			}
		}
	}
	st.ResourceSync[id] = record
	st.Commands = append(st.Commands, &commandRecord{Command: Command{ID: id, MachineID: deployment.MachineID, Type: "harness_sync", Payload: map[string]any{"operationId": id}, CreatedAt: now}, InstanceID: deployment.InstanceID})
	deployment.OperationID, deployment.UpdatedAt, deployment.Error = id, now, ""
	switch action {
	case "targets":
		deployment.Status = "discovering"
	case "preview":
		deployment.Status = "previewing"
	case "apply":
		deployment.Status = "applying"
	}
	return nil
}

// Keep the latest automatic receipt chain, while preserving manual operations
// and pending commands. This bounds repeated automatic updates without erasing
// a user's explicit rollback history.
func (s *Server) pruneAutomaticSync(st *state) {
	keep := map[string]bool{}
	var retain func(string)
	retain = func(id string) {
		if id == "" || keep[id] {
			return
		}
		keep[id] = true
		if operation := st.ResourceSync[id]; operation != nil {
			retain(operation.Operation.SourceOperationID)
		}
	}
	for _, policy := range st.ConfigurationSync {
		for _, deployment := range policy.Deployments {
			retain(deployment.OperationID)
			retain(deployment.LastAppliedOperationID)
		}
	}
	for id, operation := range st.ResourceSync {
		if operation.Operation.Status == "pending" && s.now().Before(operation.Operation.ExpiresAt) {
			retain(id)
		}
	}
	compact := map[string]bool{}
	for id, operation := range st.ResourceSync {
		if operation.AutoResourceID != "" && !keep[id] || !s.now().Before(operation.Operation.ExpiresAt) {
			compact[id] = operation.AutoResourceID != ""
			delete(st.ResourceSync, id)
		}
	}
	commands := st.Commands[:0]
	for _, command := range st.Commands {
		if compact[command.Command.ID] {
			command.Retired, command.ReceiptOnly = true, true
		}
		if command.Command.Type != "harness_sync" || st.ResourceSync[command.Command.ID] != nil || command.ReceiptOnly {
			commands = append(commands, command)
		}
	}
	st.Commands = commands
}

func (s *Server) advanceConfigurationSync(st *state, operation *resourceSyncRecord) error {
	if operation.AutoResourceID == "" {
		return s.confirmManualConfigurationSync(st, operation)
	}
	policy := st.ConfigurationSync[operation.AutoResourceID]
	if policy == nil || !policy.Policy.AutoSync || policy.Policy.Version != operation.AutoPolicyVersion {
		return nil
	}
	deployment := policy.Deployments[operation.AutoDeploymentKey]
	if deployment == nil || deployment.OperationID != operation.Operation.ID {
		return nil
	}
	result, message, err := s.syncResult(operation)
	if err != nil {
		return err
	}
	deployment.UpdatedAt = s.now().UTC()
	if operation.Operation.Status != "succeeded" || result == nil {
		deployment.Status, deployment.Error = "failed", message
		if deployment.Error == "" {
			deployment.Error = operation.Operation.Error
		}
		return nil
	}
	deployment.Warnings = result.Warnings
	if !result.Supported {
		deployment.Status, deployment.Error = "unsupported", "This Agent does not support the selected native synchronization target."
		return nil
	}
	s.resources.mu.Lock()
	resource, found := s.resources.state.Records[operation.AutoResourceID]
	s.resources.mu.Unlock()
	if !found || resource.Version != deployment.ResourceVersion {
		deployment.Status, deployment.Error = "failed", "The configuration changed during automatic synchronization."
		return nil
	}
	switch operation.Operation.Action {
	case "targets":
		suffix := "-user-skills"
		if configurationCategory(resource) == "mcp" {
			suffix = "-user-mcp"
		}
		for _, target := range result.Targets {
			if strings.HasSuffix(target.ID, suffix) && slices.Contains(target.Scopes, "user") && slices.Contains(target.Kinds, resource.Kind) && resource.Size <= int64(target.MaxBytes) {
				deployment.TargetID = target.ID
				break
			}
		}
		if deployment.TargetID == "" {
			deployment.Status, deployment.Error = "unsupported", "This Agent has no compatible native target for this configuration."
			return nil
		}
		for _, key := range sortedKeys(policy.Deployments) {
			other := policy.Deployments[key]
			if other != deployment && other.MachineID == deployment.MachineID && other.TargetID == deployment.TargetID && other.SharedWithHarnessID == "" {
				deployment.SharedWithHarnessID = other.HarnessID
				deployment.Status, deployment.OperationID, deployment.Error = other.Status, other.OperationID, other.Error
				deployment.RenderedHash = other.RenderedHash
				return nil
			}
		}
		deployment.Status, deployment.OperationID = "pending", ""
	case "preview":
		deployment.PathLabel = result.PathLabel
		if !result.CanApply {
			deployment.Status, deployment.Error = "conflict", "The native target cannot safely apply this preview; synchronize manually to review it."
			return nil
		}
		if result.ResultHash != "" && result.ResultHash == result.CurrentHash {
			deployment.Status, deployment.SyncedVersion, deployment.AppliedHash = "synced", resource.Version, result.CurrentHash
			return nil
		}
		if s.configurationSyncNativeConflict(st, policy, deployment, resource) {
			deployment.Status, deployment.Error = "conflict", "Another automatic configuration manages the same native Skill or MCP name with different content; narrow or disable one policy."
			return nil
		}
		if !result.SafeToAutoApply && result.CurrentHash != "absent" && (deployment.AppliedHash == "" || deployment.AppliedHash != result.CurrentHash) {
			deployment.Status, deployment.Error = "conflict", "The native configuration has unconfirmed local content; review and apply it once manually before automatic updates."
			return nil
		}
		if err := s.queueConfigurationSync(st, policy, deployment, resource, "apply", operation); err != nil {
			if !errors.Is(err, errStateLimit) {
				return err
			}
			deployment.Status, deployment.Error = "failed", "The Controller synchronization queue is full; retry the policy after earlier operations settle."
		}
	case "apply":
		s.advanceNativeSyncBaselines(st, operation, result, deployment.PathLabel, deployment.NativeEntryName)
		deployment.Status, deployment.SyncedVersion, deployment.AppliedHash = "synced", resource.Version, result.AppliedHash
		deployment.LastAppliedOperationID = operation.Operation.ID
	}
	return nil
}

func (s *Server) confirmManualConfigurationSync(st *state, operation *resourceSyncRecord) error {
	if operation == nil || (operation.Operation.Action != "apply" && operation.Operation.Action != "rollback") || operation.Operation.Status != "succeeded" {
		return nil
	}
	result, _, err := s.syncResult(operation)
	if err != nil {
		return err
	}
	if result == nil || !result.Supported {
		return nil
	}
	pathLabel := result.PathLabel
	if pathLabel == "" {
		if preview := st.ResourceSync[operation.Operation.SourceOperationID]; preview != nil {
			previous, _, err := s.syncResult(preview)
			if err != nil {
				return err
			}
			if previous != nil {
				pathLabel = previous.PathLabel
			}
		}
	}
	entryName := ""
	if operation.ResourceKind == "json" && len(operation.EncryptedSnapshot) > 0 {
		content, err := s.store.unseal(operation.EncryptedSnapshot)
		if err != nil {
			return err
		}
		var entry struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(content, &entry) == nil && label(entry.Name, 64) {
			entryName = entry.Name
		}
	}
	s.advanceNativeSyncBaselines(st, operation, result, pathLabel, entryName)
	policy := st.ConfigurationSync[operation.Operation.ResourceID]
	if policy == nil || policy.OwnerID != operation.OwnerID {
		return nil
	}
	key := configurationSyncKey(operation.Operation.MachineID, operation.Operation.HarnessID)
	if policy.Deployments[key] == nil && configurationSyncMatches(policy.Policy, operation.Operation.MachineID, operation.Operation.HarnessID) {
		if len(policy.Deployments) < maximumConfigurationSyncTargets {
			policy.Deployments[key] = &configurationSyncDeployment{ConfigurationSyncDeployment: ConfigurationSyncDeployment{MachineID: operation.Operation.MachineID, HarnessID: operation.Operation.HarnessID, UpdatedAt: s.now().UTC(), ResourceVersion: operation.Operation.ResourceVersion}, InstanceID: operation.InstanceID, PolicyVersion: policy.Policy.Version, NativeEntryName: entryName}
		} else {
			policy.Policy.Error = "The explicit write completed, but this policy already tracks 256 Agent targets; narrow the scope."
		}
	}
	for _, deployment := range policy.Deployments {
		if deployment.MachineID == operation.Operation.MachineID && (deployment.HarnessID == operation.Operation.HarnessID || deployment.TargetID != "" && deployment.TargetID == operation.Operation.TargetID) {
			deployment.SyncedVersion, deployment.AppliedHash = operation.Operation.ResourceVersion, result.AppliedHash
			deployment.TargetID, deployment.PathLabel, deployment.Error = operation.Operation.TargetID, pathLabel, ""
			deployment.OperationID, deployment.UpdatedAt = operation.Operation.ID, s.now().UTC()
			if operation.Operation.Action == "rollback" {
				deployment.ManualPauseVersion = policy.Policy.Version
				deployment.Status, deployment.SyncedVersion, deployment.Error = "conflict", 0, "A manual rollback restored the native configuration; automatic updates are paused until you review and save the policy again."
			} else {
				deployment.ManualPauseVersion = 0
				deployment.LastAppliedOperationID = operation.Operation.ID
				deployment.ResourceVersion, deployment.PolicyVersion, deployment.InstanceID = operation.Operation.ResourceVersion, policy.Policy.Version, operation.InstanceID
				deployment.RenderedHash = operation.snapshotHash()
				deployment.Status = "synced"
			}
		}
	}
	return nil
}

func (s *Server) configurationSyncNativeConflict(st *state, current *configurationSyncRecord, deployment *configurationSyncDeployment, resource personalResource) bool {
	if deployment.PathLabel == "" {
		return false
	}
	for id, policy := range st.ConfigurationSync {
		if id == resource.ID || policy.OwnerID != current.OwnerID || !policy.Policy.AutoSync {
			continue
		}
		for _, other := range policy.Deployments {
			if other.MachineID != deployment.MachineID || other.TargetID != deployment.TargetID || other.PathLabel != deployment.PathLabel {
				continue
			}
			if resource.Kind == "json" && (deployment.NativeEntryName == "" || deployment.NativeEntryName != other.NativeEntryName) {
				continue
			}
			s.resources.mu.Lock()
			otherResource, exists := s.resources.state.Records[id]
			s.resources.mu.Unlock()
			if exists && otherResource.Hash != resource.Hash {
				return true
			}
		}
	}
	return false
}

// A confirmed merge by this Controller can change the complete-file hash while
// preserving other managed MCP entries. Carry that known hash chain forward;
// an external edit still fails because it never matches ExpectedTargetHash.
func (s *Server) advanceNativeSyncBaselines(st *state, operation *resourceSyncRecord, result *HarnessSyncResult, pathLabel, entryName string) {
	if pathLabel == "" || operation.ExpectedTargetHash == "" {
		return
	}
	for _, policy := range st.ConfigurationSync {
		if policy.OwnerID != operation.OwnerID {
			continue
		}
		for _, deployment := range policy.Deployments {
			if deployment.MachineID == operation.Operation.MachineID && deployment.TargetID == operation.Operation.TargetID && deployment.PathLabel == pathLabel && deployment.AppliedHash == operation.ExpectedTargetHash {
				deployment.AppliedHash = result.AppliedHash
				if operation.Operation.Action == "apply" && policy.Policy.ResourceID != operation.Operation.ResourceID && (operation.ResourceKind == "skill" || entryName != "" && entryName == deployment.NativeEntryName) {
					s.resources.mu.Lock()
					resource, exists := s.resources.state.Records[policy.Policy.ResourceID]
					s.resources.mu.Unlock()
					if exists && resource.Hash != operation.ResourceHash {
						deployment.ManualPauseVersion = policy.Policy.Version
						deployment.Status, deployment.SyncedVersion, deployment.Error = "conflict", 0, "Another explicit write changed this managed native Skill or MCP name; review the conflicting configuration."
					}
				}
			}
		}
	}
}

func (s *Server) autoSyncFresh(st *state, operation *resourceSyncRecord) error {
	if operation.AutoResourceID == "" {
		return nil
	}
	policy := st.ConfigurationSync[operation.AutoResourceID]
	if policy == nil || !policy.Policy.AutoSync || policy.Policy.Version != operation.AutoPolicyVersion || policy.OwnerID != operation.OwnerID || !configurationSyncMatches(policy.Policy, operation.Operation.MachineID, operation.Operation.HarnessID) {
		return conflict("The automatic synchronization policy is disabled or changed.")
	}
	return nil
}

func (s *Server) hasConfigurationSync(st *state, machineID string) bool {
	machine := st.Machines[machineID]
	if machine == nil || len(st.ConfigurationSync) == 0 {
		return false
	}
	if !s.resources.mu.TryLock() {
		// The next heartbeat retries convergence without delaying liveness for
		// an unrelated resource upload or download.
		return false
	}
	defer s.resources.mu.Unlock()
	varsVersion := s.resources.state.ConfigVariables[machine.Machine.OwnerID].Version
	targetOrigin := s.automaticConfigurationOrigin(machine.Machine)
	for resourceID, policy := range st.ConfigurationSync {
		if policy.OwnerID != machine.Machine.OwnerID || !policy.Policy.AutoSync {
			continue
		}
		resource, exists := s.resources.state.Records[resourceID]
		for _, harness := range machine.Machine.Harnesses {
			if !configurationSyncMatches(policy.Policy, machineID, harness.ID) {
				continue
			}
			deployment := policy.Deployments[configurationSyncKey(machineID, harness.ID)]
			if deployment == nil {
				if len(policy.Deployments) < maximumConfigurationSyncTargets || policy.Policy.Error == "" {
					return true
				}
				continue
			}
			if deployment.ManualPauseVersion == policy.Policy.Version {
				continue
			}
			if !exists || !configurationSyncSupported(resource) {
				if deployment.Status != "failed" {
					return true
				}
				continue
			}
			if deployment.PolicyVersion != policy.Policy.Version || deployment.ResourceVersion != resource.Version || deployment.InstanceID != machine.Machine.InstanceID || deployment.VariablesVersion != varsVersion || deployment.PlatformOrigin != targetOrigin || deployment.Status == "pending" {
				return true
			}
			if slices.Contains([]string{"discovering", "previewing", "applying"}, deployment.Status) {
				operation := st.ResourceSync[deployment.OperationID]
				if operation == nil || !s.now().Before(operation.Operation.ExpiresAt) || operation.Operation.Status == "failed" {
					return true
				}
			}
		}
	}
	return false
}
