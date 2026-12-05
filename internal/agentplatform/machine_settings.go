package agentplatform

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"
)

type MachineResources struct {
	CPUModel             string    `json:"cpuModel,omitempty"`
	LogicalCPUCount      int       `json:"logicalCpuCount,omitempty"`
	TotalMemoryBytes     *uint64   `json:"totalMemoryBytes,omitempty"`
	AvailableMemoryBytes *uint64   `json:"availableMemoryBytes,omitempty"`
	SampledAt            time.Time `json:"sampledAt"`
}

type MachineSettingsResult struct {
	Capacity        int   `json:"capacity"`
	SettingsVersion int64 `json:"settingsVersion"`
}

func (result *MachineSettingsResult) UnmarshalJSON(raw []byte) error {
	var input struct {
		Capacity        *int   `json:"capacity"`
		SettingsVersion *int64 `json:"settingsVersion"`
	}
	if err := strictDecode(raw, &input); err != nil {
		return err
	}
	if input.Capacity == nil || input.SettingsVersion == nil {
		return errors.New("confirmed settings require capacity and settingsVersion")
	}
	result.Capacity, result.SettingsVersion = *input.Capacity, *input.SettingsVersion
	return nil
}

type MachineSettingsOperation struct {
	ID                string                 `json:"id"`
	MachineID         string                 `json:"machineId"`
	InstanceID        string                 `json:"instanceId"`
	Status            string                 `json:"status"`
	RequestedCapacity int                    `json:"requestedCapacity"`
	CreatedAt         time.Time              `json:"createdAt"`
	ExpiresAt         time.Time              `json:"expiresAt"`
	Result            *MachineSettingsResult `json:"result,omitempty"`
	Error             string                 `json:"error,omitempty"`
	ErrorCode         string                 `json:"errorCode,omitempty"`
}

type machineSettingsRecord struct {
	Operation        MachineSettingsOperation `json:"operation"`
	OwnerID          string                   `json:"ownerId"`
	ExpectedVersion  int64                    `json:"expectedVersion"`
	PreviousCapacity int                      `json:"previousCapacity"`
}

func validateMachineResources(resources *MachineResources) error {
	if resources == nil {
		return nil
	}
	if resources.SampledAt.IsZero() || !bounded(resources.CPUModel, 256) || resources.CPUModel != "" && !label(resources.CPUModel, 256) || resources.LogicalCPUCount < 0 || resources.LogicalCPUCount > 1<<20 {
		return errors.New("invalid bounded machine resource metadata")
	}
	if resources.TotalMemoryBytes != nil && (*resources.TotalMemoryBytes == 0 || *resources.TotalMemoryBytes > uint64(maximumMachineMetadataVersion)) || resources.AvailableMemoryBytes != nil && (resources.TotalMemoryBytes == nil || *resources.AvailableMemoryBytes > *resources.TotalMemoryBytes) {
		return errors.New("invalid machine memory sample")
	}
	return nil
}

func machineSettingsAccess(st *state, p principal, machineID string) error {
	if p.Legacy || p.CookieToken == "" {
		return problem(403, "ACCOUNT_REQUIRED", "Machine settings require a personal account sign-in.")
	}
	machine := st.Machines[machineID]
	if machine == nil || machine.Machine.OwnerID != p.UserID {
		return missing()
	}
	return nil
}

func (s *Server) updateMachineSettings(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct {
		Capacity           *int   `json:"capacity"`
		ExpectedVersion    *int64 `json:"expectedVersion"`
		ExpectedInstanceID string `json:"expectedInstanceId"`
	}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	if input.Capacity == nil || *input.Capacity < 1 || *input.Capacity > 256 || input.ExpectedVersion == nil || *input.ExpectedVersion < 0 || *input.ExpectedVersion > maximumMachineMetadataVersion || !safeID(input.ExpectedInstanceID) {
		return 0, nil, invalid("Choose capacity 1..256, the current safe settings version and Node instance.")
	}
	if err := machineSettingsAccess(st, actor(r), r.PathValue("id")); err != nil {
		return 0, nil, err
	}
	machine := st.Machines[r.PathValue("id")].Machine
	if !machineOnline(machine, s.now()) {
		return 0, nil, problem(409, "NODE_OFFLINE", "Wait for an online Node before changing its settings.")
	}
	if !machine.MachineSettings {
		return 0, nil, problem(422, "NODE_UPDATE_REQUIRED", "This Node does not support persistent machine settings.")
	}
	if machine.InstanceID != input.ExpectedInstanceID {
		return 0, nil, problem(409, "INSTANCE_CHANGED", "The Node restarted; reload the machine before retrying.")
	}
	if machine.SettingsVersion != *input.ExpectedVersion {
		return 0, nil, problem(409, "SETTINGS_CHANGED", "Settings changed; reload the machine while retaining your edit.")
	}
	if st.MachineSettings == nil {
		st.MachineSettings = map[string]*machineSettingsRecord{}
	}
	now := s.now().UTC()
	for id, record := range st.MachineSettings {
		if !now.Before(record.Operation.ExpiresAt) {
			delete(st.MachineSettings, id)
			for _, command := range st.Commands {
				if command.Command.ID == id {
					command.Retired = true
				}
			}
		} else if record.Operation.MachineID == machine.ID && record.Operation.Status == "pending" {
			return 0, nil, problem(409, "SETTINGS_PENDING", "Wait for this machine's pending setting change to finish.")
		}
	}
	if len(st.MachineSettings) >= 256 || len(st.Commands) >= 100000 {
		return 0, nil, errStateLimit
	}
	id, err := newID("command_")
	if err != nil {
		return 0, nil, err
	}
	op := MachineSettingsOperation{ID: id, MachineID: machine.ID, InstanceID: machine.InstanceID, Status: "pending", RequestedCapacity: *input.Capacity, CreatedAt: now, ExpiresAt: now.Add(time.Minute)}
	st.MachineSettings[id] = &machineSettingsRecord{Operation: op, OwnerID: actor(r).UserID, ExpectedVersion: *input.ExpectedVersion, PreviousCapacity: machine.Capacity}
	payload := map[string]any{"capacity": *input.Capacity, "expectedVersion": *input.ExpectedVersion, "instanceId": machine.InstanceID, "expiresAt": op.ExpiresAt}
	st.Commands = append(st.Commands, &commandRecord{Command: Command{ID: id, MachineID: machine.ID, Type: "machine_settings", Payload: payload, CreatedAt: now}, InstanceID: machine.InstanceID})
	return 202, map[string]any{"operation": op}, nil
}

func (s *Server) getMachineSettings(st *state, r *http.Request, _ []byte) (int, any, error) {
	record := st.MachineSettings[r.PathValue("id")]
	if record == nil || record.OwnerID != actor(r).UserID {
		return 0, nil, missing()
	}
	if err := machineSettingsAccess(st, actor(r), record.Operation.MachineID); err != nil {
		return 0, nil, err
	}
	op := record.Operation
	if op.Status == "pending" && !s.now().Before(op.ExpiresAt) {
		op.Status, op.ErrorCode, op.Error = "expired", "SETTINGS_EXPIRED", "The setting outcome is unconfirmed; reload current Node settings before retrying."
	}
	return 200, map[string]any{"operation": op}, nil
}

func reconcileMachineSettings(st *state, machine Machine, input report, now time.Time) (int, int64, error) {
	if input.SettingsVersion < machine.SettingsVersion {
		return machine.Capacity, machine.SettingsVersion, nil
	}
	if input.SettingsVersion == machine.SettingsVersion && input.SettingsVersion > 0 && input.Capacity != machine.Capacity {
		return 0, 0, problem(409, "SETTINGS_CHANGED", "This settings version reports a different capacity.")
	}
	// A pending mutation is confirmed by its typed command ACK, not an early heartbeat.
	for _, record := range st.MachineSettings {
		if record.Operation.MachineID == machine.ID && record.Operation.InstanceID == input.InstanceID && record.Operation.Status == "pending" && now.Before(record.Operation.ExpiresAt) && input.SettingsVersion > machine.SettingsVersion {
			return machine.Capacity, machine.SettingsVersion, nil
		}
	}
	return input.Capacity, input.SettingsVersion, nil
}

func retireMachineSettings(st *state, machineID, code, message string, now time.Time) {
	for id, record := range st.MachineSettings {
		if record.Operation.MachineID != machineID || record.Operation.Status != "pending" {
			continue
		}
		record.Operation.Status, record.Operation.ErrorCode, record.Operation.Error = "failed", code, message
		if !now.Before(record.Operation.ExpiresAt) {
			expireMachineSettings(&record.Operation)
		}
		for _, command := range st.Commands {
			if command.Command.ID == id {
				command.Retired = true
			}
		}
	}
}

func expireMachineSettings(operation *MachineSettingsOperation) {
	operation.Status, operation.ErrorCode, operation.Error = "expired", "SETTINGS_EXPIRED", "The setting outcome is unconfirmed; reload current Node settings before retrying."
	operation.Result = nil
}

func validSettingsResult(result *MachineSettingsResult) bool {
	return result != nil && result.Capacity >= 1 && result.Capacity <= 256 && result.SettingsVersion >= 0 && result.SettingsVersion <= maximumMachineMetadataVersion
}

func (s *Server) publishMachineSettings(st *state, command *commandRecord, ok bool, result *MachineSettingsResult, code string) error {
	record := st.MachineSettings[command.Command.ID]
	if record == nil || record.Operation.Status != "pending" {
		return nil
	}
	op := &record.Operation
	if !s.now().Before(op.ExpiresAt) {
		expireMachineSettings(op)
		return nil
	}
	if ok {
		if code != "" {
			return invalid("Successful settings cannot carry an error code.")
		}
		expected := record.ExpectedVersion
		if op.RequestedCapacity != record.PreviousCapacity {
			if expected == maximumMachineMetadataVersion {
				return invalid("Settings version cannot wrap.")
			}
			expected++
		}
		if !validSettingsResult(result) || result.Capacity != op.RequestedCapacity || result.SettingsVersion != expected {
			return invalid("The setting result does not match the queued request.")
		}
		machine := &st.Machines[op.MachineID].Machine
		if result.SettingsVersion >= machine.SettingsVersion {
			machine.Capacity, machine.SettingsVersion = result.Capacity, result.SettingsVersion
		}
		op.Status, op.Result = "succeeded", result
	} else {
		if result != nil {
			return invalid("Failed machine settings cannot carry a confirmed result.")
		}
		switch code {
		case "INVALID_SETTINGS", "INSTANCE_CHANGED", "SETTINGS_EXPIRED", "SETTINGS_CHANGED", "SETTINGS_VERSION_EXHAUSTED":
		default:
			code = "NODE_SETTINGS_FAILED"
		}
		op.Status, op.ErrorCode, op.Error = "failed", code, "The Node could not confirm this setting; reload the machine before retrying."
	}
	return nil
}

func validateMachineSettingsState(st state) error {
	if len(st.MachineSettings) > 256 {
		return errors.New("too many machine settings operations")
	}
	for id, record := range st.MachineSettings {
		if record == nil || record.Operation.ID != id || !safeID(id) || st.Users[record.OwnerID] == nil || st.Machines[record.Operation.MachineID] == nil || !safeID(record.Operation.InstanceID) || record.ExpectedVersion < 0 || record.ExpectedVersion > maximumMachineMetadataVersion || record.PreviousCapacity < 1 || record.PreviousCapacity > 256 || record.Operation.RequestedCapacity < 1 || record.Operation.RequestedCapacity > 256 || record.Operation.CreatedAt.IsZero() || !record.Operation.ExpiresAt.After(record.Operation.CreatedAt) {
			return errors.New("invalid machine settings operation")
		}
		switch record.Operation.Status {
		case "pending", "failed", "expired":
			if record.Operation.Result != nil {
				return errors.New("unconfirmed settings result")
			}
		case "succeeded":
			if !validSettingsResult(record.Operation.Result) {
				return errors.New("invalid confirmed settings")
			}
			expected := record.ExpectedVersion
			if record.PreviousCapacity != record.Operation.RequestedCapacity {
				if expected == maximumMachineMetadataVersion {
					return errors.New("overflowed saved settings result")
				}
				expected++
			}
			if record.Operation.Result.Capacity != record.Operation.RequestedCapacity || record.Operation.Result.SettingsVersion != expected {
				return errors.New("saved setting result does not match request")
			}
		default:
			return errors.New("invalid machine settings status")
		}
		if !bounded(record.Operation.Error, 2048) || !bounded(record.Operation.ErrorCode, 128) {
			return errors.New("invalid machine settings error")
		}
	}
	return nil
}

func settingsResultHash(result *MachineSettingsResult, code string) string {
	raw, _ := json.Marshal(struct {
		Result *MachineSettingsResult
		Code   string
	}{result, code})
	return digest(raw)
}
