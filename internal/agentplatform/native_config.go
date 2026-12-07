package agentplatform

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

type InspectConfigChoice struct {
	Value       string `json:"value"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}
type InspectConfigOption struct {
	ID           string                `json:"id"`
	Name         string                `json:"name"`
	Category     string                `json:"category,omitempty"`
	Type         string                `json:"type"`
	CurrentValue string                `json:"currentValue"`
	Options      []InspectConfigChoice `json:"options"`
}
type InspectCatalogState struct {
	Activity      string `json:"activity,omitempty"`
	ErrorCode     string `json:"errorCode,omitempty"`
	Revision      uint64 `json:"revision,omitempty"`
	State         string `json:"state"`
	ModelID       string `json:"modelId,omitempty"`
	FetchedAt     string `json:"fetchedAt,omitempty"`
	LastAttemptAt string `json:"lastAttemptAt,omitempty"`
	Error         string `json:"error,omitempty"`
}

type NativeConfigResult struct {
	State         string            `json:"state"`
	ModelID       string            `json:"modelId,omitempty"`
	ConfigOptions map[string]string `json:"configOptions,omitempty"`
}

func validateConfirmedChoices(values map[string]string) error {
	if len(values) > 32 {
		return errors.New("too many confirmed native choices")
	}
	for id, value := range values {
		if !label(id, 256) || !label(value, 256) {
			return errors.New("invalid confirmed native choice")
		}
	}
	return nil
}

func applyNativeConfigResult(session *Session, result *NativeConfigResult, payload map[string]any, ok bool) error {
	if result != nil {
		if ok && result.State == "unknown" {
			return invalid("A successful native configuration ACK cannot claim unknown choices.")
		}
		if result.State != "confirmed" && result.State != "unknown" || !bounded(result.ModelID, 256) || validateConfirmedChoices(result.ConfigOptions) != nil {
			return invalid("Invalid confirmed native configuration result.")
		}
		if result.State == "unknown" && (result.ModelID != "" || len(result.ConfigOptions) > 0) {
			return invalid("Unknown native settings cannot also claim confirmed choices.")
		}
		if result.State == "confirmed" {
			session.ModelID, session.ConfigOptions, session.ConfigState = result.ModelID, result.ConfigOptions, "confirmed"
			return nil
		}
	}
	if ok {
		return confirmNativeMessage(session, payload)
	}
	session.ModelID, session.ConfigOptions, session.ConfigState = "", nil, "unknown"
	if !terminal(session.Status) {
		session.Status = "error"
	}
	return nil
}

func validateConfigSelection(values map[string]string) error {
	if len(values) > 16 {
		return errors.New("native configOptions supports at most 16 selections")
	}
	for id, value := range values {
		if !label(id, 256) || !label(value, 256) {
			return errors.New("native config option IDs and values must be bounded nonempty strings")
		}
	}
	return nil
}

func validateInspectConfigOptions(options []InspectConfigOption) error {
	if len(options) > 32 {
		return errors.New("too many native config options")
	}
	seen := map[string]bool{}
	for _, option := range options {
		if !label(option.ID, 256) || seen[option.ID] || !label(option.Name, 256) || !bounded(option.Category, 128) || option.Type != "select" || !bounded(option.CurrentValue, 256) || len(option.Options) < 1 || len(option.Options) > 4096 {
			return errors.New("invalid native select option")
		}
		seen[option.ID] = true
		values := map[string]bool{}
		for _, choice := range option.Options {
			if !label(choice.Value, 256) || values[choice.Value] || !label(choice.Name, 256) || !bounded(choice.Description, 4096) {
				return errors.New("invalid native select choice")
			}
			values[choice.Value] = true
		}
	}
	return nil
}

func confirmNativeMessage(session *Session, payload map[string]any) error {
	model, _ := payload["modelId"].(string)
	_, hasOptions := payload["configOptions"]
	if model == "" && !hasOptions {
		return nil
	}
	options := map[string]string{}
	if !hasOptions && (model == "" || model == session.ModelID) {
		for id, value := range session.ConfigOptions {
			options[id] = value
		}
	}
	if raw, ok := payload["configOptions"]; ok {
		encoded, err := json.Marshal(raw)
		if err != nil {
			return err
		}
		var choices map[string]string
		if err := strictDecode(encoded, &choices); err != nil {
			return err
		}
		if err := validateConfigSelection(choices); err != nil {
			return err
		}
		for id, value := range choices {
			options[id] = value
		}
	}
	if model != "" {
		session.ModelID = model
	}
	if len(options) == 0 {
		session.ConfigOptions = nil
	} else {
		session.ConfigOptions = options
	}
	session.ConfigState = "confirmed"
	return nil
}

func validateCatalogMetadata(result *InspectResult) error {
	if result.DefaultModelID != "" {
		found := false
		for _, model := range result.Models {
			if model.ID == result.DefaultModelID {
				found = true
				break
			}
		}
		if !found {
			return errors.New("native default model is missing from the catalog")
		}
	}
	if result.HarnessKey != "" {
		protocol, vendor, found := strings.Cut(result.HarnessKey, ":")
		if !found || (protocol != "acp" && protocol != "codex-app-server" && protocol != "pi-rpc") || !safeID(vendor) || len(result.HarnessKey) > 128 {
			return errors.New("invalid native Harness identity")
		}
	}
	if err := validateInspectConfigOptions(result.ConfigOptions); err != nil {
		return err
	}
	for _, model := range result.Models {
		if err := validateInspectConfigOptions(model.ConfigOptions); err != nil {
			return err
		}
	}
	if result.Catalog != nil {
		catalog := result.Catalog
		if catalog.State != "unloaded" && catalog.State != "ready" && catalog.State != "stale" || !bounded(catalog.ModelID, 256) || !bounded(catalog.Error, 4096) {
			return errors.New("invalid native catalog freshness")
		}
		switch catalog.Activity {
		case "", "idle", "refreshing", "awaiting_worker", "awaiting_credentials", "failed":
		default:
			return errors.New("invalid native catalog activity")
		}
		switch catalog.ErrorCode {
		case "", "auth_required", "startup_failed", "timeout", "unsupported", "model_unavailable":
		default:
			return errors.New("invalid native catalog error code")
		}
		if catalog.Revision > maxCatalogRevision {
			return errors.New("native catalog revision exceeds its limit")
		}
		for _, timestamp := range []string{catalog.FetchedAt, catalog.LastAttemptAt} {
			if timestamp != "" {
				if len(timestamp) > 40 {
					return errors.New("invalid native catalog timestamp")
				}
				if _, err := time.Parse(time.RFC3339Nano, timestamp); err != nil {
					return errors.New("invalid native catalog timestamp")
				}
			}
		}
	}
	return nil
}

func (s *Server) cancelInspection(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct{}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	operation := st.Operations[r.PathValue("id")]
	if operation == nil || operation.OwnerID != actor(r).UserID {
		return 0, nil, missing()
	}
	if operation.Operation.Kind == "account" {
		if err := accountInspectionAccess(st, actor(r), operation.Operation.MachineID, operation.Operation.ProjectID); err != nil {
			return 0, nil, err
		}
	}
	if err := s.executionScope(st, actor(r).UserID, operation.Operation.MachineID, operation.Operation.ProjectID, operation.Cwd, false); err != nil {
		return 0, nil, err
	}
	machine := st.Machines[operation.Operation.MachineID]
	if !machine.Machine.SessionConfig {
		return 0, nil, problem(422, "NODE_UPDATE_REQUIRED", "This Node cannot cancel native catalog refreshes; upgrade it first.")
	}
	if operation.Operation.Status != "pending" || !s.now().Before(operation.Operation.ExpiresAt) {
		return 200, map[string]bool{"ok": true, "cancelled": false}, nil
	}
	for _, worker := range st.Machines {
		if lease := worker.CatalogProbeLease; lease != nil && lease.InspectionID == operation.Operation.ID {
			operation.Operation.Status, operation.Operation.Error = "cancelled", "Native catalog refresh was cancelled."
			s.releaseInspectionProbe(st, operation.Operation.ID)
			return 202, map[string]bool{"ok": true, "cancelled": true}, nil
		}
	}
	var instance string
	executionID := operation.Operation.MachineID
	for _, command := range st.Commands {
		if command.Command.ID == operation.Operation.ID {
			instance = command.InstanceID
			executionID = command.Command.MachineID
			break
		}
	}
	machine = st.Machines[executionID]
	if machine == nil || machine.Machine.Revoked || instance == "" || instance != machine.Machine.InstanceID {
		return 0, nil, conflict("The Node instance changed; the old catalog operation is no longer active.")
	}
	if !machine.Machine.SessionConfig {
		return 0, nil, problem(422, "NODE_UPDATE_REQUIRED", "This Node cannot cancel native catalog refreshes; upgrade it first.")
	}
	id, err := newID("cancel_")
	if err != nil {
		return 0, nil, err
	}
	operation.Operation.Status, operation.Operation.Error = "cancelled", "Native catalog refresh was cancelled."
	st.Commands = append(st.Commands, &commandRecord{Command: Command{ID: id, MachineID: machine.Machine.ID, Type: "inspect_cancel", Payload: map[string]any{"inspectionId": operation.Operation.ID}, CreatedAt: s.now().UTC()}, InstanceID: instance})
	s.releaseInspectionProbe(st, operation.Operation.ID)
	return 202, map[string]bool{"ok": true, "cancelled": true}, nil
}
