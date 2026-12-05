package agentplatform

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

func inspectKind(kind string) bool {
	return kind == "catalog" || kind == "native_sessions" || kind == "native_session" || kind == "account"
}
func (s *Server) inspectionRoutes() {
	s.route("POST /api/v1/machines/{id}/harnesses/{harnessId}/inspect", "admin", true, s.inspect)
	s.route("GET /api/v1/operations/{id}", "admin", false, s.getOperation)
	s.route("POST /api/v1/operations/{id}/cancel", "admin", true, s.cancelInspection)
}
func (s *Server) inspect(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct {
		Kind            string `json:"kind"`
		Cwd             string `json:"cwd"`
		ProjectID       string `json:"projectId,omitempty"`
		Cursor          string `json:"cursor,omitempty"`
		NativeSessionID string `json:"nativeSessionId,omitempty"`
		Limit           int    `json:"limit,omitempty"`
		ForceRefresh    bool   `json:"forceRefresh,omitempty"`
		ModelID         string `json:"modelId,omitempty"`
	}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	if !inspectKind(input.Kind) || !bounded(input.Cursor, 4096) || !bounded(input.NativeSessionID, maxNativeSessionIDChars) || (input.Kind == "native_session" && input.NativeSessionID == "") {
		return 0, nil, invalid("Choose a supported inspection kind and bounded cursor/native session ID.")
	}
	if input.Kind != "catalog" && (input.ForceRefresh || input.ModelID != "") || !bounded(input.ModelID, 256) {
		return 0, nil, invalid("Native refresh/model context is only valid for a bounded catalog request.")
	}
	if input.Kind == "account" && (input.ProjectID != "" || input.Cursor != "" || input.NativeSessionID != "" || input.Limit != 0) {
		return 0, nil, invalid("Account inspection accepts only a personal machine scope and cwd.")
	}
	if input.Kind == "account" {
		if err := accountInspectionAccess(st, actor(r), r.PathValue("id"), input.ProjectID); err != nil {
			return 0, nil, err
		}
	}
	if input.Limit == 0 {
		input.Limit = 30
	}
	if input.Limit < 1 || input.Limit > 100 {
		return 0, nil, invalid("Inspection limit must be 1..100.")
	}
	m := st.Machines[r.PathValue("id")]
	if m == nil {
		return 0, nil, missing()
	}
	if !s.machineAvailable(st, m.Machine) {
		return 0, nil, conflict("Wait for this machine to come online before inspecting its Harness.")
	}
	if (input.ForceRefresh || input.ModelID != "") && !m.Machine.SessionConfig {
		return 0, nil, problem(422, "NODE_UPDATE_REQUIRED", "Update this Node before refreshing model-scoped native options.")
	}
	h, ok := findHarness(m.Machine, r.PathValue("harnessId"))
	if !ok || !h.Available {
		return 0, nil, problem(422, "HARNESS_UNAVAILABLE", "This Harness is unavailable.")
	}
	if !h.Capabilities.Inspect {
		return 0, nil, problem(422, "UNSUPPORTED", "This Node/Harness does not support public inspection; update or choose another Harness.")
	}
	providerCursor := ""
	if input.Cursor != "" {
		previous := st.Operations[strings.TrimPrefix(input.Cursor, "cursor_")]
		if !strings.HasPrefix(input.Cursor, "cursor_") || previous == nil || previous.OwnerID != actor(r).UserID || previous.Operation.MachineID != m.Machine.ID || previous.Operation.HarnessID != h.ID || previous.Operation.ProjectID != input.ProjectID || previous.Operation.Kind != input.Kind || !sameDirectory(previous.Cwd, input.Cwd, m.Machine) || !s.now().Before(previous.Operation.ExpiresAt) || len(previous.CursorCipher) == 0 {
			return 0, nil, invalid("This inspection cursor expired or belongs to another scope; refresh the list.")
		}
		decoded, err := s.store.unseal(previous.CursorCipher)
		if err != nil {
			return 0, nil, problem(500, "CURSOR_UNAVAILABLE", "The saved inspection cursor cannot be decoded; refresh the list.")
		}
		providerCursor = string(decoded)
	}
	now := s.now().UTC()
	machinePending, actorPending := 0, 0
	for id, op := range st.Operations {
		if !now.Before(op.Operation.ExpiresAt) {
			delete(st.Operations, id)
			for _, command := range st.Commands {
				if command.Command.ID == id {
					command.Retired = true
				}
			}
			continue
		}
		if op.Operation.Status == "pending" && op.Operation.MachineID == m.Machine.ID {
			machinePending++
			if op.OwnerID == actor(r).UserID {
				actorPending++
			}
		}
	}
	if len(st.Operations) >= 256 || len(st.Commands) >= 100000 {
		return 0, nil, errStateLimit
	}
	if machinePending >= 4 || actorPending >= 2 {
		return 0, nil, problem(429, "INSPECTION_BUSY", "Wait for pending inspections to complete before refreshing.")
	}
	id, err := newID("command_")
	if err != nil {
		return 0, nil, err
	}
	payload := map[string]any{"harnessId": h.ID, "cwd": input.Cwd, "kind": input.Kind}
	if input.Kind != "account" {
		payload["limit"] = input.Limit
	}
	if input.ForceRefresh {
		payload["forceRefresh"] = true
	}
	if input.ModelID != "" {
		payload["modelId"] = input.ModelID
	}
	if input.ProjectID != "" {
		payload["projectId"] = input.ProjectID
		payload["scopeCwd"] = projectScopeCwd(st, m.Machine.ID, input.ProjectID, input.Cwd)
	}
	if providerCursor != "" {
		payload["cursor"] = providerCursor
	}
	if input.NativeSessionID != "" {
		payload["nativeSessionId"] = input.NativeSessionID
	}
	op := Operation{ID: id, MachineID: m.Machine.ID, HarnessID: h.ID, ProjectID: input.ProjectID, Kind: input.Kind, Status: "pending", CreatedAt: now, ExpiresAt: now.Add(time.Minute)}
	if input.Kind == "catalog" && input.ForceRefresh {
		op.ExpiresAt = now.Add(210 * time.Second)
	}
	st.Operations[id] = &operationRecord{Operation: op, OwnerID: actor(r).UserID, Cwd: input.Cwd}
	executor := m
	if m.Machine.Kind == "kubernetes_cluster" {
		executor = s.clusterQueryWorker(st, m.Machine.ID, input.Cwd)
		if executor == nil {
			if input.Kind != "catalog" {
				return 0, nil, conflict("No cluster Worker is online for native history/account inspection.")
			}
			result := m.ClusterCatalog[h.ID]
			if result == nil {
				result = &InspectResult{Kind: "catalog", Capabilities: InspectCapabilities{Models: true, Skills: true, Commands: true, ModelSelection: true}, Models: []InspectModel{}, Warnings: []string{"集群当前无在线 Worker；模型目录将在 Worker 就绪后刷新。"}}
			}
			op.Status = "succeeded"
			op.Result = result
			st.Operations[id].Operation = op
			return 200, map[string]any{"operation": op}, nil
		}
	}
	st.Commands = append(st.Commands, &commandRecord{Command: Command{ID: id, MachineID: executor.Machine.ID, SessionID: "", Type: "inspect", Payload: payload, CreatedAt: now}, InstanceID: executor.Machine.InstanceID})
	return 202, map[string]any{"operation": op}, nil
}
func (s *Server) getOperation(st *state, r *http.Request, _ []byte) (int, any, error) {
	record := st.Operations[r.PathValue("id")]
	if record == nil || record.OwnerID != actor(r).UserID {
		return 0, nil, missing()
	}
	if record.Operation.Kind == "account" {
		if err := accountInspectionAccess(st, actor(r), record.Operation.MachineID, record.Operation.ProjectID); err != nil {
			return 0, nil, err
		}
	}
	if err := s.executionScope(st, actor(r).UserID, record.Operation.MachineID, record.Operation.ProjectID, record.Cwd, false); err != nil {
		return 0, nil, err
	}
	op := record.Operation
	if !s.now().Before(op.ExpiresAt) {
		op.Status = "expired"
		op.Result = nil
		op.Error = "This inspection expired; refresh to request a new one."
	} else if op.Result != nil {
		result, err := s.visibleNativeHistory(st, record, *op.Result)
		if err != nil {
			return 0, nil, err
		}
		op.Result = &result
	}
	return 200, op, nil
}
func validateInspection(kind string, result *InspectResult) error {
	if result != nil {
		if err := validateCatalogMetadata(result); err != nil {
			return err
		}
	}
	if result == nil || result.Kind != kind || !inspectKind(kind) {
		return errors.New("invalid inspection result kind")
	}
	if err := validateAccountInspection(kind, result); err != nil {
		return err
	}
	if !result.Capabilities.Account && !result.Capabilities.Models && !result.Capabilities.Skills && !result.Capabilities.Commands && !result.Capabilities.NativeSessions && !result.Capabilities.NativeHistory && !result.Capabilities.ModelSelection && len(result.Warnings) == 0 {
		return errors.New("unsupported inspection requires an explicit warning")
	}
	if kind == "native_session" && result.Capabilities.NativeHistory && result.NativeSession == nil {
		return errors.New("native history capability requires a session detail result")
	}
	if kind == "catalog" && (len(result.NativeSessions) > 0 || result.NativeSession != nil) || kind == "native_sessions" && (len(result.Models) > 0 || len(result.Tokens) > 0 || result.NativeSession != nil) || kind == "native_session" && (len(result.Models) > 0 || len(result.Tokens) > 0 || len(result.NativeSessions) > 0) {
		return errors.New("inspection result contains fields from a different query kind")
	}
	encoded, err := json.Marshal(result)
	if err != nil || len(encoded) > 128<<10 {
		return errors.New("inspection result exceeds 128 KiB")
	}
	if len(result.Models) > 4096 || len(result.Tokens) > 500 || len(result.NativeSessions) > 100 || len(result.Warnings) > 20 || !bounded(result.NextCursor, 4096) {
		return errors.New("inspection result exceeds collection limits")
	}
	for _, m := range result.Models {
		if !label(m.ID, 256) || !label(m.Name, 256) || !bounded(m.Description, 4096) {
			return errors.New("invalid model catalog item")
		}
	}
	for _, t := range result.Tokens {
		if !label(t.ID, 256) || !label(t.Name, 256) || !label(t.InsertText, 4096) || !label(t.Prefix, 16) || !bounded(t.Description, 4096) || (t.Kind != "skill" && t.Kind != "command" && t.Kind != "mention") {
			return errors.New("invalid native token catalog item")
		}
	}
	for _, warning := range result.Warnings {
		if !bounded(warning, 4096) {
			return errors.New("inspection warning is too long")
		}
	}
	for _, session := range result.NativeSessions {
		if !label(session.ID, maxNativeSessionIDChars) || !bounded(session.Title, 1024) || !label(session.Cwd, 4096) || !bounded(session.UpdatedAt, 128) {
			return errors.New("invalid native session catalog item")
		}
	}
	if detail := result.NativeSession; detail != nil {
		if !label(detail.ID, maxNativeSessionIDChars) || !label(detail.Cwd, 4096) || !bounded(detail.Title, 1024) || !bounded(detail.UpdatedAt, 128) || len(detail.Messages) > 1000 {
			return errors.New("invalid native session detail")
		}
		for _, m := range detail.Messages {
			if (m.Role != "user" && m.Role != "assistant") || !bounded(m.Text, 100000) {
				return errors.New("invalid native transcript item")
			}
		}
	}
	return nil
}

func (s *Server) publishInspection(st *state, op *operationRecord, data *InspectResult) error {
	if op.Operation.Kind == "account" && !ownedAccountMachine(st, op.OwnerID, op.Operation.MachineID, op.Operation.ProjectID) {
		op.Operation.Status, op.Operation.Error = "failed", "Private machine-account access changed while inspection was pending."
		return nil
	}
	if err := s.executionScope(st, op.OwnerID, op.Operation.MachineID, op.Operation.ProjectID, op.Cwd, false); err != nil {
		op.Operation.Status = "failed"
		op.Operation.Error = "Account or project access changed while inspection was pending."
		return nil
	}
	filtered := *data
	if data.NativeSession != nil {
		copy := *data.NativeSession
		if copy.Messages == nil {
			copy.Messages = []NativeMessage{}
		}
		filtered.NativeSession = &copy
	}
	filtered, err := s.visibleNativeHistory(st, op, filtered)
	if err != nil {
		op.Operation.Status = "failed"
		op.Operation.Error = "This native history is no longer visible."
		return nil
	}
	if data.NextCursor != "" {
		encrypted, err := s.store.seal([]byte(data.NextCursor))
		if err != nil {
			return err
		}
		op.CursorCipher = encrypted
		filtered.NextCursor = "cursor_" + op.Operation.ID
	}
	op.Operation.Status = "succeeded"
	op.Operation.Result = &filtered
	return nil
}
func (s *Server) visibleNativeHistory(st *state, op *operationRecord, result InspectResult) (InspectResult, error) {
	allowed := func(id string) bool {
		return s.nativeHistoryAccess(st, op.OwnerID, op.Operation.MachineID, op.Operation.HarnessID, op.Operation.ProjectID, id, false) == nil
	}
	if result.Kind == "native_sessions" {
		items := []NativeSession{}
		for _, native := range result.NativeSessions {
			if allowed(native.ID) {
				items = append(items, native)
			}
		}
		result.NativeSessions = items
		if st.Machines[op.Operation.MachineID].Machine.OwnerID != op.OwnerID {
			result.Warnings = []string{"Only your sessions and live project shares are shown on this machine."}
		}
	}
	if result.NativeSession != nil && !allowed(result.NativeSession.ID) {
		return result, missing()
	}
	return result, nil
}

func validateInspectionScope(st *state, op *operationRecord, data *InspectResult) error {
	m := st.Machines[op.Operation.MachineID].Machine
	admitted := func(cwd string) bool {
		if op.Operation.ProjectID != "" {
			return sameDirectory(cwd, op.Cwd, m)
		}
		scope := m
		scope.Roots = []string{op.Cwd}
		return pathAllowed(cwd, scope)
	}
	for _, native := range data.NativeSessions {
		if !admitted(native.Cwd) {
			return invalid("Node returned native sessions outside the requested directory.")
		}
	}
	if data.NativeSession != nil {
		if !admitted(data.NativeSession.Cwd) {
			return invalid("Node returned native history outside the requested directory.")
		}
		for _, command := range st.Commands {
			if command.Command.ID == op.Operation.ID {
				requested, _ := command.Command.Payload["nativeSessionId"].(string)
				if requested != "" && requested != data.NativeSession.ID {
					return invalid("Node returned a different native session.")
				}
				break
			}
		}
	}
	return nil
}
