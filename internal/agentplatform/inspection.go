package agentplatform

import (
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strings"
	"time"
)

func inspectKind(kind string) bool {
	return kind == "catalog" || kind == "native_sessions" || kind == "native_session" || kind == "account"
}
func validCatalogModelID(id string) bool {
	return id == "" || len(id) <= 256 && label(id, 256)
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
		RefreshPolicy   string `json:"refreshPolicy,omitempty"`
		SessionID       string `json:"sessionId,omitempty"`
		WarmCluster     bool   `json:"warmCluster,omitempty"`
		ForceRefresh    bool   `json:"forceRefresh,omitempty"`
		ModelID         string `json:"modelId,omitempty"`
	}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	if !inspectKind(input.Kind) || !bounded(input.Cursor, 4096) || !bounded(input.NativeSessionID, maxNativeSessionIDChars) || (input.Kind == "native_session" && input.NativeSessionID == "") {
		return 0, nil, invalid("Choose a supported inspection kind and bounded cursor/native session ID.")
	}
	if input.Kind != "catalog" && (input.ForceRefresh || input.ModelID != "" || input.RefreshPolicy != "" || input.SessionID != "" || input.WarmCluster) || input.SessionID != "" && !safeID(input.SessionID) {
		return 0, nil, invalid("Native refresh/model context is only valid for a bounded catalog request.")
	}
	if !validCatalogModelID(input.ModelID) {
		return 0, nil, invalid("modelId must be non-blank, at most 256 bytes, and contain no control characters.")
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
	if input.WarmCluster && (m.Machine.Kind != "kubernetes_cluster" || m.Machine.OwnerID != actor(r).UserID) {
		return 0, nil, problem(403, "CATALOG_WARMUP_FORBIDDEN", "Only the cluster owner can warm a dynamic cluster.")
	}
	if input.RefreshPolicy == "" {
		input.RefreshPolicy = "auto"
		if input.ForceRefresh {
			input.RefreshPolicy = "force"
		}
	}
	if input.RefreshPolicy != "auto" && input.RefreshPolicy != "force" {
		return 0, nil, invalid("refreshPolicy must be auto or force.")
	}
	if err := s.executionScope(st, actor(r).UserID, m.Machine.ID, input.ProjectID, input.Cwd, false); err != nil {
		return 0, nil, err
	}
	if input.Kind == "catalog" && (input.RefreshPolicy == "force" || input.ModelID != "" || input.SessionID != "") && !m.Machine.SessionConfig {
		return 0, nil, problem(422, "NODE_UPDATE_REQUIRED", "Update this Node before refreshing model-scoped native options.")
	}
	if m.Machine.Revoked || input.Kind != "catalog" && !s.machineAvailable(st, m.Machine) {
		return 0, nil, conflict("Wait for this machine to come online before inspecting its Harness.")
	}
	h, ok := findHarness(m.Machine, r.PathValue("harnessId"))
	if !ok || !h.Available {
		return 0, nil, problem(422, "HARNESS_UNAVAILABLE", "This Harness is unavailable.")
	}
	if !h.Capabilities.Inspect {
		return 0, nil, problem(422, "UNSUPPORTED", "This Node/Harness does not support public inspection; update or choose another Harness.")
	}
	if input.SessionID != "" && !s.catalogSessionAccess(st, actor(r).UserID, m.Machine.ID, h.ID, input.ProjectID, input.Cwd, input.SessionID) {
		return 0, nil, missing()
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
	s.expireCatalogProbes(st)
	forceRequested := input.RefreshPolicy == "force"
	envGen := catalogGeneration(st, m.Machine.ID, h.ID)
	var reusable *operationRecord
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
				if input.Kind == "catalog" && op.Operation.Kind == input.Kind && op.Operation.HarnessID == h.ID &&
					op.Operation.ProjectID == input.ProjectID && op.CatalogModelID == input.ModelID && op.CatalogSessionID == input.SessionID &&
					sameDirectory(op.Cwd, input.Cwd, m.Machine) && op.CatalogGen == envGen &&
					(!forceRequested || op.CatalogForce) && (!input.WarmCluster || op.CatalogWarmCluster) &&
					(reusable == nil || op.CatalogSeq > reusable.CatalogSeq) {
					reusable = op
				}
				actorPending++
			}
		}
	}
	if reusable != nil {
		return 202, map[string]any{"operation": reusable.Operation}, nil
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
	record := &operationRecord{Operation: op, OwnerID: actor(r).UserID, Cwd: input.Cwd, CatalogModelID: input.ModelID, CatalogSessionID: input.SessionID}
	executor := m
	if input.Kind == "catalog" {
		cached := st.CatalogRecords[catalogKey(m.Machine.ID, h.ID)]
		if cached != nil {
			record.CatalogRevision = cached.Revision
		}
		session := st.Sessions[input.SessionID]
		live := s.liveCatalogSession(st, session)
		valid := cached != nil && cached.Snapshot != nil && !cached.Invalidated
		modelMissing := true
		if valid {
			_, loaded := catalogModelOptions(cached.Snapshot, input.ModelID)
			modelMissing = input.ModelID != "" && !loaded
		}
		finish := func(activity, warning string, scoped *InspectResult) (int, any, error) {
			if input.ModelID != "" && modelMissing && activity == "awaiting_worker" {
				warning += " 该模型的思考强度设置尚未读取，可先用模型默认设置发送。"
			} else if input.ModelID != "" && modelMissing && activity == "awaiting_credentials" {
				warning = "该模型的思考强度设置等待 Worker 凭据就绪，可先用模型默认设置发送。"
			}
			op.Status, op.Result = "succeeded", projectCatalog(cached, input.ModelID, activity, warning)
			if scoped != nil {
				withTokens := *op.Result
				withTokens.Tokens = scoped.Tokens
				withTokens.Capabilities.Skills = scoped.Capabilities.Skills
				withTokens.Capabilities.Commands = scoped.Capabilities.Commands
				if validateInspection("catalog", &withTokens) == nil {
					op.Result = &withTokens
				} else {
					op.Result.Warnings = []string{"Local skills and commands were omitted because the combined catalog exceeds 128 KiB."}
					boundCatalogProjection(op.Result)
				}
			}
			record.CatalogSeq = 0
			record.Operation = op
			st.Operations[id] = record
			return 200, map[string]any{"operation": op}, nil
		}
		if st.CatalogSeq == math.MaxUint64 {
			return 0, nil, errStateLimit
		}
		st.CatalogSeq++
		record.CatalogSeq = st.CatalogSeq
		force := forceRequested
		record.CatalogForce, record.CatalogGen, record.CatalogWarmCluster = forceRequested, envGen, input.WarmCluster
		var scoped *InspectResult
		needsLocal := m.Machine.Kind != "kubernetes_cluster" && s.machineAvailable(st, m.Machine) && input.ModelID == ""
		if !force && needsLocal && valid && !live {
			scoped = s.scopedCatalogTokens(st, record)
			needsLocal = scoped == nil
		}
		if !force && valid && !modelMissing && !live && !needsLocal {
			return finish("idle", "", scoped)
		}
		if m.Machine.Kind == "kubernetes_cluster" {
			var sessionWorker bool
			executor, sessionWorker = s.catalogQueryWorker(st, m, h, input.ProjectID, input.SessionID)
			if executor == nil {
				online := s.clusterHasOnlineWorker(st, m.Machine.ID)
				if !online {
					if input.WarmCluster {
						until := now.Add(2 * time.Minute)
						m.CatalogWarmupUntil = &until
						s.triggerClusterReconcile(m.Machine.ID)
						return finish("awaiting_worker", "正在拉起弹性 Worker 预热模型目录，就绪后将自动加载。", nil)
					}
					if m.Machine.OwnerID == record.OwnerID {
						return finish("awaiting_worker", "集群当前无在线 Worker，可直接以原生默认模型发送，或点击「加载模型」预热。", nil)
					}
					return finish("awaiting_worker", "集群当前无在线 Worker，可直接以原生默认模型发送，等待 Worker 就绪后将自动加载。", nil)
				}
				if m.Machine.OwnerID == record.OwnerID {
					op.ExpiresAt = now.Add(210 * time.Second)
					record.Operation = op
					payload["forceRefresh"] = true
					leased, err := s.startCatalogProbe(st, m, h, record, payload)
					if err != nil {
						return 0, nil, err
					}
					if leased {
						return 202, map[string]any{"operation": op}, nil
					}
				}
				return finish("awaiting_credentials", "集群暂无凭据就绪的 Worker，可直接以原生默认模型发送。", nil)
			}
			force = force || !sessionWorker
			live = live && executionMachineID(session) == executor.Machine.ID
		} else {
			if !s.machineAvailable(st, m.Machine) {
				if cached != nil && cached.Snapshot != nil {
					return finish("awaiting_worker", "机器离线，暂时显示上次加载的模型目录。", nil)
				}
				return 0, nil, conflict("Wait for this machine to come online before inspecting its Harness.")
			}
			force = force || !live && (!needsLocal || cached == nil || cached.Snapshot == nil)
		}
		if !force && executor.Machine.CatalogProbe {
			payload["allowColdProbe"] = true
			if live {
				payload["sessionId"] = input.SessionID
				record.CatalogOpenID = session.CatalogOpenID
			}
		} else if !force && executor.Machine.SessionConfig {
			// Legacy Nodes (pre-catalogProbe) reject allowColdProbe/sessionId via
			// DisallowUnknownFields; fall back to forceRefresh when no snapshot is
			// cached or model settings are requested, and plain local inspect otherwise.
			if cached == nil || cached.Snapshot == nil || input.ModelID != "" {
				force = true
			}
		}
		if executor.Machine.SessionConfig {
			op.ExpiresAt = now.Add(210 * time.Second)
		}
		if force && executor.Machine.SessionConfig {
			payload["forceRefresh"] = true
			op.ExpiresAt = now.Add(210 * time.Second)
		}
	} else if m.Machine.Kind == "kubernetes_cluster" {
		executor = s.clusterQueryWorker(st, m.Machine.ID, input.Cwd)
		if executor == nil {
			return 0, nil, conflict("No cluster Worker is online for native history/account inspection.")
		}
	}
	record.Operation = op
	st.Operations[id] = record
	st.Commands = append(st.Commands, &commandRecord{Command: Command{ID: id, MachineID: executor.Machine.ID, Type: "inspect", Payload: payload, CreatedAt: now}, InstanceID: executor.Machine.InstanceID})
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
	if record.CatalogSessionID != "" && !s.catalogSessionAccess(st, record.OwnerID, record.Operation.MachineID, record.Operation.HarnessID, record.Operation.ProjectID, record.Cwd, record.CatalogSessionID) {
		return 0, nil, missing()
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

var errInspectionSize = errors.New("inspection result exceeds 128 KiB")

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
		return errInspectionSize
	}
	if len(result.Models) > 4096 || len(result.Tokens) > 500 || len(result.NativeSessions) > 100 || len(result.Warnings) > 20 || !bounded(result.NextCursor, 4096) {
		return errors.New("inspection result exceeds collection limits")
	}
	modelIDs := make(map[string]bool, len(result.Models))
	for _, m := range result.Models {
		if modelIDs[m.ID] || !label(m.ID, 256) || !label(m.Name, 256) || !bounded(m.Description, 4096) {
			return errors.New("invalid or duplicate model catalog item")
		}
		modelIDs[m.ID] = true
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

func (s *Server) inspectionPublicationAllowed(st *state, op *operationRecord) bool {
	if err := s.executionScope(st, op.OwnerID, op.Operation.MachineID, op.Operation.ProjectID, op.Cwd, false); err != nil ||
		op.CatalogSessionID != "" && !s.catalogSessionAccess(st, op.OwnerID, op.Operation.MachineID, op.Operation.HarnessID, op.Operation.ProjectID, op.Cwd, op.CatalogSessionID) {
		op.Operation.Status, op.Operation.Error = "failed", "Account, session or project access changed while inspection was pending."
		return false
	}
	return true
}

func (s *Server) publishInspection(st *state, op *operationRecord, data *InspectResult) error {
	if op.Operation.Kind == "account" && !ownedAccountMachine(st, op.OwnerID, op.Operation.MachineID, op.Operation.ProjectID) {
		op.Operation.Status, op.Operation.Error = "failed", "Private machine-account access changed while inspection was pending."
		return nil
	}
	if !s.inspectionPublicationAllowed(st, op) {
		return nil
	}
	if err := validateInspectionScope(st, op, data); err != nil {
		return err
	}
	// Older Controllers accepted whitespace-only IDs in queued operations.
	// Acknowledge those commands without publishing optional catalog data.
	if op.Operation.Kind == "catalog" && !validCatalogModelID(op.CatalogModelID) {
		op.Operation.Status, op.Operation.Error = "failed", "The inspection was queued with an invalid modelId."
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
	if catalogReady(data) && op.CatalogModelID == "" && op.CatalogSessionID == "" {
		op.CatalogDirectoryRead = true
	}
	if op.Operation.Kind == "catalog" && data.Catalog != nil {
		key := catalogKey(op.Operation.MachineID, op.Operation.HarnessID)
		previous := st.CatalogRecords[key]
		sameEnvironment := op.CatalogGen == catalogGeneration(st, op.Operation.MachineID, op.Operation.HarnessID)
		if op.CatalogOpenID != "" {
			session := st.Sessions[op.CatalogSessionID]
			sameEnvironment = sameEnvironment && session != nil && session.CatalogOpenID == op.CatalogOpenID && session.CatalogGen == op.CatalogGen
		}
		if previous != nil {
			lastSeq := previous.LastBaseSeq
			if op.CatalogModelID != "" {
				lastSeq = previous.LastModelSeq[op.CatalogModelID]
			}
			sameEnvironment = sameEnvironment && op.CatalogSeq >= lastSeq
		}
		canSave := sameEnvironment && (op.CatalogSessionID == "" || op.CatalogForce || shouldSaveSessionCatalog(previous, op.CatalogModelID, data))
		// A lightweight directory read must not silently clear a failed
		// explicit refresh by replaying a still-fresh Node cache.
		if refresh := catalogRefreshFor(previous, op.CatalogModelID); !op.CatalogForce && refresh != nil && !previous.Invalidated &&
			!newerCatalogAttempt(data.Catalog.LastAttemptAt, refresh.LastAttemptAt) {
			canSave = false
		}
		if canSave {
			if err := s.saveCatalogResult(st, op.Operation.MachineID, op.Operation.HarnessID, op.CatalogModelID, data, op.CatalogSeq); err != nil && !errors.Is(err, errStateLimit) {
				return err
			}
		}
		current := st.CatalogRecords[key]
		if data.Catalog.State != "ready" || !data.Capabilities.Models || len(data.Models) == 0 {
			warning := data.Catalog.Error
			if warning == "" && len(data.Warnings) > 0 {
				warning = data.Warnings[0]
			}
			if warning == "" {
				warning = "The Harness did not provide a fresh model catalog."
			}
			op.Operation.Result = projectCatalog(current, op.CatalogModelID, "failed", warning)
		} else {
			meta := *data.Catalog
			meta.Activity = "idle"
			if current != nil {
				meta.Revision = current.Revision
				if current.Invalidated {
					meta.State = "stale"
				}
			}
			if catalogRefreshFor(current, op.CatalogModelID) != nil {
				projection := projectCatalog(current, op.CatalogModelID, "failed", "")
				meta = *projection.Catalog
			}
			filtered.Catalog = &meta
			boundCatalogProjection(&filtered)
		}
	}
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

func (s *Server) scopedCatalogTokens(st *state, requested *operationRecord) *InspectResult {
	var latest *operationRecord
	for _, op := range st.Operations {
		o := op.Operation
		target := requested.Operation
		if o.Kind != "catalog" || o.Status != "succeeded" || o.Result == nil || o.Result.Catalog == nil ||
			o.MachineID != target.MachineID || o.HarnessID != target.HarnessID || o.ProjectID != target.ProjectID ||
			op.OwnerID != requested.OwnerID || op.CatalogModelID != "" || op.CatalogSessionID != "" || op.CatalogGen != requested.CatalogGen ||
			!s.now().Before(o.ExpiresAt) || !sameDirectory(op.Cwd, requested.Cwd, st.Machines[o.MachineID].Machine) {
			continue
		}
		// Cached projections alone do not establish that directory metadata was read.
		if !op.CatalogDirectoryRead {
			continue
		}
		if latest == nil || o.CreatedAt.After(latest.Operation.CreatedAt) {
			latest = op
		}
	}
	if latest == nil {
		return nil
	}
	return latest.Operation.Result
}

func newerCatalogAttempt(attempt, previous string) bool {
	current, err := time.Parse(time.RFC3339Nano, attempt)
	prior, priorErr := time.Parse(time.RFC3339Nano, previous)
	return err == nil && (priorErr != nil || current.After(prior))
}
