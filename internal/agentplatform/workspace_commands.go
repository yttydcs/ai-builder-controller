package agentplatform

import (
	"encoding/json"
	"net/http"
	"net/url"
	"time"
)

type workspaceTicket struct {
	CommandID string `json:"workspaceCommandId"`
}

func workspaceCommandType(kind string) bool {
	switch kind {
	case "workspace_prepare", "workspace_derive", "workspace_delete", "workspace_diff", "workspace_merge_back":
		return true
	}
	return false
}

func workspacePending(c *commandRecord) bool {
	return workspaceCommandType(c.Command.Type) && c.Result == nil && !c.Retired
}

func workspaceCommandPending(st *state, id string) bool {
	if id == "" {
		return false
	}
	for _, c := range st.Commands {
		if workspacePending(c) && c.Command.Type != "workspace_diff" && (c.WorkspaceID == id || c.WorkspaceParentID == id) {
			return true
		}
	}
	return false
}

func (s *Server) queueWorkspace(st *state, w *workspaceRecord, kind string, payload map[string]any) (int, any, error) {
	var dependsOn string
	var err error
	switch kind {
	case "workspace_diff", "workspace_merge_back":
		dependsOn, err = s.ensureWorkspaceRebuild(st, w)
	case "workspace_derive":
		dependsOn, err = s.ensureWorkspaceRebuild(st, workspaceByID(st, w.Workspace.ParentWorkspaceID))
	}
	if err != nil {
		return 0, nil, err
	}
	return s.queueWorkspaceCommand(st, w, kind, payload, dependsOn)
}

func (s *Server) queueWorkspaceCommand(st *state, w *workspaceRecord, kind string, payload map[string]any, dependsOn string) (int, any, error) {
	logical := st.Machines[w.Workspace.MachineID]
	if logical == nil || logical.Machine.Revoked {
		return 0, nil, missing()
	}
	if !s.machineAvailable(st, logical.Machine) {
		return 0, nil, conflict("The workspace machine is offline.")
	}
	target := logical
	if logical.Machine.Kind == "kubernetes_cluster" && dependsOn == "" {
		workerID := workspaceBoundWorker(st, w)
		if workerID != "" {
			target = st.Machines[workerID]
			if target == nil || !machineOnline(target.Machine, s.now()) {
				return 0, nil, problem(409, "WORKSPACE_WORKER_UNAVAILABLE", "The workspace was stored on a Worker that is currently unavailable.")
			}
		} else {
			target = s.workspaceClusterWorker(st, logical.Machine.ID)
			if target == nil {
				target = logical
			}
		}
	}
	if target != logical || logical.Machine.Kind != "kubernetes_cluster" {
		if !target.Machine.WorkspaceRuntime {
			return 0, nil, problem(422, "NODE_UPDATE_REQUIRED", "Update the Node or Worker to run workspace operations.")
		}
	}
	if kind == "workspace_diff" {
		for _, c := range st.Commands {
			if workspacePending(c) && c.Command.Type == kind && c.WorkspaceID == w.Workspace.ID {
				return 202, workspaceTicket{c.Command.ID}, nil
			}
		}
		// Diff results are live queries and do not need historic copies in state.
		kept := st.Commands[:0]
		for _, c := range st.Commands {
			if c.Command.Type == "workspace_diff" && !workspacePending(c) && s.now().Sub(c.Command.CreatedAt) > 2*time.Minute {
				continue
			}
			kept = append(kept, c)
		}
		st.Commands = kept
	}
	payload["workspace"] = w.Workspace
	record := &sessionRecord{Session: Session{MachineID: logical.Machine.ID}, InstanceID: target.Machine.InstanceID}
	if target != logical {
		record.WorkerMachineID = target.Machine.ID
	}
	command, err := s.queue(st, record, kind, payload)
	if err != nil {
		return 0, nil, err
	}
	c := st.Commands[len(st.Commands)-1]
	c.WorkspaceID, c.WorkspaceParentID, c.WorkspaceMachineID = w.Workspace.ID, w.Workspace.ParentWorkspaceID, logical.Machine.ID
	c.WorkspaceDependsOn = dependsOn
	if kind == "workspace_prepare" || kind == "workspace_derive" || kind == "workspace_delete" {
		w.PendingCommandID = command.ID
	}
	if logical.Machine.Kind == "kubernetes_cluster" {
		if target != logical {
			pinWorkspaceWorker(st, c, target.Machine.ID)
			target.LastActiveAt = s.now().UTC()
		}
		s.triggerClusterReconcile(logical.Machine.ID)
	}
	return 202, workspaceTicket{command.ID}, nil
}

func (s *Server) workspaceClusterWorker(st *state, cluster string) *machineRecord {
	var best *machineRecord
	load := 0
	for _, id := range sortedKeys(st.Machines) {
		m := st.Machines[id]
		if m.HiddenClusterID == cluster && m.Machine.WorkspaceRuntime && !m.Draining && m.CatalogProbeLease == nil && machineOnline(m.Machine, s.now()) {
			slots := workerLiveSessions(st, id) + s.scriptActiveSlots(id)
			if slots == 0 {
				return m
			}
			if best == nil || slots < load {
				best, load = m, slots
			}
		}
	}
	return best
}

func workspaceWorkerInUse(st *state, worker string) bool {
	for _, c := range st.Commands {
		if workspacePending(c) && (c.Command.MachineID == worker ||
			workspaceBoundWorker(st, workspaceByID(st, c.WorkspaceID)) == worker) {
			return true
		}
	}
	return false
}

func pinWorkspaceWorker(st *state, c *commandRecord, worker string) {
	if w := st.Workspaces[c.WorkspaceID]; emptyDirWorkspace(st, w) && (c.Command.Type == "workspace_prepare" || c.Command.Type == "workspace_derive") {
		w.WorkerMachineID = worker
	}
}

func failedWorkspaceClose(st *state, session string) *commandRecord {
	for i := len(st.Commands) - 1; i >= 0; i-- {
		c := st.Commands[i]
		if c.Command.SessionID != session || c.Command.Type != "close" || c.Retired {
			continue
		}
		if c.Result != nil && !c.Result.OK {
			return c
		}
		break
	}
	return nil
}

func (s *Server) advanceWorkspaceCommands(st *state) {
	for _, c := range st.Commands {
		if workspaceCommandType(c.Command.Type) && c.Retired {
			s.failWorkspaceCommand(st, c, "Workspace operation was interrupted on its assigned machine.")
		}
		if !workspacePending(c) {
			continue
		}
		if c.Command.Type == "workspace_delete" {
			for _, session := range workspaceSessions(st, c.WorkspaceID) {
				close := failedWorkspaceClose(st, session.SessionID)
				if close != nil && !close.Command.CreatedAt.Before(c.Command.CreatedAt) {
					message := "A session did not close. Retry the force delete after the session can be closed."
					c.Result = &commandResult{Error: message}
					s.failWorkspaceCommand(st, c, message)
					break
				}
			}
			if c.Result != nil {
				continue
			}
		}
		logical := st.Machines[c.WorkspaceMachineID]
		target := st.Machines[c.Command.MachineID]
		if logical == nil || logical.Machine.Revoked || target == nil || target.Machine.Revoked || c.InstanceID != target.Machine.InstanceID || (c.Command.MachineID == c.WorkspaceMachineID && logical.Machine.Kind == "kubernetes_cluster" && s.now().Sub(c.Command.CreatedAt) > 5*time.Minute) {
			c.Retired = true
			s.failWorkspaceCommand(st, c, "Workspace operation did not complete on its assigned machine.")
			continue
		}
		if logical.Machine.Kind == "kubernetes_cluster" && c.Command.MachineID == c.WorkspaceMachineID {
			w := workspaceByID(st, c.WorkspaceID)
			if c.WorkspaceDependsOn != "" {
				before := workspaceDependency(st, c.WorkspaceDependsOn)
				if before == nil || before.Retired || before.Result != nil && !before.Result.OK {
					c.Retired = true
					s.failWorkspaceCommand(st, c, "The workspace origin could not be rebuilt.")
					continue
				}
				if before.Result == nil {
					continue
				}
				if emptyDirWorkspace(st, w) {
					worker := st.Machines[before.Command.MachineID]
					if worker == nil || worker.Machine.Revoked || worker.HiddenClusterID != c.WorkspaceMachineID ||
						before.InstanceID != worker.Machine.InstanceID || workspaceBoundWorker(st, w) != worker.Machine.ID {
						c.Retired = true
						s.failWorkspaceCommand(st, c, "The rebuilt workspace Worker changed. Retry the operation.")
						continue
					}
				}
				c.WorkspaceDependsOn = ""
				if w != nil && (c.Command.Type == "workspace_diff" || c.Command.Type == "workspace_merge_back") {
					c.Command.Payload["workspace"] = w.Workspace
				}
			}
			worker := st.Machines[workspaceBoundWorker(st, w)]
			if worker == nil {
				worker = s.workspaceClusterWorker(st, c.WorkspaceMachineID)
			}
			if worker != nil && machineOnline(worker.Machine, s.now()) {
				c.Command.MachineID, c.InstanceID = worker.Machine.ID, worker.Machine.InstanceID
				pinWorkspaceWorker(st, c, worker.Machine.ID)
				worker.LastActiveAt = s.now().UTC()
			}
		}
	}
}

func (s *Server) failWorkspaceCommand(st *state, c *commandRecord, message string) {
	w := st.Workspaces[c.WorkspaceID]
	if w == nil || w.PendingCommandID != c.Command.ID {
		return
	}
	w.PendingCommandID = ""
	switch c.Command.Type {
	case "workspace_prepare", "workspace_derive":
		w.Workspace.Error, w.Workspace.UpdatedAt = message, s.now().UTC()
		if !w.Workspace.NeedsRebuild {
			w.Workspace.Status = "error"
		}
	case "workspace_delete":
		w.Workspace.Status, w.Workspace.Error, w.Workspace.UpdatedAt = "ready", message, s.now().UTC()
	}
}

func (s *Server) applyWorkspaceResult(st *state, c *commandRecord, result commandResult, raw json.RawMessage) error {
	if len(raw) > 768<<10 || len(raw) > 0 && raw[0] != '{' || result.OK && len(raw) == 0 {
		return invalid("Workspace command requires a bounded JSON result object.")
	}
	if result.OK {
		switch c.Command.Type {
		case "workspace_prepare", "workspace_derive":
			w := st.Workspaces[c.WorkspaceID]
			var payload Workspace
			m := st.Machines[c.WorkspaceMachineID]
			if w == nil || m == nil || json.Unmarshal(raw, &payload) != nil || payload.ID != c.WorkspaceID || payload.Kind != w.Workspace.Kind || !sameDirectory(payload.Path, w.Workspace.Path, m.Machine) || len(payload.Repos) > 128 || payload.HasGit != (len(payload.Repos) > 0) ||
				w.Workspace.Kind == "branch" && (!sameDirectory(payload.OriginPath, w.Workspace.OriginPath, m.Machine) || payload.BranchName != w.Workspace.BranchName || payload.ParentWorkspaceID != w.Workspace.ParentWorkspaceID) {
				return invalid("Node returned invalid workspace identity, paths or repository data.")
			}
			w.Workspace.Path, w.Workspace.Repos, w.Workspace.HasGit, w.Workspace.BaseRef = payload.Path, payload.Repos, payload.HasGit, payload.BaseRef
			if payload.OriginPath != "" {
				w.Workspace.OriginPath = payload.OriginPath
			}
			w.PendingCommandID = ""
			w.Workspace.NeedsRebuild = false
			w.Workspace.Status, w.Workspace.Error, w.Workspace.UpdatedAt = "ready", "", s.now().UTC()
		case "workspace_diff":
			var view struct {
				WorkspaceID string `json:"workspaceId"`
			}
			if json.Unmarshal(raw, &view) != nil || view.WorkspaceID != c.WorkspaceID {
				return invalid("Node returned a diff for the wrong workspace.")
			}
		case "workspace_merge_back":
			var outcome struct {
				Merged bool `json:"merged"`
			}
			if json.Unmarshal(raw, &outcome) != nil || !outcome.Merged {
				return invalid("Node did not confirm the workspace merge.")
			}
		case "workspace_delete":
			var outcome struct {
				Deleted bool `json:"deleted"`
			}
			if json.Unmarshal(raw, &outcome) != nil || !outcome.Deleted {
				return invalid("Node did not confirm the branch cleanup.")
			}
			if w := st.Workspaces[c.WorkspaceID]; w != nil {
				markWorkspaceDeleted(st, w)
			}
		}
	} else {
		s.failWorkspaceCommand(st, c, result.Error)
	}
	c.Result = &result
	if !result.OK || c.Command.Type == "workspace_diff" || c.Command.Type == "workspace_merge_back" {
		c.WorkspaceResult = raw
	}
	c.GitCredentialCipher, c.GitCredentialsCipher = nil, nil
	return nil
}

func (s *Server) finishWorkspaceHTTP(w http.ResponseWriter, r *http.Request, ticket workspaceTicket) {
	timeout := time.NewTimer(60 * time.Second)
	defer timeout.Stop()
	poll := time.NewTicker(150 * time.Millisecond)
	defer poll.Stop()
	for {
		status, value, err := s.workspaceOutcome(r, ticket)
		if err != nil {
			writeError(w, err)
			return
		}
		if status != 0 {
			writeJSON(w, status, value)
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-timeout.C:
			writeError(w, problem(504, "WORKSPACE_OPERATION_PENDING", "The machine is still processing this workspace operation. Reuse the request's Idempotency-Key to check its result."))
			return
		case <-poll.C:
		}
	}
}

func (s *Server) workspaceOutcome(r *http.Request, ticket workspaceTicket) (int, any, error) {
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	st := &s.store.state
	role := "admin"
	if r.URL.Path == "/api/v1/runtime/workspace/fork" {
		role = "runtime"
	}
	if err := s.authorize(st, r, role); err != nil {
		return 0, nil, err
	}
	if role == "runtime" {
		if err := s.authorizeRuntimeRequest(st, r); err != nil {
			return 0, nil, err
		}
	}
	for _, c := range st.Commands {
		if c.Command.ID != ticket.CommandID || !workspaceCommandType(c.Command.Type) {
			continue
		}
		user := actor(r).UserID
		if role == "runtime" {
			_, source, err := runtimeWorkspaceSource(st, r, true)
			if err != nil || source.Workspace.ID != c.WorkspaceParentID {
				return 0, nil, memoryUnauthorized()
			}
		}
		w := workspaceByID(st, c.WorkspaceID)
		if w != nil {
			if err := workspaceAccess(st, w, user, r.Method != "GET"); err != nil {
				return 0, nil, err
			}
		} else if c.Command.Type == "workspace_delete" {
			var deleted Workspace
			raw, _ := json.Marshal(c.Command.Payload["workspace"])
			_ = json.Unmarshal(raw, &deleted)
			if m := st.Machines[deleted.MachineID]; m == nil || deleted.ProjectID == "" && m.Machine.OwnerID != user || deleted.ProjectID != "" && !editable(projectRole(st, user, deleted.ProjectID)) {
				return 0, nil, missing()
			}
		} else {
			return 0, nil, missing()
		}
		if c.Retired {
			return 0, nil, problem(409, "WORKSPACE_OPERATION_INTERRUPTED", "The machine stopped processing this operation. Check the workspace state before retrying.")
		}
		if c.Result == nil {
			return 0, nil, nil
		}
		if !c.Result.OK {
			var failure struct {
				Code    string         `json:"code"`
				Details map[string]any `json:"details"`
			}
			_ = json.Unmarshal(c.WorkspaceResult, &failure)
			switch failure.Code {
			case "ORIGIN_DIRTY", "MERGE_CONFLICT", "WORKSPACE_DIRTY":
				return 0, nil, &apiError{status: 409, code: failure.Code, message: c.Result.Error, details: failure.Details}
			}
			return 0, nil, problem(422, "WORKSPACE_OPERATION_FAILED", c.Result.Error)
		}
		switch c.Command.Type {
		case "workspace_prepare", "workspace_derive":
			status := 201
			if r.URL.Path == "/api/v1/workspaces/ensure-personal" {
				status = 200
			}
			return status, s.workspaceResponse(st, w, user), nil
		case "workspace_delete":
			return 200, map[string]any{"deleted": true, "id": c.WorkspaceID}, nil
		default:
			return 200, c.WorkspaceResult, nil
		}
	}
	return 0, nil, missing()
}

func (s *Server) listWorkspacesHTTP(w http.ResponseWriter, r *http.Request) {
	s.workspaceReadHTTP(w, r, false)
}

func (s *Server) workspaceDiffHTTP(w http.ResponseWriter, r *http.Request) {
	s.workspaceReadHTTP(w, r, true)
}

func (s *Server) workspaceReadHTTP(w http.ResponseWriter, r *http.Request, diff bool) {
	status, value, err := func() (int, any, error) {
		s.store.mu.Lock()
		defer s.store.mu.Unlock()
		st := &s.store.state
		identity, err := s.authenticate(st, r)
		if err != nil {
			return 0, nil, err
		}
		withActor(r, identity)
		query := r.URL.Query()
		project, machine := query.Get("projectId"), query.Get("machineId")
		if !diff {
			return 200, map[string]any{"workspaces": s.listWorkspaceViews(st, identity.UserID, project, machine)}, nil
		}
		next, err := cloneState(*st)
		if err != nil {
			return 0, nil, err
		}
		record := workspaceByID(&next, r.PathValue("id"))
		if err := workspaceAccess(&next, record, identity.UserID, false); err != nil {
			return 0, nil, err
		}
		if record.Workspace.Status != "ready" || !record.Workspace.NeedsRebuild && workspaceCommandPending(&next, record.Workspace.ID) {
			return 0, nil, workspaceBusy()
		}
		status, value, err := s.queueWorkspace(&next, record, "workspace_diff", map[string]any{})
		if err != nil {
			return 0, nil, err
		}
		return status, value, workspaceSave(&next, s)
	}()
	if err != nil {
		writeError(w, err)
		return
	}
	if ticket, ok := value.(workspaceTicket); ok {
		s.finishWorkspaceHTTP(w, r, ticket)
		return
	}
	writeJSON(w, status, value)
}

func workspaceTicketRoute(pattern string) bool {
	switch pattern {
	case "POST /api/v1/workspaces", "POST /api/v1/workspaces/ensure-personal", "DELETE /api/v1/workspaces/{id}", "POST /api/v1/workspaces/{id}/merge-back", "POST /api/v1/runtime/workspace/fork":
		return true
	}
	return false
}

func workspaceRequestPath(r *http.Request, pattern string) string {
	if pattern == "DELETE /api/v1/workspaces/{id}" {
		return r.URL.Path + "?" + url.Values{"force": r.URL.Query()["force"]}.Encode()
	}
	return r.URL.Path
}
