package agentplatform

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
)

type SessionWatch struct {
	WatcherSessionID string    `json:"watcherSessionId"`
	CreatedAt        time.Time `json:"createdAt"`
	RootEventID      string    `json:"rootEventId,omitempty"`
	AutoHop          int       `json:"autoHop,omitempty"`
	AutomationScopes *[]string `json:"automationScopes,omitempty"`
}

func newSessionWatch(watcher *sessionRecord, now time.Time) SessionWatch {
	var scopes *[]string
	if watcher.AutomationScopes != nil {
		cloned := append([]string{}, (*watcher.AutomationScopes)...)
		scopes = &cloned
	}
	return SessionWatch{
		WatcherSessionID: watcher.Session.ID,
		CreatedAt:        now,
		RootEventID:      watcher.AutoRootEventID,
		AutoHop:          watcher.AutoHopCount,
		AutomationScopes: scopes,
	}
}

func (s *Server) delegationRoutes() {
	s.route("POST /api/v1/runtime/sessions/start", "runtime", true, s.runtimeStart)
	s.route("POST /api/v1/runtime/sessions/{id}/watch", "runtime", true, s.runtimeWatch)
	s.route("POST /api/v1/runtime/sessions/{id}/answer", "runtime", true, s.permission)
	s.route("POST /api/v1/runtime/sessions/{id}/cancel", "runtime", true, s.runtimeCancel)
	s.mux.HandleFunc("GET /api/v1/runtime/targets", s.runtimeTargetsHTTP)
	s.mux.HandleFunc("POST /api/v1/runtime/sessions/{id}/wait", s.runtimeWaitHTTP)
}

func runtimeWritesTarget(r *http.Request) bool {
	return r.Method != "GET" && !strings.HasSuffix(r.URL.Path, "/wait") && !strings.HasSuffix(r.URL.Path, "/watch")
}

func runtimeProject(st *state, r *http.Request, requested string) (string, error) {
	if source := runtimeSource(st, r); source != nil {
		if requested != "" && requested != source.Session.ProjectID {
			return "", problem(403, "RUNTIME_SCOPE_DENIED", "Session tokens cannot select another project.")
		}
		requested = source.Session.ProjectID
	}
	if requested != "" && projectRole(st, actor(r).UserID, requested) == "" {
		return "", missing()
	}
	return requested, nil
}

type runtimeTarget struct {
	MachineID      string    `json:"machineId"`
	MachineName    string    `json:"machineName"`
	OS             string    `json:"os"`
	Online         bool      `json:"online"`
	Capacity       int       `json:"capacity"`
	ActiveSessions int       `json:"activeSessions"`
	Cwd            string    `json:"cwd"`
	Harnesses      []Harness `json:"harnesses"`
}

func projectHasRepoManifest(p *projectRecord) bool {
	return p != nil && p.Project.RepoManifest != nil && (p.Project.RepoManifest.PrimaryRemoteURL != "" || len(p.Project.RepoManifest.Subrepos) > 0)
}

func (s *Server) targetOccupiedSlots(st *state, m Machine) int {
	if m.Kind != "kubernetes_cluster" {
		return occupiedSessionSlots(st, m.ID) + s.scriptActiveSlots(m.ID) + s.scriptPendingSlots(m.ID)
	}
	count := 0
	for _, id := range sortedKeys(st.Machines) {
		w := st.Machines[id]
		if w.HiddenClusterID == m.ID && !w.Machine.Revoked && workerLiveSessions(st, id)+s.scriptActiveSlots(id) > 0 {
			count++
		}
	}
	for _, r := range st.Sessions {
		if r.Session.MachineID == m.ID && r.WaitingClusterWorker {
			count++
		}
	}
	return count + s.scriptPendingSlots(m.ID)
}

func (s *Server) runtimeTargets(st *state, r *http.Request, project string) []runtimeTarget {
	items := []runtimeTarget{}
	for _, id := range sortedKeys(st.Machines) {
		rec := st.Machines[id]
		if rec.HiddenClusterID != "" {
			continue
		}
		m := rec.Machine
		if !s.machineAvailable(st, m) {
			continue
		}
		cwd := ""
		if project != "" {
			for _, id := range sortedKeys(st.Locations) {
				l := st.Locations[id]
				if l.ProjectID == project && l.MachineID == m.ID {
					cwd = l.Cwd
					if l.Mode == "managed" {
						cwd = defaultManagedPrimaryCwd(m, l.Cwd)
					}
					break
				}
			}
			if cwd == "" && m.OwnerID == actor(r).UserID && len(m.Roots) > 0 && projectHasRepoManifest(st.Projects[project]) {
				cwd = defaultManagedPrimaryCwd(m, defaultManagedRoot(m, project))
			}
		} else if m.OwnerID == actor(r).UserID && len(m.Roots) > 0 {
			cwd = m.Roots[0]
		}
		if cwd == "" || s.executionScope(st, actor(r).UserID, m.ID, project, cwd, false) != nil {
			continue
		}
		if source := runtimeSource(st, r); source != nil && source.Session.MachineID == m.ID && s.executionScope(st, actor(r).UserID, m.ID, project, source.Session.Cwd, false) == nil {
			cwd = source.Session.Cwd
		}
		items = append(items, runtimeTarget{m.ID, m.Name, m.OS, true, m.Capacity, s.targetOccupiedSlots(st, m), cwd, m.Harnesses})
	}
	return items
}

func targetHasHarness(target runtimeTarget, harness string) bool {
	for _, h := range target.Harnesses {
		if h.ID == harness && h.Available {
			return true
		}
	}
	return false
}

type unattendedWorktreeKey struct{}

func (s *Server) runtimeStart(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct {
		WorkspaceID      string            `json:"workspaceId,omitempty"`
		Worktree         bool              `json:"worktree,omitempty"`
		UncommittedPatch string            `json:"uncommittedPatch,omitempty"`
		HarnessID        string            `json:"harnessId"`
		MachineID        string            `json:"machineId,omitempty"`
		ProjectID        string            `json:"projectId,omitempty"`
		Cwd              string            `json:"cwd,omitempty"`
		Title            string            `json:"title,omitempty"`
		Prompt           string            `json:"prompt"`
		ModelID          string            `json:"modelId,omitempty"`
		ConfigOptions    map[string]string `json:"configOptions,omitempty"`
		TaskKey          string            `json:"taskKey,omitempty"`
		Watch            *bool             `json:"watch,omitempty"`
	}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	if !safeID(input.HarnessID) || strings.TrimSpace(input.Prompt) == "" || !bounded(input.Prompt, 100000) {
		return 0, nil, invalid("harnessId and a prompt of 1..100000 characters are required.")
	}
	parent := runtimeSource(st, r)
	unattended := parent != nil && parent.AutomationScopes != nil
	if unattended && input.UncommittedPatch != "" {
		return 0, nil, problem(403, "RUNTIME_SCOPE_DENIED", "Unattended delegation cannot transfer uncommitted changes.")
	}
	if input.TaskKey != "" && (parent == nil || !routeKeyPattern.MatchString(input.TaskKey)) {
		return 0, nil, invalid("taskKey requires a parent session and a safe key of up to 120 characters.")
	}
	if len(input.UncommittedPatch) > 512<<10 {
		return 0, nil, invalid("uncommittedPatch exceeds 512 KiB.")
	}
	if input.UncommittedPatch != "" {
		input.Worktree = true
	}
	project, err := runtimeProject(st, r, input.ProjectID)
	if err != nil {
		return 0, nil, err
	}
	if project != "" && !editable(projectRole(st, actor(r).UserID, project)) {
		return 0, nil, problem(403, "PROJECT_READ_ONLY", "Only project owners and editors can delegate tasks.")
	}
	selectedWorkspace := input.WorkspaceID
	if selectedWorkspace == "" && parent != nil && parent.ExplicitWorkspace && input.Cwd == "" && !input.Worktree && (input.MachineID == "" || input.MachineID == parent.Session.MachineID) {
		selectedWorkspace = parent.Session.WorkspaceID
	}
	var workspace *workspaceRecord
	if selectedWorkspace != "" {
		workspace, err = s.sessionWorkspaceSelection(st, actor(r).UserID, selectedWorkspace, input.MachineID, project)
		if err != nil {
			return 0, nil, err
		}
		if workspace.Workspace.ProjectID != project {
			return 0, nil, missing()
		}
		input.MachineID, input.Cwd = workspace.Workspace.MachineID, workspace.Workspace.Path
	}
	preferred := ""
	if p := st.Projects[project]; p != nil {
		preferred = p.Project.DefaultMachineID
	}
	if parent != nil {
		if input.TaskKey != "" {
			for _, id := range sortedKeys(st.Sessions) {
				child := st.Sessions[id]
				if child.TaskKey != input.TaskKey || child.Session.ArchivedAt != nil || !runtimeTargetAllowed(st, parent, child.Session, true) {
					continue
				}
				prior := st.Sessions[child.Session.ParentSessionID]
				if child.Session.ParentSessionID == parent.Session.ID || parent.Session.ResidentAgentID != "" && prior != nil &&
					prior.Session.ResidentAgentID == parent.Session.ResidentAgentID {
					return 200, map[string]any{"session": s.sessionReadView(child),
						"routedCrossMachine": child.Session.RoutedCrossMachine,
						"watchRegistered":    slices.ContainsFunc(child.Watches, func(w SessionWatch) bool { return w.WatcherSessionID == parent.Session.ID })}, nil
				}
			}
		}
		limit := 2
		for ancestor := parent; ancestor != nil; ancestor = st.Sessions[ancestor.Session.ParentSessionID] {
			if ancestor.Session.ResidentAgentID != "" {
				limit = 3
				break
			}
			if ancestor.Session.DelegationDepth == 0 {
				break
			}
		}
		if parent.Session.DelegationDepth >= limit {
			return 0, nil, problem(422, "DELEGATION_DEPTH_EXCEEDED", fmt.Sprintf("Delegation is limited to %d levels below the root session.", limit))
		}
		preferred = parent.Session.MachineID
	}
	targets := s.runtimeTargets(st, r, project)
	var chosen *runtimeTarget
	if workspace != nil {
		m := st.Machines[input.MachineID]
		if h, ok := findHarness(m.Machine, input.HarnessID); ok && h.Available && s.machineAvailable(st, m.Machine) {
			chosen = &runtimeTarget{MachineID: input.MachineID, Cwd: input.Cwd}
		}
	}
	for i := range targets {
		t := &targets[i]
		if input.MachineID != "" && t.MachineID != input.MachineID || !targetHasHarness(*t, input.HarnessID) {
			continue
		}
		if t.MachineID == preferred || input.MachineID != "" {
			chosen = t
			break
		}
		if chosen == nil || chosen.ActiveSessions >= chosen.Capacity && t.ActiveSessions < t.Capacity {
			chosen = t
		}
	}
	if chosen == nil {
		return 0, nil, &apiError{status: 422, code: "HARNESS_UNAVAILABLE", message: "No online machine in scope has the requested Harness available.", details: map[string]any{"availableTargets": targets}}
	}
	cross := preferred != "" && chosen.MachineID != preferred
	if input.Cwd == "" {
		input.Cwd = chosen.Cwd
	}
	if workspace == nil {
		if err := s.executionScope(st, actor(r).UserID, chosen.MachineID, project, input.Cwd, true); err != nil {
			return 0, nil, err
		}
	}
	if input.Title == "" {
		input.Title = "Delegate · " + input.HarnessID
	}
	if h, ok := findHarness(st.Machines[chosen.MachineID].Machine, input.HarnessID); !ok || !h.Capabilities.Prompt {
		return 0, nil, problem(422, "UNSUPPORTED", "The negotiated Harness does not support prompts.")
	}
	if unattended && !input.Worktree && workspace == nil {
		input.Worktree = true
		r = r.WithContext(context.WithValue(r.Context(), unattendedWorktreeKey{}, true))
	}
	openInput := map[string]any{"workspaceId": selectedWorkspace, "machineId": chosen.MachineID, "projectId": project, "harnessId": input.HarnessID, "cwd": input.Cwd, "title": input.Title, "modelId": input.ModelID, "configOptions": input.ConfigOptions, "worktree": input.Worktree, "uncommittedPatch": input.UncommittedPatch}
	encoded, _ := json.Marshal(openInput)
	_, response, err := s.openSessionWithParent(st, r, encoded, parent)
	if err != nil {
		return 0, nil, err
	}
	child := st.Sessions[response.(Session).ID]
	child.Session.Role, child.Session.RoutedCrossMachine = "delegate", cross
	child.TaskKey = input.TaskKey
	m := st.Machines[chosen.MachineID]
	if child.Session.Status == "error" {
		if m.Machine.AIBRuntime {
			if err := s.systemEvent(child, "user_message", input.Prompt, map[string]any{}); err != nil {
				return 0, nil, err
			}
		}
	} else if child.WaitingClusterWorker || child.PendingPoolSwitch != nil {
		msgPayload := map[string]any{"text": input.Prompt}
		if child.Session.AutoApprove {
			msgPayload["autoApprove"] = true
		}
		if m.Machine.AIBRuntime {
			msgPayload["controllerMessage"] = true
		}
		aa := child.Session.AutoApprove
		child.LastTurnPrompt = &pendingSessionPrompt{Text: input.Prompt, RawUserText: input.Prompt, AutoApprove: &aa}
		if child.WaitingClusterWorker {
			child.PendingClusterMessage = msgPayload
		} else {
			child.PendingPoolSwitch.MessagePayload = msgPayload
			child.PendingPoolSwitch.ContinuationMode = "replay"
		}
		if child.PendingPoolSwitch != nil || m.Machine.AIBRuntime {
			if err := s.systemEvent(child, "user_message", input.Prompt, map[string]any{}); err != nil {
				return 0, nil, err
			}
		}
		child.TurnStarted = false
		child.Session.Status = "running"
		child.Session.UpdatedAt = s.now().UTC()
	} else {
		// The open and first message are committed in the same transaction. The
		// dispatcher queues after open; no Node can observe the temporary idle state.
		child.Session.Status = "idle"
		request := r.Clone(r.Context())
		request.SetPathValue("id", child.Session.ID)
		if _, _, err := s.dispatchMessage(st, request, MessageInput{Text: input.Prompt}, nil); err != nil {
			return 0, nil, err
		}
	}
	watch := parent != nil && (input.Watch == nil || *input.Watch)
	if parent != nil {
		data := map[string]any{"childSessionId": child.Session.ID, "title": input.Title, "machineId": chosen.MachineID, "machineName": chosen.MachineName, "harnessId": input.HarnessID, "modelId": input.ModelID, "cwd": child.Session.Cwd, "routedCrossMachine": cross, "worktree": child.Session.Worktree, "worktreeBranch": child.Session.WorktreeBranch}
		if err := s.systemEvent(parent, "delegation_started", "", data); err != nil {
			return 0, nil, err
		}
		if watch {
			child.Watches = []SessionWatch{newSessionWatch(parent, s.now().UTC())}
		}
	}
	result := map[string]any{"session": s.sessionReadView(child), "machineName": chosen.MachineName, "routedCrossMachine": cross, "watchRegistered": watch}
	if cross {
		result["crossMachineHint"] = "Running on " + chosen.MachineName + "; use --sync-uncommitted to transfer local uncommitted changes."
		if input.UncommittedPatch != "" {
			result["crossMachineHint"] = "Running on " + chosen.MachineName + "; the local uncommitted patch will be applied to its worktree."
		}
	}
	return 201, result, nil
}

func watchState(record *sessionRecord) string {
	switch record.Session.Status {
	case "idle":
		return "already_idle"
	case "error", "interrupted", "closed", "disconnected":
		return "already_stopped"
	case "waiting_permission":
		return "already_waiting_permission"
	}
	if len(record.PendingPermissions) > 0 && record.Session.Status != "opening" {
		return "already_waiting_permission"
	}
	return ""
}

func (s *Server) runtimeWatch(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct {
		NotifySessionID string `json:"notifySessionId,omitempty"`
	}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	watcher := runtimeSource(st, r)
	if input.NotifySessionID != "" {
		if watcher != nil && watcher.AutomationScopes != nil && input.NotifySessionID != watcher.Session.ID {
			return 0, nil, runtimeModuleDenied()
		}
		watcher = st.Sessions[input.NotifySessionID]
	}
	if watcher == nil || watcher.Session.OwnerID != actor(r).UserID {
		return 0, nil, invalid("Use a session token or provide an authorized notifySessionId.")
	}
	if source := runtimeSource(st, r); source != nil && !runtimeTargetAllowed(st, source, watcher.Session, true) {
		return 0, nil, problem(403, "RUNTIME_SCOPE_DENIED", "The watcher must be in the caller's writable scope.")
	}
	if err := s.executionScope(st, actor(r).UserID, watcher.Session.MachineID, watcher.Session.ProjectID, watcher.Session.Cwd, true); err != nil {
		return 0, nil, err
	}
	target := st.Sessions[r.PathValue("id")]
	if target.Session.ID == watcher.Session.ID {
		return 0, nil, invalid("A session cannot watch itself.")
	}
	if state := watchState(target); state != "" {
		return 200, map[string]any{"state": state, "status": target.Session.Status, "pendingPermissions": target.PendingPermissions}, nil
	}
	if st.Machines[watcher.Session.MachineID] == nil || !st.Machines[watcher.Session.MachineID].Machine.AIBRuntime {
		return 0, nil, problem(422, "NODE_UPDATE_REQUIRED", "Update the watcher Node before using session watches.")
	}
	for i, w := range target.Watches {
		if w.WatcherSessionID == watcher.Session.ID {
			target.Watches[i] = newSessionWatch(watcher, w.CreatedAt)
			return 200, map[string]any{"state": "watching", "status": target.Session.Status}, nil
		}
	}
	target.Watches = append(target.Watches, newSessionWatch(watcher, s.now().UTC()))
	return 200, map[string]any{"state": "watching", "status": target.Session.Status}, nil
}

func (s *Server) deliverSessionWatches(st *state) error {
	for _, id := range sortedKeys(st.Sessions) {
		target := st.Sessions[id]
		if len(target.Watches) == 0 || watchState(target) == "" {
			continue
		}
		watches := target.Watches
		target.Watches = nil
		for _, w := range watches {
			watcher := st.Sessions[w.WatcherSessionID]
			if watcher == nil || watcher.Session.ArchivedAt != nil {
				continue
			}
			if watcher.Session.OwnerID != target.Session.OwnerID {
				share, _ := s.projectShareAccess(st, watcher.Session.OwnerID, target.Session, "")
				if share == nil || share.Share.ContentMode != "live" {
					continue
				}
			}
			if err := s.executionScope(st, watcher.Session.OwnerID, watcher.Session.MachineID, watcher.Session.ProjectID, watcher.Session.Cwd, true); err != nil {
				continue
			}
			hop := max(target.AutoHopCount, w.AutoHop) + 1
			root := target.AutoRootEventID
			if root == "" {
				root = w.RootEventID
			}
			var scopes *[]string
			if target.AutomationScopes != nil || w.AutomationScopes != nil {
				var watcherScopes []string
				if w.AutomationScopes != nil {
					watcherScopes = append([]string{}, (*w.AutomationScopes)...)
				}
				var targetScopes []string
				if target.AutomationScopes != nil {
					targetScopes = append([]string{}, (*target.AutomationScopes)...)
				}
				scopes = automationScopePointer(intersectModuleScopes(targetScopes, watcherScopes))
			}
			text := fmt.Sprintf("Session %s (%s) is %s. Run aib session read %s --view result to verify the real result before reporting.", id, target.Session.Title, target.Session.Status, id)
			if _, _, err := s.appendInbox(st, watcher, InboxEnvelope{Kind: "session_watch", Source: "session:" + id, SenderName: target.Session.Title, AutoHop: hop, RootEventID: root, AutomationScopes: scopes, Text: text}); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Server) runtimeCancel(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct{}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	target := st.Sessions[r.PathValue("id")]
	target.Watches = nil
	result := map[string]any{"ok": true}
	if sessionBusy(target.Session.Status) && target.Session.Status != "closing" {
		if !target.Session.Capabilities.Interrupt {
			return 0, nil, problem(422, "UNSUPPORTED", "This Harness does not support interruption.")
		}
		if _, err := s.controlledSession(st, target.Session.ID); err != nil {
			return 0, nil, err
		}
		if target.WaitingClusterWorker {
			target.WaitingClusterWorker = false
			target.PendingClusterMessage = nil
			target.Session.Status = "idle"
			target.Hibernated = true
			s.triggerClusterReconcile(target.Session.MachineID)
			return 200, result, s.denyDevicePermissions(st, target)
		}
		if target.PendingPoolSwitch != nil {
			if err := s.cancelSessionPoolSwitch(st, target); err != nil {
				return 0, nil, err
			}
			return 200, result, s.denyDevicePermissions(st, target)
		}
		command, err := s.queue(st, target, "interrupt", map[string]any{})
		if err != nil {
			return 0, nil, err
		}
		result["commandId"] = command.ID
	}
	if err := s.denyDevicePermissions(st, target); err != nil {
		return 0, nil, err
	}
	return 200, result, nil
}

func handoffPrompt(source *sessionRecord, upToSequence int64) string {
	if upToSequence > 0 {
		prefix := *source
		prefix.Events = source.Events[:min(int64(len(source.Events)), upToSequence)]
		// Current status and errors may come from turns after the cutoff.
		prefix.Session.Status, prefix.Session.Error = "", ""
		prefix.PendingPermissions = nil
		source = &prefix
	}
	turns := extractSessionTurns(source)
	start := len(turns) - 4
	if start < 0 {
		start = 0
	}
	summary := make([]map[string]any, 0, len(turns)-start)
	for _, t := range turns[start:] {
		uText, _ := truncateRunes(t.User, 800)
		aText, _ := truncateRunes(t.Assistant, 1200)
		entry := map[string]any{"turn": t.Turn, "status": t.Status}
		if uText != "" {
			entry["user"] = uText
		}
		if aText != "" {
			entry["assistant"] = aText
		}
		if t.Error != "" {
			eText, _ := truncateRunes(t.Error, 300)
			entry["error"] = eText
		}
		summary = append(summary, entry)
	}
	context := map[string]any{"id": source.Session.ID, "title": source.Session.Title, "harnessId": source.Session.HarnessID, "modelId": source.Session.ModelID, "cwd": source.Session.Cwd, "totalTurns": len(turns), "recentTurns": summary}
	historyHint := ""
	if upToSequence > 0 {
		context["upToSequence"] = upToSequence
	} else {
		historyHint = "Read full history: aib session read " + source.Session.ID + "\n"
	}
	meta, _ := json.Marshal(context)
	return "<handoff_context>\n" + string(meta) + "\n" + historyHint + "</handoff_context>\n"
}
