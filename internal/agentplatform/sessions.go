package agentplatform

import (
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"sort"
	"strings"
)

func (s *Server) listSessions(st *state, r *http.Request, raw []byte) (int, any, error) {
	items := make([]sessionReadView, 0, len(st.Sessions))
	userID := actor(r).UserID
	projectID := r.URL.Query().Get("projectId")
	index := sessionShareIndex{}
	for _, record := range st.SessionShares {
		id := record.Share.SessionID
		index[id] = append(index[id], record)
	}
	for _, id := range sortedKeys(st.Sessions) {
		record := st.Sessions[id]
		if projectID != "" && record.Session.ProjectID != projectID || systemSession(st, record.Session) && !isSiteAdmin(st, userID) {
			continue
		}
		var share *sessionShareRecord
		if record.Session.OwnerID != userID {
			share = residentSessionShare(st, userID, record.Session)
			if share == nil {
				share, _, _ = s.selectProjectShare(st, userID, record.Session, index)
			}
			if share == nil {
				continue
			}
		}
		items = append(items, s.sessionViewFor(st, record, share, index))
	}
	return 200, map[string]any{"sessions": items}, nil
}

func (s *Server) getSession(st *state, r *http.Request, raw []byte) (int, any, error) {
	record := st.Sessions[r.PathValue("id")]
	if record == nil {
		return 0, nil, missing()
	}
	share, err := s.sessionRequestShare(st, r, record.Session)
	if err != nil {
		return 0, nil, err
	}
	return 200, s.sessionViewFor(st, record, share, nil), nil
}

func (s *Server) openSession(st *state, r *http.Request, raw []byte) (int, any, error) {
	return s.openSessionWithParent(st, r, raw, nil)
}

func (s *Server) openSessionWithParent(st *state, r *http.Request, raw []byte, parent *sessionRecord) (int, any, error) {
	var input struct {
		AutoApprove          *bool             `json:"autoApprove,omitempty"`
		WorkspaceID          string            `json:"workspaceId,omitempty"`
		Worktree             *bool             `json:"worktree,omitempty"`
		UncommittedPatch     string            `json:"uncommittedPatch,omitempty"`
		HandoffFromSessionID string            `json:"handoffFromSessionId,omitempty"`
		HandoffUpToSequence  json.RawMessage   `json:"handoffUpToSequence,omitempty"`
		HandoffMode          *string           `json:"handoffMode,omitempty"`
		MachineID            string            `json:"machineId"`
		HarnessID            string            `json:"harnessId"`
		Cwd                  string            `json:"cwd"`
		Title                string            `json:"title"`
		ResumeSessionID      string            `json:"resumeSessionId,omitempty"`
		ProjectID            string            `json:"projectId,omitempty"`
		ModelID              string            `json:"modelId,omitempty"`
		ConfigOptions        map[string]string `json:"configOptions,omitempty"`
	}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	if err := validateConfigSelection(input.ConfigOptions); err != nil {
		return 0, nil, invalid(err.Error())
	}
	if len(input.UncommittedPatch) > 512<<10 {
		return 0, nil, invalid("uncommittedPatch exceeds 512 KiB.")
	}
	var handoffUpToSequence int64
	if input.HandoffUpToSequence != nil {
		if input.HandoffFromSessionID == "" || json.Unmarshal(input.HandoffUpToSequence, &handoffUpToSequence) != nil || handoffUpToSequence <= 0 {
			return 0, nil, invalid("handoffUpToSequence must be a positive integer and requires handoffFromSessionId.")
		}
	}
	handoffMode := ""
	if input.HandoffMode != nil {
		handoffMode = *input.HandoffMode
		if handoffMode != "handoff" && handoffMode != "branch" {
			return 0, nil, invalid("handoffMode must be handoff or branch.")
		}
	} else if input.HandoffFromSessionID != "" {
		handoffMode = "handoff"
	}
	var workspace *workspaceRecord
	if input.WorkspaceID != "" {
		var err error
		workspace, err = s.sessionWorkspaceSelection(st, actor(r).UserID, input.WorkspaceID, input.MachineID, input.ProjectID)
		if err != nil {
			return 0, nil, err
		}
		if input.UncommittedPatch != "" {
			return 0, nil, invalid("Include uncommitted changes when deriving the workspace.")
		}
		input.MachineID, input.ProjectID, input.Cwd = workspace.Workspace.MachineID, workspace.Workspace.ProjectID, workspace.Workspace.Path
	}
	systemHandoff := false
	if input.HandoffFromSessionID != "" {
		source := st.Sessions[input.HandoffFromSessionID]
		if source == nil || !s.canReadSession(st, actor(r).UserID, source.Session) {
			return 0, nil, missing()
		}
		systemHandoff = systemSession(st, source.Session)
		if systemHandoff && input.ProjectID != "" {
			return 0, nil, systemSessionShareDenied()
		}
	}
	if !safeID(input.MachineID) || !safeID(input.HarnessID) || !label(input.Title, 256) || !bounded(input.ResumeSessionID, maxNativeSessionIDChars) || strings.ContainsAny(input.ResumeSessionID, "\r\n\t") {
		return 0, nil, invalid("Valid machineId, harnessId, cwd, bounded title and optional native resumeSessionId are required.")
	}
	if input.ProjectID != "" && !safeID(input.ProjectID) || input.ModelID != "" && !label(input.ModelID, 256) {
		return 0, nil, invalid("Invalid project or model selection.")
	}
	systemResume := systemNativeSession(st, input.MachineID, input.ResumeSessionID)
	if systemResume && (input.ProjectID != "" || !isSiteAdmin(st, actor(r).UserID)) {
		return 0, nil, systemNativeSessionDenied()
	}
	m := st.Machines[input.MachineID]
	if m == nil {
		return 0, nil, missing()
	}
	if len(input.ConfigOptions) > 0 && !m.Machine.SessionConfig {
		return 0, nil, problem(422, "NODE_UPDATE_REQUIRED", "Update this Node before selecting native thinking levels or modes.")
	}
	if !s.machineAvailable(st, m.Machine) {
		return 0, nil, conflict("The machine is offline or revoked; wait for a successful heartbeat before opening a session.")
	}
	h, ok := findHarness(m.Machine, input.HarnessID)
	if !ok || !h.Available {
		return 0, nil, problem(422, "HARNESS_UNAVAILABLE", "The requested Harness is not available on that machine; inspect machine readiness.")
	}
	// This release's inspect marker also identifies the Node protocol that
	// enforces project scope and typed model/skill inputs. Older Nodes ignore
	// unknown payload fields, so never silently delegate these controls to them.
	if (input.ProjectID != "" || input.ModelID != "") && !h.Capabilities.Inspect {
		return 0, nil, problem(422, "NODE_UPDATE_REQUIRED", "Update this Node before using project scopes, model choices or skill references.")
	}
	if !pathAllowed(input.Cwd, m.Machine) {
		return 0, nil, problem(403, "ROOT_DENIED", "cwd must be an absolute path within a configured machine root; the Node will also verify symlinks.")
	}
	if input.ResumeSessionID != "" && !h.Capabilities.Resume {
		return 0, nil, problem(422, "UNSUPPORTED", "This Harness does not advertise native session resume.")
	}
	if err := s.reclaimIdleIfFull(st, m); err != nil {
		return 0, nil, err
	}
	if len(st.Sessions) >= 10000 {
		return 0, nil, errStateLimit
	}
	id, err := newID("session_")
	if err != nil {
		return 0, nil, err
	}
	now := s.now().UTC()
	record := &sessionRecord{Session: Session{OwnerID: actor(r).UserID, ProjectID: input.ProjectID, ModelID: input.ModelID, ID: id, MachineID: input.MachineID, HarnessID: input.HarnessID, Cwd: input.Cwd, Title: input.Title, Status: "opening", Capabilities: h.Capabilities, CreatedAt: now, UpdatedAt: now}, InstanceID: m.Machine.InstanceID, PendingPermissions: map[string][]string{}, Events: []Event{}, EventHashes: map[string]string{}}
	if input.AutoApprove != nil {
		record.Session.AutoApprove = *input.AutoApprove
	} else if runtimeSource(st, r) == nil {
		if p := st.Projects[input.ProjectID]; p != nil {
			record.Session.AutoApprove = p.Project.DefaultAutoApprove
		}
	}
	record.EverAutoApproved = record.Session.AutoApprove
	st.Sessions[id] = record
	if systemHandoff || systemResume || parent != nil && systemSession(st, parent.Session) {
		record.Session.ResidentScope = "system"
	}
	if parent != nil {
		record.Session.ParentSessionID, record.Session.DelegationDepth = parent.Session.ID, parent.Session.DelegationDepth+1
		if parent.AutomationScopes != nil || parent.AutoRootEventID != "" {
			record.AutomationScopes, record.AutoRootEventID, record.AutoHopCount = parent.AutomationScopes, parent.AutoRootEventID, parent.AutoHopCount+1
		}
	}
	if seed, _ := r.Context().Value(residentOpenKey{}).(*residentOpenSeed); seed != nil && seed.agent != nil {
		record.Session.Role, record.Session.ResidentAgentID, record.Session.ResidentEpoch = "superagent", seed.agent.ID, seed.agent.Epoch+1
		record.ResidentRoleKind = seed.agent.RoleKind
		if seed.agent.Scope == "system" {
			record.Session.ResidentScope = "system"
		}
		if seed.scopes != nil || seed.root != "" {
			record.AutomationScopes, record.AutoRootEventID, record.AutoHopCount = seed.scopes, seed.root, seed.hop
		}
	}
	if seed, ok := r.Context().Value(caseOpenKey{}).(caseOpenSeed); ok {
		record.Session.CaseID, record.Session.CaseAttempt, record.Session.CaseRole = seed.id, seed.attempt, seed.role
		record.Session.ResidentScope = seed.scope
		record.CaseAgentID, record.CaseProtocol, record.CasePhase, record.CaseGitRef = seed.agent, seed.protocol, seed.phase, seed.gitRef
		record.AutomationScopes, record.AutoRootEventID, record.AutoHopCount = seed.scopes, seed.root, seed.hop
	}
	record.Session.HandoffFromSessionID = input.HandoffFromSessionID
	record.Session.HandoffUpToSequence = handoffUpToSequence
	record.Session.HandoffMode = handoffMode
	record.HandoffPending = input.HandoffFromSessionID != ""
	record.Session.ConfigOptions = input.ConfigOptions
	record.WorktreeIfGit, _ = r.Context().Value(unattendedWorktreeKey{}).(bool)
	if input.Worktree != nil {
		record.Session.Worktree = *input.Worktree
	} else if input.ResumeSessionID == "" && runtimeSource(st, r) == nil {
		if p := st.Projects[input.ProjectID]; p != nil {
			record.Session.Worktree = p.Project.DefaultWorktree
		}
	}
	if workspace == nil && input.ProjectID != "" && matchedLocation(st, record.Session) == nil && m.Machine.OwnerID == actor(r).UserID && isDefaultManagedPath(m.Machine, input.ProjectID, input.Cwd) {
		locID, err := newID("location_")
		if err != nil {
			return 0, nil, err
		}
		mRoot := defaultManagedRoot(m.Machine, input.ProjectID)
		syncState := "idle"
		if p := st.Projects[input.ProjectID]; p != nil && p.Project.RepoManifest != nil {
			syncState = "ready"
		}
		st.Locations[locID] = &ProjectLocation{ID: locID, ProjectID: input.ProjectID, MachineID: input.MachineID, Cwd: mRoot, Mode: "managed", SyncStatus: syncState, CreatedAt: now}
	}
	if loc := worktreeLocation(st, record.Session); workspace == nil && loc != nil && loc.Mode == "managed" {
		if record.Session.Worktree {
			if input.ResumeSessionID == "" {
				record.Session.Cwd = loc.Cwd
			}
		} else if input.ResumeSessionID == "" {
			record.Session.Cwd = defaultManagedPrimaryCwd(m.Machine, loc.Cwd)
		}
	}
	if workspace != nil {
		record.ExplicitWorkspace = true
		record.Session.WorkspaceID = workspace.Workspace.ID
		record.Session.Worktree = false
		record.WorktreeIfGit = false
	} else if !record.Session.Worktree {
		if w := workspaceAtPath(st, record.Session.OwnerID, record.Session.MachineID, record.Session.ProjectID, record.Session.Cwd, true); w != nil {
			record.Session.WorkspaceID = w.Workspace.ID
		}
	}
	record.Session = sessionWorkspaceView(st, record.Session)
	if record.Session.Worktree {
		record.WorktreeSourceCwd = record.Session.Cwd
		record.PendingUncommittedPatch = input.UncommittedPatch
	}
	if _, err := s.ensureWorkspaceRebuild(st, workspaceByID(st, record.Session.WorkspaceID)); err != nil {
		return 0, nil, err
	}
	if m.Machine.Kind == "kubernetes_cluster" && !s.bindClusterWorker(st, record) {
		if err := s.waitForClusterWorker(st, record, input.ResumeSessionID, nil); err != nil {
			return 0, nil, err
		}
		return 201, record.Session, nil
	}
	allocated, err := s.provisionSessionPool(st, record, false, input.ResumeSessionID, nil)
	if err != nil {
		return 0, nil, err
	}
	if !allocated {
		if _, err := s.queueRuntimeOpen(st, record, input.ResumeSessionID); err != nil {
			return 0, nil, err
		}
	}
	return 201, record.Session, nil
}

func sessionOpenPayload(st *state, record *sessionRecord, resumeID string) map[string]any {
	session := record.Session
	payload := map[string]any{"harnessId": session.HarnessID, "cwd": session.Cwd, "title": session.Title}
	if session.CaseID != "" {
		payload["caseId"] = session.CaseID
	}
	if record.CaseGitRef != "" && resumeID == "" {
		payload["caseGitRef"] = record.CaseGitRef
	}
	if m := st.Machines[session.MachineID]; m != nil && m.Machine.Kind == "kubernetes_cluster" {
		payload["persistArchive"] = true
		if m.Machine.ClusterConfig != nil && m.Machine.ClusterConfig.WorkspaceStorage == "pvc" {
			payload["archiveMode"] = "native_only"
		}
		if record.NeedsArchiveRestore {
			payload["restoreArchive"] = true
			if session.Worktree {
				payload["archiveWorktreeSource"] = record.WorktreeSourceCwd
			}
		}
	}

	if session.AutoApprove {
		payload["autoApprove"] = true
	} else if record.EverAutoApproved {
		payload["resetAutoApprove"] = true
	}
	if session.ProjectID != "" {
		payload["projectId"] = session.ProjectID
		payload["scopeCwd"] = projectScopeCwd(st, session.MachineID, session.ProjectID, session.Cwd)
	}
	if w := workspaceByID(st, session.WorkspaceID); w != nil {
		payload["workspace"] = workspaceView(st, w)
		if record.NeedsArchiveRestore && !session.Worktree && emptyDirWorkspace(st, w) && w.WorkerMachineID != "" {
			payload["restoreNativeOnly"] = true
		}
		if session.ProjectID != "" {
			payload["scopeCwd"] = w.Workspace.Path
		}
	}
	if session.ModelID != "" {
		payload["modelId"] = session.ModelID
	}
	if len(session.ConfigOptions) > 0 {
		payload["configOptions"] = session.ConfigOptions
	}
	if resumeID != "" {
		payload["resumeSessionId"] = resumeID
	}
	return payload
}

func (s *Server) controlledSession(st *state, id string) (*sessionRecord, error) {
	record := st.Sessions[id]
	if record == nil {
		return nil, missing()
	}
	if record.WaitingClusterWorker {
		parent := st.Machines[record.Session.MachineID]
		if parent == nil || parent.Machine.Revoked {
			return nil, problem(403, "NODE_REVOKED", "Machine access has been revoked.")
		}
		return record, nil
	}
	m := st.Machines[executionMachineID(record)]
	if m.Machine.Revoked {
		return nil, problem(403, "NODE_REVOKED", "Machine access has been revoked.")
	}
	if terminal(record.Session.Status) {
		return nil, conflict("The session has ended. Send a message to auto-resume native history if supported.")
	}
	if record.InstanceID != m.Machine.InstanceID {
		return nil, conflict("This session belongs to a previous Node process. Send a message to auto-resume native history if supported.")
	}
	return record, nil
}

func (s *Server) message(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input MessageInput
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	if strings.TrimSpace(input.Text) == "" && len(input.Attachments) == 0 || !bounded(input.Text, 100000) {
		return 0, nil, invalid("text must contain 1..100000 valid characters.")
	}
	if err := validateConfigSelection(input.ConfigOptions); err != nil {
		return 0, nil, invalid(err.Error())
	}
	if input.ModelID != "" && !label(input.ModelID, 256) || len(input.SkillIDs) > 32 {
		return 0, nil, invalid("Invalid model or skill selection.")
	}
	seen := map[string]bool{}
	for _, id := range input.SkillIDs {
		if !label(id, 256) || seen[id] {
			return 0, nil, invalid("Skill IDs must be bounded and unique.")
		}
		seen[id] = true
	}
	if len(input.CloudSkillIDs) > maxCloudSkillsPerPrompt {
		return 0, nil, invalid("At most 16 cloud skills are supported per message.")
	}
	seenCloud := map[string]bool{}
	for _, rawID := range input.CloudSkillIDs {
		cleanID := strings.TrimPrefix(strings.TrimSpace(rawID), "cloud_skill:")
		if !safeID(cleanID) || seenCloud[cleanID] {
			return 0, nil, invalid("Cloud skill IDs must be valid and unique.")
		}
		seenCloud[cleanID] = true
	}
	if len(input.References) > 16 {
		return 0, nil, invalid("At most 16 references are supported.")
	}
	record := st.Sessions[r.PathValue("id")]
	if record == nil {
		return 0, nil, missing()
	}
	if err := s.ensureSessionEventsLoaded(record); err != nil {
		return 0, nil, err
	}
	var sender PresenceViewer
	if actor(r).UserID != record.Session.OwnerID {
		if input.AutoApprove != nil {
			return 0, nil, problem(403, "SESSION_OWNER_REQUIRED", "Only the session owner can change auto-approve.")
		}
		sender = authenticatedViewer(st, actor(r).UserID, "write")
	}
	refs, err := s.resolveReferences(st, actor(r).UserID, record, input.References, true)
	if err != nil {
		return 0, nil, err
	}
	input.References = refs
	attachments, err := s.resolveAttachments(st, r, record.Session.ProjectID, input.Attachments)
	if err != nil {
		return 0, nil, err
	}
	input.Attachments = attachments
	return s.submitMessage(st, r, record, input, sender)
}

func (s *Server) submitMessage(st *state, r *http.Request, record *sessionRecord, input MessageInput, sender PresenceViewer) (int, any, error) {
	if input.QueueIfBusy && (!record.WaitingClusterWorker || record.PendingClusterMessage != nil) && (sessionBusy(record.Session.Status) || len(record.Inbox) > 0 && record.Session.ArchivedAt == nil) {
		if _, _, csErr := s.resolveMessageCloudSkills(st, record, []cloudSkillSource{{actor(r).UserID, input.Text, input.CloudSkillIDs}}); csErr != nil {
			return 0, nil, csErr
		}
		id, _, err := s.appendInbox(st, record, InboxEnvelope{AutoApprove: input.AutoApprove, Kind: "user", Source: "user:" + senderSource(actor(r).UserID, sender), SenderUserID: sender.UserID, SenderName: sender.Name, SenderAvatar: sender.Avatar, SenderAnonymous: sender.IsAnonymous, Text: input.Text, Attachments: input.Attachments, References: input.References, ModelID: input.ModelID, SkillIDs: input.SkillIDs, CloudSkillIDs: input.CloudSkillIDs, ConfigOptions: input.ConfigOptions})
		return 202, map[string]any{"queued": true, "envelopeId": id}, err
	}
	status, response, err := s.dispatchMessage(st, r, input, senderEventData(sender.UserID, sender.Name, sender.Avatar, sender.IsAnonymous))
	if err == nil {
		record.AutoHopCount = 0
		record.AutoRootEventID = ""
		record.AutomationScopes = nil
		record.CircuitBroken = false
	}
	return status, response, err
}

func senderSource(userID string, sender PresenceViewer) string {
	if sender.IsAnonymous {
		return sender.Key
	}
	return userID
}

func senderEventData(userID, name, avatar string, anonymous bool) map[string]any {
	if name == "" {
		return nil
	}
	data := map[string]any{"senderName": name, "senderAvatar": avatar, "senderAnonymous": anonymous}
	if userID != "" {
		data["senderUserId"] = userID
	}
	return data
}

func (s *Server) dispatchMessage(st *state, r *http.Request, input MessageInput, eventData map[string]any) (int, any, error) {
	record := st.Sessions[r.PathValue("id")]
	if record == nil {
		return 0, nil, missing()
	}
	if err := s.ensureSessionEventsLoaded(record); err != nil {
		return 0, nil, err
	}
	if record.WaitingClusterWorker && record.PendingClusterMessage != nil {
		return 0, nil, conflict("A message is already waiting for a cluster worker.")
	}
	if record.WorktreeCleaned {
		return 0, nil, conflict("This session's worktree was cleaned up; open a new session to continue.")
	}
	if sessionBusy(record.Session.Status) && !record.WaitingClusterWorker {
		return 0, nil, conflict("Only an idle session accepts a prompt. Wait for the current turn or interrupt it explicitly.")
	}
	m := st.Machines[record.Session.MachineID]
	exec := st.Machines[executionMachineID(record)]
	cluster := m.Machine.Kind == "kubernetes_cluster"
	live := !record.WaitingClusterWorker && !terminal(record.Session.Status) && !record.Hibernated && exec != nil && record.InstanceID == exec.Machine.InstanceID && !exec.Machine.Revoked
	if cluster && (exec == nil || exec.HiddenClusterID == "" || exec.Draining || !machineOnline(exec.Machine, s.now())) {
		live = false
	}
	if !live {
		if !cluster && !record.Hibernated && record.Session.Status != "closed" && record.Session.Status != "interrupted" && record.InstanceID == m.Machine.InstanceID {
			return 0, nil, conflict("This session cannot auto-resume; open a new session.")
		}
		if record.Session.NativeSessionID == "" && !cluster {
			return 0, nil, conflict("This session has no native history ID and cannot auto-resume; open a new session.")
		}
		if !s.machineAvailable(st, m.Machine) {
			return 0, nil, conflict("The machine is offline or revoked; wait for an online Node before auto-resuming.")
		}
	} else {
		if m.Machine.Revoked {
			return 0, nil, problem(403, "NODE_REVOKED", "Machine access has been revoked.")
		}
		if record.Session.Status != "idle" {
			return 0, nil, conflict("Only an idle session accepts a prompt.")
		}
	}
	if len(input.ConfigOptions) > 0 && !m.Machine.SessionConfig {
		return 0, nil, problem(422, "NODE_UPDATE_REQUIRED", "Update this Node before selecting native thinking levels or modes.")
	}
	if !pathAllowed(record.Session.Cwd, m.Machine) {
		return 0, nil, problem(403, "ROOT_DENIED", "The session working directory is no longer admitted by this machine.")
	}
	h, ok := findHarness(m.Machine, record.Session.HarnessID)
	if !ok || !h.Available {
		if !live {
			return 0, nil, conflict("The session Harness is unavailable; restore it before auto-resuming.")
		}
		return 0, nil, problem(422, "HARNESS_UNAVAILABLE", "This Harness is no longer available on the machine.")
	}
	if !live && !cluster && !h.Capabilities.Resume {
		return 0, nil, conflict("This Harness does not support native session resume; open a new session.")
	}
	caps := record.Session.Capabilities
	if !live {
		caps = h.Capabilities
	}
	if !caps.Prompt {
		return 0, nil, problem(422, "UNSUPPORTED", "The negotiated Harness does not support prompts.")
	}
	if (record.Session.ProjectID != "" || input.ModelID != "" || len(input.SkillIDs) > 0) && !h.Capabilities.Inspect {
		return 0, nil, problem(422, "NODE_UPDATE_REQUIRED", "Update this Node before using project scopes, model choices or skill references.")
	}
	if len(input.References) > 0 && !m.Machine.AIBRuntime {
		return 0, nil, problem(422, "NODE_UPDATE_REQUIRED", "Update this Node before using platform references.")
	}
	sources := input.cloudSkillSources
	if sources == nil {
		skillActor := actor(r).UserID
		if anon, _ := eventData["senderAnonymous"].(bool); anon {
			skillActor = ""
		} else if senderID, _ := eventData["senderUserId"].(string); senderID != "" {
			skillActor = senderID
		}
		sources = []cloudSkillSource{{skillActor, input.Text, input.CloudSkillIDs}}
	}
	cloudSkills, inlineSkillMD, err := s.resolveMessageCloudSkills(st, record, sources)
	if err != nil {
		return 0, nil, err
	}
	targetSupportsCloudSkills := m.Machine.CloudSkills
	if cluster {
		// A cold cluster turn will bind a worker that supports its payload.
		targetSupportsCloudSkills = !live || exec.Machine.CloudSkills
	}
	if len(cloudSkills) > 0 && !targetSupportsCloudSkills {
		for _, cs := range cloudSkills {
			if cs.FileCount > 1 {
				return 0, nil, problem(422, "NODE_UPDATE_REQUIRED", "Update this Node before invoking multi-file cloud skill bundles.")
			}
		}
	}

	prompt := input.Text
	if len(cloudSkills) > 0 && !targetSupportsCloudSkills {
		prompt = inlineCloudSkillFallbackPrompt(cloudSkills, inlineSkillMD) + prompt
	}
	if record.ResidentHandoff != "" {
		prompt = record.ResidentHandoff + prompt
	} else if record.HandoffPending {
		source := st.Sessions[record.Session.HandoffFromSessionID]
		if source == nil || !s.canReadSession(st, record.Session.OwnerID, source.Session) {
			return 0, nil, missing()
		}
		visibleSource := s.sessionRecordFor(st, record.Session.OwnerID, source)
		if visibleSource == nil {
			return 0, nil, missing()
		}
		if eventData == nil {
			eventData = map[string]any{}
		}
		mode := record.Session.HandoffMode
		if mode == "" {
			mode = "handoff"
		}
		upToSequence := record.Session.HandoffUpToSequence
		eventData["handoffFrom"] = map[string]any{
			"id": source.Session.ID, "title": source.Session.Title, "harnessId": source.Session.HarnessID,
			"upToSequence": upToSequence, "mode": mode,
		}
		prompt = handoffPrompt(visibleSource, upToSequence) + prompt
	}
	if len(input.References) > 0 {
		prompt = s.referencePrompt(st, actor(r).UserID, input.References) + prompt
	}
	prompt = residentRolePrompt(st, record) + prompt
	autoApprove := record.Session.AutoApprove
	if input.AutoApprove != nil {
		autoApprove = *input.AutoApprove
	}
	payload := map[string]any{"text": prompt}
	if len(input.Attachments) > 0 {
		payload["attachments"] = input.Attachments
	}
	if files := fileReferences(input.References); len(files) > 0 {
		payload["fileReferences"] = files
	}
	if input.AutoApprove != nil || autoApprove {
		payload["autoApprove"] = autoApprove
	}
	if m.Machine.AIBRuntime || record.Session.ResidentAgentID != "" || eventData["senderName"] != nil || len(cloudSkills) > 0 {
		payload["controllerMessage"] = true
	}
	if input.ModelID != "" {
		payload["modelId"] = input.ModelID
	}
	if len(input.SkillIDs) > 0 {
		payload["skillIds"] = input.SkillIDs
	}
	if len(cloudSkills) > 0 && targetSupportsCloudSkills {
		payload["cloudSkills"] = cloudSkills
	}
	if len(input.ConfigOptions) > 0 {
		payload["configOptions"] = input.ConfigOptions
	}
	restoreContext := ""
	if cluster && !live {
		restoreContext = handoffPrompt(record, 0)
	}
	if len(cloudSkills) > 0 {
		boundedPayload := payload
		if record.Session.PlatformArchived && cluster && !live {
			boundedPayload = maps.Clone(payload)
			boundedPayload["text"] = restoreContext + prompt
		}
		raw, err := json.Marshal(boundedPayload)
		if err != nil {
			return 0, nil, err
		}
		// Reserve space for the command and response envelopes.
		if len(raw) > maxNodeCommandResponseBytes-1024 {
			return 0, nil, problem(422, "CLOUD_SKILL_PROMPT_TOO_LARGE", "The message and cloud skills exceed the Node command budget. Shorten the message or select fewer cloud skills.")
		}
	}
	record.HandoffPending = false
	record.ResidentHandoff = ""
	if input.AutoApprove != nil {
		record.EverAutoApproved = record.EverAutoApproved || record.Session.AutoApprove || autoApprove
		record.Session.AutoApprove = autoApprove
		record.Session.UpdatedAt = s.now().UTC()
	}
	if !live {
		if (record.Session.ModelID != "" && !h.Capabilities.Inspect) || (len(record.Session.ConfigOptions) > 0 && !m.Machine.SessionConfig) {
			return 0, nil, conflict("Update this Node before auto-resuming with the saved native selections.")
		}
		// The previous process is gone, so it must not compete for a resume slot.
		record.Hibernated = true
		if err := s.reclaimIdleIfFull(st, m); err != nil {
			return 0, nil, err
		}
		if !cluster {
			record.InstanceID = m.Machine.InstanceID
			record.Hibernated = false
		}
		record.UnderlyingStatus = ""
		record.PendingPermissions = map[string][]string{}
		record.Session.Status = "running"
		record.Session.Error = ""
		record.FailureReported = false
		record.Session.Capabilities = h.Capabilities
	}
	record.FailoverAttemptsInTurn, record.TurnTriedAccounts = 0, nil
	record.FailoverHadProgressInTurn = false
	record.TurnHadProgress = false
	aa := record.Session.AutoApprove
	var persistedCloudSkills []CloudSkillCommandItem
	if targetSupportsCloudSkills && len(cloudSkills) > 0 {
		persistedCloudSkills = append([]CloudSkillCommandItem{}, cloudSkills...)
	}
	record.LastTurnPrompt = &pendingSessionPrompt{Text: prompt, RawUserText: input.Text, Attachments: append([]MessageAttachment{}, input.Attachments...), FileReferences: fileReferences(input.References), ModelID: input.ModelID, SkillIDs: append([]string{}, input.SkillIDs...), CloudSkills: persistedCloudSkills, ConfigOptions: maps.Clone(input.ConfigOptions), AutoApprove: &aa}
	if cluster && !live {
		record.ClusterRestoreContext = restoreContext
	}
	allocated := false
	if cluster && !live {
		record.Hibernated = true
		if _, err := s.ensureWorkspaceRebuild(st, workspaceByID(st, record.Session.WorkspaceID)); err != nil {
			return 0, nil, err
		}
		if !s.bindClusterWorkerForMessage(st, record, payload) {
			if err := s.waitForClusterWorker(st, record, record.Session.NativeSessionID, maps.Clone(payload)); err != nil {
				return 0, nil, err
			}
			allocated = true
		}
	}
	if !allocated {
		prepareClusterMessage(record, payload)
		allocated, err = s.provisionSessionPool(st, record, live, record.Session.NativeSessionID, maps.Clone(payload))
	}
	if err != nil {
		return 0, nil, err
	}
	var command Command
	if !allocated {
		if !live {
			if _, err := s.queueRuntimeOpen(st, record, record.Session.NativeSessionID); err != nil {
				return 0, nil, err
			}
		}
		command, err = s.queue(st, record, "message", payload)
		if err != nil {
			return 0, nil, err
		}
	} else if record.PendingPoolSwitch != nil {
		command.ID = record.PendingPoolSwitch.AccountSyncOpID
		if command.ID == "" {
			command.ID = record.PendingPoolSwitch.CloseCommandID
		}
		record.PendingPoolSwitch.MessagePayload["controllerMessage"] = true
	}
	if allocated || m.Machine.AIBRuntime || record.Session.ResidentAgentID != "" || len(eventData) > 0 || len(input.Attachments) > 0 || len(cloudSkills) > 0 {
		if eventData == nil {
			eventData = map[string]any{}
		}
		if len(input.Attachments) > 0 {
			eventData["attachments"] = input.Attachments
		}
		if len(input.References) > 0 {
			eventData["references"] = input.References
		}
		if len(cloudSkills) > 0 {
			badges := make([]map[string]any, 0, len(cloudSkills))
			for _, cs := range cloudSkills {
				b := map[string]any{"id": cs.ID, "slug": cs.Slug, "name": cs.Name}
				if cs.ProjectID != "" {
					b["projectId"] = cs.ProjectID
				}
				badges = append(badges, b)
			}
			eventData["cloudSkills"] = badges
		}
		text := input.Text
		if _, batch := eventData["inboxEvents"]; batch {
			text = "Inbox events"
		}
		if err := s.systemEvent(record, "user_message", text, eventData); err != nil {
			return 0, nil, err
		}
	}
	record.TurnStarted = false
	if record.Session.Status != "error" {
		record.Session.Status = "running"
		record.FailureReported = false
	}
	record.Session.ArchivedAt = nil
	record.Session.UpdatedAt = s.now().UTC()
	if command.ID == "" {
		command.ID, err = newID("deferred_")
		if err != nil {
			return 0, nil, err
		}
	}
	return 202, map[string]string{"commandId": command.ID}, nil
}

func (s *Server) interrupt(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct{}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	record, err := s.controlledSession(st, r.PathValue("id"))
	if err != nil {
		return 0, nil, err
	}
	if !record.Session.Capabilities.Interrupt {
		return 0, nil, problem(422, "UNSUPPORTED", "The negotiated Harness does not support interruption.")
	}
	if record.Session.Status != "running" && record.Session.Status != "waiting_permission" {
		return 0, nil, conflict("Only an active turn can be interrupted.")
	}
	if record.WaitingClusterWorker {
		record.WaitingClusterWorker = false
		record.PendingClusterMessage = nil
		record.Session.Status = "idle"
		record.Hibernated = true
		s.triggerClusterReconcile(record.Session.MachineID)
		return 200, map[string]bool{"ok": true}, nil
	}
	if record.PendingPoolSwitch != nil {
		if err := s.cancelSessionPoolSwitch(st, record); err != nil {
			return 0, nil, err
		}
		return 200, map[string]bool{"ok": true}, nil
	}
	command, err := s.queue(st, record, "interrupt", map[string]any{})
	if err != nil {
		return 0, nil, err
	}
	if err := s.denyDevicePermissions(st, record); err != nil {
		return 0, nil, err
	}
	return 202, map[string]string{"commandId": command.ID}, nil
}

func (s *Server) permission(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct {
		RequestID string `json:"requestId"`
		OptionID  string `json:"optionId"`
	}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	if !safeID(input.RequestID) || !safeID(input.OptionID) {
		return 0, nil, invalid("Safe requestId and optionId values are required.")
	}
	source := runtimeSource(st, r)
	if strings.HasPrefix(input.RequestID, "devperm_") {
		if source != nil {
			return 0, nil, problem(403, "HUMAN_APPROVAL_REQUIRED", "Device execution approvals require human confirmation.")
		}
		if err := s.resolveDevicePermission(st, st.Sessions[r.PathValue("id")], input.RequestID, input.OptionID); err != nil {
			return 0, nil, err
		}
		return 200, map[string]bool{"ok": true, "resolved": true}, nil
	}
	record, err := s.controlledSession(st, r.PathValue("id"))
	if err != nil {
		return 0, nil, err
	}
	if source != nil && slices.Contains(record.PendingPermissions[input.RequestID], input.OptionID) &&
		!pendingPermissionExternalAllowed(record, input.RequestID, input.OptionID) {
		return 0, nil, problem(403, "HUMAN_APPROVAL_REQUIRED", "This permission option requires human confirmation.")
	}
	command, err := s.submitNativePermissionLocked(st, record, input.RequestID, input.OptionID, actor(r).UserID, "web")
	if err != nil {
		return 0, nil, err
	}
	if source != nil && source.AutoHopCount > 0 {
		source.AutoHopCount--
	}
	return 202, map[string]string{"commandId": command.ID}, nil
}

func (s *Server) closeSession(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct{}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	if record := st.Sessions[r.PathValue("id")]; record != nil && record.WorktreeCleaned {
		s.appendSessionCancellation(record)
		record.Session.Status = "closed"
		record.Session.UpdatedAt = s.now().UTC()
		record.RuntimeTokenHash, record.TempDeviceGrants, record.Inbox = "", nil, nil
		return 200, map[string]bool{"ok": true}, s.denyDevicePermissions(st, record)
	}
	record, err := s.controlledSession(st, r.PathValue("id"))
	if err != nil {
		return 0, nil, err
	}
	if record.WaitingClusterWorker {
		record.WaitingClusterWorker = false
		record.PendingClusterMessage = nil
		s.appendSessionCancellation(record)
		record.Session.Status = "closed"
		record.Hibernated = true
		record.RuntimeTokenHash = ""
		s.triggerClusterReconcile(record.Session.MachineID)
		return 200, map[string]bool{"ok": true}, nil
	}
	if record.Session.Status == "closing" {
		return 0, nil, conflict("Session close is already pending.")
	}
	if record.PendingPoolSwitch != nil {
		if err := s.cancelSessionPoolSwitch(st, record); err != nil {
			return 0, nil, err
		}
	}
	command, err := s.queue(st, record, "close", map[string]any{})
	if err != nil {
		return 0, nil, err
	}
	record.RuntimeTokenHash = ""
	s.appendSessionCancellation(record)
	if err := s.denyDevicePermissions(st, record); err != nil {
		return 0, nil, err
	}
	record.TempDeviceGrants = nil
	record.Inbox = nil
	record.Session.Status = "closing"
	record.Session.UpdatedAt = s.now().UTC()
	return 202, map[string]string{"commandId": command.ID}, nil
}

func sessionBusy(status string) bool {
	return status == "opening" || status == "running" || status == "waiting_permission" || status == "closing"
}

func occupiedSessionSlots(st *state, machineID string) int {
	count := 0
	for _, record := range st.Sessions {
		if executionMachineID(record) == machineID && !terminal(record.Session.Status) && !record.Hibernated {
			count++
		}
	}
	return count
}

func (s *Server) reclaimIdleIfFull(st *state, m *machineRecord) error {
	if m.Machine.Kind == "kubernetes_cluster" {
		return nil
	}
	active := occupiedSessionSlots(st, m.Machine.ID) + s.scriptActiveSlots(m.Machine.ID)
	if active < m.Machine.Capacity {
		return nil
	}
	idle := []*sessionRecord{}
	for _, record := range st.Sessions {
		if record.Session.MachineID == m.Machine.ID && record.Session.Status == "idle" && !record.Hibernated {
			idle = append(idle, record)
		}
	}
	sort.Slice(idle, func(i, j int) bool {
		a, b := idle[i].Session, idle[j].Session
		if (a.ArchivedAt != nil) != (b.ArchivedAt != nil) {
			return a.ArchivedAt != nil
		}
		if !a.UpdatedAt.Equal(b.UpdatedAt) {
			return a.UpdatedAt.Before(b.UpdatedAt)
		}
		return a.ID < b.ID
	})
	for _, record := range idle {
		if _, err := s.queue(st, record, "reclaim", map[string]any{}); err != nil {
			return err
		}
		record.Hibernated = true
		active--
		if active < m.Machine.Capacity {
			return nil
		}
	}
	return conflict("Machine session capacity is full; stop a running turn before opening or resuming a session.")
}

func (s *Server) archiveSession(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct{}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	record := st.Sessions[r.PathValue("id")]
	if sessionBusy(record.Session.Status) {
		return 0, nil, conflict("Stop the current reply before archiving this session.")
	}
	return s.archiveSessionRecord(st, record)
}

func (s *Server) archiveSessionRecord(st *state, record *sessionRecord) (int, any, error) {
	if record.Session.ArchivedAt != nil {
		return 200, s.sessionReadView(record), nil
	}
	now := s.now().UTC()
	record.RuntimeTokenHash = ""
	record.TempDeviceGrants = nil
	record.Session.ArchivedAt = &now
	record.Session.UpdatedAt = now
	s.appendSessionCancellation(record)
	if err := s.denyDevicePermissions(st, record); err != nil {
		return 0, nil, err
	}
	clear(record.PendingPermissions)
	m := st.Machines[executionMachineID(record)]
	if m != nil && !terminal(record.Session.Status) && !record.Hibernated && machineOnline(m.Machine, now) && record.InstanceID == m.Machine.InstanceID {
		command, err := s.queue(st, record, "reclaim", map[string]any{})
		if err != nil {
			return 0, nil, err
		}
		if m.HiddenClusterID != "" {
			record.ClusterReclaimCommandID = command.ID
		} else {
			record.Hibernated = true
		}
	}
	if record.Session.Worktree && !record.WorktreeCleaned && record.Session.WorktreeBranch != "" && m != nil && machineOnline(m.Machine, now) {
		payload := map[string]any{"cwd": record.Session.Cwd, "branch": record.Session.WorktreeBranch, "force": false}
		if record.KeepCaseBranch {
			payload["keepBranch"] = true
		}
		if _, err := s.queueWorktreeCleanup(st, record, payload); err != nil {
			return 0, nil, err
		}
	}
	return 200, s.sessionReadView(record), nil
}

func (s *Server) unarchiveSession(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct{}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	record := st.Sessions[r.PathValue("id")]
	if err := s.ensureSessionEventsLoaded(record); err != nil {
		return 0, nil, err
	}
	record.Session.ArchivedAt = nil
	record.Session.UpdatedAt = s.now().UTC()
	return 200, s.sessionReadView(record), nil
}

func sessionDeleteBlocker(st *state, id string, record *sessionRecord, deletingSet map[string]bool) string {
	if record == nil {
		return "Session not found."
	}
	if record.Session.ArchivedAt == nil {
		return "Archive the session before permanently deleting it."
	}
	if sessionBusy(record.Session.Status) {
		return "Stop the current reply before permanently deleting this session."
	}
	for _, agent := range st.ResidentAgents {
		if agent != nil && agent.ActiveSessionID == id {
			return "This session is still bound to an active resident agent."
		}
	}
	for childID, child := range st.Sessions {
		if child != nil && !deletingSet[childID] && child.Session.ParentSessionID == id {
			return "Delete delegated child sessions before permanently deleting this session."
		}
	}
	return ""
}

func (s *Server) purgeSessionsFromState(st *state, ids map[string]bool) error {
	if len(ids) == 0 {
		return nil
	}
	for _, id := range sortedKeys(ids) {
		record := st.Sessions[id]
		if record == nil {
			continue
		}
		if err := s.denyDevicePermissions(st, record); err != nil {
			return err
		}
		delete(st.Sessions, id)
	}
	keptCommands := make([]*commandRecord, 0, len(st.Commands))
	for _, cmd := range st.Commands {
		if cmd != nil && cmd.Command.SessionID != "" && ids[cmd.Command.SessionID] {
			continue
		}
		keptCommands = append(keptCommands, cmd)
	}
	st.Commands = keptCommands
	for shareID, share := range st.SessionShares {
		if share != nil && ids[share.Share.SessionID] {
			delete(st.SessionShares, shareID)
		}
	}
	for _, project := range st.Projects {
		if project != nil && project.Project.SuperAgentSessionID != "" && ids[project.Project.SuperAgentSessionID] {
			project.Project.SuperAgentSessionID = ""
		}
	}
	for _, remaining := range st.Sessions {
		if remaining == nil || len(remaining.Watches) == 0 {
			continue
		}
		keptWatches := make([]SessionWatch, 0, len(remaining.Watches))
		for _, w := range remaining.Watches {
			if ids[w.WatcherSessionID] {
				continue
			}
			keptWatches = append(keptWatches, w)
		}
		remaining.Watches = keptWatches
	}
	return nil
}

func (s *Server) pruneSessionPresence(st *state) {
	s.presenceMu.Lock()
	defer s.presenceMu.Unlock()
	for id := range s.presence {
		if st.Sessions[id] == nil {
			delete(s.presence, id)
		}
	}
}

func (s *Server) deleteSession(st *state, r *http.Request, raw []byte) (int, any, error) {
	if len(strings.TrimSpace(string(raw))) > 0 {
		var input struct{}
		if err := decodeBody(raw, &input); err != nil {
			return 0, nil, err
		}
	}
	id := r.PathValue("id")
	record := st.Sessions[id]
	if record == nil {
		return 0, nil, missing()
	}
	deletingSet := map[string]bool{id: true}
	if reason := sessionDeleteBlocker(st, id, record, deletingSet); reason != "" {
		return 0, nil, conflict(reason)
	}
	if err := s.purgeSessionsFromState(st, deletingSet); err != nil {
		return 0, nil, err
	}
	return 200, map[string]any{"deleted": true, "id": id}, nil
}

func (s *Server) purgeArchivedSessions(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct {
		ProjectID string `json:"projectId,omitempty"`
	}
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err := decodeBody(raw, &input); err != nil {
			return 0, nil, err
		}
	}
	if input.ProjectID != "" && !safeID(input.ProjectID) {
		return 0, nil, invalid("projectId must be a valid identifier.")
	}
	userID := actor(r).UserID
	admin := isSiteAdmin(st, userID)

	totalArchived := 0
	candidates := map[string]bool{}
	for id, record := range st.Sessions {
		if record == nil || record.Session.OwnerID != userID || record.Session.ArchivedAt == nil {
			continue
		}
		if input.ProjectID != "" && record.Session.ProjectID != input.ProjectID {
			continue
		}
		if systemSession(st, record.Session) && !admin {
			continue
		}
		totalArchived++
		if sessionBusy(record.Session.Status) {
			continue
		}
		boundToResident := false
		for _, agent := range st.ResidentAgents {
			if agent != nil && agent.ActiveSessionID == id {
				boundToResident = true
				break
			}
		}
		if boundToResident {
			continue
		}
		candidates[id] = true
	}

	// Iteratively exclude any parent session that still has a non-deleted child session.
	for {
		removed := false
		for id := range candidates {
			for childID, child := range st.Sessions {
				if child != nil && !candidates[childID] && child.Session.ParentSessionID == id {
					delete(candidates, id)
					removed = true
					break
				}
			}
		}
		if !removed {
			break
		}
	}

	if err := s.purgeSessionsFromState(st, candidates); err != nil {
		return 0, nil, err
	}
	deletedIDs := sortedKeys(candidates)
	if deletedIDs == nil {
		deletedIDs = []string{}
	}
	return 200, map[string]any{
		"deletedIds":   deletedIDs,
		"deletedCount": len(deletedIDs),
		"skippedCount": totalArchived - len(deletedIDs),
	}, nil
}

func (s *Server) queue(st *state, session *sessionRecord, kind string, payload map[string]any) (Command, error) {
	if kind == "message" && session.Session.CaseID != "" {
		payload["caseId"] = session.Session.CaseID
	}
	if len(st.Commands) >= 101000 || ((kind == "open" || kind == "message") && len(st.Commands) >= 100000) {
		return Command{}, errStateLimit
	}
	id, err := newID("command_")
	if err != nil {
		return Command{}, err
	}
	command := Command{ID: id, MachineID: executionMachineID(session), SessionID: session.Session.ID, Type: kind, Payload: payload, CreatedAt: s.now().UTC()}
	record := &commandRecord{Command: command, InstanceID: session.InstanceID}
	if credential, ok := payload["gitCredential"]; ok {
		raw, err := json.Marshal(credential)
		if err != nil {
			return Command{}, err
		}
		record.GitCredentialCipher, err = s.store.seal(raw)
		if err != nil {
			return Command{}, err
		}
		delete(payload, "gitCredential")
	}
	if credentials, ok := payload["gitCredentials"]; ok {
		raw, err := json.Marshal(credentials)
		if err != nil {
			return Command{}, err
		}
		record.GitCredentialsCipher, err = s.store.seal(raw)
		if err != nil {
			return Command{}, err
		}
		delete(payload, "gitCredentials")
	}
	if token, ok := payload["sessionToken"].(string); ok {
		record.RuntimeTokenCipher, err = s.store.seal([]byte(token))
		if err != nil {
			return Command{}, err
		}
		delete(payload, "sessionToken")
	}
	if kind == "open" {
		session.CatalogOpenID = id
		session.CatalogGen = catalogGeneration(st, session.Session.MachineID, session.Session.HarnessID)
	}
	st.Commands = append(st.Commands, record)
	return command, nil
}

func (s *Server) setSessionAutoApprove(st *state, r *http.Request, raw []byte) (int, any, error) {
	if runtimeSource(st, r) != nil {
		return 0, nil, problem(403, "HUMAN_APPROVAL_REQUIRED", "跳过审批设置需要人工确认。")
	}
	var input struct {
		AutoApprove *bool `json:"autoApprove"`
	}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	if input.AutoApprove == nil {
		return 0, nil, invalid("autoApprove must be a boolean.")
	}
	record := st.Sessions[r.PathValue("id")]
	if record == nil || record.Session.OwnerID != actor(r).UserID {
		return 0, nil, missing()
	}
	if record.Session.ProjectID != "" && !editable(projectRole(st, actor(r).UserID, record.Session.ProjectID)) {
		return 0, nil, problem(403, "PROJECT_READ_ONLY", "当前项目角色无权修改会话。")
	}
	if record.Session.ArchivedAt != nil {
		return 0, nil, conflict("请先取消归档再修改会话。")
	}
	record.EverAutoApproved = record.EverAutoApproved || record.Session.AutoApprove || *input.AutoApprove
	record.Session.AutoApprove = *input.AutoApprove
	record.Session.UpdatedAt = s.now().UTC()
	m := st.Machines[executionMachineID(record)]
	if !terminal(record.Session.Status) && !record.Hibernated && m != nil && !m.Machine.Revoked && machineOnline(m.Machine, s.now()) && record.InstanceID == m.Machine.InstanceID {
		if _, err := s.queue(st, record, "set_auto_approve", map[string]any{"autoApprove": record.Session.AutoApprove}); err != nil {
			return 0, nil, err
		}
	}
	return 200, map[string]any{"session": record.Session}, nil
}
