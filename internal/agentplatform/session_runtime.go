package agentplatform

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
)

const (
	runtimeSkillsListRoute   = "GET /api/v1/runtime/skills"
	runtimeSkillArchiveRoute = "GET /api/v1/runtime/skills/{slugOrId}/archive"
)

func (s *Server) collaborationRoutes() {
	s.mux.HandleFunc(runtimeSkillsListRoute, s.runtimeCloudSkillsHTTP)
	s.mux.HandleFunc(runtimeSkillArchiveRoute, s.runtimeCloudSkillsHTTP)
	s.runtimeDeviceRoutes()
	s.delegationRoutes()
	s.route("DELETE /api/v1/sessions/{id}/inbox/{envelopeId}", "admin", true, s.deleteInbox)
	s.route("POST /api/v1/sessions/{id}/events/ingest", "admin", true, s.ingestEvents)
	s.route("POST /api/v1/projects/{id}/events/ingest", "admin", true, s.ingestEvents)
	s.route("GET /api/v1/runtime/status", "runtime", false, s.runtimeStatus)
	s.route("GET /api/v1/runtime/sessions/{id}/read", "runtime", false, s.runtimeRead)
	s.route("POST /api/v1/runtime/sessions/{id}/send", "runtime", true, s.runtimeSend)
	s.mux.HandleFunc("POST /api/v1/machines/{id}/workspace-probe", s.workspaceProbeHTTP)
	s.mux.HandleFunc("POST /api/v1/machines/{id}/workspace-files", s.workspaceFilesHTTP)
	s.mux.HandleFunc("GET /api/v1/sessions/{id}/attachments/{assetId}", s.sessionAttachmentHTTP)
	s.mux.HandleFunc("GET /api/v1/node/commands/{commandId}/attachments/{assetId}", s.commandAttachmentHTTP)
}
func runtimeSession(st *state, secret string) (*sessionRecord, error) {
	if len(secret) != 38 || !strings.HasPrefix(secret, "asess_") {
		return nil, memoryUnauthorized()
	}
	hash := digest([]byte(secret))
	for _, r := range st.Sessions {
		if r.RuntimeTokenHash != "" && subtle.ConstantTimeCompare([]byte(hash), []byte(r.RuntimeTokenHash)) == 1 {
			m := st.Machines[r.Session.MachineID]
			if systemSession(st, r.Session) && !isSiteAdmin(st, r.Session.OwnerID) || r.Session.ArchivedAt != nil || r.Session.Status == "closing" || st.Users[r.Session.OwnerID] == nil || m == nil || m.Machine.Revoked || r.Session.ProjectID != "" && projectRole(st, r.Session.OwnerID, r.Session.ProjectID) == "" {
				break
			}
			return r, nil
		}
	}
	return nil, memoryUnauthorized()
}
func runtimeSource(st *state, r *http.Request) *sessionRecord {
	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer asess_") {
		return nil
	}
	source, _ := runtimeSession(st, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	return source
}
func runtimeTargetAllowed(st *state, source *sessionRecord, target Session, write bool) bool {
	if source.Session.ProjectID != target.ProjectID || systemSession(st, source.Session) != systemSession(st, target) {
		return false
	}
	if target.ProjectID == "" {
		return source.Session.OwnerID == target.OwnerID
	}
	role := projectRole(st, source.Session.OwnerID, target.ProjectID)
	return role != "" && (!write || editable(role))
}
func (s *Server) authorizeRuntimeRequest(st *state, r *http.Request) error {
	source := runtimeSource(st, r)
	if runtimeCaseRoute(r.Pattern) {
		if source == nil {
			return memoryUnauthorized()
		}
		if source.AutomationScopes != nil && !allowsModule(*source.AutomationScopes, "sessions") {
			return runtimeModuleDenied()
		}
		return nil
	}
	if source != nil && source.AutomationScopes != nil && r.URL.Path != "/api/v1/runtime/status" {
		if !allowsModule(*source.AutomationScopes, "sessions") {
			return runtimeModuleDenied()
		}
		switch {
		case r.Method == "GET" && (r.URL.Path == "/api/v1/runtime/targets" || r.URL.Path == "/api/v1/runtime/workspace" ||
			r.URL.Path == "/api/v1/runtime/skills" || strings.HasPrefix(r.URL.Path, "/api/v1/runtime/skills/") ||
			strings.HasSuffix(r.URL.Path, "/read")):
		case r.Method == "POST" && (r.URL.Path == "/api/v1/runtime/sessions/start" || r.URL.Path == "/api/v1/runtime/workspace/fork" ||
			r.URL.Path == "/api/v1/runtime/git-credential" ||
			strings.HasSuffix(r.URL.Path, "/watch") || strings.HasSuffix(r.URL.Path, "/wait") ||
			strings.HasSuffix(r.URL.Path, "/cancel") || strings.HasSuffix(r.URL.Path, "/send") ||
			strings.HasSuffix(r.URL.Path, "/answer")):
		default:
			return runtimeModuleDenied()
		}
	}
	switch r.Pattern {
	case "GET /api/v1/runtime/workspace", "POST /api/v1/runtime/workspace/fork", "POST /api/v1/runtime/git-credential":
		if source == nil {
			return memoryUnauthorized()
		}
		return nil
	case runtimeSkillsListRoute, runtimeSkillArchiveRoute:
		if source == nil {
			return memoryUnauthorized()
		}
		return nil
	}
	if r.URL.Path == "/api/v1/runtime/status" || r.URL.Path == "/api/v1/runtime/targets" || r.URL.Path == "/api/v1/runtime/sessions/start" {
		return nil
	}
	target := st.Sessions[r.PathValue("id")]
	if target == nil {
		return missing()
	}
	userID := actor(r).UserID
	owner := target.Session.OwnerID == userID
	share, err := s.sessionRequestShare(st, r, target.Session)
	if err != nil {
		return err
	}
	if source != nil {
		if !runtimeTargetAllowed(st, source, target.Session, false) {
			return problem(403, "RUNTIME_SCOPE_DENIED", "Session tokens can only access their own project or owner's personal sessions.")
		}
	}
	if runtimeWritesTarget(r) {
		if !owner && (!strings.HasSuffix(r.URL.Path, "/send") || !share.Share.writable()) {
			return problem(403, "SESSION_OWNER_REQUIRED", "This action requires session ownership or a writable share for messages.")
		}
		return s.sessionExecutionScope(st, target.Session)
	}
	if share != nil && share.Share.ContentMode == "snapshot" && strings.HasSuffix(r.URL.Path, "/watch") {
		return problem(403, "SHARE_READ_ONLY", "Snapshot shares do not provide live watches.")
	}
	return nil
}

func (s *Server) queueRuntimeOpen(st *state, record *sessionRecord, resumeID string) (Command, error) {
	return s.queueRuntimeOpenPayload(st, record, resumeID, sessionOpenPayload(st, record, resumeID))
}
func (s *Server) queueRuntimeOpenPayload(st *state, record *sessionRecord, resumeID string, payload map[string]any) (Command, error) {
	m := st.Machines[executionMachineID(record)]
	if !m.Machine.WorkspaceRuntime {
		delete(payload, "workspace")
		delete(payload, "archiveMode")
		delete(payload, "restoreNativeOnly")
	}
	workspace := workspaceByID(st, record.Session.WorkspaceID)
	if workspace != nil && m.Machine.WorkspaceRuntime {
		payload["workspace"] = s.workspaceViewFor(st, workspace, record.Session.OwnerID)
	}
	needsLegacyBoot := false
	if record.ExplicitWorkspace && workspace != nil && workspace.Workspace.SourceLocationID != "" {
		loc := st.Locations[workspace.Workspace.SourceLocationID]
		needsLegacyBoot = loc != nil && loc.Mode == "managed"
	}
	if (!record.ExplicitWorkspace || needsLegacyBoot) && (resumeID == "" || record.NeedsArchiveRestore) && (record.Session.WorktreeBranch == "" || record.NeedsArchiveRestore) {
		if err := s.worktreeOpenPayload(st, record, payload); err != nil {
			return Command{}, err
		}
	}
	if record.PendingUncommittedPatch != "" && resumeID == "" && !record.NeedsArchiveRestore {
		payload["uncommittedPatch"] = record.PendingUncommittedPatch
	}
	if !m.Machine.AIBRuntime {
		return s.queue(st, record, "open", payload)
	}
	if resumeID != "" && record.eventCount() > 0 {
		payload["suppressReplay"] = true
	}
	secret, err := newID("asess_")
	if err != nil {
		return Command{}, err
	}
	record.RuntimeTokenHash = digest([]byte(secret))
	endpoint := m.Machine.ControllerURL
	if endpoint == "" {
		endpoint = s.auth.publicOrigin
	}
	if endpoint == "" {
		return Command{}, invalid("The Node must report controllerUrl before using the session runtime.")
	}
	payload["runtimeEndpoint"], payload["sessionToken"] = endpoint, secret
	return s.queue(st, record, "open", payload)
}

type scriptRuntimeContextKey struct{}

func (s *Server) runtimeStatus(st *state, r *http.Request, _ []byte) (int, any, error) {
	if run, ok := r.Context().Value(scriptRuntimeContextKey{}).(ScriptRun); ok {
		result := map[string]any{"runId": run.ID, "projectId": run.ProjectID, "hopCount": run.HopCount, "status": run.Status}
		if p := st.Projects[run.ProjectID]; p != nil {
			result["project"] = s.projectFor(st, p, run.TriggeredByUser)
		}
		return 200, result, nil
	}
	result := map[string]any{"projects": []Project{}, "memoryScopes": []string{"global"}}
	source := runtimeSource(st, r)
	if source == nil {
		projects := []Project{}
		for _, p := range st.Projects {
			if projectRole(st, actor(r).UserID, p.Project.ID) != "" {
				projects = append(projects, s.projectFor(st, p, actor(r).UserID))
			}
		}
		result["projects"] = projects
		return 200, result, nil
	}
	result["session"] = s.sessionReadView(source)
	if p := st.Projects[source.Session.ProjectID]; p != nil {
		result["project"] = s.projectFor(st, p, source.Session.OwnerID)
		locations := []ProjectLocation{}
		for _, id := range sortedKeys(st.Locations) {
			l := st.Locations[id]
			if l.ProjectID == p.Project.ID {
				locations = append(locations, *l)
			}
		}
		result["locations"], result["boundDevices"] = locations, p.BoundDevices
		result["memoryScopes"] = []string{"global", "project:" + p.Project.ID}
	}
	return 200, result, nil
}
func detectReplayedResumeIndices(events []Event) map[int]bool {
	firstNativeIdx := -1
	var replayed map[int]bool
	for idx, ev := range events {
		if ev.Type != "native_session" {
			continue
		}
		if firstNativeIdx < 0 {
			firstNativeIdx = idx
			continue
		}
		cursor := idx - 1
		var candidates []int
		for cursor > firstNativeIdx {
			c := events[cursor]
			if strings.HasPrefix(c.EventID, "controller_") || c.Type == "status" || c.Type == "native_session" {
				break
			}
			candidates = append(candidates, cursor)
			cursor--
		}
		if len(candidates) > 0 && cursor >= 0 {
			b := events[cursor]
			bStatus, _ := b.Data["status"].(string)
			if strings.HasPrefix(b.EventID, "controller_") || (b.Type == "status" && bStatus != "running" && bStatus != "waiting_permission") {
				if replayed == nil {
					replayed = map[int]bool{}
				}
				for _, rIdx := range candidates {
					replayed[rIdx] = true
				}
			}
		}
	}
	return replayed
}

func sliceEventsWithoutReplay(events []Event, startIdx, endIdx int) []Event {
	replayed := detectReplayedResumeIndices(events)
	if len(replayed) == 0 {
		return events[startIdx:endIdx]
	}
	out := make([]Event, 0, endIdx-startIdx)
	for idx := startIdx; idx < endIdx; idx++ {
		if !replayed[idx] {
			out = append(out, events[idx])
		}
	}
	return out
}

func truncateRunes(s string, maxRunes int) (string, bool) {
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s, false
	}
	if maxRunes <= 0 {
		return "", true
	}
	return string(runes[:maxRunes]) + "…", true
}

func truncateUTF8Bytes(s string, maxBytes int) (string, bool) {
	if len(s) <= maxBytes {
		return s, false
	}
	if maxBytes <= 3 {
		return "", true
	}
	limit := maxBytes - 3
	cut := 0
	for idx := range s {
		if idx > limit {
			break
		}
		cut = idx
	}
	return s[:cut] + "…", true
}

func formatUserTurnText(e Event) string {
	if e.Data == nil || e.Data["inboxEvents"] == nil {
		return e.Text
	}
	var parts []string
	appendEnv := func(kind, sender, source, text string) {
		who := sender
		if who == "" {
			who = source
		}
		header := kind
		if who != "" {
			header += " from " + who
		}
		parts = append(parts, "["+header+"] "+strings.TrimSpace(text))
	}
	switch list := e.Data["inboxEvents"].(type) {
	case []InboxEnvelope:
		for _, env := range list {
			appendEnv(env.Kind, env.SenderName, env.Source, env.Text)
		}
	case []any:
		for _, raw := range list {
			if m, ok := raw.(map[string]any); ok {
				kind, _ := m["kind"].(string)
				sender, _ := m["senderName"].(string)
				source, _ := m["source"].(string)
				text, _ := m["text"].(string)
				appendEnv(kind, sender, source, text)
			}
		}
	}
	if len(parts) == 0 {
		return e.Text
	}
	return strings.Join(parts, "\n")
}

type sessionTurn struct {
	Turn         int     `json:"turn"`
	Status       string  `json:"status"`
	FromSequence int64   `json:"fromSequence,omitempty"`
	ToSequence   int64   `json:"toSequence,omitempty"`
	User         string  `json:"user,omitempty"`
	Assistant    string  `json:"assistant,omitempty"`
	Error        string  `json:"error,omitempty"`
	userEvent    *Event  `json:"-"`
	assistEvent  *Event  `json:"-"`
	errorEvent   *Event  `json:"-"`
	permEvents   []Event `json:"-"`
}

func turnToEvents(t sessionTurn) []Event {
	var out []Event
	if t.userEvent != nil {
		ev := *t.userEvent
		ev.Text = t.User
		out = append(out, ev)
	}
	if t.assistEvent != nil {
		ev := *t.assistEvent
		ev.Text = t.Assistant
		out = append(out, ev)
	}
	if t.errorEvent != nil && (t.assistEvent == nil || t.Status == "error") {
		ev := *t.errorEvent
		ev.Text = t.Error
		out = append(out, ev)
	}
	out = append(out, t.permEvents...)
	return out
}

func extractSessionTurns(record *sessionRecord) []sessionTurn {
	if record == nil || len(record.Events) == 0 {
		return nil
	}
	coalesced := coalesceEventsForRead(sliceEventsWithoutReplay(record.Events, 0, len(record.Events)))
	turns := []sessionTurn{}
	ensureTurn := func(seq int64) *sessionTurn {
		if len(turns) == 0 {
			turns = append(turns, sessionTurn{Turn: 1, Status: "completed", FromSequence: seq, ToSequence: seq})
		}
		t := &turns[len(turns)-1]
		if seq > t.ToSequence {
			t.ToSequence = seq
		}
		return t
	}
	for _, e := range coalesced {
		if e.Type == "user_message" {
			userText := formatUserTurnText(e)
			copied := e
			copied.Text = userText
			copied.Data = nil
			turns = append(turns, sessionTurn{
				Turn:         len(turns) + 1,
				Status:       "completed",
				FromSequence: e.Sequence,
				ToSequence:   e.Sequence,
				User:         userText,
				userEvent:    &copied,
			})
			continue
		}
		if len(turns) > 0 && e.Sequence > turns[len(turns)-1].ToSequence {
			turns[len(turns)-1].ToSequence = e.Sequence
		}
		switch e.Type {
		case "assistant_message":
			if strings.TrimSpace(e.Text) == "" {
				continue
			}
			t := ensureTurn(e.Sequence)
			copied := e
			copied.Data = nil
			t.Assistant = e.Text
			t.assistEvent = &copied
			if t.Status == "error" {
				t.Status = "completed"
			}
		case "error":
			errText := strings.TrimSpace(e.Text)
			if errText == "" && e.Data != nil {
				if msg, ok := e.Data["message"].(string); ok {
					errText = strings.TrimSpace(msg)
				}
			}
			if errText != "" {
				t := ensureTurn(e.Sequence)
				copied := e
				copied.Text = errText
				copied.Data = nil
				t.Error = errText
				t.errorEvent = &copied
				t.Status = "error"
			}
		case "permission_request":
			reqID, _ := e.Data["requestId"].(string)
			if reqID == "" || len(record.PendingPermissions[reqID]) > 0 {
				t := ensureTurn(e.Sequence)
				t.permEvents = append(t.permEvents, e)
			}
		case "status":
			if len(turns) > 0 {
				if st, _ := e.Data["status"].(string); st == "interrupted" {
					turns[len(turns)-1].Status = "interrupted"
				}
			}
		}
	}
	if len(turns) > 0 {
		last := &turns[len(turns)-1]
		switch record.Session.Status {
		case "opening", "running", "closing", "waiting_permission":
			last.Status = record.Session.Status
		case "interrupted":
			last.Status = "interrupted"
		case "error":
			last.Status = "error"
			if last.Error == "" && record.Session.Error != "" {
				last.Error = record.Session.Error
			}
		}
	}
	return turns
}

func coalesceEventsForRead(events []Event) []Event {
	out := make([]Event, 0, len(events))
	var deltaBuf *Event
	flushDelta := func() {
		if deltaBuf != nil {
			if deltaBuf.Text != "" {
				out = append(out, *deltaBuf)
			}
			deltaBuf = nil
		}
	}
	for _, e := range events {
		if e.Type == "assistant_delta" {
			if deltaBuf == nil {
				copied := e
				copied.Type = "assistant_message"
				deltaBuf = &copied
			} else {
				deltaBuf.Text += e.Text
				deltaBuf.Sequence = e.Sequence
				deltaBuf.CreatedAt = e.CreatedAt
			}
			continue
		}
		if e.Type == "assistant_message" {
			if deltaBuf != nil {
				combined := deltaBuf.Text
				deltaBuf = nil
				if e.Text == combined || strings.HasPrefix(e.Text, combined) {
					out = append(out, e)
				} else if strings.HasSuffix(combined, e.Text) {
					merged := e
					merged.Text = combined
					out = append(out, merged)
				} else {
					if combined != "" {
						prev := e
						prev.Text = combined
						out = append(out, prev)
					}
					out = append(out, e)
				}
				continue
			}
			out = append(out, e)
			continue
		}
		flushDelta()
		out = append(out, e)
	}
	flushDelta()
	return out
}

func (s *Server) runtimeRead(st *state, r *http.Request, _ []byte) (int, any, error) {
	record := st.Sessions[r.PathValue("id")]
	share, err := s.sessionRequestShare(st, r, record.Session)
	if err != nil {
		return 0, nil, err
	}
	if err := s.ensureSessionEventsLoaded(record); err != nil {
		return 0, nil, err
	}
	sessionView := s.sessionViewFor(st, record, share, nil)
	record = sharedSessionRecord(record, share)
	view := r.URL.Query().Get("view")
	if view != "" && view != "turns" && view != "result" && view != "events" {
		return 0, nil, invalid("view must be turns, result or events.")
	}
	full := false
	if value := r.URL.Query().Get("full"); value != "" {
		var err error
		full, err = strconv.ParseBool(value)
		if err != nil {
			return 0, nil, invalid("full must be true or false.")
		}
	}
	turns := extractSessionTurns(record)
	totalTurns := len(turns)

	if full || view == "events" {
		from, to := int64(0), int64(len(record.Events))
		for _, param := range []struct {
			name string
			v    *int64
		}{{"from", &from}, {"to", &to}} {
			if value := r.URL.Query().Get(param.name); value != "" {
				n, err := strconv.ParseInt(value, 10, 64)
				if err != nil || n < 0 {
					return 0, nil, invalid("from/to must be nonnegative event sequence numbers.")
				}
				*param.v = n
			}
		}
		if from > to || to > int64(len(record.Events)) {
			return 0, nil, invalid("from/to are outside the session event history.")
		}
		startIdx := 0
		if from > 1 {
			startIdx = int(from - 1)
		}
		var window []Event
		if startIdx < int(to) {
			window = coalesceEventsForRead(sliceEventsWithoutReplay(record.Events, startIdx, int(to)))
		}
		items := []Event{}
		used := 0
		truncated := false
		for i := len(window) - 1; i >= 0; i-- {
			e := window[i]
			if !full && e.Type != "user_message" && e.Type != "assistant_message" && e.Type != "error" && e.Type != "permission_request" && e.Type != "notice" {
				continue
			}
			if !full && len([]rune(e.Text)) > 4000 {
				e.Text = string([]rune(e.Text)[:4000]) + "…"
			}
			if !full && e.Type != "permission_request" {
				e.Data = nil
			}
			raw, _ := json.Marshal(e)
			if used+len(raw) > 512<<10 || len(items) >= 500 || !full && len(items) >= 40 {
				truncated = true
				break
			}
			used += len(raw)
			items = append(items, e)
		}
		for i, j := 0, len(items)-1; i < j; i, j = i+1, j-1 {
			items[i], items[j] = items[j], items[i]
		}
		return 200, map[string]any{"session": sessionView, "view": "events", "totalTurns": totalTurns, "events": items, "pendingPermissions": record.PendingPermissions, "from": from, "to": to, "truncated": truncated}, nil
	}

	if view == "result" {
		if totalTurns == 0 {
			return 200, map[string]any{"session": sessionView, "view": "result", "totalTurns": 0, "events": []Event{}, "pendingPermissions": record.PendingPermissions, "truncated": false}, nil
		}
		last := turns[totalTurns-1]
		uText, uTrunc := truncateRunes(last.User, 8000)
		aText, aTrunc := truncateUTF8Bytes(last.Assistant, 256<<10)
		last.User, last.Assistant = uText, aText
		items := turnToEvents(last)
		return 200, map[string]any{"session": sessionView, "view": "result", "totalTurns": totalTurns, "latestTurn": last, "events": items, "pendingPermissions": record.PendingPermissions, "truncated": uTrunc || aTrunc}, nil
	}

	hasFrom := r.URL.Query().Get("from") != ""
	hasTo := r.URL.Query().Get("to") != ""
	var from, to int64
	for _, param := range []struct {
		name string
		v    *int64
	}{{"from", &from}, {"to", &to}} {
		if value := r.URL.Query().Get(param.name); value != "" {
			n, err := strconv.ParseInt(value, 10, 64)
			if err != nil || n < 0 {
				return 0, nil, invalid("from/to must be nonnegative turn numbers.")
			}
			*param.v = n
		}
	}
	if hasFrom && hasTo && from > to {
		return 0, nil, invalid("from must not exceed to.")
	}
	if totalTurns == 0 {
		return 200, map[string]any{"session": sessionView, "view": "turns", "totalTurns": 0, "turns": []sessionTurn{}, "events": []Event{}, "pendingPermissions": record.PendingPermissions, "from": 0, "to": 0, "truncated": false}, nil
	}
	truncated := false
	var startTurn, endTurn int64
	if !hasFrom && !hasTo {
		endTurn = int64(totalTurns)
		startTurn = endTurn - 9
		if startTurn < 1 {
			startTurn = 1
		}
		if startTurn > 1 {
			truncated = true
		}
	} else {
		startTurn = from
		if !hasFrom || startTurn < 1 {
			startTurn = 1
		}
		endTurn = to
		if !hasTo || endTurn > int64(totalTurns) {
			endTurn = int64(totalTurns)
		}
		if startTurn > int64(totalTurns) {
			return 200, map[string]any{"session": sessionView, "view": "turns", "totalTurns": totalTurns, "turns": []sessionTurn{}, "events": []Event{}, "pendingPermissions": record.PendingPermissions, "from": startTurn, "to": int64(totalTurns), "truncated": false}, nil
		}
		if endTurn-startTurn+1 > 50 {
			endTurn = startTurn + 49
			truncated = true
		}
	}

	selected := []sessionTurn{}
	used := 0
	const maxTurnBudget = 480 << 10
	addTurn := func(t sessionTurn) bool {
		uText, uTrunc := truncateRunes(t.User, 6000)
		aText, aTrunc := truncateRunes(t.Assistant, 24000)
		t.User, t.Assistant = uText, aText
		raw, _ := json.Marshal(t)
		if len(selected) > 0 && used+len(raw)*2 > maxTurnBudget {
			truncated = true
			return false
		}
		if uTrunc || aTrunc {
			truncated = true
		}
		used += len(raw) * 2
		selected = append(selected, t)
		return true
	}
	if hasFrom {
		for idx := int(startTurn) - 1; idx < int(endTurn); idx++ {
			if !addTurn(turns[idx]) {
				break
			}
		}
	} else {
		for idx := int(endTurn) - 1; idx >= int(startTurn)-1; idx-- {
			if !addTurn(turns[idx]) {
				break
			}
		}
		for i, j := 0, len(selected)-1; i < j; i, j = i+1, j-1 {
			selected[i], selected[j] = selected[j], selected[i]
		}
	}
	items := []Event{}
	actualFrom, actualTo := int64(0), int64(0)
	if len(selected) > 0 {
		actualFrom = int64(selected[0].Turn)
		actualTo = int64(selected[len(selected)-1].Turn)
		for _, t := range selected {
			items = append(items, turnToEvents(t)...)
		}
	}
	return 200, map[string]any{"session": sessionView, "view": "turns", "totalTurns": totalTurns, "turns": selected, "events": items, "pendingPermissions": record.PendingPermissions, "from": actualFrom, "to": actualTo, "truncated": truncated}, nil
}
func (s *Server) runtimeSend(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct {
		Message     string              `json:"message"`
		Attachments []MessageAttachment `json:"attachments,omitempty"`
		References  []ResourceReference `json:"references,omitempty"`
	}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	if strings.TrimSpace(input.Message) == "" && len(input.Attachments) == 0 || !bounded(input.Message, 100000) || len(input.References) > 16 {
		return 0, nil, invalid("message must contain 1..100000 characters with at most 16 references.")
	}
	target := st.Sessions[r.PathValue("id")]
	attachments, err := s.resolveAttachments(st, r, target.Session.ProjectID, input.Attachments)
	if err != nil {
		return 0, nil, err
	}
	if target.Session.ArchivedAt != nil {
		return 0, nil, conflict("Unarchive the target before sending events.")
	}
	source := runtimeSource(st, r)
	refs, err := s.resolveReferences(st, actor(r).UserID, target, input.References, false)
	if err != nil {
		return 0, nil, err
	}
	if source != nil {
		for _, ref := range refs {
			if ref.Kind == "drive_file" {
				if !allowsModule(sessionAutomationScopes(source), "files") {
					return 0, nil, runtimeModuleDenied()
				}
				volID, _, _ := parseDriveFileReference(ref.ID)
				if _, err := s.storage.authorizedVolume(st, assetAccess{userID: source.Session.OwnerID, session: source}, volID, false); err != nil {
					return 0, nil, err
				}
			}
			if ref.Kind == "session" && !runtimeTargetAllowed(st, source, st.Sessions[ref.ID].Session, false) {
				return 0, nil, missing()
			}
			if ref.Kind == "memory" {
				s.memories.mu.Lock()
				item := s.memories.state.Items[ref.ID]
				s.memories.mu.Unlock()
				if item.Scope == "project" && item.ProjectID != source.Session.ProjectID {
					return 0, nil, missing()
				}
				if item.Scope == "library" {
					project := st.Projects[source.Session.ProjectID]
					if project == nil || !containsMemoryLibrary(project.Project.MemoryLibraryIDs, item.LibraryID) {
						return 0, nil, missing()
					}
				}
			}
			if ref.Kind == "machine" {
				allowed := ref.ID == source.Session.MachineID
				for _, l := range st.Locations {
					if l.ProjectID == source.Session.ProjectID && source.Session.ProjectID != "" && l.MachineID == ref.ID {
						allowed = true
					}
				}
				if !allowed {
					return 0, nil, missing()
				}
			}
		}
	}
	env := InboxEnvelope{Kind: "agent_message", Source: "user:" + actor(r).UserID, Text: input.Message, Attachments: attachments, References: refs}
	if source != nil {
		env.Source = "session:" + source.Session.ID
		env.SenderName = source.Session.HarnessID + " · " + source.Session.Title
		env.AutoHop = source.AutoHopCount + 1
		env.RootEventID = source.AutoRootEventID
		env.AutomationScopes = source.AutomationScopes
		if source.AutomationScopes != nil && env.AutoHop >= maxAutoHops {
			return 0, nil, conflict("The automatic message hop limit was reached.")
		}
	}
	id, dispatched, err := s.appendInbox(st, target, env)
	if err != nil {
		return 0, nil, err
	}
	return inboxResponse(id, dispatched)
}
