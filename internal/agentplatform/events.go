package agentplatform

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
)

type nativePermissionRequest struct {
	RequestID string                   `json:"requestId"`
	Title     string                   `json:"title"`
	Details   map[string]any           `json:"details,omitempty"`
	Options   []nativePermissionOption `json:"options"`
}

type nativePermissionOption struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Kind string `json:"kind,omitempty"`
}

func normalizePermissionTitle(raw string) string {
	var b strings.Builder
	prevSpace := false
	for _, r := range strings.TrimSpace(raw) {
		if r == 0 || (unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t') {
			return ""
		}
		if r == '\r' || r == '\n' || r == '\t' || r == ' ' {
			if !prevSpace {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		b.WriteRune(r)
		prevSpace = false
	}
	normalized := strings.TrimSpace(b.String())
	if normalized == "" {
		return ""
	}
	normalized, _ = truncateRunes(normalized, 2047)
	return normalized
}

func (s *Server) events(st *state, r *http.Request, raw []byte) (int, any, error) {
	record := st.Sessions[r.PathValue("id")]
	if record == nil {
		return 0, nil, missing()
	}
	after := int64(0)
	var err error
	if value := r.URL.Query().Get("after"); value != "" {
		after, err = strconv.ParseInt(value, 10, 64)
		if err != nil || after < 0 {
			return 0, nil, invalid("after must be a nonnegative per-session sequence number.")
		}
	}
	share, err := s.sessionRequestShare(st, r, record.Session)
	if err != nil {
		return 0, nil, err
	}
	if err := s.ensureSessionEventsLoaded(record); err != nil {
		return 0, nil, err
	}
	visible := record.Events
	if share != nil {
		visible = visibleSessionEvents(record, share.access(record.Session.ID))
	}
	if after > int64(len(visible)) {
		return 0, nil, invalid("after is beyond the current event history.")
	}
	limit := 100
	if value := r.URL.Query().Get("limit"); value != "" {
		limit, err = strconv.Atoi(value)
		if err != nil || limit < 1 || limit > 500 {
			return 0, nil, invalid("limit must be between 1 and 500.")
		}
	}
	items := make([]Event, 0)
	next := after
	for i := int(after); i < len(visible) && len(items) < limit; i++ {
		items = append(items, visible[i])
		next = visible[i].Sequence
	}
	return 200, map[string]any{"events": items, "nextSequence": next}, nil
}

func (s *Server) appendEvents(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct {
		Events []struct {
			IncomingEvent
			Data json.RawMessage `json:"data"`
		} `json:"events"`
	}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	if input.Events == nil || len(input.Events) > 128 {
		return 0, nil, invalid("events must be an array of at most 128 entries.")
	}
	record := st.Sessions[r.PathValue("sessionId")]
	if record == nil {
		return 0, nil, missing()
	}
	if !sessionRunsOn(record, r.PathValue("id")) {
		return 0, nil, problem(403, "SESSION_FORBIDDEN", "This session belongs to another machine.")
	}
	if err := s.ensureSessionEventsLoaded(record); err != nil {
		return 0, nil, err
	}
	for _, event := range input.Events {
		incoming := event.IncomingEvent
		if incoming.Type != "context_usage" && len(event.Data) > 0 && json.Unmarshal(event.Data, &incoming.Data) != nil {
			return 0, nil, invalid("Invalid event data: data must be an object.")
		}
		// Old durable outboxes may still contain optional observations.
		if incoming.Type == "catalog_observed" {
			continue
		}
		incoming.Text = strings.Map(func(r rune) rune {
			if r != 0 && unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t' {
				return -1
			}
			return r
		}, incoming.Text)
		if !safeID(incoming.EventID) || !bounded(incoming.Text, 100000) {
			return 0, nil, invalid("Each event needs a safe eventId and text no longer than 100000 characters.")
		}
		if incoming.CreatedAt != "" {
			if _, err := time.Parse(time.RFC3339Nano, incoming.CreatedAt); err != nil {
				return 0, nil, invalid("Event createdAt must be an RFC3339 timestamp.")
			}
		}
		if incoming.Type == "context_usage" {
			if err := s.updateContextUsage(record, event.Data); err != nil {
				return 0, nil, err
			}
			continue
		}
		encoded, err := json.Marshal(incoming)
		if err != nil {
			return 0, nil, invalid("Invalid event data.")
		}
		hash := digest(encoded)
		if old, ok := record.EventHashes[incoming.EventID]; ok {
			if old != hash {
				return 0, nil, problem(409, "EVENT_CONFLICT", "An eventId was already used with different content.")
			}
			continue
		}
		if len(record.Events) >= 100000 {
			return 0, nil, errStateLimit
		}
		if err := s.applyEvent(st, record, incoming); err != nil {
			return 0, nil, err
		}
		if incoming.CreatedAt == "" {
			incoming.CreatedAt = s.now().UTC().Format(time.RFC3339Nano)
		}
		record.Events = append(record.Events, Event{IncomingEvent: incoming, Sequence: int64(len(record.Events) + 1), SessionID: record.Session.ID})
		record.EventHashes[incoming.EventID] = hash
		if err := s.deliverSessionWatches(st); err != nil {
			return 0, nil, err
		}
	}
	if err := s.pumpMachineInboxes(st, record.Session.MachineID); err != nil {
		return 0, nil, err
	}
	return 200, map[string]bool{"ok": true}, nil
}

func (s *Server) updateContextUsage(record *sessionRecord, raw json.RawMessage) error {
	var counts map[string]*int64
	if err := json.Unmarshal(raw, &counts); err != nil {
		return invalid("context_usage data must contain nonnegative integer token counts.")
	}
	usage := SessionContextUsage{}
	fields := map[string]*int64{
		"usedTokens": &usage.UsedTokens, "contextWindow": &usage.ContextWindow,
		"inputTokens": &usage.InputTokens, "cachedTokens": &usage.CachedTokens,
		"outputTokens": &usage.OutputTokens, "totalTokens": &usage.TotalTokens,
	}
	for key, count := range counts {
		field := fields[key]
		if field == nil || count == nil || *count < 0 {
			return invalid("context_usage data has an unknown field or a count that is not a nonnegative integer: " + key)
		}
		*field = *count
	}
	if usage.UsedTokens == 0 && usage.ContextWindow == 0 {
		return invalid("context_usage requires positive usedTokens or contextWindow.")
	}
	if _, hasWindow := counts["contextWindow"]; !hasWindow && record.Session.ContextUsage != nil {
		usage.ContextWindow = record.Session.ContextUsage.ContextWindow
	}
	usage.UpdatedAt = s.now().UTC()
	record.Session.ContextUsage = &usage
	record.Session.UpdatedAt = usage.UpdatedAt
	return nil
}

func (s *Server) applyEvent(st *state, record *sessionRecord, incoming IncomingEvent) error {
	current := &record.Session
	// Delayed durable outboxes retain useful history after a Node restart, but
	// cannot revive a process already marked lost or closed by the controller.
	live := current.ArchivedAt == nil && !terminal(current.Status) && record.InstanceID == st.Machines[executionMachineID(record)].Machine.InstanceID
	if worker := st.Machines[executionMachineID(record)]; live && worker.HiddenClusterID != "" {
		worker.LastActiveAt = s.now().UTC()
	}
	switch incoming.Type {
	case "worktree_not_needed":
		execution := st.Machines[executionMachineID(record)]
		loc := worktreeLocation(st, *current)
		if !record.WorktreeIfGit || current.WorktreeBranch != "" || execution == nil || !execution.Machine.WorktreeIfGit ||
			loc != nil && loc.Mode == "managed" {
			return invalid("Unexpected worktree_not_needed event.")
		}
		current.Worktree = false
		record.WorktreeIfGit = false
		record.WorktreeSourceCwd = ""
	case "worktree_ready":
		var data struct {
			Cwd        string `json:"cwd"`
			Branch     string `json:"branch"`
			BaseCommit string `json:"baseCommit,omitempty"`
		}
		if err := decodeMap(incoming.Data, &data); err != nil {
			return invalid("worktree_ready requires cwd and branch.")
		}
		if !current.Worktree || data.Branch != "aib/"+current.ID || !validWorktreeCwd(st, record, data.Cwd) {
			return invalid("worktree_ready directory or branch is outside this session worktree scope.")
		}
		if !record.WorktreeCleaned {
			if data.BaseCommit != "" && !validCaseCommit(data.BaseCommit) {
				return invalid("worktree_ready baseCommit must be a Git commit ID.")
			}
			if current.CaseID != "" && record.CaseBaseCommit == "" {
				record.CaseBaseCommit = data.BaseCommit
			}
			current.Cwd, current.WorktreeBranch = data.Cwd, data.Branch
			record.PendingUncommittedPatch = ""
		}
	case "status":
		var data struct {
			Status     string `json:"status"`
			Hibernated bool   `json:"hibernated,omitempty"`
		}
		if err := decodeMap(incoming.Data, &data); err != nil || !validStatus(data.Status) {
			return invalid("status events require a valid data.status.")
		}
		if record.PendingPoolSwitch != nil && (data.Status == "closed" || data.Status == "interrupted" || data.Status == "error" || data.Status == "idle") {
			break
		}
		// A queued close remains authoritative over older active-state reports.
		// Keep their history, but require explicit terminal confirmation.
		if live && (current.Status != "closing" || terminal(data.Status)) {
			if terminal(data.Status) {
				s.appendSessionCancellation(record)
				if err := s.denyDevicePermissions(st, record); err != nil {
					return err
				}
			}
			effectiveStatus := current.Status
			if hasPendingDevicePermission(record) && record.UnderlyingStatus != "" {
				effectiveStatus = record.UnderlyingStatus
			}
			pendingMessage := false
			if data.Status == "idle" && effectiveStatus == "running" && !record.TurnStarted && st.Machines[executionMachineID(record)].Machine.AIBRuntime {
				for _, c := range st.Commands {
					if c.Command.SessionID == current.ID && c.Command.Type == "message" && !c.Retired && c.Result == nil {
						pendingMessage = true
						break
					}
				}
			}
			if hasPendingDevicePermission(record) {
				if !pendingMessage {
					record.UnderlyingStatus = data.Status
				}
				current.Status = "waiting_permission"
			} else if !pendingMessage {
				if data.Status == "running" && hasPendingNativePermission(record) {
					current.Status = "waiting_permission"
				} else {
					current.Status = data.Status
				}
			}
			if !pendingMessage && effectiveStatus != data.Status {
				if data.Status != "error" {
					record.FailureReported = false
				}
				switch {
				case data.Status == "idle" && (record.TurnStarted || effectiveStatus == "running" || effectiveStatus == "waiting_permission"):
					s.appendSessionLifecycle(record, incoming.EventID, "session.turn.completed", "Session turn completed")
				case data.Status == "error":
					s.appendSessionLifecycle(record, incoming.EventID, "session.failed", "Session failed")
				}
			}
			if data.Status == "running" {
				record.TurnStarted = true
			}
			if data.Status == "idle" && !pendingMessage {
				record.TurnStarted = false
			}
			record.Hibernated = data.Status == "idle" && data.Hibernated
			if data.Status == "closed" {
				record.TempDeviceGrants = nil
			}
			if terminal(data.Status) && len(record.PendingPermissions) > 0 {
				record.PendingPermissions = map[string][]string{}
			}
		}
	case "native_session":
		var data struct {
			ID string `json:"nativeSessionId"`
		}
		if err := decodeMap(incoming.Data, &data); err != nil || !label(data.ID, maxNativeSessionIDChars) {
			return invalid("native_session events require a bounded nativeSessionId.")
		}
		if current.NativeSessionID != "" && current.NativeSessionID != data.ID && !record.AllowNativeIDReset {
			return conflict("A session cannot change its native conversation identity.")
		}
		if !record.WorktreeCleaned {
			current.NativeSessionID = data.ID
			record.AllowNativeIDReset = false
			record.NeedsArchiveRestore = false
		}
	case "capabilities":
		var caps Capabilities
		if err := decodeMap(incoming.Data, &caps); err != nil {
			return invalid("capabilities events require the five documented boolean capabilities.")
		}
		if live {
			current.Capabilities = caps
			if record.WorktreeCleaned {
				current.Capabilities.Resume = false
			}
		}
	case "permission_request":
		var data nativePermissionRequest
		if err := decodeMap(incoming.Data, &data); err != nil {
			return invalid("permission_request needs a safe requestId, title and 1..32 options.")
		}
		data.Title = normalizePermissionTitle(data.Title)
		if !safeID(data.RequestID) || !label(data.Title, 2048) || len(data.Options) == 0 || len(data.Options) > 32 {
			return invalid("permission_request needs a safe requestId, title and 1..32 options.")
		}
		incoming.Data["title"] = data.Title
		seen := map[string]bool{}
		options := make([]string, 0, len(data.Options))
		optionMetas := make([]PermissionOptionMeta, 0, len(data.Options))
		for _, option := range data.Options {
			if !safeID(option.ID) || !label(option.Name, 256) || !bounded(option.Kind, 128) || seen[option.ID] {
				return invalid("Permission options must have unique safe ids and bounded names.")
			}
			seen[option.ID] = true
			options = append(options, option.ID)
			optionMetas = append(optionMetas, PermissionOptionMeta{
				ID:              option.ID,
				Name:            option.Name,
				Kind:            option.Kind,
				ExternalAllowed: permissionOptionExternalAllowed(data.RequestID, option.ID, option.Kind),
			})
		}
		if live && current.ArchivedAt == nil && current.Status != "closing" {
			if _, exists := record.PendingPermissions[data.RequestID]; exists {
				return conflict("A permission request identity cannot be reused.")
			}
			record.PendingPermissions[data.RequestID] = options
			if record.PendingPermissionDetails == nil {
				record.PendingPermissionDetails = map[string]PendingPermissionMeta{}
			}
			now := s.now().UTC()
			record.PendingPermissionDetails[data.RequestID] = PendingPermissionMeta{
				RequestID: data.RequestID,
				Title:     data.Title,
				Details:   data.Details,
				Options:   optionMetas,
				CreatedAt: now,
			}
			s.appendSessionOutbox(record, SessionMessageOutbox{
				Key:           "session:" + current.ID + ":perm:" + data.RequestID + ":open",
				Kind:          "permission_open",
				RequestID:     data.RequestID,
				Title:         data.Title,
				Details:       data.Details,
				Options:       optionMetas,
				CreatedAt:     now,
				AllowedScopes: sessionAutomationScopes(record),
				HopCount:      sessionMessageHop(record), RootEventID: record.AutoRootEventID,
			})
			s.markSessionOutboxDirty()
			current.Status = "waiting_permission"
		}
	case "permission_resolved":
		var data struct {
			RequestID string `json:"requestId"`
			OptionID  string `json:"optionId"`
		}
		if err := decodeMap(incoming.Data, &data); err != nil || !safeID(data.RequestID) || data.OptionID != "" && !safeID(data.OptionID) {
			return invalid("permission_resolved needs a safe requestId.")
		}
		if live {
			delete(record.PendingPermissions, data.RequestID)
			delete(record.PendingPermissionDetails, data.RequestID)
			s.appendSessionOutbox(record, SessionMessageOutbox{
				Key:       "session:" + current.ID + ":perm:" + data.RequestID + ":resolved",
				Kind:      "permission_resolved",
				RequestID: data.RequestID,
				OptionID:  data.OptionID,
				Via:       "runtime",
				CreatedAt: s.now().UTC(),
			})
			s.markSessionOutboxDirty()
		}
	case "error":
		if live && record.PendingPoolSwitch == nil {
			current.Error = incoming.Text
		}
	case "assistant_delta", "assistant_message", "tool_call", "tool_result":
		if live {
			record.TurnHadProgress = true
		}
	case "user_message", "notice":
	default:
		return invalid("Unknown event type; use a documented v1 event type.")
	}
	current.UpdatedAt = s.now().UTC()
	return nil
}

func hasPendingNativePermission(record *sessionRecord) bool {
	for id, opts := range record.PendingPermissions {
		if !strings.HasPrefix(id, "devperm_") && len(opts) > 0 {
			return true
		}
	}
	return false
}

func (s *Server) systemEvent(record *sessionRecord, kind, text string, data map[string]any) error {
	if err := s.ensureSessionEventsLoaded(record); err != nil {
		return err
	}
	id, err := newID("controller_")
	if err != nil {
		return err
	}
	incoming := IncomingEvent{EventID: id, Type: kind, Text: text, Data: data, CreatedAt: s.now().UTC().Format(time.RFC3339Nano)}
	encoded, err := json.Marshal(incoming)
	if err != nil {
		return err
	}
	record.Events = append(record.Events, Event{IncomingEvent: incoming, Sequence: int64(len(record.Events) + 1), SessionID: record.Session.ID})
	record.EventHashes[id] = digest(encoded)
	if kind == "error" && record.Session.Status == "error" {
		s.appendSessionCancellation(record)
		s.appendSessionLifecycle(record, id, "session.failed", "Session failed")
	}
	return nil
}
