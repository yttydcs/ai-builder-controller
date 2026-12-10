package agentplatform

import "time"

// This is an HTTP read projection, separate from persisted and Node wire Sessions.
type sessionReadView struct {
	Session
	OwnerName          string               `json:"ownerName,omitempty"`
	Shared             bool                 `json:"shared,omitempty"`
	SharedAccess       *SharedSessionAccess `json:"sharedAccess,omitempty"`
	Hibernated         bool                 `json:"hibernated,omitempty"`
	LastResultSequence int64                `json:"lastResultSequence"`
}

type resultSequenceCache struct {
	eventCount int
	sequence   int64
}

// Read handlers hold store.mu. Histories are append-only for a Server lifetime;
// cache only the inspected prefix so polling does not rescan old result-free tails.
func (s *Server) sessionReadView(record *sessionRecord) sessionReadView {
	if record.eventsLazy {
		view := sessionReadView{Session: record.Session, Hibernated: record.Hibernated, LastResultSequence: record.lazyLastResultSeq}
		view.QueuedInboxCount = len(record.Inbox)
		view.CircuitBroken = record.CircuitBroken
		return view
	}
	if s.results == nil {
		s.results = make(map[string]resultSequenceCache)
	}
	cached := s.results[record.Session.ID]
	if cached.eventCount > len(record.Events) {
		cached = resultSequenceCache{}
	}
	for i := len(record.Events) - 1; i >= cached.eventCount; i-- {
		event := record.Events[i]
		if isResultEvent(event.Type) {
			cached.sequence = event.Sequence
			break
		}
	}
	cached.eventCount = len(record.Events)
	s.results[record.Session.ID] = cached
	view := sessionReadView{Session: record.Session, Hibernated: record.Hibernated, LastResultSequence: cached.sequence}
	view.QueuedInboxCount = len(record.Inbox)
	view.CircuitBroken = record.CircuitBroken
	return view
}

func (s *Server) sessionViewFor(st *state, record *sessionRecord, share *sessionShareRecord, index sessionShareIndex) sessionReadView {
	var view sessionReadView
	if share != nil && share.Share.ContentMode == "snapshot" {
		_ = s.ensureSessionEventsLoaded(record)
		access := share.access(record.Session.ID)
		events := visibleSessionEvents(record, access)
		view.Session = projectSessionView(record.Session, access, events)
		for i := len(events) - 1; i >= 0; i-- {
			if isResultEvent(events[i].Type) {
				view.LastResultSequence = events[i].Sequence
				break
			}
		}
	} else {
		view = s.sessionReadView(record)
	}
	view.Session = sessionWorkspaceView(st, view.Session)
	if owner := st.Users[record.Session.OwnerID]; owner != nil {
		view.OwnerName = owner.User.Name
	}
	if share != nil {
		view.SharedAccess = share.access(record.Session.ID)
	}
	now := s.now()
	for recordShare := range index.candidates(st, record.Session) {
		candidate := recordShare.Share
		if candidate.available(now) && candidate.hasViews() && (candidate.SessionID == record.Session.ID ||
			candidate.Scope == "project" && recordShare.covers(st, record.Session)) {
			view.Shared = true
			break
		}
	}
	return view
}

func projectSessionView(session Session, access *SharedSessionAccess, events []Event) Session {
	if access.ContentMode == "snapshot" {
		if session.Status == "running" || session.Status == "waiting_permission" {
			session.Status = "idle"
		}
		session.QueuedInboxCount, session.CircuitBroken, session.Error = 0, false, ""
		session.ContextUsage = nil
		session.UpdatedAt = session.CreatedAt
		if len(events) > 0 {
			if stamp, err := time.Parse(time.RFC3339Nano, events[len(events)-1].CreatedAt); err == nil {
				session.UpdatedAt = stamp
			}
		}
	}
	return session
}

func (s *Server) sessionRecordFor(st *state, userID string, record *sessionRecord) *sessionRecord {
	if record.Session.OwnerID == userID {
		if err := s.ensureSessionEventsLoaded(record); err != nil {
			return nil
		}
		return record
	}
	share, _ := s.projectShareAccess(st, userID, record.Session, "")
	if share == nil {
		return nil
	}
	if err := s.ensureSessionEventsLoaded(record); err != nil {
		return nil
	}
	return sharedSessionRecord(record, share)
}

func sharedSessionRecord(record *sessionRecord, share *sessionShareRecord) *sessionRecord {
	if share == nil || share.Share.ContentMode != "snapshot" {
		return record
	}
	copy := *record
	access := share.access(record.Session.ID)
	copy.Events = visibleSessionEvents(record, access)
	copy.Session = projectSessionView(copy.Session, access, copy.Events)
	copy.PendingPermissions = nil
	copy.Inbox, copy.InboxError, copy.CircuitBroken = nil, "", false
	return &copy
}

func isResultEvent(kind string) bool {
	switch kind {
	case "assistant_delta", "assistant_message", "tool_result", "error":
		return true
	default:
		return false
	}
}
