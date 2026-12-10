package agentplatform

import (
	"maps"
	"net/http"
	"slices"
	"strings"
)

type publicShareVisitor struct {
	ShareToken  string `json:"shareToken"`
	VisitorID   string `json:"visitorId"`
	VisitorName string `json:"visitorName,omitempty"`
	TabID       string `json:"tabId,omitempty"`
}

type publicSharePresence struct {
	publicShareVisitor
	FocusSequence int64 `json:"focusSequence,omitempty"`
}

func (input publicShareVisitor) viewKey() string { return "public:" + input.VisitorID }

func (input publicShareVisitor) presenceTab() string {
	key := input.viewKey()
	if input.TabID != "" {
		key += ":" + input.TabID
	}
	return key
}

func (s *Server) publicShareViewer(st *state, r *http.Request, input publicShareVisitor, share SessionShare) (PresenceViewer, error) {
	if !safeID(input.VisitorID) || !bounded(input.VisitorName, 128) {
		return PresenceViewer{}, invalid("A safe visitorId and an optional visitorName of at most 128 characters are required.")
	}
	if input.TabID != "" && !safeID(input.TabID) {
		return PresenceViewer{}, invalid("tabId must be a safe ID.")
	}
	if p, err := s.authenticateCookie(st, r); err == nil {
		role := share.Permission
		if p.UserID == share.OwnerID {
			role = "owner"
		}
		return authenticatedViewer(st, p.UserID, role), nil
	}
	name := strings.TrimSpace(input.VisitorName)
	if name == "" {
		name = "Anonymous"
	}
	return PresenceViewer{Key: "visitor:" + input.VisitorID, Name: name, IsAnonymous: true, Role: share.Permission}, nil
}

func (s *Server) openPublicShare(w http.ResponseWriter, r *http.Request) {
	if err := s.browserRequest(r, true); err != nil {
		writeError(w, err)
		return
	}
	var input publicSharePresence
	if err := decodeAuthBody(w, r, &input); err != nil {
		writeError(w, err)
		return
	}
	if input.FocusSequence < 0 {
		writeError(w, invalid("focusSequence must be nonnegative."))
		return
	}
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	st := &s.store.state
	record := s.publicShareByToken(st, input.ShareToken)
	if record == nil || !record.Share.available(s.now()) || !record.Share.hasViews() {
		writeError(w, shareExpired())
		return
	}
	session, err := publicShareSession(st, record)
	if err != nil {
		writeError(w, err)
		return
	}
	viewer, err := s.publicShareViewer(st, r, input.publicShareVisitor, record.Share)
	if err != nil {
		writeError(w, err)
		return
	}

	// Only this share changes. Commit the view before registering the visitor.
	next := *st
	next.SessionShares = maps.Clone(st.SessionShares)
	updated := *record
	updated.Share.ViewCount++
	next.SessionShares[updated.Share.ID] = &updated
	if err := s.saveRuntimeState(next); err != nil {
		writeError(w, err)
		return
	}
	token := s.signShareView(updated.Share.ID, updated.Share.SessionID, input.viewKey())
	viewer.FocusSequence = min(input.FocusSequence, visibleSessionEventCount(session, record.access(session.Session.ID)))
	me, viewers := s.updatePresence(session.Session.ID, viewer, input.presenceTab(), false)
	response := s.publicSharePage(st, &updated, 0, viewers)
	info := updated.Share
	info.ProjectID, info.OwnerID = "", ""
	response["share"] = info
	response["viewToken"], response["me"] = token, me
	writeJSON(w, 200, response)
}

func (s *Server) publicShareAccess(st *state, r *http.Request, input publicShareVisitor, token string) (*sessionShareRecord, PresenceViewer, error) {
	record := s.publicShareByToken(st, input.ShareToken)
	if record == nil || !record.Share.available(s.now()) {
		return nil, PresenceViewer{}, shareExpired()
	}
	if _, err := publicShareSession(st, record); err != nil {
		return nil, PresenceViewer{}, err
	}
	viewer, err := s.publicShareViewer(st, r, input, record.Share)
	if err != nil {
		return nil, PresenceViewer{}, err
	}
	if s.shareViewRecord(st, token, input.viewKey()) != record {
		return nil, PresenceViewer{}, shareExpired()
	}
	return record, viewer, nil
}

func (s *Server) pollPublicShare(w http.ResponseWriter, r *http.Request) {
	if err := s.browserRequest(r, true); err != nil {
		writeError(w, err)
		return
	}
	var input struct {
		publicSharePresence
		ViewToken     string `json:"viewToken"`
		AfterSequence int64  `json:"afterSequence,omitempty"`
		Leave         bool   `json:"leave,omitempty"`
	}
	if err := decodeAuthBody(w, r, &input); err != nil {
		writeError(w, err)
		return
	}
	if input.AfterSequence < 0 {
		writeError(w, invalid("afterSequence must be nonnegative."))
		return
	}
	if input.FocusSequence < 0 {
		writeError(w, invalid("focusSequence must be nonnegative."))
		return
	}
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	st := &s.store.state
	record, viewer, err := s.publicShareAccess(st, r, input.publicShareVisitor, input.ViewToken)
	if err != nil {
		writeError(w, err)
		return
	}
	session := st.Sessions[record.Share.SessionID]
	viewer.FocusSequence = min(input.FocusSequence, visibleSessionEventCount(session, record.access(session.Session.ID)))
	_, viewers := s.updatePresence(session.Session.ID, viewer, input.presenceTab(), input.Leave)
	writeJSON(w, 200, s.publicSharePage(st, record, input.AfterSequence, viewers))
}

func systemSessionShareDenied() error {
	return problem(403, "SYSTEM_SESSION_SHARE_FORBIDDEN", "System sessions cannot be shared.")
}

func publicShareSession(st *state, share *sessionShareRecord) (*sessionRecord, error) {
	session := st.Sessions[share.Share.SessionID]
	if session == nil {
		return nil, shareExpired()
	}
	if systemSession(st, session.Session) {
		return nil, systemSessionShareDenied()
	}
	return session, nil
}

var publicSessionPrivateFields = [...]string{"cwd", "machineId", "worktreeBranch", "parentSessionId", "sessionId"}

func (s *Server) publicSharePage(st *state, record *sessionShareRecord, after int64, viewers []PresenceViewer) map[string]any {
	session := st.Sessions[record.Share.SessionID]
	_ = s.ensureSessionEventsLoaded(session)
	access := record.access(session.Session.ID)
	events := visibleSessionEvents(session, access)
	view := projectSessionView(session.Session, access, events)
	owner := st.Users[view.OwnerID]
	ownerName := ""
	if owner != nil {
		ownerName = owner.User.Name
	}
	public := map[string]any{"id": view.ID, "title": view.Title, "harnessId": view.HarnessID, "status": view.Status,
		"capabilities": view.Capabilities, "modelId": view.ModelID, "createdAt": view.CreatedAt, "updatedAt": view.UpdatedAt, "ownerName": ownerName}
	items := []Event{}
	start := min(after, int64(len(events)))
	end := min(start+500, int64(len(events)))
	for i := start; i < end; i++ {
		e := events[i]
		switch e.Type {
		case "native_session", "worktree_ready", "permission_request", "permission_resolved":
			continue
		}
		for _, key := range publicSessionPrivateFields {
			if _, exists := e.Data[key]; exists {
				e.Data = maps.Clone(e.Data)
				for _, field := range publicSessionPrivateFields {
					delete(e.Data, field)
				}
				break
			}
		}
		items = append(items, e)
	}
	publicViewers := slices.Clone(viewers)
	for i := range publicViewers {
		publicViewers[i].UserID = ""
		if access.ContentMode == "snapshot" && publicViewers[i].FocusSequence > access.UpToSequence {
			publicViewers[i].FocusSequence = 0
		}
	}
	return map[string]any{"session": public, "events": items, "nextSequence": max(after, end), "viewers": publicViewers}
}

func (s *Server) publicShareMessage(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct {
		publicShareVisitor
		ViewToken   string `json:"viewToken"`
		Text        string `json:"text"`
		QueueIfBusy bool   `json:"queueIfBusy,omitempty"`
	}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	record, viewer, err := s.publicShareAccess(st, r, input.publicShareVisitor, input.ViewToken)
	if err != nil {
		return 0, nil, err
	}
	if !record.Share.writable() {
		return 0, nil, problem(403, "SHARE_READ_ONLY", "This share does not allow messages.")
	}
	if strings.TrimSpace(input.Text) == "" || !bounded(input.Text, 100000) {
		return 0, nil, invalid("text must contain 1..100000 valid characters.")
	}
	session := st.Sessions[record.Share.SessionID]
	if err := s.sessionExecutionScope(st, session.Session); err != nil {
		return 0, nil, err
	}
	r.SetPathValue("id", session.Session.ID)
	withActor(r, principal{UserID: viewer.UserID})
	return s.submitMessage(st, r, session, MessageInput{Text: input.Text, QueueIfBusy: input.QueueIfBusy}, viewer)
}
