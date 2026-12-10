package agentplatform

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

const (
	realtimeStreamProtocolVersion  = 1
	realtimeStreamMaxClients       = 512
	realtimeStreamMaxSessionSubs   = 32
	realtimeStreamReadLimit        = 64 << 10
	realtimeStreamSendBuffer       = 128
	realtimeStreamEventChunkSize   = 200
	realtimeStreamWriteTimeout     = 10 * time.Second
	realtimeStreamPingInterval     = 25 * time.Second
	realtimeStreamOverviewDebounce = 150 * time.Millisecond
)

type realtimeStreamClientFrame struct {
	Type     string           `json:"type"`
	Sessions map[string]int64 `json:"sessions,omitempty"`
	Overview *bool            `json:"overview,omitempty"`
}

type realtimeStreamClient struct {
	hub            *realtimeStreamHub
	conn           *websocket.Conn
	ctx            context.Context
	cancel         context.CancelFunc
	userID         string
	cookieHash     string
	legacyAdmin    bool
	authGen        uint64
	send           chan []byte
	closeOnce       sync.Once
	overview        bool
	pendingMachines bool
	pendingSessions bool
	sessions        map[string]int64 // sessionID -> last delivered sequence
}

func (c *realtimeStreamClient) enqueue(payload any) bool {
	data, err := json.Marshal(payload)
	if err != nil {
		return false
	}
	return c.enqueueRaw(data)
}

func (c *realtimeStreamClient) enqueueRaw(data []byte) bool {
	select {
	case <-c.ctx.Done():
		return false
	default:
	}
	select {
	case c.send <- data:
		return true
	default:
		// Drop slow consumers so a stuck browser tab never stalls commits or other clients.
		c.closeAsync(websocket.StatusPolicyViolation, "Realtime stream consumer too slow")
		return false
	}
}

func (c *realtimeStreamClient) closeAsync(code websocket.StatusCode, reason string) {
	c.closeOnce.Do(func() {
		c.cancel()
		go func() {
			_ = c.conn.Close(code, reason)
		}()
	})
}

type realtimeStreamHub struct {
	server *Server

	// Lock ordering: s.store.mu may acquire h.mu, NEVER the reverse.
	// h.mu is strictly a leaf lock protecting client maps and debounce timers.
	mu               sync.Mutex
	closed           bool
	clients          map[*realtimeStreamClient]struct{}
	sessionSubs      map[string]map[*realtimeStreamClient]struct{}
	overviewSubs     map[*realtimeStreamClient]struct{}
	overviewTimer    *time.Timer
	overviewDebounce time.Duration
	clientCount      atomic.Int64
}

func newRealtimeStreamHub(s *Server) *realtimeStreamHub {
	return &realtimeStreamHub{
		server:           s,
		clients:          map[*realtimeStreamClient]struct{}{},
		sessionSubs:      map[string]map[*realtimeStreamClient]struct{}{},
		overviewSubs:     map[*realtimeStreamClient]struct{}{},
		overviewDebounce: realtimeStreamOverviewDebounce,
	}
}

func (h *realtimeStreamHub) close() {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.closed = true
	if h.overviewTimer != nil {
		h.overviewTimer.Stop()
		h.overviewTimer = nil
	}
	clients := make([]*realtimeStreamClient, 0, len(h.clients))
	for c := range h.clients {
		clients = append(clients, c)
	}
	h.clients = map[*realtimeStreamClient]struct{}{}
	h.sessionSubs = map[string]map[*realtimeStreamClient]struct{}{}
	h.overviewSubs = map[*realtimeStreamClient]struct{}{}
	h.clientCount.Store(0)
	h.mu.Unlock()

	for _, c := range clients {
		c.closeAsync(websocket.StatusGoingAway, "Server shutting down")
	}
}

func (h *realtimeStreamHub) register(c *realtimeStreamClient) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed || len(h.clients) >= realtimeStreamMaxClients {
		return false
	}
	h.clients[c] = struct{}{}
	h.clientCount.Store(int64(len(h.clients)))
	return true
}

func (h *realtimeStreamHub) unregister(c *realtimeStreamClient) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.clients[c]; !ok {
		return
	}
	delete(h.clients, c)
	delete(h.overviewSubs, c)
	for sid := range c.sessions {
		if set := h.sessionSubs[sid]; set != nil {
			delete(set, c)
			if len(set) == 0 {
				delete(h.sessionSubs, sid)
			}
		}
	}
	c.sessions = nil
	c.overview = false
	h.clientCount.Store(int64(len(h.clients)))
}

func (h *realtimeStreamHub) setSubscriptions(c *realtimeStreamClient, sessions map[string]int64, overview bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return
	}
	if _, ok := h.clients[c]; !ok {
		return
	}
	// Remove old session subscriptions no longer requested.
	for sid := range c.sessions {
		if _, keep := sessions[sid]; !keep {
			if set := h.sessionSubs[sid]; set != nil {
				delete(set, c)
				if len(set) == 0 {
					delete(h.sessionSubs, sid)
				}
			}
		}
	}
	nextSessions := make(map[string]int64, len(sessions))
	for sid, seq := range sessions {
		nextSessions[sid] = seq
		set := h.sessionSubs[sid]
		if set == nil {
			set = map[*realtimeStreamClient]struct{}{}
			h.sessionSubs[sid] = set
		}
		set[c] = struct{}{}
	}
	c.sessions = nextSessions
	c.overview = overview
	if overview {
		h.overviewSubs[c] = struct{}{}
	} else {
		delete(h.overviewSubs, c)
	}
}

func (h *realtimeStreamHub) ensureOverviewTimerLocked() {
	if h.closed || h.overviewTimer != nil {
		return
	}
	delay := h.overviewDebounce
	if delay <= 0 {
		delay = realtimeStreamOverviewDebounce
	}
	h.overviewTimer = time.AfterFunc(delay, h.flushOverview)
}

func (h *realtimeStreamHub) flushOverview() {
	h.mu.Lock()
	if h.closed {
		h.overviewTimer = nil
		h.mu.Unlock()
		return
	}
	h.overviewTimer = nil
	type pendingNotice struct {
		client   *realtimeStreamClient
		machines bool
		sessions bool
	}
	var notices []pendingNotice
	for c := range h.overviewSubs {
		if !c.pendingMachines && !c.pendingSessions {
			continue
		}
		notices = append(notices, pendingNotice{
			client:   c,
			machines: c.pendingMachines,
			sessions: c.pendingSessions,
		})
		c.pendingMachines = false
		c.pendingSessions = false
	}
	h.mu.Unlock()

	for _, n := range notices {
		n.client.enqueue(map[string]any{
			"type":     "overview_changed",
			"machines": n.machines,
			"sessions": n.sessions,
		})
	}
}

// onStateCommitted is invoked immediately after store.state is updated (while store.mu is held).
func (h *realtimeStreamHub) onStateCommitted(previous, next state) {
	if h == nil || h.clientCount.Load() == 0 {
		return
	}
	curAuthGen := h.server.authGeneration.Load()

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed || len(h.clients) == 0 {
		return
	}

	// 1. Revoke any client whose account session or user was invalidated.
	for c := range h.clients {
		if c.authGen != curAuthGen {
			if !h.server.verifyStreamClientAuthLocked(&next, c) {
				c.closeAsync(websocket.StatusPolicyViolation, "Session expired or revoked")
				continue
			}
			c.authGen = curAuthGen
		}
	}

	// 2. Push newly appended session events to subscribed clients.
	for sid, subs := range h.sessionSubs {
		nextRec := next.Sessions[sid]
		if nextRec == nil {
			errFrame := map[string]any{
				"type":      "session_error",
				"sessionId": sid,
				"code":      "NOT_FOUND",
				"status":    404,
				"message":   "The requested resource does not exist.",
			}
			for c := range subs {
				delete(c.sessions, sid)
				c.enqueue(errFrame)
			}
			delete(h.sessionSubs, sid)
			continue
		}
		prevRec := previous.Sessions[sid]
		if prevRec != nil && len(prevRec.Events) == len(nextRec.Events) {
			if len(nextRec.Events) == 0 || prevRec.Events[len(prevRec.Events)-1].Sequence == nextRec.Events[len(nextRec.Events)-1].Sequence {
				continue
			}
		}
		for c := range subs {
			afterSeq := c.sessions[sid]
			share, err := h.server.streamSessionAccessLocked(&next, c.userID, nextRec.Session)
			if err != nil {
				delete(c.sessions, sid)
				delete(subs, c)
				c.enqueue(sessionErrorFrame(sid, err))
				continue
			}
			visible := nextRec.Events
			if share != nil {
				visible = visibleSessionEvents(nextRec, share.access(nextRec.Session.ID))
			}
			delta := eventsAfterSequence(visible, afterSeq)
			if len(delta) == 0 {
				continue
			}
			c.sessions[sid] = delta[len(delta)-1].Sequence
			enqueueEventChunks(c, sid, delta)
		}
		if len(subs) == 0 {
			delete(h.sessionSubs, sid)
		}
	}

	// 3. Coalesce overview changes per visible overview subscriber.
	if len(h.overviewSubs) > 0 {
		machinesChanged := machinesOverviewChanged(previous.Machines, next.Machines)
		changedSessions, sharesChanged := changedOverviewSessions(previous, next)
		scheduled := false
		if machinesChanged {
			for c := range h.overviewSubs {
				c.pendingMachines = true
				scheduled = true
			}
		}
		if sharesChanged {
			for c := range h.overviewSubs {
				c.pendingSessions = true
				scheduled = true
			}
		} else if len(changedSessions) > 0 {
			for c := range h.overviewSubs {
				if c.pendingSessions {
					continue
				}
				for _, sid := range changedSessions {
					if rec := next.Sessions[sid]; rec != nil && h.server.canReadSession(&next, c.userID, rec.Session) {
						c.pendingSessions = true
						scheduled = true
						break
					}
					if prevRec := previous.Sessions[sid]; prevRec != nil && h.server.canReadSession(&previous, c.userID, prevRec.Session) {
						c.pendingSessions = true
						scheduled = true
						break
					}
				}
			}
		}
		if scheduled {
			h.ensureOverviewTimerLocked()
		}
	}
}

func (s *Server) verifyStreamClientAuthLocked(st *state, c *realtimeStreamClient) bool {
	if c.legacyAdmin {
		return true
	}
	if c.cookieHash == "" {
		return false
	}
	sess, ok := st.AccountSessions[c.cookieHash]
	if !ok || !s.now().Before(sess.ExpiresAt) || st.Users[sess.UserID] == nil || sess.UserID != c.userID {
		return false
	}
	return true
}

func (s *Server) streamSessionAccessLocked(st *state, userID string, session Session) (*sessionShareRecord, error) {
	if systemSession(st, session) && !isSiteAdmin(st, userID) {
		return nil, siteAdminRequired()
	}
	if userID == session.OwnerID {
		return nil, nil
	}
	if share := residentSessionShare(st, userID, session); share != nil {
		return share, nil
	}
	return s.projectShareAccess(st, userID, session, "")
}

func (s *Server) sessionEventsForReadLocked(record *sessionRecord) ([]Event, error) {
	if record == nil {
		return nil, nil
	}
	if err := s.ensureSessionEventsLoaded(record); err != nil {
		return nil, err
	}
	return record.Events, nil
}

func eventsAfterSequence(visible []Event, afterSeq int64) []Event {
	if len(visible) == 0 {
		return nil
	}
	if afterSeq <= 0 {
		return visible
	}
	// Fast path: 1-based contiguous sequences.
	if int(afterSeq) <= len(visible) {
		idx := int(afterSeq)
		if idx == len(visible) && visible[idx-1].Sequence == afterSeq {
			return nil
		}
		if idx < len(visible) && visible[idx].Sequence > afterSeq && (idx == 0 || visible[idx-1].Sequence <= afterSeq) {
			return visible[idx:]
		}
	}
	if visible[len(visible)-1].Sequence <= afterSeq {
		return nil
	}
	for i, ev := range visible {
		if ev.Sequence > afterSeq {
			return visible[i:]
		}
	}
	return nil
}

func enqueueEventChunks(c *realtimeStreamClient, sessionID string, events []Event) {
	for start := 0; start < len(events); start += realtimeStreamEventChunkSize {
		end := start + realtimeStreamEventChunkSize
		if end > len(events) {
			end = len(events)
		}
		c.enqueue(map[string]any{
			"type":      "session_events",
			"sessionId": sessionID,
			"events":    events[start:end],
			"hasMore":   end < len(events),
		})
	}
}

func sessionErrorFrame(sessionID string, err error) map[string]any {
	status := 400
	code := "STREAM_ERROR"
	message := err.Error()
	var apiErr *apiError
	if errors.As(err, &apiErr) {
		status = apiErr.status
		code = apiErr.code
		message = apiErr.message
	}
	return map[string]any{
		"type":      "session_error",
		"sessionId": sessionID,
		"code":      code,
		"status":    status,
		"message":   message,
	}
}

func machinesOverviewChanged(prev, next map[string]*machineRecord) bool {
	if len(prev) != len(next) {
		return true
	}
	for id, nextRec := range next {
		prevRec := prev[id]
		if prevRec == nil {
			return true
		}
		if prevRec.Draining != nextRec.Draining || prevRec.HiddenClusterID != nextRec.HiddenClusterID {
			return true
		}
		a := prevRec.Machine
		b := nextRec.Machine
		// Ignore high-frequency telemetry / heartbeat ticks (LastSeen, CPU/RAM Resources,
		// Storage metrics) so periodic node heartbeats do not broadcast overview_changed storms.
		a.LastSeen = time.Time{}
		b.LastSeen = time.Time{}
		a.Resources = nil
		b.Resources = nil
		a.Storage = nil
		b.Storage = nil
		if !reflect.DeepEqual(a, b) {
			return true
		}
	}
	return false
}

// changedOverviewSessions returns session IDs whose meaningful overview metadata changed
// (excluding pure UpdatedAt ticks from streaming assistant_delta chunks) and whether
// session share grants changed.
func changedOverviewSessions(prev, next state) ([]string, bool) {
	if len(prev.SessionShares) != len(next.SessionShares) {
		return nil, true
	}
	for id, nextShare := range next.SessionShares {
		if prevShare := prev.SessionShares[id]; prevShare == nil || !reflect.DeepEqual(prevShare.Share, nextShare.Share) {
			return nil, true
		}
	}
	var changed []string
	for id := range prev.Sessions {
		if next.Sessions[id] == nil {
			changed = append(changed, id)
		}
	}
	for id, nextRec := range next.Sessions {
		prevRec := prev.Sessions[id]
		if prevRec == nil {
			changed = append(changed, id)
			continue
		}
		if prevRec.Hibernated != nextRec.Hibernated ||
			len(prevRec.PendingPermissions) != len(nextRec.PendingPermissions) ||
			prevRec.WaitingClusterWorker != nextRec.WaitingClusterWorker {
			changed = append(changed, id)
			continue
		}
		a := prevRec.Session
		b := nextRec.Session
		if a.Status != b.Status ||
			a.Title != b.Title ||
			a.MachineID != b.MachineID ||
			a.ProjectID != b.ProjectID ||
			a.ModelID != b.ModelID ||
			a.ConfigState != b.ConfigState ||
			a.AutoApprove != b.AutoApprove ||
			a.PlatformArchived != b.PlatformArchived ||
			a.Error != b.Error ||
			a.QueuedInboxCount != b.QueuedInboxCount ||
			a.CircuitBroken != b.CircuitBroken ||
			!equalTimePtr(a.ArchivedAt, b.ArchivedAt) ||
			!equalContextUsage(a.ContextUsage, b.ContextUsage) {
			changed = append(changed, id)
		}
	}
	return changed, false
}

func equalTimePtr(a, b *time.Time) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return a.Equal(*b)
}

func equalContextUsage(a, b *SessionContextUsage) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return a.UsedTokens == b.UsedTokens && a.ContextWindow == b.ContextWindow && a.TotalTokens == b.TotalTokens
}

func (s *Server) handleRealtimeStreamWS(w http.ResponseWriter, r *http.Request) {
	if s.streamHub == nil {
		writeError(w, problem(503, "STREAM_UNAVAILABLE", "Realtime stream is unavailable."))
		return
	}
	if r.URL.RawQuery != "" {
		writeError(w, problem(403, "ORIGIN_DENIED", "Use an allowed browser origin without stream query parameters."))
		return
	}
	origin := r.Header.Get("Origin")
	if origin != "" && !s.allowedOrigin(r, origin) {
		writeError(w, problem(403, "ORIGIN_DENIED", "This browser origin is not allowed."))
		return
	}

	s.store.mu.Lock()
	p, err := s.authenticate(&s.store.state, r)
	authGen := s.authGeneration.Load()
	s.store.mu.Unlock()
	if err != nil {
		writeError(w, err)
		return
	}
	// Require a verified allowed Origin for cookie-authenticated browser WebSockets (CSWSH protection).
	if !p.Legacy && !s.allowedOrigin(r, origin) {
		writeError(w, problem(403, "ORIGIN_DENIED", "Use an allowed browser origin for realtime streams."))
		return
	}

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	defer conn.CloseNow()
	conn.SetReadLimit(realtimeStreamReadLimit)

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	cookieHash := ""
	if p.CookieToken != "" {
		cookieHash = digest([]byte(p.CookieToken))
	}
	client := &realtimeStreamClient{
		hub:         s.streamHub,
		conn:        conn,
		ctx:         ctx,
		cancel:      cancel,
		userID:      p.UserID,
		cookieHash:  cookieHash,
		legacyAdmin: p.Legacy,
		authGen:     authGen,
		send:        make(chan []byte, realtimeStreamSendBuffer),
		sessions:    map[string]int64{},
	}
	if !s.streamHub.register(client) {
		_ = conn.Close(websocket.StatusTryAgainLater, "Too many realtime stream connections")
		return
	}
	defer s.streamHub.unregister(client)

	client.enqueue(map[string]any{
		"type":            "ready",
		"protocolVersion": realtimeStreamProtocolVersion,
	})

	writeDone := make(chan struct{})
	go func() {
		defer close(writeDone)
		s.serveRealtimeStreamWriter(client)
	}()

	s.serveRealtimeStreamReader(client)
	cancel()
	<-writeDone
}

func (s *Server) serveRealtimeStreamWriter(c *realtimeStreamClient) {
	ticker := time.NewTicker(realtimeStreamPingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return
		case data := <-c.send:
			wctx, cancel := context.WithTimeout(c.ctx, realtimeStreamWriteTimeout)
			err := c.conn.Write(wctx, websocket.MessageText, data)
			cancel()
			if err != nil {
				c.cancel()
				return
			}
		case <-ticker.C:
			pctx, cancel := context.WithTimeout(c.ctx, realtimeStreamWriteTimeout)
			err := c.conn.Ping(pctx)
			cancel()
			if err != nil {
				c.cancel()
				return
			}
		}
	}
}

func (s *Server) serveRealtimeStreamReader(c *realtimeStreamClient) {
	for {
		msgType, raw, err := c.conn.Read(c.ctx)
		if err != nil {
			return
		}
		if msgType != websocket.MessageText {
			continue
		}
		var frame realtimeStreamClientFrame
		if err := strictDecode(raw, &frame); err != nil {
			c.closeAsync(websocket.StatusPolicyViolation, "Invalid stream frame")
			return
		}
		switch frame.Type {
		case "ping":
			c.enqueue(map[string]any{"type": "pong"})
		case "subscribe":
			if len(frame.Sessions) > realtimeStreamMaxSessionSubs {
				c.closeAsync(websocket.StatusPolicyViolation, "Too many subscribed sessions")
				return
			}
			if !s.applyRealtimeSubscribe(c, frame) {
				return
			}
		default:
			c.closeAsync(websocket.StatusPolicyViolation, "Unknown stream frame type")
			return
		}
	}
}

func (s *Server) applyRealtimeSubscribe(c *realtimeStreamClient, frame realtimeStreamClientFrame) bool {
	overview := c.overview
	if frame.Overview != nil {
		overview = *frame.Overview
	}

	s.store.mu.Lock()
	defer s.store.mu.Unlock()

	if !s.verifyStreamClientAuthLocked(&s.store.state, c) {
		c.closeAsync(websocket.StatusPolicyViolation, "Session expired or revoked")
		return false
	}
	c.authGen = s.authGeneration.Load()

	approved := make(map[string]int64, len(frame.Sessions))
	type catchup struct {
		sessionID string
		events    []Event
		hasMore   bool
	}
	var catchups []catchup
	var errFrames []map[string]any

	for sid, afterSeq := range frame.Sessions {
		if !safeID(sid) || afterSeq < 0 {
			errFrames = append(errFrames, sessionErrorFrame(sid, invalid("Invalid session subscription parameters.")))
			continue
		}
		record := s.store.state.Sessions[sid]
		if record == nil {
			errFrames = append(errFrames, sessionErrorFrame(sid, missing()))
			continue
		}
		share, err := s.streamSessionAccessLocked(&s.store.state, c.userID, record.Session)
		if err != nil {
			errFrames = append(errFrames, sessionErrorFrame(sid, err))
			continue
		}
		visible, err := s.sessionEventsForReadLocked(record)
		if err != nil {
			errFrames = append(errFrames, sessionErrorFrame(sid, problem(503, "EVENT_HISTORY_UNAVAILABLE", "Could not load session history.")))
			continue
		}
		if share != nil {
			visible = visibleSessionEvents(record, share.access(record.Session.ID))
		}
		delta := eventsAfterSequence(visible, afterSeq)
		hasMore := len(delta) > realtimeStreamEventChunkSize
		if hasMore {
			delta = delta[:realtimeStreamEventChunkSize]
		}
		nextSeq := afterSeq
		copied := make([]Event, len(delta))
		if len(delta) > 0 {
			copy(copied, delta)
			nextSeq = copied[len(copied)-1].Sequence
		}
		// Always emit at least one session_events frame (even empty) on subscribe
		// so clients can mark eventHistoryReady immediately for empty/up-to-date sessions.
		catchups = append(catchups, catchup{sessionID: sid, events: copied, hasMore: hasMore})
		approved[sid] = nextSeq
	}

	// Register subscriptions AND enqueue catch-up while still holding store.mu so
	// no concurrent state commit can slip between catch-up and live delivery.
	s.streamHub.setSubscriptions(c, approved, overview)
	for _, ef := range errFrames {
		c.enqueue(ef)
	}
	for _, cu := range catchups {
		c.enqueue(map[string]any{
			"type":      "session_events",
			"sessionId": cu.sessionID,
			"events":    cu.events,
			"hasMore":   cu.hasMore,
		})
	}
	return true
}
