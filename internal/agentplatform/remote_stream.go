package agentplatform

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"time"

	"github.com/coder/websocket"
)

func newRemotePeer(parent context.Context, conn *websocket.Conn) *remotePeer {
	ctx, cancel := context.WithCancel(parent)
	return &remotePeer{conn: conn, ctx: ctx, cancel: cancel, out: make(chan []byte, 64)}
}
func (s *Server) remoteRelayHTTP(w http.ResponseWriter, r *http.Request) {
	if err := s.remoteTransport(r); err != nil {
		writeError(w, err)
		return
	}
	if r.URL.RawQuery != "" {
		writeError(w, invalid("Relay connections do not accept query parameters."))
		return
	}
	s.store.mu.Lock()
	err := s.authorize(&s.store.state, r, "node")
	machine := s.store.state.Machines[r.PathValue("id")]
	instance, hash := "", ""
	if err == nil {
		instance = machine.Machine.InstanceID
		hash = machine.TokenHash
	}
	s.store.mu.Unlock()
	if err != nil {
		writeError(w, err)
		return
	}
	// Browser Origin was checked by ServeHTTP; Node authentication is its bearer.
	// This option skips only the library Origin check, not TLS verification.
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	conn.SetReadLimit(remoteMessageLimit)
	defer conn.CloseNow()
	helloCtx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	_, raw, err := conn.Read(helloCtx)
	cancel()
	var hello struct {
		Type            string `json:"type"`
		ProtocolVersion int    `json:"protocolVersion"`
		InstanceID      string `json:"instanceId"`
	}
	if err != nil || strictDecode(raw, &hello) != nil || hello.Type != "hello" || hello.ProtocolVersion != remoteProtocolVersion || hello.InstanceID != instance {
		_ = conn.Close(websocket.StatusPolicyViolation, "Invalid relay hello")
		return
	}
	peer := newRemotePeer(s.remote.ctx, conn)
	peer.generation, err = newID("relay_")
	if err != nil {
		peer.cancel()
		return
	}
	peer.machineID = r.PathValue("id")
	peer.instanceID = instance
	peer.tokenHash = hash
	s.store.mu.Lock()
	current := s.store.state.Machines[peer.machineID]
	if current == nil || current.Machine.Revoked || current.Machine.InstanceID != instance || current.TokenHash != hash {
		s.store.mu.Unlock()
		peer.cancel()
		return
	}
	s.remote.mu.Lock()
	previous := s.remote.peers[peer.machineID]
	if previous != nil && previous.ctx.Err() == nil {
		s.remote.mu.Unlock()
		s.store.mu.Unlock()
		peer.cancel()
		_ = conn.Close(websocket.StatusPolicyViolation, "Relay already connected")
		return
	}
	s.remote.peers[peer.machineID] = peer
	s.remote.mu.Unlock()
	s.store.mu.Unlock()
	defer func() {
		peer.cancel()
		s.remote.mu.Lock()
		if s.remote.peers[peer.machineID] == peer {
			delete(s.remote.peers, peer.machineID)
		}
		s.remote.mu.Unlock()
		s.remote.invalidate()
	}()
	go peer.writeLoop()
	go remotePing(peer)
	if !peer.send(RemoteEnvelope{Type: "hello_ack", ProtocolVersion: remoteProtocolVersion}) {
		return
	}
	for {
		_, raw, err = conn.Read(peer.ctx)
		if err != nil {
			return
		}
		var frame RemoteEnvelope
		if strictDecode(raw, &frame) != nil || s.remote.nodeFrame(peer, frame) != nil {
			_ = conn.Close(websocket.StatusPolicyViolation, "Invalid remote relay frame")
			return
		}
	}
}
func remotePing(peer *remotePeer) {
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-peer.ctx.Done():
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(peer.ctx, 10*time.Second)
			err := peer.conn.Ping(ctx)
			cancel()
			if err != nil {
				peer.cancel()
				_ = peer.conn.CloseNow()
				return
			}
		}
	}
}
func (s *Server) remoteBrowserHTTP(w http.ResponseWriter, r *http.Request) {
	if err := s.remoteTransport(r); err != nil {
		writeError(w, err)
		return
	}
	if r.URL.RawQuery != "" || !s.allowedOrigin(r, r.Header.Get("Origin")) {
		writeError(w, problem(403, "ORIGIN_DENIED", "Use an allowed browser origin without stream query parameters."))
		return
	}
	s.store.mu.Lock()
	p, err := s.remotePrincipalLocked(r)
	var session RemoteSession
	if err == nil {
		if s.store.state.Remote == nil {
			err = missing()
		} else if rec := s.store.state.Remote.Sessions[r.PathValue("id")]; rec == nil || rec.DeletedAt != nil || rec.Snapshot.OwnerID != p.UserID {
			err = missing()
		} else {
			session = rec.Session
		}
	}
	s.store.mu.Unlock()
	if err != nil {
		writeError(w, err)
		return
	}
	// Exact nonempty Origin and cookie ownership were checked above. This is
	// not a TLS verification bypass; it avoids a second, different Origin policy.
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	defer conn.CloseNow()
	conn.SetReadLimit(32 << 10)
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	_, raw, err := conn.Read(ctx)
	cancel()
	var attach struct {
		Type         string `json:"type"`
		Ticket       string `json:"ticket"`
		LastSequence int64  `json:"lastSequence,omitempty"`
	}
	if err != nil || strictDecode(raw, &attach) != nil || attach.Type != "attach" || attach.LastSequence < 0 || attach.LastSequence > maximumMachineMetadataVersion {
		_ = conn.Close(websocket.StatusPolicyViolation, "Invalid attach frame")
		return
	}
	peer := newRemotePeer(s.remote.ctx, conn)
	client := &remoteBrowser{peer: peer, ownerID: p.UserID, cookieHash: digest([]byte(p.CookieToken)), sessionID: session.ID, epoch: session.Epoch}
	s.store.mu.Lock()
	s.resources.mu.Lock()
	current := s.store.state.Remote.Sessions[session.ID]
	fresh := s.remote.attachAllowedLocked(current)
	s.remote.mu.Lock()
	ticketKey := digest([]byte(attach.Ticket))
	ticket, exists := s.remote.tickets[ticketKey]
	delete(s.remote.tickets, ticketKey)
	buffer := s.remote.buffers[session.ID]
	account, accountOK := s.store.state.AccountSessions[client.cookieHash]
	valid := exists && s.now().Before(ticket.expires) && ticket.ownerID == p.UserID && ticket.cookieHash == client.cookieHash && ticket.sessionID == session.ID && ticket.epoch == session.Epoch && current != nil && fresh && accountOK && account.UserID == p.UserID && s.now().Before(account.ExpiresAt) && buffer != nil && len(buffer.clients) < 8 && attach.LastSequence <= buffer.sequence
	if valid {
		session = current.Session
		buffer.clients[client] = true
		buffer.lastActivity = s.now()
		valid = peer.send(map[string]any{"type": "state", "session": session})
		if len(buffer.frames) > 0 && attach.LastSequence < buffer.frames[0].Sequence-1 {
			valid = peer.send(map[string]any{"type": "gap", "sessionId": session.ID, "epoch": session.Epoch, "sequence": buffer.frames[0].Sequence - 1}) && valid
		}
		for _, frame := range buffer.frames {
			if frame.Sequence > attach.LastSequence {
				valid = peer.send(frame) && valid
			}
		}
		if session.Status == "closed" && session.Kind == "kubernetes_logs" {
			if buffer.exit != nil {
				valid = peer.send(buffer.exit) && valid
			}
			peer.finish()
		}
	}
	s.remote.mu.Unlock()
	s.resources.mu.Unlock()
	s.store.mu.Unlock()
	if !valid {
		peer.cancel()
		_ = conn.Close(websocket.StatusPolicyViolation, "Attach expired or session unavailable")
		return
	}
	defer func() {
		peer.cancel()
		s.remote.mu.Lock()
		if buffer := s.remote.buffers[session.ID]; buffer != nil {
			delete(buffer.clients, client)
			if len(buffer.clients) == 0 {
				buffer.lastActivity = s.now()
			}
		}
		s.remote.mu.Unlock()
	}()
	go peer.writeLoop()
	go remotePing(peer)
	for {
		_, raw, err = conn.Read(peer.ctx)
		if err != nil {
			return
		}
		var frame struct {
			Type string `json:"type"`
			Data string `json:"data,omitempty"`
			Cols int    `json:"cols,omitempty"`
			Rows int    `json:"rows,omitempty"`
		}
		if strictDecode(raw, &frame) != nil {
			_ = conn.Close(websocket.StatusPolicyViolation, "Invalid terminal frame")
			return
		}
		if err = s.remote.browserFrame(client, frame.Type, frame.Data, frame.Cols, frame.Rows); err != nil {
			_ = conn.Close(websocket.StatusPolicyViolation, "Terminal authorization or input rejected")
			return
		}
	}
}
func (broker *remoteBroker) browserFrame(client *remoteBrowser, kind, data string, cols, rows int) error {
	s := broker.s
	s.store.mu.Lock()
	s.resources.mu.Lock()
	defer s.store.mu.Unlock()
	defer s.resources.mu.Unlock()
	account, ok := s.store.state.AccountSessions[client.cookieHash]
	if !ok || account.UserID != client.ownerID || !s.now().Before(account.ExpiresAt) {
		return errors.New("account session expired")
	}
	if s.store.state.Remote == nil {
		return missing()
	}
	rec := s.store.state.Remote.Sessions[client.sessionID]
	if rec == nil || rec.Snapshot.OwnerID != client.ownerID || rec.Session.Epoch != client.epoch || rec.Session.Status != "active" || !s.remoteSnapshotFreshLocked(rec.Snapshot) || rec.Session.Kind == "kubernetes_logs" {
		return errors.New("remote session unavailable")
	}
	frame := RemoteEnvelope{Type: kind, SessionID: client.sessionID, Epoch: client.epoch}
	switch kind {
	case "input":
		decoded, err := base64.StdEncoding.DecodeString(data)
		if err != nil || len(decoded) == 0 || len(decoded) > 16<<10 || cols != 0 || rows != 0 {
			return errors.New("invalid input")
		}
		frame.Data = data
	case "resize":
		if data != "" || !validRemoteDimensions(cols, rows) {
			return errors.New("invalid dimensions")
		}
		frame.Cols, frame.Rows = cols, rows
	default:
		return errors.New("unsupported input frame")
	}
	peer := broker.peer(rec.Snapshot.MachineID, rec.Snapshot.InstanceID)
	if peer == nil || !peer.send(frame) {
		return errors.New("relay unavailable or backpressure limit reached")
	}
	broker.mu.Lock()
	if buffer := broker.buffers[client.sessionID]; buffer != nil {
		buffer.lastActivity = s.now()
	}
	broker.mu.Unlock()
	return nil
}
func (broker *remoteBroker) outputLocked(rec *remoteSessionRecord, frame RemoteEnvelope) error {
	data, err := base64.StdEncoding.DecodeString(frame.Data)
	if err != nil || len(data) == 0 || len(data) > 32<<10 || frame.Sequence < 0 || frame.Sequence > maximumMachineMetadataVersion {
		return errors.New("invalid remote output")
	}
	broker.mu.Lock()
	defer broker.mu.Unlock()
	buffer := broker.buffers[rec.Session.ID]
	if buffer == nil {
		return errors.New("remote output has no live buffer")
	}
	if buffer.sequence >= maximumMachineMetadataVersion {
		return errors.New("output sequence exhausted")
	}
	buffer.sequence++
	if len(buffer.clients) > 0 {
		buffer.lastActivity = broker.s.now()
	}
	frame.Sequence = buffer.sequence
	buffer.frames = append(buffer.frames, frame)
	buffer.bytes += len(data)
	for buffer.bytes > remoteRingLimit && len(buffer.frames) > 0 {
		old, _ := base64.StdEncoding.DecodeString(buffer.frames[0].Data)
		buffer.bytes -= len(old)
		buffer.frames[0] = RemoteEnvelope{}
		buffer.frames = buffer.frames[1:]
	}
	for client := range buffer.clients {
		if !client.peer.send(frame) {
			client.peer.cancel()
		}
	}
	return nil
}
