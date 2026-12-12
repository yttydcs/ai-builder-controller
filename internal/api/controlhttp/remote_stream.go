package controlhttp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/control/remote"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

type relayFrame struct {
	HostKeyChallenge *remote.HostKeyChallenge `json:"hostKeyChallenge,omitempty"`
	OperationID      string                   `json:"operationId,omitempty"`
	Request          *remoteRequest           `json:"request,omitempty"`
	Result           json.RawMessage          `json:"result,omitempty"`

	Type            string      `json:"type"`
	ProtocolVersion int         `json:"protocolVersion,omitempty"`
	InstanceID      string      `json:"instanceId,omitempty"`
	SessionID       string      `json:"sessionId,omitempty"`
	Epoch           int64       `json:"epoch,omitempty"`
	Data            string      `json:"data,omitempty"`
	Sequence        int64       `json:"sequence,omitempty"`
	Cols            int         `json:"cols,omitempty"`
	Rows            int         `json:"rows,omitempty"`
	Open            *remoteOpen `json:"open,omitempty"`
	Session         *struct {
		Status string `json:"status"`
	} `json:"session,omitempty"`
	ErrorCode string `json:"errorCode,omitempty"`
	ExitCode  *int   `json:"exitCode,omitempty"`
}

type relayPeer struct {
	relay remote.Relay
	owner string
	ctx   context.Context
	stop  context.CancelFunc
	out   chan relayFrame
}

func (p *relayPeer) send(event relayFrame) bool {
	if p.ctx.Err() != nil {
		return false
	}
	select {
	case p.out <- event:
		return true
	default:
		p.stop()
		return false
	}
}

type remoteStream struct {
	sequence int64
	bytes    int
	frames   []relayFrame
	viewers  map[*remoteViewer]struct{}
}
type remoteViewer struct {
	send chan any
	stop context.CancelFunc
}
type attachTicket struct {
	user, credential, id string
	epoch                int64
	expires              time.Time
}

func (t *RemoteTransport) peer(machine string) *relayPeer {
	t.mu.Lock()
	defer t.mu.Unlock()
	p := t.peers[machine]
	if p != nil && p.ctx.Err() == nil {
		return p
	}
	return nil
}
func (t *RemoteTransport) addStream(id string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.streams[id] = &remoteStream{viewers: map[*remoteViewer]struct{}{}}
}
func (t *RemoteTransport) discard(id string) {
	t.mu.Lock()
	stream := t.streams[id]
	delete(t.streams, id)
	defer t.mu.Unlock()
	if stream != nil {
		for view := range stream.viewers {
			view.stop()
		}
	}
}

func (h *Handler) serveRelay(w http.ResponseWriter, r *http.Request) {
	if err := remoteTransport(r); err != nil {
		api.WriteError(w, err)
		return
	}
	if r.URL.RawQuery != "" {
		api.WriteError(w, invalid("Relay connections do not accept query parameters."))
		return
	}
	n, err := h.Node(r)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	m, err := h.Control.Fleet.Authenticate(r.Context(), n, h.now())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	defer conn.CloseNow()
	conn.SetReadLimit(4 << 20)
	handshake, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	var hello relayFrame
	err = wsjson.Read(handshake, conn, &hello)
	cancel()
	if err != nil || hello.Type != "hello" || hello.ProtocolVersion != 1 || hello.InstanceID != n.InstanceID {
		_ = conn.Close(websocket.StatusPolicyViolation, "Invalid relay hello")
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	transport := h.Remote
	relay, lease, err := transport.Broker.RegisterRelay(ctx, m.OwnerID, m.ID, m.InstanceID, h.now())
	if err != nil {
		return
	}
	peer := &relayPeer{relay: relay, owner: m.OwnerID, ctx: ctx, stop: cancel, out: make(chan relayFrame, 64)}
	transport.mu.Lock()
	transport.peers[m.ID] = peer
	transport.mu.Unlock()
	defer func() {
		transport.mu.Lock()
		if transport.peers[m.ID] == peer {
			delete(transport.peers, m.ID)
		}
		transport.mu.Unlock()
		closeCtx, end := context.WithTimeout(context.Background(), 5*time.Second)
		defer end()
		if err := transport.Broker.DisconnectRelay(closeCtx, relay, h.now()); err != nil {
			slog.Warn("recover disconnected relay", "error", err)
		}
	}()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer cancel()
		tick := time.NewTicker(20 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-lease.Done():
				return
			case <-tick.C:
				deadline, end := context.WithTimeout(ctx, 5*time.Second)
				err := conn.Ping(deadline)
				end()
				if err != nil {
					return
				}
			case frame := <-peer.out:
				deadline, end := context.WithTimeout(ctx, 5*time.Second)
				err := wsjson.Write(deadline, conn, frame)
				end()
				if err != nil {
					return
				}
			}
		}
	}()
	peer.send(relayFrame{Type: "hello_ack", ProtocolVersion: 1})
	for {
		var frame relayFrame
		if err := wsjson.Read(ctx, conn, &frame); err != nil {
			break
		}
		if err := h.nodeRemoteFrame(ctx, peer, frame); err != nil {
			break
		}
	}
	cancel()
	<-done
}

func (h *Handler) remoteFresh(ctx context.Context, s remote.Session) error {
	p, err := h.Remote.Inventory(ctx, s.Snapshot.OwnerID, s.DeviceID, false)
	if err != nil {
		return err
	}
	if p.DeviceVersion != s.Snapshot.DeviceVersion || p.CredentialID != s.Snapshot.CredentialID || p.CredentialVersion != s.Snapshot.CredentialVersion {
		return problem(409, "RESOURCE_CHANGED", "The connection profile changed.")
	}
	settings, err := h.Remote.Repository.Settings(ctx, s.Snapshot.OwnerID, s.DeviceID)
	if err != nil {
		return err
	}
	if settings.Version != s.Snapshot.SettingsVersion {
		return problem(409, "SETTINGS_CHANGED", "The remote settings changed.")
	}
	return nil
}

func (h *Handler) nodeRemoteFrame(ctx context.Context, p *relayPeer, f relayFrame) error {
	if f.Open != nil || f.Request != nil || f.ProtocolVersion != 0 || f.InstanceID != "" || f.Cols != 0 || f.Rows != 0 {
		return invalid("Invalid inbound relay fields.")
	}
	if f.Type == "operation_result" && f.SessionID == "" && f.OperationID != "" {
		return h.remoteOperationResult(p, f)
	}
	s, err := h.Remote.Repository.Session(ctx, p.owner, f.SessionID, h.now())
	if err != nil {
		return err
	}
	if s.Epoch != f.Epoch || s.Snapshot.RelayGeneration != p.relay.Generation || s.ExecutorMachineID != p.relay.MachineID || s.InstanceID != p.relay.InstanceID {
		return invalid("Remote session epoch changed.")
	}
	if s.Status != "active" && s.Status != "connecting" {
		return nil
	}
	if err := h.remoteFresh(ctx, s); err != nil {
		return err
	}
	switch f.Type {
	case "output":
		if f.Session != nil || f.ExitCode != nil || f.ErrorCode != "" {
			return invalid("Invalid remote output fields.")
		}
		data, err := base64.StdEncoding.DecodeString(f.Data)
		if err != nil || len(data) == 0 || len(data) > 32<<10 {
			return invalid("Invalid remote output.")
		}
		h.Remote.broadcast(s.ID, &f, len(data))
		return nil
	case "session_state", "exit":
		status, code, message := "closed", "", ""
		if f.Type == "session_state" {
			if f.Session == nil {
				return invalid("A session status is required.")
			}
			status = f.Session.Status
		} else if f.ErrorCode != "" {
			status = "failed"
		}
		if status == "connecting" {
			return nil
		}
		if status == "failed" || status == "lost" {
			code, message = "REMOTE_DISCONNECTED", "The remote session disconnected."
		}
		var challenge *remote.HostKeyChallenge
		if f.HostKeyChallenge != nil && s.Kind == "ssh" && status == "failed" && (f.ErrorCode == "HOST_KEY_UNKNOWN" || f.ErrorCode == "HOST_KEY_CHANGED") {
			value := *f.HostKeyChallenge
			hash, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(value.Fingerprint, "SHA256:"))
			if err != nil || !strings.HasPrefix(value.Fingerprint, "SHA256:") || len(hash) != 32 ||
				len(value.Host) == 0 || len(value.Host) > 253 || value.Port < 1 || value.Port > 65535 {
				return invalid("Invalid observed SSH host key.")
			}
			value.ID, value.ExpiresAt = newID("hostkey_"), h.now().Add(5*time.Minute)
			code, message = f.ErrorCode, "Approve the observed SSH host key before reconnecting."
			challenge = &value
		}
		updated, err := h.Remote.Broker.AdvanceSession(ctx, remote.SessionUpdate{ID: s.ID, OwnerID: p.owner, Relay: p.relay, Epoch: s.Epoch, Version: s.Version, Status: status, Error: message, ErrorCode: code, HostKeyChallenge: challenge}, h.now())
		if err != nil {
			return err
		}
		h.Remote.broadcast(s.ID, map[string]any{"type": "state", "session": updated}, 0)
		if status == "closed" || status == "failed" || status == "lost" {
			h.Remote.broadcast(s.ID, relayFrame{Type: "exit", SessionID: s.ID, Epoch: s.Epoch, ExitCode: f.ExitCode, ErrorCode: code}, 0)
		}
		return nil
	default:
		return invalid("Invalid relay frame.")
	}
}

func (t *RemoteTransport) broadcast(id string, data any, size int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	stream := t.streams[id]
	if stream == nil {
		return
	}
	if frame, ok := data.(*relayFrame); ok {
		stream.sequence++
		frame.Sequence = stream.sequence
		stream.frames = append(stream.frames, *frame)
		stream.bytes += size
		for len(stream.frames) > 32 || stream.bytes > 256<<10 {
			first := stream.frames[0]
			stream.bytes -= len(first.Data) * 3 / 4
			stream.frames[0] = relayFrame{}
			stream.frames = stream.frames[1:]
		}
	}
	for view := range stream.viewers {
		select {
		case view.send <- data:
		default:
			view.stop()
			delete(stream.viewers, view)
		}
	}
}

func (h *Handler) remoteTicket(r *http.Request, a Actor, _ []byte) (int, any, error) {
	id := r.PathValue("id")
	s, err := h.Remote.Repository.Session(r.Context(), a.Principal.UserID, id, h.now())
	if err != nil {
		return 0, nil, err
	}
	if err = h.remoteFresh(r.Context(), s); err != nil {
		return 0, nil, err
	}
	ticket := newID("attach_")
	limit := h.now().Add(30 * time.Second)
	h.Remote.mu.Lock()
	for k, v := range h.Remote.tickets {
		if !h.now().Before(v.expires) {
			delete(h.Remote.tickets, k)
		}
	}
	full := len(h.Remote.tickets) >= 1024 || h.Remote.streams[id] == nil
	h.Remote.mu.Unlock()
	if full {
		return 0, nil, problem(409, "SESSION_UNAVAILABLE", "The terminal stream is not available.")
	}
	pgutil.AfterCommit(r.Context(), func() {
		h.Remote.mu.Lock()
		defer h.Remote.mu.Unlock()
		if len(h.Remote.tickets) < 1024 {
			h.Remote.tickets[digest([]byte(ticket))] = attachTicket{a.Principal.UserID, a.Principal.CredentialID(), id, s.Epoch, limit}
		}
	})
	return 200, map[string]any{"ticket": ticket, "expiresAt": limit, "epoch": s.Epoch}, nil
}

func (h *Handler) serveRemoteBrowser(w http.ResponseWriter, r *http.Request) {
	if err := remoteTransport(r); err != nil {
		api.WriteError(w, err)
		return
	}
	if r.URL.RawQuery != "" || !h.AllowsOrigin(r, r.Header.Get("Origin")) {
		api.WriteError(w, problem(403, "ORIGIN_DENIED", "Use an allowed browser origin without stream query parameters."))
		return
	}
	a, err := h.Actor(r, "")
	if err != nil {
		api.WriteError(w, err)
		return
	}
	transport := h.Remote
	id := r.PathValue("id")
	session, err := transport.Repository.Session(r.Context(), a.Principal.UserID, id, h.now())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	defer conn.CloseNow()
	conn.SetReadLimit(32 << 10)
	hello, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	var in struct {
		Type         string `json:"type"`
		Ticket       string `json:"ticket"`
		LastSequence int64  `json:"lastSequence"`
	}
	err = wsjson.Read(hello, conn, &in)
	cancel()
	if err != nil || in.Type != "attach" || in.LastSequence < 0 {
		return
	}
	peer := transport.peer(session.ExecutorMachineID)
	if peer == nil {
		return
	}
	lease, err := transport.Broker.Attach(r.Context(), peer.relay, a.Principal.UserID, id, session.Epoch, h.now())
	if err != nil {
		return
	}
	defer transport.Broker.Detach(peer.relay, id, lease)
	ctx, stop := context.WithCancel(r.Context())
	defer stop()
	view := &remoteViewer{send: make(chan any, 64), stop: stop}
	transport.mu.Lock()
	key := digest([]byte(in.Ticket))
	ticket := transport.tickets[key]
	stream := transport.streams[id]
	ok := ticket.id == id && ticket.user == a.Principal.UserID && ticket.credential == a.Principal.CredentialID() && ticket.epoch == session.Epoch &&
		h.now().Before(ticket.expires) && stream != nil && in.LastSequence <= stream.sequence && len(stream.viewers) < 8
	if ok {
		delete(transport.tickets, key)
		view.send <- map[string]any{"type": "state", "session": session}
		if len(stream.frames) > 0 && in.LastSequence < stream.frames[0].Sequence-1 {
			view.send <- relayFrame{Type: "gap", SessionID: id, Epoch: session.Epoch, Sequence: stream.frames[0].Sequence - 1}
		}
		for _, f := range stream.frames {
			if f.Sequence > in.LastSequence {
				view.send <- f
			}
		}
		stream.viewers[view] = struct{}{}
	}
	transport.mu.Unlock()
	if !ok {
		return
	}
	defer func() {
		transport.mu.Lock()
		if transport.streams[id] == stream {
			delete(stream.viewers, view)
		}
		transport.mu.Unlock()
	}()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer stop()
		refresh := time.NewTicker(time.Second)
		defer refresh.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-lease.Done():
				return
			case <-refresh.C:
				current, err := h.Control.Identity.Browser(ctx, a.Token, h.now())
				if err != nil || current.UserID != a.Principal.UserID || h.remoteFresh(ctx, session) != nil {
					return
				}
			case frame := <-view.send:
				deadline, end := context.WithTimeout(ctx, 5*time.Second)
				err := wsjson.Write(deadline, conn, frame)
				end()
				if err != nil {
					return
				}
			}
		}
	}()
	for {
		var f relayFrame
		if err := wsjson.Read(ctx, conn, &f); err != nil {
			break
		}
		if err := h.remoteInput(ctx, a, session, peer, f); err != nil {
			break
		}
	}
	stop()
	<-done
}

func (h *Handler) remoteInput(ctx context.Context, a Actor, s remote.Session, p *relayPeer, in relayFrame) error {
	if s.Kind == "kubernetes_logs" {
		return invalid("Log streams are read-only.")
	}
	if _, err := h.Control.Identity.Browser(ctx, a.Token, h.now()); err != nil {
		return err
	}
	if err := h.remoteFresh(ctx, s); err != nil {
		return err
	}
	switch in.Type {
	case "input":
		raw, err := base64.StdEncoding.DecodeString(in.Data)
		if err != nil || len(raw) == 0 || len(raw) > 16<<10 {
			return invalid("Invalid terminal input.")
		}
	case "resize":
		if !remoteDimensions(in.Cols, in.Rows) {
			return invalid("Invalid terminal dimensions.")
		}
	default:
		return invalid("Invalid browser relay frame.")
	}
	if !p.send(relayFrame{Type: in.Type, SessionID: s.ID, Epoch: s.Epoch, Data: in.Data, Cols: in.Cols, Rows: in.Rows}) {
		return errors.New("relay unavailable")
	}
	return nil
}
