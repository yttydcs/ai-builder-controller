package stream

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/coder/websocket"
)

type Authenticate func(*http.Request) (Actor, error)
type AllowOrigin func(*http.Request, string) bool

type Handler struct {
	Hub          *Hub
	Authenticate Authenticate
	AllowOrigin  AllowOrigin
}

type inbound struct {
	ShareViewTokens map[string]string `json:"shareViewTokens,omitempty"`
	Type            string            `json:"type"`
	Sessions        map[string]int64  `json:"sessions,omitempty"`
	Overview        *bool             `json:"overview,omitempty"`
}

type outbound struct {
	sub      *subscription
	overview bool
	body     any
}

type client struct {
	hub             *Hub
	actor           Actor
	conn            *websocket.Conn
	ctx             context.Context
	cancel          context.CancelFunc
	send            chan outbound
	sessions        map[string]*subscription      // under hub.mu
	overviewPending map[changeKey]contract.Change // under hub.mu
	overviewWake    chan struct{}
}

const (
	readLimit    = 64 << 10
	writeTimeout = 10 * time.Second
	pingInterval = 25 * time.Second
)

func (h Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	if r.URL.RawQuery != "" || origin == "" || !h.AllowOrigin(r, origin) {
		writeProblem(w, &contract.Problem{Status: 403, Code: "ORIGIN_DENIED", Message: "Use an allowed browser origin without stream query parameters."})
		return
	}
	actor, err := h.Authenticate(r)
	if err != nil {
		writeProblem(w, streamProblem(err))
		return
	}
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	defer conn.CloseNow()
	conn.SetReadLimit(readLimit)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	c := &client{hub: h.Hub, actor: actor, conn: conn, ctx: ctx, cancel: cancel, send: make(chan outbound, sendBuffer),
		sessions: map[string]*subscription{}, overviewPending: map[changeKey]contract.Change{}, overviewWake: make(chan struct{}, 1)}
	if !h.Hub.register(c) {
		_ = conn.Close(websocket.StatusTryAgainLater, "Too many realtime stream connections")
		return
	}
	defer h.Hub.unregister(c)
	if !actor.ExpiresAt.IsZero() {
		timer := time.AfterFunc(time.Until(actor.ExpiresAt), c.stop)
		defer timer.Stop()
	}
	c.enqueue(outbound{body: map[string]any{"type": "ready", "protocolVersion": 1}})
	writeDone := make(chan struct{})
	go func() { defer close(writeDone); c.write() }()
	go c.runOverview()
	c.read()
	c.stop()
	<-writeDone
}

func writeProblem(w http.ResponseWriter, p *contract.Problem) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(p.Status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": p.Code, "message": p.Message}})
}

func (c *client) stop() { c.cancel() }

func (c *client) enqueue(v outbound) bool {
	if c.ctx.Err() != nil {
		return false
	}
	select {
	case c.send <- v:
		return true
	default:
		c.stop()
		return false
	}
}

func (c *client) permits(v outbound) bool {
	c.hub.mu.Lock()
	defer c.hub.mu.Unlock()
	if v.sub != nil {
		return c.sessions[v.sub.id] == v.sub
	}
	if v.overview {
		_, ok := c.hub.overview[c]
		return ok
	}
	return true
}

func (c *client) write() {
	ticker := time.NewTicker(pingInterval)
	defer ticker.Stop()
	defer c.stop()
	for {
		select {
		case <-c.ctx.Done():
			return
		case frame := <-c.send:
			if !c.permits(frame) || c.ctx.Err() != nil {
				continue
			}
			data, err := json.Marshal(frame.body)
			if err != nil {
				return
			}
			ctx, cancel := context.WithTimeout(c.ctx, writeTimeout)
			err = c.conn.Write(ctx, websocket.MessageText, data)
			cancel()
			if err != nil {
				return
			}
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(c.ctx, writeTimeout)
			err := c.conn.Ping(ctx)
			cancel()
			if err != nil {
				return
			}
		}
	}
}

func (c *client) read() {
	for {
		kind, raw, err := c.conn.Read(c.ctx)
		if err != nil {
			return
		}
		if kind != websocket.MessageText {
			continue
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		var v inbound
		if dec.Decode(&v) != nil || dec.Decode(new(any)) != io.EOF {
			return
		}
		switch v.Type {
		case "ping":
			c.enqueue(outbound{body: map[string]string{"type": "pong"}})
		case "subscribe":
			if len(v.Sessions) > subscriptionLimit {
				c.enqueue(outbound{body: sessionError{"session_error", "", 400, "SUBSCRIPTION_LIMIT", "Subscribe to at most 32 sessions."}})
				for _, id := range slices.Sorted(maps.Keys(v.Sessions))[subscriptionLimit:] {
					delete(v.Sessions, id)
				}
			}
			for id, after := range v.Sessions {
				if !contract.EntityID(id).Valid() || after < 0 {
					c.enqueue(outbound{body: sessionError{"session_error", id, 400, "INVALID_REQUEST", "Invalid session subscription cursor."}})
					delete(v.Sessions, id)
				}
			}
			c.hub.replace(c, v.Sessions, v.ShareViewTokens, v.Overview)
		default:
			return
		}
	}
}
