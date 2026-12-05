package agentplatform

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"math"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/jackc/pgx/v5"
)

const (
	tableCollabMaxRoomPeers = 64
	tableCollabOutQueueCap  = 64
	tableCollabMaxQueued    = 512 << 10
	tableCollabStatusGone   = websocket.StatusCode(4410)
)

type TableCursorPos struct {
	RowID    string  `json:"rowId,omitempty"`
	RowIndex int64   `json:"rowIndex"`
	ColID    string  `json:"colId"`
	RelX     float64 `json:"relX"`
	RelY     float64 `json:"relY"`
}

type TableRowScalarPatch struct {
	RowID   string         `json:"rowId"`
	Version int64          `json:"version"`
	Cells   map[string]any `json:"cells"`
}

type tableMutationNotice struct {
	Kind          string                `json:"kind"`
	Revision      int64                 `json:"revision"`
	SchemaVersion int64                 `json:"schemaVersion"`
	RowEstimate   int64                 `json:"rowEstimate"`
	DefaultHeight int                   `json:"defaultRowHeight,omitempty"`
	ActorID       string                `json:"actorId,omitempty"`
	RowIDs        []string              `json:"rowIds,omitempty"`
	ColIDs        []string              `json:"colIds,omitempty"`
	ScalarPatches []TableRowScalarPatch `json:"scalarPatches,omitempty"`
	RevokedShare  string                `json:"-"`
}

type tableCollabPeer struct {
	conn          *websocket.Conn
	ctx           context.Context
	cancel        context.CancelFunc
	out           chan []byte
	mu            sync.Mutex
	queued        int
	presenceMu    sync.Mutex
	presence      []byte
	presenceSeq   uint64
	presenceReady chan struct{}
	stateMu       sync.Mutex
	room          *tableCollabRoom
	closeOnce     sync.Once
	roomID        string
	tableID       string
	actorID       string // "user_..." or "public:..."
	publicID      string // opaque "peer_..." for workspace users, "public:..." for public visitors
	tabID         string
	name          string
	permission    string
	isPublic      bool
	shareID       string
	expiresAt     *time.Time
	focus         tablePresenceInput
	seenAt        time.Time
}

func newTableCollabPeer(parent context.Context, conn *websocket.Conn) *tableCollabPeer {
	ctx, cancel := context.WithCancel(parent)
	p := &tableCollabPeer{
		conn:          conn,
		ctx:           ctx,
		cancel:        cancel,
		out:           make(chan []byte, tableCollabOutQueueCap),
		presenceReady: make(chan struct{}, 1),
	}
	go p.writeLoop()
	return p
}

func (p *tableCollabPeer) sendJSON(value any) bool {
	raw, err := json.Marshal(value)
	if err != nil {
		return false
	}
	return p.sendRaw(raw)
}

func (p *tableCollabPeer) sendRaw(raw []byte) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ctx.Err() != nil || p.queued+len(raw) > tableCollabMaxQueued {
		return false
	}
	select {
	case p.out <- raw:
		p.queued += len(raw)
		return true
	default:
		return false
	}
}

// Presence is lossy by design; reliable frames never compete for its slot.
func (p *tableCollabPeer) sendPresence(seq uint64, raw []byte) {
	p.presenceMu.Lock()
	if seq > p.presenceSeq && p.ctx.Err() == nil {
		p.presence, p.presenceSeq = raw, seq
		select {
		case p.presenceReady <- struct{}{}:
		default:
		}
	}
	p.presenceMu.Unlock()
}

func (p *tableCollabPeer) takePresence() []byte {
	p.presenceMu.Lock()
	defer p.presenceMu.Unlock()
	raw := p.presence
	p.presence = nil
	return raw
}

func (p *tableCollabPeer) writeLoop() {
	for p.ctx.Err() == nil {
		var raw []byte
		reliable := true
		// Prefer already-queued reliable frames.
		select {
		case raw = <-p.out:
		default:
			select {
			case <-p.ctx.Done():
				return
			case raw = <-p.out:
			case <-p.presenceReady:
				raw = p.takePresence()
				reliable = false
				if raw == nil {
					continue
				}
			}
		}
		if raw == nil {
			p.closeWith(websocket.StatusNormalClosure, "closed")
			return
		}
		if reliable && bytes.Equal(raw, tableCollabGoneSentinel) {
			p.closeWith(tableCollabStatusGone, "Share expired or revoked")
			return
		}
		ctx, cancel := context.WithTimeout(p.ctx, 8*time.Second)
		err := p.conn.Write(ctx, websocket.MessageText, raw)
		cancel()
		if reliable {
			p.mu.Lock()
			p.queued -= len(raw)
			p.mu.Unlock()
		}
		if err != nil {
			p.cancel()
			return
		}
	}
}

var tableCollabGoneSentinel = []byte{0}

func (p *tableCollabPeer) expireAndClose(reason string) {
	_ = p.sendJSON(map[string]any{"type": "expired", "reason": reason})
	select {
	case p.out <- tableCollabGoneSentinel:
	default:
		p.closeWith(tableCollabStatusGone, reason)
	}
}

func (p *tableCollabPeer) closeWith(code websocket.StatusCode, reason string) {
	p.closeOnce.Do(func() {
		defer p.cancel()
		_ = p.conn.Close(code, reason)
	})
}

type tableCollabHub struct {
	mu          sync.RWMutex // registry only; never used for peer state or scheduling
	rooms       map[string]*tableCollabRoom
	closed      bool
	presenceSeq atomic.Uint64
}

type tableCollabRoom struct {
	mu    sync.Mutex
	peers map[*tableCollabPeer]struct{}
	timer *time.Timer
}

func newTableCollabHub() *tableCollabHub {
	return &tableCollabHub{rooms: map[string]*tableCollabRoom{}}
}

func (h *tableCollabHub) room(id string) *tableCollabRoom {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.rooms[id]
}

func (r *tableCollabRoom) snapshot() []*tableCollabPeer {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	peers := make([]*tableCollabPeer, 0, len(r.peers))
	for p := range r.peers {
		peers = append(peers, p)
	}
	return peers
}

func (h *tableCollabHub) remove(id string, r *tableCollabRoom, match func(*tableCollabPeer) bool) []*tableCollabPeer {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	var removed []*tableCollabPeer
	for p := range r.peers {
		if match(p) {
			removed = append(removed, p)
			delete(r.peers, p)
		}
	}
	empty := len(r.peers) == 0
	r.mu.Unlock()
	if empty {
		// Recheck while holding the registry lock in registration order.
		h.mu.Lock()
		r.mu.Lock()
		if h.rooms[id] == r && len(r.peers) == 0 {
			if r.timer != nil {
				r.timer.Stop()
				r.timer = nil
			}
			delete(h.rooms, id)
		}
		r.mu.Unlock()
		h.mu.Unlock()
	}
	return removed
}

func (h *tableCollabHub) close() {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.closed = true
	rooms := h.rooms
	h.rooms = nil
	h.mu.Unlock()
	for _, room := range rooms {
		room.mu.Lock()
		if room.timer != nil {
			room.timer.Stop()
			room.timer = nil
		}
		peers := room.peers
		room.peers = nil
		room.mu.Unlock()
		for p := range peers {
			p.closeWith(websocket.StatusGoingAway, "Server shutting down")
		}
	}
}

func tablePublicPeerID(tableID, actorID string) string {
	if strings.HasPrefix(actorID, "public:") {
		return actorID
	}
	sum := digest([]byte("table-collab-peer:" + tableID + ":" + actorID))
	if len(sum) > 16 {
		sum = sum[:16]
	}
	return "peer_" + sum
}

func validateTablePresenceInput(in *tablePresenceInput) error {
	if in == nil {
		return nil
	}
	if in.TabID != "" && (!safeID(in.TabID) || len(in.TabID) > 64) {
		return invalid("Provide a valid tabId.")
	}
	if in.FocusRowID != "" && !tableIDs([]string{in.FocusRowID}, "row_") {
		return invalid("Focus requires valid focusRowId and focusColId values.")
	}
	if in.FocusColID != "" && !tableIDs([]string{in.FocusColID}, "col_") {
		return invalid("Focus requires valid focusRowId and focusColId values.")
	}
	if in.ViewportFirstRow != nil && (*in.ViewportFirstRow < 0 || *in.ViewportFirstRow > 1_000_000_000) {
		return invalid("viewportFirstRow out of range.")
	}
	if in.Cursor != nil {
		c := in.Cursor
		if c.RowID != "" && !tableIDs([]string{c.RowID}, "row_") {
			return invalid("Invalid cursor rowId.")
		}
		if c.ColID != "" && c.ColID != "__gutter__" && !tableIDs([]string{c.ColID}, "col_") {
			return invalid("Invalid cursor colId.")
		}
		if c.RowIndex < -1 || c.RowIndex > 1_000_000_000 {
			return invalid("Invalid cursor rowIndex.")
		}
		if math.IsNaN(c.RelX) || math.IsInf(c.RelX, 0) || c.RelX < 0 || c.RelX > 1 ||
			math.IsNaN(c.RelY) || math.IsInf(c.RelY, 0) || c.RelY < 0 || c.RelY > 1 {
			return invalid("Cursor relative coordinates must be between 0 and 1.")
		}
	}
	return nil
}

func (d *tableStore) snapshotRoomViewers(roomID, tableID string, forPublic bool, now time.Time) []tablePresence {
	byActor := map[string]tablePresence{}

	// 1. Include HTTP polled presence entries that have not expired.
	d.presenceMu.Lock()
	if polled := d.presence[roomID]; polled != nil {
		for key, viewer := range polled {
			if now.Sub(viewer.SeenAt) >= 25*time.Second {
				delete(polled, key)
				continue
			}
			actorKey := viewer.actorID
			if actorKey == "" {
				actorKey = viewer.ID
			}
			out := viewer
			if forPublic {
				out.ID = tablePublicPeerID(tableID, actorKey)
			} else {
				out.ID = actorKey
			}
			if prev, exists := byActor[actorKey]; !exists || out.SeenAt.After(prev.SeenAt) {
				byActor[actorKey] = out
			}
		}
		if len(polled) == 0 {
			delete(d.presence, roomID)
		}
	}
	d.presenceMu.Unlock()

	// 2. Overlay live WebSocket peers (freshest tab wins focus/cursor).
	if d.collab != nil {
		for _, p := range d.collab.room(roomID).snapshot() {
			if p.expiresAt != nil && !p.expiresAt.After(now) {
				continue
			}
			id := p.actorID
			if forPublic {
				id = p.publicID
			}
			p.stateMu.Lock()
			entry := tablePresence{
				ID:                 id,
				Name:               p.name,
				Permission:         p.permission,
				IsPublic:           p.isPublic,
				tablePresenceInput: p.focus,
				SeenAt:             p.seenAt,
				actorID:            p.actorID,
			}
			p.stateMu.Unlock()
			entry.TabID = ""
			entry.Leave = false
			if prev, exists := byActor[p.actorID]; !exists || entry.SeenAt.After(prev.SeenAt) || (entry.FocusRowID != "" && prev.FocusRowID == "") || (entry.Cursor != nil && prev.Cursor == nil) {
				byActor[p.actorID] = entry
			}
		}
	}

	viewers := make([]tablePresence, 0, len(byActor))
	for _, v := range byActor {
		v.TabID = ""
		v.Leave = false
		viewers = append(viewers, v)
	}
	slices.SortFunc(viewers, func(a, b tablePresence) int { return strings.Compare(a.ID, b.ID) })
	return viewers
}

const tablePresenceInterval = 66 * time.Millisecond

func (d *tableStore) scheduleRoomPresence(p *tableCollabPeer) {
	room := p.room
	if room == nil {
		return
	}
	room.mu.Lock()
	defer room.mu.Unlock()
	if room.timer != nil || len(room.peers) == 0 {
		return
	}
	room.timer = time.AfterFunc(tablePresenceInterval, func() {
		room.mu.Lock()
		room.timer = nil
		room.mu.Unlock()
		d.broadcastRoomPresence(p.roomID, p.tableID)
	})
}

func (d *tableStore) broadcastRoomPresence(roomID, tableID string) {
	if d == nil || d.collab == nil {
		return
	}
	room := d.collab.room(roomID)
	if room == nil {
		return
	}
	seq := d.collab.presenceSeq.Add(1)
	now := d.now()
	expired := d.collab.remove(roomID, room, func(p *tableCollabPeer) bool {
		return p.expiresAt != nil && !p.expiresAt.After(now)
	})
	for _, exp := range expired {
		exp.expireAndClose("Share expired")
	}
	peers := room.snapshot()
	if len(peers) == 0 {
		return
	}

	var wsWorkspaceRaw, wsPublicRaw []byte
	hasWS, hasPub := false, false
	for _, p := range peers {
		if p.isPublic {
			hasPub = true
		} else {
			hasWS = true
		}
	}
	if hasWS {
		wsViewers := d.snapshotRoomViewers(roomID, tableID, false, now)
		wsWorkspaceRaw, _ = json.Marshal(map[string]any{"type": "presence", "viewers": wsViewers})
	}
	if hasPub {
		pubViewers := d.snapshotRoomViewers(roomID, tableID, true, now)
		wsPublicRaw, _ = json.Marshal(map[string]any{"type": "presence", "viewers": pubViewers})
	}
	for _, p := range peers {
		if p.isPublic {
			if len(wsPublicRaw) > 0 {
				p.sendPresence(seq, wsPublicRaw)
			}
		} else if len(wsWorkspaceRaw) > 0 {
			p.sendPresence(seq, wsWorkspaceRaw)
		}
	}
}

func (d *tableStore) disconnectSharePeers(shareID string) {
	if d == nil || d.collab == nil || shareID == "" {
		return
	}
	d.collab.mu.RLock()
	rooms := maps.Clone(d.collab.rooms)
	d.collab.mu.RUnlock()
	for id, room := range rooms {
		targets := d.collab.remove(id, room, func(p *tableCollabPeer) bool { return p.shareID == shareID })
		for _, p := range targets {
			p.expireAndClose("Share revoked")
		}
		if len(targets) > 0 {
			d.broadcastRoomPresence(id, targets[0].tableID)
		}
	}
}

func (d *tableStore) broadcastTableMutation(tableID string, actor tableActor, notice tableMutationNotice) {
	if d == nil || d.collab == nil {
		return
	}
	if notice.RevokedShare != "" {
		d.disconnectSharePeers(notice.RevokedShare)
		return
	}
	now := d.now()
	peers := d.collab.room(tableID).snapshot()
	peers = slices.DeleteFunc(peers, func(p *tableCollabPeer) bool {
		return p.expiresAt != nil && !p.expiresAt.After(now)
	})
	if len(peers) == 0 {
		return
	}

	wsEvent := map[string]any{
		"type":          "mutated",
		"kind":          notice.Kind,
		"revision":      notice.Revision,
		"schemaVersion": notice.SchemaVersion,
		"rowEstimate":   notice.RowEstimate,
		"actorId":       actor.userID,
	}
	if notice.DefaultHeight > 0 {
		wsEvent["defaultRowHeight"] = notice.DefaultHeight
	}
	if len(notice.RowIDs) > 0 {
		wsEvent["rowIds"] = notice.RowIDs
	}
	if len(notice.ColIDs) > 0 {
		wsEvent["colIds"] = notice.ColIDs
	}
	if len(notice.ScalarPatches) > 0 {
		wsEvent["scalarPatches"] = notice.ScalarPatches
	}
	wsRaw, _ := json.Marshal(wsEvent)

	var pubRaw []byte
	for _, p := range peers {
		raw := wsRaw
		if p.isPublic && actor.userID != "" {
			if pubRaw == nil {
				wsEvent["actorId"] = tablePublicPeerID(tableID, actor.userID)
				pubRaw, _ = json.Marshal(wsEvent)
			}
			raw = pubRaw
		}
		if !p.sendRaw(raw) {
			go p.closeWith(websocket.StatusTryAgainLater, "slow consumer")
		}
	}
}

func (d *tableStore) registerCollabPeer(p *tableCollabPeer) error {
	h := d.collab
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return problem(503, "COLLAB_CLOSED", "The realtime service is shutting down.")
	}
	room := h.rooms[p.roomID]
	if room == nil {
		room = &tableCollabRoom{peers: map[*tableCollabPeer]struct{}{}}
		h.rooms[p.roomID] = room
	}
	room.mu.Lock()
	defer room.mu.Unlock()
	if len(room.peers) >= tableCollabMaxRoomPeers {
		return problem(429, "COLLAB_ROOM_FULL", "Too many concurrent realtime connections on this table.")
	}
	room.peers[p] = struct{}{}
	p.room = room
	return nil
}

func (d *tableStore) unregisterCollabPeer(p *tableCollabPeer) {
	if d == nil || d.collab == nil {
		return
	}
	d.collab.remove(p.roomID, p.room, func(other *tableCollabPeer) bool { return other == p })
	d.broadcastRoomPresence(p.roomID, p.tableID)
}

type tableCollabHello struct {
	Type        string              `json:"type"`
	TabID       string              `json:"tabId,omitempty"`
	ViewToken   string              `json:"viewToken,omitempty"`
	VisitorID   string              `json:"visitorId,omitempty"`
	VisitorName string              `json:"visitorName,omitempty"`
	Focus       *tablePresenceInput `json:"focus,omitempty"`
}

type tableCollabClientFrame struct {
	Type        string              `json:"type"`
	VisitorName string              `json:"visitorName,omitempty"`
	Focus       *tablePresenceInput `json:"focus,omitempty"`
}

func (s *Server) handleTableCollabWS(w http.ResponseWriter, r *http.Request) {
	if s.tables == nil || s.tables.collab == nil {
		writeError(w, tablesUnconfigured())
		return
	}
	if r.URL.RawQuery != "" || !s.allowedOrigin(r, r.Header.Get("Origin")) {
		writeError(w, problem(403, "ORIGIN_DENIED", "Use an allowed browser origin without stream query parameters."))
		return
	}
	id := r.PathValue("id")
	if !tableIDs([]string{id}, "tbl_") {
		writeError(w, missing())
		return
	}
	a, err := s.newTableActor(r)
	if err != nil {
		writeError(w, err)
		return
	}
	if a.token != nil {
		writeError(w, problem(403, "FORBIDDEN", "Realtime browser streams require an interactive session."))
		return
	}
	// A reconnect may land on a different Controller. Welcome drives revision catch-up.
	t, err := loadTable(r.Context(), s.tables.pg, id, false)
	if err != nil {
		writeError(w, tableDBError(err))
		return
	}
	if !a.canRead(t) {
		writeError(w, missing())
		return
	}

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	defer conn.CloseNow()
	conn.SetReadLimit(32 << 10)

	helloCtx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	_, raw, err := conn.Read(helloCtx)
	cancel()
	var hello tableCollabHello
	if err != nil || strictDecode(raw, &hello) != nil || hello.Type != "hello" {
		_ = conn.Close(websocket.StatusPolicyViolation, "Expected hello frame")
		return
	}
	if hello.TabID != "" && (!safeID(hello.TabID) || len(hello.TabID) > 64) {
		_ = conn.Close(websocket.StatusPolicyViolation, "Invalid tabId")
		return
	}
	if err := validateTablePresenceInput(hello.Focus); err != nil {
		_ = conn.Close(websocket.StatusPolicyViolation, "Invalid initial focus")
		return
	}
	if err := s.projectTableView(r.Context(), &a, t, hello.ViewToken, true); err != nil {
		_ = conn.Close(tableCollabStatusGone, "Share view token required or expired")
		return
	}
	if err := a.authorize(t, "read"); err != nil {
		_ = conn.Close(websocket.StatusPolicyViolation, "Forbidden")
		return
	}

	perms := a.permissions(t)
	permLabel := "read"
	if perms.CanWriteRows {
		permLabel = "write"
	}
	s.store.mu.Lock()
	viewer := authenticatedViewer(&s.store.state, a.userID, permLabel)
	s.store.mu.Unlock()

	now := s.now()
	peer := newTableCollabPeer(s.tables.ctx, conn)
	peer.roomID = t.ID
	peer.tableID = t.ID
	peer.actorID = a.userID
	peer.publicID = tablePublicPeerID(t.ID, a.userID)
	peer.tabID = hello.TabID
	peer.name = viewer.Name
	peer.permission = permLabel
	peer.isPublic = false
	if a.share != nil {
		peer.shareID = a.share.ID
		peer.expiresAt = a.share.ExpiresAt
		if a.share.ContentMode == "snapshot" {
			peer.roomID = "snapshot:" + a.share.ID
		}
	}
	if hello.Focus != nil {
		peer.focus = *hello.Focus
	}
	peer.seenAt = now

	if err := s.tables.registerCollabPeer(peer); err != nil {
		peer.closeWith(websocket.StatusTryAgainLater, "Room full")
		return
	}
	defer s.tables.unregisterCollabPeer(peer)

	viewers := s.tables.snapshotRoomViewers(peer.roomID, t.ID, false, now)
	_ = peer.sendJSON(map[string]any{
		"type":          "welcome",
		"selfId":        a.userID,
		"revision":      t.Revision,
		"schemaVersion": t.SchemaVersion,
		"viewers":       viewers,
	})
	s.tables.broadcastRoomPresence(peer.roomID, t.ID)
	s.serveTableCollabLoop(r.Context(), peer, false)
}

func (s *Server) handlePublicTableCollabWS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	if s.tables == nil || s.tables.collab == nil {
		writeError(w, tablesUnconfigured())
		return
	}
	if r.URL.RawQuery != "" || !s.allowedOrigin(r, r.Header.Get("Origin")) {
		writeError(w, problem(403, "ORIGIN_DENIED", "Use an allowed browser origin without stream query parameters."))
		return
	}
	secret := r.PathValue("token")
	if !tableIDs([]string{secret}, "tsharetok_") {
		writeError(w, shareExpired())
		return
	}
	q := "SELECT " + tableShareFields + " FROM aib_table_shares WHERE token_hash=$1 AND token_hash<>'' AND mode='public'"
	share, err := scanTableShare(s.tables.pg.QueryRow(r.Context(), q, digest([]byte(secret))))
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !share.available(s.now()) {
		writeError(w, shareExpired())
		return
	}
	if err != nil {
		writeError(w, tableDBError(err))
		return
	}
	t, err := loadTable(r.Context(), s.tables.pg, share.TableID, false)
	if err != nil {
		writeError(w, tableDBError(err))
		return
	}

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	defer conn.CloseNow()
	conn.SetReadLimit(32 << 10)

	helloCtx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	_, raw, err := conn.Read(helloCtx)
	cancel()
	var hello tableCollabHello
	if err != nil || strictDecode(raw, &hello) != nil || hello.Type != "hello" {
		_ = conn.Close(websocket.StatusPolicyViolation, "Expected hello frame")
		return
	}
	if !safeID(hello.VisitorID) || !bounded(hello.VisitorName, 128) || (hello.TabID != "" && (!safeID(hello.TabID) || len(hello.TabID) > 64)) {
		_ = conn.Close(websocket.StatusPolicyViolation, "Invalid visitor identity")
		return
	}
	if err := validateTablePresenceInput(hello.Focus); err != nil {
		_ = conn.Close(websocket.StatusPolicyViolation, "Invalid initial focus")
		return
	}
	actorID := "public:" + hello.VisitorID
	if !share.available(s.now()) || !s.validateTableView(share, hello.ViewToken, actorID) {
		_ = conn.Close(tableCollabStatusGone, "Invalid or expired viewToken")
		return
	}

	roomID := t.ID
	permLabel := "read"
	if share.ContentMode == "snapshot" {
		roomID = "snapshot:" + share.ID
	} else if share.Permission == "write" {
		permLabel = "write"
	}
	displayName := strings.TrimSpace(hello.VisitorName)
	if displayName == "" {
		suffix := hello.VisitorID
		if len(suffix) > 4 {
			suffix = suffix[len(suffix)-4:]
		}
		displayName = "访客 · " + strings.ToUpper(suffix)
	}

	now := s.now()
	peer := newTableCollabPeer(s.tables.ctx, conn)
	peer.roomID = roomID
	peer.tableID = t.ID
	peer.actorID = actorID
	peer.publicID = actorID
	peer.tabID = hello.TabID
	peer.name = displayName
	peer.permission = permLabel
	peer.isPublic = true
	peer.shareID = share.ID
	peer.expiresAt = share.ExpiresAt
	if hello.Focus != nil {
		peer.focus = *hello.Focus
	}
	peer.seenAt = now

	if err := s.tables.registerCollabPeer(peer); err != nil {
		peer.closeWith(websocket.StatusTryAgainLater, "Room full")
		return
	}
	defer s.tables.unregisterCollabPeer(peer)

	viewers := s.tables.snapshotRoomViewers(roomID, t.ID, true, now)
	_ = peer.sendJSON(map[string]any{
		"type":          "welcome",
		"selfId":        actorID,
		"revision":      t.Revision,
		"schemaVersion": t.SchemaVersion,
		"viewers":       viewers,
	})
	s.tables.broadcastRoomPresence(roomID, t.ID)
	s.serveTableCollabLoop(r.Context(), peer, true)
}

func (s *Server) serveTableCollabLoop(reqCtx context.Context, peer *tableCollabPeer, allowRename bool) {
	for {
		if peer.expiresAt != nil && !peer.expiresAt.After(s.now()) {
			_ = peer.sendJSON(map[string]any{"type": "expired"})
			peer.closeWith(tableCollabStatusGone, "Share expired")
			return
		}
		readCtx, cancel := context.WithTimeout(reqCtx, 55*time.Second)
		_, raw, err := peer.conn.Read(readCtx)
		cancel()
		if err != nil {
			peer.cancel()
			return
		}
		var frame tableCollabClientFrame
		if strictDecode(raw, &frame) != nil {
			peer.closeWith(websocket.StatusPolicyViolation, "Invalid frame")
			return
		}
		switch frame.Type {
		case "ping":
			peer.stateMu.Lock()
			peer.seenAt = s.now()
			peer.stateMu.Unlock()
			_ = peer.sendJSON(map[string]any{"type": "pong"})
		case "state":
			if err := validateTablePresenceInput(frame.Focus); err != nil {
				peer.closeWith(websocket.StatusPolicyViolation, "Invalid state frame")
				return
			}
			peer.stateMu.Lock()
			peer.seenAt = s.now()
			if allowRename && bounded(frame.VisitorName, 128) {
				if trimmed := strings.TrimSpace(frame.VisitorName); trimmed != "" {
					peer.name = trimmed
				}
			}
			if frame.Focus != nil {
				peer.focus = *frame.Focus
			} else {
				peer.focus = tablePresenceInput{}
			}
			peer.stateMu.Unlock()
			s.tables.scheduleRoomPresence(peer)
		default:
			peer.closeWith(websocket.StatusPolicyViolation, "Unsupported frame type")
			return
		}
	}
}
