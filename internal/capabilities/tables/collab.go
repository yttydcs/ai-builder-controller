package tables

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"math"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

const (
	tableCollabMaxRoomPeers = 64
	tableCollabOutQueueCap  = 64
	tableCollabMaxQueued    = 512 << 10
	TableCollabStatusGone   = websocket.StatusCode(4410)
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

type TableMutationNotice struct {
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

type TableCollabPeer struct {
	Conn          *websocket.Conn
	Ctx           context.Context
	Cancel        context.CancelFunc
	Out           chan []byte
	mu            sync.Mutex
	queued        int
	presenceMu    sync.Mutex
	presence      []byte
	presenceSeq   uint64
	presenceReady chan struct{}
	StateMu       sync.Mutex
	room          *tableCollabRoom
	closeOnce     sync.Once
	RoomID        string
	TableID       string
	ActorID       string // "user_..." or "public:..."
	PublicID      string // opaque "peer_..." for workspace users, "public:..." for public visitors
	TabID         string
	Name          string
	Permission    string
	IsPublic      bool
	ShareID       string
	ExpiresAt     *time.Time
	Focus         TablePresenceInput
	SeenAt        time.Time
}

func NewTableCollabPeer(parent context.Context, conn *websocket.Conn) *TableCollabPeer {
	ctx, cancel := context.WithCancel(parent)
	p := &TableCollabPeer{
		Conn:          conn,
		Ctx:           ctx,
		Cancel:        cancel,
		Out:           make(chan []byte, tableCollabOutQueueCap),
		presenceReady: make(chan struct{}, 1),
	}
	go p.writeLoop()
	return p
}

func (p *TableCollabPeer) SendJSON(value any) bool {
	raw, err := json.Marshal(value)
	if err != nil {
		return false
	}
	return p.SendRaw(raw)
}

func (p *TableCollabPeer) SendRaw(raw []byte) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.Ctx.Err() != nil || p.queued+len(raw) > tableCollabMaxQueued {
		return false
	}
	select {
	case p.Out <- raw:
		p.queued += len(raw)
		return true
	default:
		return false
	}
}

// Presence is lossy by design; reliable frames never compete for its slot.
func (p *TableCollabPeer) sendPresence(seq uint64, raw []byte) {
	p.presenceMu.Lock()
	if seq > p.presenceSeq && p.Ctx.Err() == nil {
		p.presence, p.presenceSeq = raw, seq
		select {
		case p.presenceReady <- struct{}{}:
		default:
		}
	}
	p.presenceMu.Unlock()
}

func (p *TableCollabPeer) takePresence() []byte {
	p.presenceMu.Lock()
	defer p.presenceMu.Unlock()
	raw := p.presence
	p.presence = nil
	return raw
}

func (p *TableCollabPeer) writeLoop() {
	for p.Ctx.Err() == nil {
		var raw []byte
		reliable := true
		// Prefer already-queued reliable frames.
		select {
		case raw = <-p.Out:
		default:
			select {
			case <-p.Ctx.Done():
				return
			case raw = <-p.Out:
			case <-p.presenceReady:
				raw = p.takePresence()
				reliable = false
				if raw == nil {
					continue
				}
			}
		}
		if raw == nil {
			p.CloseWith(websocket.StatusNormalClosure, "closed")
			return
		}
		if reliable && bytes.Equal(raw, tableCollabGoneSentinel) {
			p.CloseWith(TableCollabStatusGone, "Share expired or revoked")
			return
		}
		ctx, cancel := context.WithTimeout(p.Ctx, 8*time.Second)
		err := p.Conn.Write(ctx, websocket.MessageText, raw)
		cancel()
		if reliable {
			p.mu.Lock()
			p.queued -= len(raw)
			p.mu.Unlock()
		}
		if err != nil {
			p.Cancel()
			return
		}
	}
}

var tableCollabGoneSentinel = []byte{0}

func (p *TableCollabPeer) expireAndClose(reason string) {
	_ = p.SendJSON(map[string]any{"type": "expired", "reason": reason})
	select {
	case p.Out <- tableCollabGoneSentinel:
	default:
		p.CloseWith(TableCollabStatusGone, reason)
	}
}

func (p *TableCollabPeer) CloseWith(code websocket.StatusCode, reason string) {
	p.closeOnce.Do(func() {
		defer p.Cancel()
		_ = p.Conn.Close(code, reason)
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
	peers map[*TableCollabPeer]struct{}
	timer *time.Timer
}

func NewTableCollabHub() *tableCollabHub {
	return &tableCollabHub{rooms: map[string]*tableCollabRoom{}}
}

func (h *tableCollabHub) room(id string) *tableCollabRoom {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.rooms[id]
}

func (r *tableCollabRoom) snapshot() []*TableCollabPeer {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	peers := make([]*TableCollabPeer, 0, len(r.peers))
	for p := range r.peers {
		peers = append(peers, p)
	}
	return peers
}

func (h *tableCollabHub) remove(id string, r *tableCollabRoom, match func(*TableCollabPeer) bool) []*TableCollabPeer {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	var removed []*TableCollabPeer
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

func (h *tableCollabHub) Close() {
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
			p.CloseWith(websocket.StatusGoingAway, "Server shutting down")
		}
	}
}

func TablePublicPeerID(tableID, actorID string) string {
	if strings.HasPrefix(actorID, "public:") {
		return actorID
	}
	sum := digest([]byte("table-collab-peer:" + tableID + ":" + actorID))
	if len(sum) > 16 {
		sum = sum[:16]
	}
	return "peer_" + sum
}

func ValidateTablePresenceInput(in *TablePresenceInput) error {
	if in == nil {
		return nil
	}
	if in.TabID != "" && (!safeID(in.TabID) || len(in.TabID) > 64) {
		return invalid("Provide a valid tabId.")
	}
	if in.FocusRowID != "" && !TableIDs([]string{in.FocusRowID}, "row_") {
		return invalid("Focus requires valid focusRowId and focusColId values.")
	}
	if in.FocusColID != "" && !TableIDs([]string{in.FocusColID}, "col_") {
		return invalid("Focus requires valid focusRowId and focusColId values.")
	}
	if in.ViewportFirstRow != nil && (*in.ViewportFirstRow < 0 || *in.ViewportFirstRow > 1_000_000_000) {
		return invalid("viewportFirstRow out of range.")
	}
	if in.Cursor != nil {
		c := in.Cursor
		if c.RowID != "" && !TableIDs([]string{c.RowID}, "row_") {
			return invalid("Invalid cursor rowId.")
		}
		if c.ColID != "" && c.ColID != "__gutter__" && !TableIDs([]string{c.ColID}, "col_") {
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

func (d *Store) SnapshotRoomViewers(roomID, tableID string, forPublic bool, now time.Time) []TablePresence {
	byActor := map[string]TablePresence{}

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
				out.ID = TablePublicPeerID(tableID, actorKey)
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
	if d.Collab != nil {
		for _, p := range d.Collab.room(roomID).snapshot() {
			if p.ExpiresAt != nil && !p.ExpiresAt.After(now) {
				continue
			}
			id := p.ActorID
			if forPublic {
				id = p.PublicID
			}
			p.StateMu.Lock()
			entry := TablePresence{
				ID:                 id,
				Name:               p.Name,
				Permission:         p.Permission,
				IsPublic:           p.IsPublic,
				TablePresenceInput: p.Focus,
				SeenAt:             p.SeenAt,
				actorID:            p.ActorID,
			}
			p.StateMu.Unlock()
			entry.TabID = ""
			entry.Leave = false
			if prev, exists := byActor[p.ActorID]; !exists || entry.SeenAt.After(prev.SeenAt) || (entry.FocusRowID != "" && prev.FocusRowID == "") || (entry.Cursor != nil && prev.Cursor == nil) {
				byActor[p.ActorID] = entry
			}
		}
	}

	viewers := make([]TablePresence, 0, len(byActor))
	for _, v := range byActor {
		v.TabID = ""
		v.Leave = false
		viewers = append(viewers, v)
	}
	slices.SortFunc(viewers, func(a, b TablePresence) int { return strings.Compare(a.ID, b.ID) })
	return viewers
}

const tablePresenceInterval = 66 * time.Millisecond

func (d *Store) ScheduleRoomPresence(p *TableCollabPeer) {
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
		d.BroadcastRoomPresence(p.RoomID, p.TableID)
	})
}

func (d *Store) BroadcastRoomPresence(roomID, tableID string) {
	if d == nil || d.Collab == nil {
		return
	}
	room := d.Collab.room(roomID)
	if room == nil {
		return
	}
	seq := d.Collab.presenceSeq.Add(1)
	now := d.Now()
	expired := d.Collab.remove(roomID, room, func(p *TableCollabPeer) bool {
		return p.ExpiresAt != nil && !p.ExpiresAt.After(now)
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
		if p.IsPublic {
			hasPub = true
		} else {
			hasWS = true
		}
	}
	if hasWS {
		wsViewers := d.SnapshotRoomViewers(roomID, tableID, false, now)
		wsWorkspaceRaw, _ = json.Marshal(map[string]any{"type": "presence", "viewers": wsViewers})
	}
	if hasPub {
		pubViewers := d.SnapshotRoomViewers(roomID, tableID, true, now)
		wsPublicRaw, _ = json.Marshal(map[string]any{"type": "presence", "viewers": pubViewers})
	}
	for _, p := range peers {
		if p.IsPublic {
			if len(wsPublicRaw) > 0 {
				p.sendPresence(seq, wsPublicRaw)
			}
		} else if len(wsWorkspaceRaw) > 0 {
			p.sendPresence(seq, wsWorkspaceRaw)
		}
	}
}

func (d *Store) disconnectSharePeers(shareID string) {
	if d == nil || d.Collab == nil || shareID == "" {
		return
	}
	d.Collab.mu.RLock()
	rooms := maps.Clone(d.Collab.rooms)
	d.Collab.mu.RUnlock()
	for id, room := range rooms {
		targets := d.Collab.remove(id, room, func(p *TableCollabPeer) bool { return p.ShareID == shareID })
		for _, p := range targets {
			p.expireAndClose("Share revoked")
		}
		if len(targets) > 0 {
			d.BroadcastRoomPresence(id, targets[0].TableID)
		}
	}
}

func (d *Store) BroadcastTableMutation(tableID string, actor Actor, notice TableMutationNotice) {
	if d == nil || d.Collab == nil {
		return
	}
	if notice.RevokedShare != "" {
		d.disconnectSharePeers(notice.RevokedShare)
		return
	}
	now := d.Now()
	peers := d.Collab.room(tableID).snapshot()
	peers = slices.DeleteFunc(peers, func(p *TableCollabPeer) bool {
		return p.ExpiresAt != nil && !p.ExpiresAt.After(now)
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
		"actorId":       actor.UserID,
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
		if p.IsPublic && actor.UserID != "" {
			if pubRaw == nil {
				wsEvent["actorId"] = TablePublicPeerID(tableID, actor.UserID)
				pubRaw, _ = json.Marshal(wsEvent)
			}
			raw = pubRaw
		}
		if !p.SendRaw(raw) {
			go p.CloseWith(websocket.StatusTryAgainLater, "slow consumer")
		}
	}
}

func (d *Store) RegisterCollabPeer(p *TableCollabPeer) error {
	h := d.Collab
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return problem(503, "COLLAB_CLOSED", "The realtime service is shutting down.")
	}
	room := h.rooms[p.RoomID]
	if room == nil {
		room = &tableCollabRoom{peers: map[*TableCollabPeer]struct{}{}}
		h.rooms[p.RoomID] = room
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

func (d *Store) UnregisterCollabPeer(p *TableCollabPeer) {
	if d == nil || d.Collab == nil {
		return
	}
	d.Collab.remove(p.RoomID, p.room, func(other *TableCollabPeer) bool { return other == p })
	d.BroadcastRoomPresence(p.RoomID, p.TableID)
}
