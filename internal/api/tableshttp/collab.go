package tableshttp

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/ai-builder/controller/internal/capabilities/tables"
	"github.com/coder/websocket"
)

type tableCollabHello struct {
	Type        string                     `json:"type"`
	TabID       string                     `json:"tabId,omitempty"`
	ViewToken   string                     `json:"viewToken,omitempty"`
	VisitorID   string                     `json:"visitorId,omitempty"`
	VisitorName string                     `json:"visitorName,omitempty"`
	Focus       *tables.TablePresenceInput `json:"focus,omitempty"`
}

type tableCollabClientFrame struct {
	Type        string                     `json:"type"`
	VisitorName string                     `json:"visitorName,omitempty"`
	Focus       *tables.TablePresenceInput `json:"focus,omitempty"`
}

func (s *Handler) Collaboration(w http.ResponseWriter, r *http.Request) {
	if s.tables == nil || s.tables.Collab == nil {
		writeError(w, TablesUnconfigured())
		return
	}
	if r.URL.RawQuery != "" || !s.control.Origin(r) {
		writeError(w, problem(403, "ORIGIN_DENIED", "Use an allowed browser origin without stream query parameters."))
		return
	}
	id := r.PathValue("id")
	if !tables.TableIDs([]string{id}, "tbl_") {
		writeError(w, missing())
		return
	}
	a, err := s.control.Actor(r)
	if err != nil {
		writeError(w, err)
		return
	}
	if a.Token != nil {
		writeError(w, problem(403, "FORBIDDEN", "Realtime browser streams require an interactive session."))
		return
	}
	// A reconnect may land on a different Controller. Welcome drives revision catch-up.
	t, err := s.tables.Load(r.Context(), id)
	if err != nil {
		writeError(w, tables.Error(err))
		return
	}
	if !a.CanRead(t) {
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
	if err := tables.ValidateTablePresenceInput(hello.Focus); err != nil {
		_ = conn.Close(websocket.StatusPolicyViolation, "Invalid initial focus")
		return
	}
	if err := s.tables.AuthorizeProjectView(r.Context(), &a, t, hello.ViewToken, true); err != nil {
		_ = conn.Close(tables.TableCollabStatusGone, "Share view token required or expired")
		return
	}
	if err := a.Authorize(t, "read"); err != nil {
		_ = conn.Close(websocket.StatusPolicyViolation, "Forbidden")
		return
	}

	perms := a.Permissions(t)
	permLabel := "read"
	if perms.CanWriteRows {
		permLabel = "write"
	}
	viewerName := s.control.ViewerName(a.UserID)

	now := s.now()
	peer := tables.NewTableCollabPeer(s.tables.Ctx, conn)
	peer.RoomID = t.ID
	peer.TableID = t.ID
	peer.ActorID = a.UserID
	peer.PublicID = tables.TablePublicPeerID(t.ID, a.UserID)
	peer.TabID = hello.TabID
	peer.Name = viewerName
	peer.Permission = permLabel
	peer.IsPublic = false
	if a.Share != nil {
		peer.ShareID = a.Share.ID
		peer.ExpiresAt = a.Share.ExpiresAt
		if a.Share.ContentMode == "snapshot" {
			peer.RoomID = "snapshot:" + a.Share.ID
		}
	}
	if hello.Focus != nil {
		peer.Focus = *hello.Focus
	}
	peer.SeenAt = now

	if err := s.tables.RegisterCollabPeer(peer); err != nil {
		peer.CloseWith(websocket.StatusTryAgainLater, "Room full")
		return
	}
	defer s.tables.UnregisterCollabPeer(peer)

	viewers := s.tables.SnapshotRoomViewers(peer.RoomID, t.ID, false, now)
	_ = peer.SendJSON(map[string]any{
		"type":          "welcome",
		"selfId":        a.UserID,
		"revision":      t.Revision,
		"schemaVersion": t.SchemaVersion,
		"viewers":       viewers,
	})
	s.tables.BroadcastRoomPresence(peer.RoomID, t.ID)
	s.ServeCollabLoop(r.Context(), peer, false)
}

func (s *Handler) PublicCollaboration(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	if s.tables == nil || s.tables.Collab == nil {
		writeError(w, TablesUnconfigured())
		return
	}
	if r.URL.RawQuery != "" || !s.control.Origin(r) {
		writeError(w, problem(403, "ORIGIN_DENIED", "Use an allowed browser origin without stream query parameters."))
		return
	}
	secret := r.PathValue("token")
	if !tables.TableIDs([]string{secret}, "tsharetok_") {
		writeError(w, shareExpired())
		return
	}
	share, err := s.tables.PublicShare(r.Context(), secret)
	if err != nil {
		writeError(w, tables.Error(err))
		return
	}
	t, err := s.tables.Load(r.Context(), share.TableID)
	if err != nil {
		writeError(w, tables.Error(err))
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
	if !safeID(hello.VisitorID) || !tables.ValidVisitorName(hello.VisitorName) || (hello.TabID != "" && (!safeID(hello.TabID) || len(hello.TabID) > 64)) {
		_ = conn.Close(websocket.StatusPolicyViolation, "Invalid visitor identity")
		return
	}
	if err := tables.ValidateTablePresenceInput(hello.Focus); err != nil {
		_ = conn.Close(websocket.StatusPolicyViolation, "Invalid initial focus")
		return
	}
	actorID := "public:" + hello.VisitorID
	if !share.Available(s.now()) || !s.tables.ValidateView(share, hello.ViewToken, actorID) {
		_ = conn.Close(tables.TableCollabStatusGone, "Invalid or expired viewToken")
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
	peer := tables.NewTableCollabPeer(s.tables.Ctx, conn)
	peer.RoomID = roomID
	peer.TableID = t.ID
	peer.ActorID = actorID
	peer.PublicID = actorID
	peer.TabID = hello.TabID
	peer.Name = displayName
	peer.Permission = permLabel
	peer.IsPublic = true
	peer.ShareID = share.ID
	peer.ExpiresAt = share.ExpiresAt
	if hello.Focus != nil {
		peer.Focus = *hello.Focus
	}
	peer.SeenAt = now

	if err := s.tables.RegisterCollabPeer(peer); err != nil {
		peer.CloseWith(websocket.StatusTryAgainLater, "Room full")
		return
	}
	defer s.tables.UnregisterCollabPeer(peer)

	viewers := s.tables.SnapshotRoomViewers(roomID, t.ID, true, now)
	_ = peer.SendJSON(map[string]any{
		"type":          "welcome",
		"selfId":        actorID,
		"revision":      t.Revision,
		"schemaVersion": t.SchemaVersion,
		"viewers":       viewers,
	})
	s.tables.BroadcastRoomPresence(roomID, t.ID)
	s.ServeCollabLoop(r.Context(), peer, true)
}

func (s *Handler) ServeCollabLoop(reqCtx context.Context, peer *tables.TableCollabPeer, allowRename bool) {
	for {
		if peer.ExpiresAt != nil && !peer.ExpiresAt.After(s.now()) {
			_ = peer.SendJSON(map[string]any{"type": "expired"})
			peer.CloseWith(tables.TableCollabStatusGone, "Share expired")
			return
		}
		readCtx, cancel := context.WithTimeout(reqCtx, 55*time.Second)
		_, raw, err := peer.Conn.Read(readCtx)
		cancel()
		if err != nil {
			peer.Cancel()
			return
		}
		var frame tableCollabClientFrame
		if strictDecode(raw, &frame) != nil {
			peer.CloseWith(websocket.StatusPolicyViolation, "Invalid frame")
			return
		}
		switch frame.Type {
		case "ping":
			peer.StateMu.Lock()
			peer.SeenAt = s.now()
			peer.StateMu.Unlock()
			_ = peer.SendJSON(map[string]any{"type": "pong"})
		case "state":
			if err := tables.ValidateTablePresenceInput(frame.Focus); err != nil {
				peer.CloseWith(websocket.StatusPolicyViolation, "Invalid state frame")
				return
			}
			peer.StateMu.Lock()
			peer.SeenAt = s.now()
			if allowRename && tables.ValidVisitorName(frame.VisitorName) {
				if trimmed := strings.TrimSpace(frame.VisitorName); trimmed != "" {
					peer.Name = trimmed
				}
			}
			if frame.Focus != nil {
				peer.Focus = *frame.Focus
			} else {
				peer.Focus = tables.TablePresenceInput{}
			}
			peer.StateMu.Unlock()
			s.tables.ScheduleRoomPresence(peer)
		default:
			peer.CloseWith(websocket.StatusPolicyViolation, "Unsupported frame type")
			return
		}
	}
}
