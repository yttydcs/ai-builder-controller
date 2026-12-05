package agentplatform

import (
	"io"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"
)

type PresenceViewer struct {
	Key           string `json:"key"`
	UserID        string `json:"userId,omitempty"`
	Name          string `json:"name"`
	Avatar        string `json:"avatar,omitempty"`
	IsAnonymous   bool   `json:"isAnonymous,omitempty"`
	Role          string `json:"role"`
	LastSeenAt    string `json:"lastSeenAt"`
	FocusSequence int64  `json:"focusSequence,omitempty"`
}

type presenceEntry struct {
	tabs     map[string]presenceTab
	revision uint64
}

type presenceTab struct {
	viewer   PresenceViewer
	seenAt   time.Time
	revision uint64
}

const presenceTTL = 25 * time.Second

func authenticatedViewer(st *state, userID, role string) PresenceViewer {
	view := PresenceViewer{Key: userID, UserID: userID, Name: "Owner", Role: role}
	if user := st.Users[userID]; user != nil {
		view.Name, view.Avatar = user.User.Name, user.User.Avatar
	}
	return view
}

func presenceRank(role string) int {
	switch role {
	case "owner":
		return 3
	case "write":
		return 2
	default:
		return 1
	}
}

func (s *Server) updatePresence(sessionID string, viewer PresenceViewer, tabID string, leave bool) (PresenceViewer, []PresenceViewer) {
	s.presenceMu.Lock()
	defer s.presenceMu.Unlock()
	now := s.now().UTC()
	viewer.LastSeenAt = now.Format(time.RFC3339Nano)
	for id, viewers := range s.presence {
		for key, entry := range viewers {
			for tab, presence := range entry.tabs {
				if !now.Before(presence.seenAt.Add(presenceTTL)) ||
					id == sessionID && tab == tabID && key != viewer.Key && strings.HasPrefix(tabID, "public:") {
					delete(entry.tabs, tab)
				}
			}
			if len(entry.tabs) == 0 {
				delete(viewers, key)
			}
		}
		if len(viewers) == 0 {
			delete(s.presence, id)
		}
	}
	viewers := s.presence[sessionID]
	entry := viewers[viewer.Key]
	if leave {
		delete(entry.tabs, tabID)
		if len(entry.tabs) == 0 {
			delete(viewers, viewer.Key)
		}
		if len(viewers) == 0 {
			delete(s.presence, sessionID)
		}
	} else {
		if s.presence == nil {
			s.presence = map[string]map[string]presenceEntry{}
		}
		if viewers == nil {
			viewers = map[string]presenceEntry{}
			s.presence[sessionID] = viewers
		}
		if entry.tabs == nil {
			entry.tabs = map[string]presenceTab{}
		}
		entry.revision++
		entry.tabs[tabID] = presenceTab{viewer: viewer, seenAt: now, revision: entry.revision}
		viewers[viewer.Key] = entry
	}
	items := make([]PresenceViewer, 0, len(viewers))
	for _, entry := range viewers {
		var latest presenceTab
		var role string
		for _, tab := range entry.tabs {
			if latest.viewer.Key == "" || latest.seenAt.Before(tab.seenAt) ||
				latest.seenAt.Equal(tab.seenAt) && latest.revision < tab.revision {
				latest = tab
			}
			if role == "" || presenceRank(tab.viewer.Role) > presenceRank(role) {
				role = tab.viewer.Role
			}
		}
		latest.viewer.Role = role
		items = append(items, latest.viewer)
	}
	sort.Slice(items, func(i, j int) bool {
		left, right := presenceRank(items[i].Role), presenceRank(items[j].Role)
		if left != right {
			return left > right
		}
		return items[i].Key < items[j].Key
	})
	return viewer, items
}

func (s *Server) sessionPresence(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Leave         bool   `json:"leave,omitempty"`
		TabID         string `json:"tabId,omitempty"`
		FocusSequence int64  `json:"focusSequence,omitempty"`
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if err != nil {
		writeError(w, invalid("The presence body must be at most 4096 bytes."))
		return
	}
	if len(raw) > 0 {
		if err := decodeBody(raw, &input); err != nil {
			writeError(w, err)
			return
		}
	}
	if input.TabID != "" && !safeID(input.TabID) {
		writeError(w, invalid("tabId must be a safe ID."))
		return
	}
	if input.FocusSequence < 0 {
		writeError(w, invalid("focusSequence must be nonnegative."))
		return
	}
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	st := &s.store.state
	if err := s.authorize(st, r, "admin"); err != nil {
		writeError(w, err)
		return
	}
	record := st.Sessions[r.PathValue("id")]
	if record == nil {
		writeError(w, missing())
		return
	}
	userID := actor(r).UserID
	role := "owner"
	var access *SharedSessionAccess
	if record.Session.OwnerID != userID {
		share, err := s.sessionRequestShare(st, r, record.Session)
		if err != nil {
			writeError(w, err)
			return
		}
		role = share.Share.Permission
		access = share.access(record.Session.ID)
	}
	viewer := authenticatedViewer(st, userID, role)
	viewer.FocusSequence = min(input.FocusSequence, int64(len(visibleSessionEvents(record, access))))
	_, viewers := s.updatePresence(record.Session.ID, viewer, "project:"+input.TabID, input.Leave)
	if access != nil && access.ContentMode == "snapshot" {
		viewers = slices.Clone(viewers)
		for i := range viewers {
			if viewers[i].FocusSequence > access.UpToSequence {
				viewers[i].FocusSequence = 0
			}
		}
	}
	writeJSON(w, 200, map[string]any{"viewers": viewers})
}
