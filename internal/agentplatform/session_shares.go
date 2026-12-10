package agentplatform

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"iter"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

type SessionShare struct {
	ID             string     `json:"id"`
	SessionID      string     `json:"sessionId"`
	ProjectID      string     `json:"projectId,omitempty"`
	OwnerID        string     `json:"ownerId,omitempty"`
	Scope          string     `json:"scope"`
	Audience       string     `json:"audience,omitempty"`
	MemberIDs      []string   `json:"memberIds,omitempty"`
	Permission     string     `json:"permission"`
	ContentMode    string     `json:"contentMode"`
	UpToSequence   int64      `json:"upToSequence,omitempty"`
	Permanent      bool       `json:"permanent,omitempty"`
	ExpiresAt      *time.Time `json:"expiresAt,omitempty"`
	UnlimitedViews bool       `json:"unlimitedViews,omitempty"`
	MaxViews       int        `json:"maxViews,omitempty"`
	ViewCount      int        `json:"viewCount"`
	ShareToken     string     `json:"shareToken,omitempty"`
	CreatedAt      time.Time  `json:"createdAt"`
	RevokedAt      *time.Time `json:"revokedAt,omitempty"`
}

type sessionShareRecord struct {
	Share        SessionShare     `json:"share"`
	TokenHash    string           `json:"tokenHash,omitempty"`
	TokenCipher  []byte           `json:"tokenCipher,omitempty"`
	ChildCutoffs map[string]int64 `json:"childCutoffs,omitempty"`
}

type SharedSessionAccess struct {
	ShareID      string `json:"shareId"`
	Permission   string `json:"permission"`
	ContentMode  string `json:"contentMode"`
	UpToSequence int64  `json:"upToSequence,omitempty"`
}

func (s *Server) sessionShareRoutes() {
	s.route("GET /api/v1/sessions/{id}/shares", "admin", false, s.listSessionShares)
	s.route("POST /api/v1/sessions/{id}/shares", "admin", true, s.createSessionShare)
	s.route("POST /api/v1/sessions/{id}/shares/{shareId}/revoke", "admin", true, s.revokeSessionShare)
	s.route("POST /api/v1/sessions/{id}/open-share", "admin", true, s.openProjectShare)
	s.mux.HandleFunc("POST /api/v1/public-shares/open", s.openPublicShare)
	s.route("POST /api/v1/public-shares/messages", "public-share", true, s.publicShareMessage)
	s.mux.HandleFunc("POST /api/v1/public-shares/poll", s.pollPublicShare)
	s.mux.HandleFunc("GET /api/v1/public-shares/attachments/{assetId}", s.publicShareAttachmentHTTP)
	s.mux.HandleFunc("POST /api/v1/sessions/{id}/presence", s.sessionPresence)
}

func shareExpiry(now time.Time, permanent bool, seconds int) (*time.Time, error) {
	if permanent {
		if seconds != 0 {
			return nil, invalid("expiresInSeconds must be zero for a permanent link.")
		}
		return nil, nil
	}
	if seconds == 0 {
		seconds = 7 * 86400
	}
	if seconds < 1 || seconds > 365*86400 {
		return nil, invalid("expiresInSeconds must be between 1 second and 365 days.")
	}
	expires := now.Add(time.Duration(seconds) * time.Second)
	return &expires, nil
}

func (share SessionShare) available(now time.Time) bool {
	return share.RevokedAt == nil && (share.Permanent || share.ExpiresAt != nil && now.Before(*share.ExpiresAt))
}

func (share SessionShare) hasViews() bool {
	return share.UnlimitedViews || share.ViewCount < share.MaxViews
}

func (share SessionShare) writable() bool {
	return share.ContentMode == "live" && share.Permission == "write"
}

func shareExpired() error {
	return problem(410, "SHARE_EXPIRED", "此分享已达到最大阅读次数或已过期。")
}

func sessionLineage(st *state, session Session) iter.Seq[Session] {
	return func(yield func(Session) bool) {
		for yield(session) {
			parent := st.Sessions[session.ParentSessionID]
			if parent == nil || parent.Session.ProjectID != session.ProjectID || parent.Session.DelegationDepth >= session.DelegationDepth {
				return
			}
			session = parent.Session
		}
	}
}

func sessionInShareTree(st *state, session Session, root SessionShare) bool {
	if session.ProjectID == root.ProjectID {
		for ancestor := range sessionLineage(st, session) {
			if ancestor.ID == root.SessionID {
				return true
			}
		}
	}
	return false
}

type sessionShareIndex map[string][]*sessionShareRecord

func (index sessionShareIndex) candidates(st *state, session Session) iter.Seq[*sessionShareRecord] {
	if index == nil {
		return maps.Values(st.SessionShares)
	}
	return func(yield func(*sessionShareRecord) bool) {
		for ancestor := range sessionLineage(st, session) {
			for _, record := range index[ancestor.ID] {
				if !yield(record) {
					return
				}
			}
		}
	}
}

func (record *sessionShareRecord) access(sessionID string) *SharedSessionAccess {
	share := record.Share
	cutoff := share.UpToSequence
	if share.ContentMode == "snapshot" && sessionID != share.SessionID {
		cutoff = record.ChildCutoffs[sessionID]
	}
	return &SharedSessionAccess{ShareID: share.ID, Permission: share.Permission, ContentMode: share.ContentMode, UpToSequence: cutoff}
}

func betterProjectShare(candidate, current *sessionShareRecord, sessionID string) bool {
	if current == nil {
		return true
	}
	a, b := candidate.Share, current.Share
	if a.ContentMode != b.ContentMode {
		return a.ContentMode == "live"
	}
	if a.Permission != b.Permission {
		return a.Permission == "write"
	}
	if a.ContentMode == "snapshot" {
		left, right := candidate.access(sessionID).UpToSequence, current.access(sessionID).UpToSequence
		if left != right {
			return left > right
		}
	}
	return a.ID < b.ID
}

func (s *Server) projectShareAccess(st *state, userID string, session Session, token string) (*sessionShareRecord, error) {
	if systemSession(st, session) {
		return nil, systemSessionShareDenied()
	}
	if token == "" {
		best, _, matched := s.selectProjectShare(st, userID, session, nil)
		switch {
		case !matched:
			return nil, missing()
		case best == nil:
			return nil, shareExpired()
		case !best.Share.UnlimitedViews:
			return nil, problem(428, "SHARE_OPEN_REQUIRED", "请先打开共享会话以获取访问票据。")
		default:
			return best, nil
		}
	}
	record := s.shareViewRecord(st, token, userID)
	if record == nil || session.ProjectID == "" || projectRole(st, userID, session.ProjectID) == "" ||
		!matchesProjectShare(st, record, userID, session) {
		return nil, missing()
	}
	if !record.Share.available(s.now()) {
		return nil, shareExpired()
	}
	return record, nil
}

func (s *Server) selectProjectShare(st *state, userID string, session Session, index sessionShareIndex) (best, exhausted *sessionShareRecord, matched bool) {
	if systemSession(st, session) || session.ProjectID == "" || projectRole(st, userID, session.ProjectID) == "" {
		return nil, nil, false
	}
	now := s.now()
	for record := range index.candidates(st, session) {
		share := record.Share
		if !matchesProjectShare(st, record, userID, session) {
			continue
		}
		matched = true
		if !share.available(now) {
			continue
		}
		if share.hasViews() {
			if betterProjectShare(record, best, session.ID) {
				best = record
			}
		} else if betterProjectShare(record, exhausted, session.ID) {
			exhausted = record
		}
	}
	return best, exhausted, matched
}

func (record *sessionShareRecord) covers(st *state, session Session) bool {
	share := record.Share
	if share.ContentMode == "snapshot" && session.ID != share.SessionID {
		if _, ok := record.ChildCutoffs[session.ID]; !ok {
			return false
		}
	}
	return sessionInShareTree(st, session, share)
}

func matchesProjectShare(st *state, record *sessionShareRecord, userID string, session Session) bool {
	share := record.Share
	return share.Scope == "project" && (share.Audience == "all" || slices.Contains(share.MemberIDs, userID)) && record.covers(st, session)
}

func (s *Server) canReadSession(st *state, userID string, session Session) bool {
	if systemSession(st, session) && !isSiteAdmin(st, userID) {
		return false
	}
	if residentSessionShare(st, userID, session) != nil {
		return true
	}
	if session.OwnerID == userID {
		return true
	}
	_, err := s.projectShareAccess(st, userID, session, "")
	return err == nil
}

const shareViewHeader = "X-Share-View-Token"

func (s *Server) sessionRequestShare(st *state, r *http.Request, session Session) (*sessionShareRecord, error) {
	userID := actor(r).UserID
	if systemSession(st, session) && !isSiteAdmin(st, userID) {
		return nil, siteAdminRequired()
	}
	if userID == session.OwnerID {
		return nil, nil
	}
	if share := residentSessionShare(st, userID, session); share != nil {
		return share, nil
	}
	token := r.Header.Get(shareViewHeader)
	if token == "" && r.PathValue("assetId") != "" {
		token = r.URL.Query().Get("viewToken")
	}
	return s.projectShareAccess(st, userID, session, token)
}

func (s *Server) signShareView(shareID, sessionID, viewerKey string) string {
	payload := shareID + ":" + strconv.FormatInt(s.now().UnixNano(), 10)
	return payload + "." + s.shareViewSignature(payload, sessionID, viewerKey)
}

func (s *Server) shareViewSignature(payload, sessionID, viewerKey string) string {
	mac := hmac.New(sha256.New, []byte(s.adminHash))
	mac.Write([]byte("session-share-view-v1:" + payload + ":" + sessionID + ":" + viewerKey))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *Server) shareViewRecord(st *state, token, viewerKey string) *sessionShareRecord {
	if len(token) > 256 {
		return nil
	}
	payload, signature, ok := strings.Cut(token, ".")
	if !ok {
		return nil
	}
	id, _, ok := strings.Cut(payload, ":")
	record := st.SessionShares[id]
	if !ok || record == nil || !hmac.Equal([]byte(signature), []byte(s.shareViewSignature(payload, record.Share.SessionID, viewerKey))) {
		return nil
	}
	return record
}

func (s *Server) listSessionShares(st *state, r *http.Request, _ []byte) (int, any, error) {
	shares := []SessionShare{}
	for _, id := range sortedKeys(st.SessionShares) {
		record := st.SessionShares[id]
		if record.Share.SessionID != r.PathValue("id") {
			continue
		}
		share := record.Share
		if len(record.TokenCipher) > 0 {
			token, err := s.store.unseal(record.TokenCipher)
			if err != nil {
				return 0, nil, err
			}
			share.ShareToken = string(token)
		}
		shares = append(shares, share)
	}
	return 200, map[string]any{"shares": shares}, nil
}

func (s *Server) createSessionShare(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct {
		Scope            string   `json:"scope"`
		Audience         string   `json:"audience,omitempty"`
		MemberIDs        []string `json:"memberIds,omitempty"`
		Permission       string   `json:"permission"`
		ContentMode      string   `json:"contentMode"`
		UpToSequence     *int64   `json:"upToSequence,omitempty"`
		Permanent        bool     `json:"permanent,omitempty"`
		ExpiresInSeconds int      `json:"expiresInSeconds,omitempty"`
		UnlimitedViews   bool     `json:"unlimitedViews,omitempty"`
		MaxViews         int      `json:"maxViews,omitempty"`
	}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	session := st.Sessions[r.PathValue("id")]
	if systemSession(st, session.Session) {
		return 0, nil, systemSessionShareDenied()
	}
	now := s.now().UTC()
	expiry, err := shareExpiry(now, input.Permanent, input.ExpiresInSeconds)
	if err != nil {
		return 0, nil, err
	}
	if input.ContentMode != "live" && input.ContentMode != "snapshot" {
		return 0, nil, invalid("contentMode must be snapshot or live.")
	}
	if input.Permission != "read" && (input.Permission != "write" || input.ContentMode != "live") {
		return 0, nil, invalid("Snapshot shares require read permission. Live shares accept read or write.")
	}
	if input.UnlimitedViews && input.MaxViews != 0 {
		return 0, nil, invalid("maxViews must be omitted or zero for an unlimited share.")
	}
	if !input.UnlimitedViews && (input.MaxViews < 1 || input.MaxViews > 1000000) {
		return 0, nil, invalid("maxViews must be between 1 and 1000000.")
	}
	share := SessionShare{SessionID: session.Session.ID, ProjectID: session.Session.ProjectID, OwnerID: session.Session.OwnerID, Scope: input.Scope,
		Permission: input.Permission, ContentMode: input.ContentMode, CreatedAt: now, ExpiresAt: expiry, Permanent: input.Permanent,
		UnlimitedViews: input.UnlimitedViews, MaxViews: input.MaxViews}
	switch share.Scope {
	case "project":
		if share.ProjectID == "" || projectRole(st, share.OwnerID, share.ProjectID) == "" {
			return 0, nil, invalid("Project shares require current membership in the session's project.")
		}
		if input.Audience == "" {
			input.Audience = "all"
		}
		share.Audience = input.Audience
		switch share.Audience {
		case "all":
		case "members":
			if len(input.MemberIDs) < 1 || len(input.MemberIDs) > 64 {
				return 0, nil, invalid("Select 1..64 current project members.")
			}
			seen := map[string]bool{}
			for _, id := range input.MemberIDs {
				if seen[id] || projectRole(st, id, share.ProjectID) == "" {
					return 0, nil, invalid("Select distinct current project member IDs.")
				}
				seen[id] = true
			}
			share.MemberIDs = input.MemberIDs
		default:
			return 0, nil, invalid("audience must be all or members.")
		}
	case "public":
	default:
		return 0, nil, invalid("scope must be project or public.")
	}
	if len(st.SessionShares) >= 10000 {
		return 0, nil, errStateLimit
	}
	share.ID, err = newID("share_")
	if err != nil {
		return 0, nil, err
	}
	record := &sessionShareRecord{}
	if share.ContentMode == "snapshot" {
		latest := int64(session.eventCount())
		share.UpToSequence = latest
		if input.UpToSequence != nil {
			if *input.UpToSequence < 0 || *input.UpToSequence > latest {
				return 0, nil, invalid("upToSequence must be between zero and the latest session event.")
			}
			share.UpToSequence = *input.UpToSequence
		}
		if share.Scope == "project" {
			record.ChildCutoffs = map[string]int64{}
			for id, child := range st.Sessions {
				if id != share.SessionID && sessionInShareTree(st, child.Session, share) {
					record.ChildCutoffs[id] = int64(child.eventCount())
				}
			}
		}
	}
	token := ""
	if share.Scope == "public" {
		token, err = newID("sharetok_")
		if err != nil {
			return 0, nil, err
		}
		record.TokenHash = digest([]byte(token))
		record.TokenCipher, err = s.store.seal([]byte(token))
		if err != nil {
			return 0, nil, err
		}
	}
	record.Share = share
	st.SessionShares[share.ID] = record
	share.ShareToken = token
	return 201, map[string]any{"share": share}, nil
}

func (s *Server) revokeSessionShare(st *state, r *http.Request, raw []byte) (int, any, error) {
	if err := decodeBody(raw, &struct{}{}); err != nil {
		return 0, nil, err
	}
	record := st.SessionShares[r.PathValue("shareId")]
	if record == nil || record.Share.SessionID != r.PathValue("id") {
		return 0, nil, missing()
	}
	now := s.now().UTC()
	record.Share.RevokedAt = &now
	return 200, map[string]bool{"ok": true}, nil
}

func (s *Server) openProjectShare(st *state, r *http.Request, raw []byte) (int, any, error) {
	if len(raw) > 0 {
		if err := decodeBody(raw, &struct{}{}); err != nil {
			return 0, nil, err
		}
	}
	session := st.Sessions[r.PathValue("id")].Session
	userID := actor(r).UserID
	if userID == session.OwnerID {
		return 200, map[string]any{"ok": true, "viewToken": "owner"}, nil
	}
	record, _, matched := s.selectProjectShare(st, userID, session, nil)
	if !matched {
		return 0, nil, missing()
	}
	if record == nil {
		return 0, nil, shareExpired()
	}
	record.Share.ViewCount++
	return 200, map[string]any{"ok": true, "viewToken": s.signShareView(record.Share.ID, record.Share.SessionID, userID)}, nil
}

func (s *Server) publicShareByToken(st *state, token string) *sessionShareRecord {
	if len(token) < 32 || len(token) > 256 {
		return nil
	}
	hash := digest([]byte(token))
	for _, record := range st.SessionShares {
		if record.Share.Scope == "public" && subtle.ConstantTimeCompare([]byte(record.TokenHash), []byte(hash)) == 1 {
			return record
		}
	}
	return nil
}

func visibleSessionEvents(record *sessionRecord, access *SharedSessionAccess) []Event {
	if access != nil && access.ContentMode == "snapshot" {
		return record.Events[:min(int64(len(record.Events)), access.UpToSequence)]
	}
	return record.Events
}

func visibleSessionEventCount(record *sessionRecord, access *SharedSessionAccess) int64 {
	total := int64(record.eventCount())
	if access != nil && access.ContentMode == "snapshot" {
		return min(total, access.UpToSequence)
	}
	return total
}
