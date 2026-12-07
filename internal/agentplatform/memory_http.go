package agentplatform

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
)

const (
	memoryMaxBodyBytes   = 1 << 20
	memoryIndexBudgetMin = 1024
	memoryIndexBudgetMax = 65536
	memoryReadBudgetMin  = 1024
	memoryReadBudgetMax  = 1048576
	memoryReadBudgetDef  = 524288
	memoryListLimitMax   = 200
	memorySearchLimitMax = 200
	memoryTokenMaxScopes = 100
)

// memoryAccess is the per-request authorization snapshot. It is built from a
// short Controller-state lock and then used while holding only the memory lock.
// generation records the live Project membership revision the snapshot saw so a
// membership change between snapshot and commit can be detected and refreshed.
type memoryAccess struct {
	runtimeSessionID   string
	runtimeScriptToken string
	userID             string
	cookie             bool
	token              *memoryTokenRecord
	projectLibraries   map[string][]string
	libraryRoles       map[string]string
	roles              map[string]string
	names              map[string]string
	generation         uint64
}

func (a *memoryAccess) tokenAllowsScope(scope, projectID string, libraryIDs ...string) bool {
	libraryID := memoryLibraryID(libraryIDs)
	if a.token == nil {
		return true
	}
	token := a.token.Token
	if scope == "global" {
		return token.IncludeGlobal || token.AllScopes
	}
	if token.AllScopes {
		return true
	}
	for _, id := range token.ProjectIDs {
		if scope == "library" {
			for _, bound := range a.projectLibraries[id] {
				if bound == libraryID {
					return true
				}
			}
		} else if id == projectID {
			return true
		}
	}
	return false
}

// capabilities is the single capability computation shared by the scope catalog
// and item authorization. Global memory belongs to its account; project memory
// follows the live role. Token restrictions (mode and allowDelete) always apply
// on top, so `global` and `project` cannot drift apart.
func (a *memoryAccess) capabilities(scope, projectID string, libraryIDs ...string) (canWrite, canDelete bool) {
	if scope == "global" {
		canWrite, canDelete = a.runtimeSessionID == "", a.runtimeSessionID == ""
	} else {
		role := a.scopeRole(scope, projectID, memoryLibraryID(libraryIDs))
		canWrite, canDelete = editable(role), role == "owner"
	}
	if a.token != nil {
		if a.token.Token.Mode == "read" {
			return false, false
		}
		if !a.token.Token.AllowDelete {
			canDelete = false
		}
	}
	return canWrite, canDelete
}

func (a *memoryAccess) canRead(item memoryItemRecord) bool {
	if !a.tokenAllowsScope(item.Scope, item.ProjectID, item.LibraryID) {
		return false
	}
	if item.Scope == "global" {
		return item.OwnerID == a.userID
	}
	return a.scopeRole(item.Scope, item.ProjectID, item.LibraryID) != ""
}

// explicitScope validates a scope named directly in a list/index/search body.
func (a *memoryAccess) explicitScope(scope, projectID string, libraryIDs ...string) error {
	libraryID := memoryLibraryID(libraryIDs)
	if !a.tokenAllowsScope(scope, projectID, libraryID) {
		return memoryScopeDenied()
	}
	if scope != "global" && a.scopeRole(scope, projectID, libraryID) == "" {
		return missing()
	}
	return nil
}

func (a *memoryAccess) canCreate(scope, projectID string, libraryIDs ...string) error {
	libraryID := memoryLibraryID(libraryIDs)
	if a.runtimeSessionID != "" && scope == "global" {
		return memoryTokenReadOnly()
	}
	if err := a.explicitScope(scope, projectID, libraryID); err != nil {
		return err
	}
	if scope != "global" && !editable(a.scopeRole(scope, projectID, libraryID)) {
		return memoryReadOnlyProject()
	}
	if a.token != nil && a.token.Token.Mode == "read" {
		return memoryTokenReadOnly()
	}
	return nil
}

func (a *memoryAccess) canModify(item memoryItemRecord, permanent bool) error {
	if a.runtimeSessionID != "" && item.Scope == "global" {
		return memoryTokenReadOnly()
	}
	if !a.canRead(item) {
		return missing()
	}
	if item.Scope != "global" {
		role := a.scopeRole(item.Scope, item.ProjectID, item.LibraryID)
		if !editable(role) {
			return memoryReadOnlyProject()
		}
		if permanent && role != "owner" {
			return memoryOwnerRequired()
		}
	}
	if a.token != nil {
		token := a.token.Token
		if token.Mode == "read" {
			return memoryTokenReadOnly()
		}
	}
	return nil
}

func (a *memoryAccess) canDelete(item memoryItemRecord, permanent bool) error {
	if err := a.canModify(item, permanent); err != nil {
		return err
	}
	if a.token != nil && !a.token.Token.AllowDelete {
		return memoryTokenDeleteDenied()
	}
	return nil
}

// memoryAuthorization resolves Cookie or `Bearer amem_` credentials without
// taking Controller state before memory state, never in the opposite order.
func (s *Server) memoryAuthorization(r *http.Request, tokensOnly bool) (*memoryAccess, error) {
	tokensOnly = tokensOnly || strings.HasPrefix(r.URL.Path, "/api/v1/memory/libraries")
	header := r.Header.Get("Authorization")
	if strings.HasPrefix(header, "Bearer "+scriptTokenPrefix) {
		if tokensOnly {
			return nil, memoryAccountRequired("Script runtime tokens cannot manage memory tokens or libraries.")
		}
		return s.scriptMemoryAccess(r)
	}
	if strings.HasPrefix(header, "Bearer asess_") {
		if tokensOnly {
			return nil, memoryAccountRequired("Session tokens cannot manage memory tokens or libraries.")
		}
		return s.runtimeMemoryAccess(header)
	}
	requiredScope := "memory"
	if strings.HasPrefix(r.URL.Path, "/api/v1/account/tokens") {
		requiredScope = ""
	}
	if token, ok, err := s.authenticatePAT(r, requiredScope); ok {
		if err != nil {
			return nil, err
		}
		if tokensOnly {
			return nil, memoryAccountRequired("Personal access tokens cannot manage tokens or libraries; sign in with your account.")
		}
		return s.memoryAccessSnapshot(token.OwnerID, false, token)
	}
	if header != "" {
		if tokensOnly {
			return nil, memoryAccountRequired("Memory token and library management requires an account sign-in.")
		}
		return nil, memoryAccountRequired("Sign in with a personal account to use shared memory; the legacy owner credential is not supported.")
	}
	p, err := s.personalPrincipal(r)
	if err != nil {
		return nil, err
	}
	if p.Legacy || p.CookieToken == "" {
		return nil, memoryAccountRequired("Sign in with a personal account to use shared memory.")
	}
	return s.memoryAccessSnapshot(p.UserID, true, nil)
}

// authenticatePAT reports whether the Authorization header names a PAT, including
// failed authentication. Callers check the owner's live account and permissions.
func (s *Server) authenticatePAT(r *http.Request, requiredScope string) (*memoryTokenRecord, bool, error) {
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, "Bearer amem_") {
		return nil, false, nil
	}
	secret := strings.TrimPrefix(header, "Bearer ")
	if len(secret) > 512 || len(secret) < 24 {
		return nil, true, memoryUnauthorized()
	}
	hash := digest([]byte(secret))
	s.memories.mu.Lock()
	defer s.memories.mu.Unlock()
	record, ok := s.memories.state.Tokens[s.memories.tokensByHash[hash]]
	if !ok || record.Token.RevokedAt != nil {
		return nil, true, memoryUnauthorized()
	}
	if requiredScope != "" && !slices.Contains(record.Token.Scopes, requiredScope) {
		if requiredScope == "memory" {
			return nil, true, memoryScopeDenied()
		}
		return nil, true, problem(http.StatusForbidden, "FORBIDDEN", "This personal access token does not grant the "+requiredScope+" scope.")
	}
	now := s.now()
	s.memories.touchToken(record.Token.ID, now)
	s.memories.flushTouched(now)
	return &record, true, nil
}

// memoryAccessSnapshot copies live account existence, project roles and the
// authorization generation together under a single short Controller-state lock,
// then releases it before any memory work begins.
func (s *Server) memoryAccessSnapshot(userID string, cookie bool, token *memoryTokenRecord) (*memoryAccess, error) {
	s.store.mu.Lock()
	_, exists := s.store.state.Users[userID]
	roles := map[string]string{}
	names := map[string]string{}
	projectLibraries := map[string][]string{}
	if exists {
		for id, project := range s.store.state.Projects {
			if member, ok := project.Members[userID]; ok && member.Role != "" {
				roles[id] = member.Role
				names[id] = project.Project.Name
				projectLibraries[id] = append([]string(nil), project.Project.MemoryLibraryIDs...)
			}
		}
	}
	generation := s.authGeneration.Load()
	s.store.mu.Unlock()
	if !exists {
		return nil, memoryUnauthorized()
	}
	access := &memoryAccess{userID: userID, cookie: cookie, token: token, roles: roles, names: names, projectLibraries: projectLibraries, generation: generation}
	s.memories.mu.Lock()
	access.refreshLibraryRoles(s.memories.state.Libraries)
	s.memories.mu.Unlock()
	return access, nil
}

// memorySessionReadable proves the acting user may read a source session.
func (s *Server) memorySessionReadable(userID, sessionID string) bool {
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	record := s.store.state.Sessions[sessionID]
	return safeID(sessionID) && record != nil && s.canReadSession(&s.store.state, userID, record.Session)
}

// memoryGuarded runs fn while holding authFence.RLock and memories.mu. Because
// Controller membership changes acquire authFence.Lock before mutating state
// and bumping authGeneration, no membership removal can interleave between the
// generation check and the memory commit. Controller snapshots precede the
// guarded memory section; nothing holding memories.mu acquires store.mu.
func memoryGuarded[T any](s *Server, access *memoryAccess, fn func(a *memoryAccess) (T, error)) (T, error) {
	var zero T
	current := access
	for attempt := 0; attempt < 3; attempt++ {
		s.authFence.RLock()
		if current.runtimeSessionID != "" {
			var err error
			current, err = s.refreshRuntimeMemoryAccess(current)
			if err != nil {
				s.authFence.RUnlock()
				return zero, err
			}
		}
		s.memories.mu.Lock()
		if err := s.memoryRevalidateLocked(current); err != nil {
			s.memories.mu.Unlock()
			s.authFence.RUnlock()
			return zero, err
		}
		if current.generation == s.authGeneration.Load() {
			current.refreshLibraryRoles(s.memories.state.Libraries)
			value, err := fn(current)
			s.memories.mu.Unlock()
			s.authFence.RUnlock()
			return value, err
		}
		s.memories.mu.Unlock()
		s.authFence.RUnlock()
		refreshed, err := s.memoryAccessSnapshot(current.userID, current.cookie, current.token)
		if err != nil {
			return zero, err
		}
		current = refreshed
	}
	return zero, conflict("Memory permissions changed while this request was running; retry it.")
}

// memoryRevalidateLocked re-checks the live credential while the memory lock is
// held, so a revocation committed before this point can never be bypassed.
func (s *Server) memoryRevalidateLocked(a *memoryAccess) error {
	if a.runtimeSessionID != "" {
		return nil
	}
	if a.token == nil {
		return nil
	}
	record, ok := s.memories.state.Tokens[a.token.Token.ID]
	if !ok || record.Token.RevokedAt != nil {
		return memoryUnauthorized()
	}
	return nil
}

// memoryMutation stages a full manifest revision. Nothing is committed until
// commit(), so a failed write never desynchronizes memory from disk.
type memoryMutation struct {
	store   *memoryStore
	next    memoryState
	content map[string]string
	staged  []string
	retired []string
	// Receipt metadata describing what this mutation did. Replays are
	// re-authorized from it, so a receipt can never outlive its permission.
	action    string
	scope     string
	projectID string
	libraryID string
	itemID    string
	tokenID   string
	activity  *sessionResourceActivity
}

func (s *Server) newMemoryMutation() *memoryMutation {
	return &memoryMutation{store: s.memories, next: cloneMemoryState(s.memories.state), content: cloneMemoryContent(s.memories.content)}
}

func (m *memoryMutation) writeContent(content string) (string, string, int, error) {
	raw := []byte(content)
	id, err := m.store.writeBlob(raw)
	if err != nil {
		return "", "", 0, err
	}
	m.staged = append(m.staged, id)
	return id, digest(raw), len(raw), nil
}

func (m *memoryMutation) trimHistory(item *memoryItemRecord) {
	limit := m.store.limits.MaxHistoryPerItem
	if len(item.History) <= limit {
		return
	}
	for _, dropped := range item.History[limit:] {
		m.retired = append(m.retired, dropped.BlobID)
	}
	item.History = item.History[:limit]
}

// abort discards everything staged by a mutation that never reached its commit
// point. Retired blobs are listed too, but removeUnreferenced keeps any blob the
// committed state still references.
func (m *memoryMutation) abort() {
	m.store.removeUnreferenced(append(append([]string(nil), m.staged...), m.retired...)...)
}

func (m *memoryMutation) commit() error {
	synced, err := m.store.save(m.next, m.content, memoryControlAction(m.action))
	if err != nil {
		// save() only fails before the manifest rename commit point, so nothing new
		// is durable yet; drop this mutation's staged blobs and keep retired ones.
		m.store.removeUnreferenced(m.staged...)
		return err
	}
	// Only remove retired blobs once the manifest directory entry is confirmed
	// synced; otherwise keep them on disk until a future sync or restart recovery.
	if synced {
		m.store.removeUnreferenced(m.retired...)
	}
	return nil
}

func (s *Server) memoryRoutes() {
	for _, pattern := range []string{
		"GET /api/v1/memory/libraries",
		"POST /api/v1/memory/libraries",
		"POST /api/v1/memory/libraries/{id}",
		"POST /api/v1/memory/libraries/{id}/delete",
		"GET /api/v1/memory/scopes",
		"GET /api/v1/memory/items",
		"GET /api/v1/memory/items/list",
		"POST /api/v1/memory/items/list",
		"POST /api/v1/memory/items",
		"POST /api/v1/memory/items/batch-read",
		"GET /api/v1/memory/items/{id}",
		"POST /api/v1/memory/items/{id}",
		"GET /api/v1/memory/items/{id}/history",
		"POST /api/v1/memory/items/{id}/restore",
		"POST /api/v1/memory/items/{id}/delete",
		"GET /api/v1/memory/index",
		"GET /api/v1/memory/tree",
		"POST /api/v1/memory/search",
		"GET /api/v1/account/tokens",
		"POST /api/v1/account/tokens",
		"POST /api/v1/account/tokens/{id}/revoke",
		"GET /api/v1/memory/tokens",
		"POST /api/v1/memory/tokens",
		"POST /api/v1/memory/tokens/{id}/revoke",
	} {
		s.mux.HandleFunc(pattern, s.memoryRoute)
	}
	s.mux.HandleFunc("POST /api/v1/mcp/memory", s.memoryMCPPost)
	s.mux.HandleFunc("GET /api/v1/mcp/memory", s.memoryMCPGet)
	s.mux.HandleFunc("POST /mcp/memory", s.memoryMCPPost)
	s.mux.HandleFunc("GET /mcp/memory", s.memoryMCPGet)
}

func (s *Server) memoryRoute(w http.ResponseWriter, r *http.Request) {
	raw, err := s.readMemoryBody(w, r, memoryMaxBodyBytes)
	if err != nil {
		writeError(w, err)
		return
	}
	tokensOnly := strings.HasPrefix(r.URL.Path, "/api/v1/memory/tokens") || strings.HasPrefix(r.URL.Path, "/api/v1/account/tokens")
	access, err := s.memoryAuthorization(r, tokensOnly)
	if err != nil {
		writeError(w, err)
		return
	}
	if access.cookie && r.Method == "POST" {
		if r.Header.Get("X-AIBuilder-Request") != "1" {
			writeError(w, problem(403, "BROWSER_HEADER_REQUIRED", "Send X-AIBuilder-Request: 1 from the application."))
			return
		}
		if memoryMutationPattern(r.Pattern) && !validUUID(r.Header.Get("Idempotency-Key")) {
			writeError(w, invalid("Idempotency-Key must be a stable UUID; reuse it when retrying this request."))
			return
		}
	}
	status, body, err := s.memoryDispatch(access, r, raw)
	if err != nil {
		slog.Error("memory dispatch failed", "pattern", r.Pattern, "error", err)
		writeError(w, err)
		return
	}
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func memoryMutationPattern(pattern string) bool {
	switch pattern {
	case "POST /api/v1/memory/search", "POST /api/v1/memory/items/batch-read", "POST /api/v1/memory/items/list":
		return false
	}
	return strings.HasPrefix(pattern, "POST ")
}

func (s *Server) readMemoryBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, error) {
	if r.Method != "POST" {
		return nil, nil
	}
	if ct := r.Header.Get("Content-Type"); ct != "" {
		mediaType, _, err := mime.ParseMediaType(ct)
		if err != nil || mediaType != "application/json" {
			return nil, problem(415, "UNSUPPORTED_MEDIA_TYPE", "Send an application/json request body.")
		}
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return nil, problem(413, "BODY_TOO_LARGE", "The memory request body exceeds the allowed size.")
		}
		return nil, invalid("Unable to read the JSON request body.")
	}
	return raw, nil
}

func memoryJSON(status int, payload any) (int, []byte, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return 0, nil, err
	}
	return status, body, nil
}

// memoryWritten carries the committed HTTP status and serialized body of a
// mutation out of the guarded section.
type memoryWritten struct {
	status   int
	body     []byte
	activity *sessionResourceActivity
}

// memoryReplayKey scopes an idempotency receipt to a single credential, so a
// restricted token can never replay a cookie response or another token's
// response, even when both reuse the same Idempotency-Key.
func memoryReplayKey(a *memoryAccess, key string) (replayKey, actorKey string) {
	if key == "" {
		return "", ""
	}
	actorKey = "cookie:" + a.userID
	if a.token != nil {
		actorKey = "token:" + a.token.Token.ID
	}
	return actorKey + ":" + key, actorKey
}

// memoryAuthorizeReplay re-authorizes a stored receipt against the caller's live
// permissions before the sealed body is decrypted. It must run under memories.mu.
func (s *Server) memoryAuthorizeReplay(a *memoryAccess, replay memoryReplay) error {
	switch replay.Action {
	case memoryActionLibraryCreate, memoryActionLibraryUpdate, memoryActionLibraryDelete:
		if !a.cookie {
			return memoryAccountRequired("Memory library management requires an account sign-in.")
		}
		if replay.Action == memoryActionLibraryDelete {
			return nil
		}
		lib, ok := s.memories.state.Libraries[replay.LibraryID]
		if !ok || lib.OwnerID != a.userID {
			return missing()
		}
		return nil
	case memoryActionTokenCreate, memoryActionTokenRevoke:
		if a.token != nil {
			return memoryAccountRequired("Memory access tokens cannot manage memory tokens or libraries; sign in with your account.")
		}
		record, ok := s.memories.state.Tokens[replay.TokenID]
		if !ok || record.OwnerID != a.userID {
			if replay.Action == memoryActionTokenCreate {
				return problem(409, "TOKEN_REVOKED", "That memory token no longer exists, so its creation response cannot be replayed.")
			}
			return missing()
		}
		if replay.Action == memoryActionTokenCreate && record.Token.RevokedAt != nil {
			return problem(409, "TOKEN_REVOKED", "That memory token was revoked, so its creation response can no longer be replayed.")
		}
		return nil
	}
	if replay.ItemID == "" {
		return nil
	}
	item, ok := s.memories.state.Items[replay.ItemID]
	if !ok || !a.canRead(item) {
		// Permanently deleted items purge their receipts, so a stale request can
		// never resurrect the old body.
		return missing()
	}
	switch replay.Action {
	case memoryActionItemCreate:
		return a.canCreate(item.Scope, item.ProjectID, item.LibraryID)
	case memoryActionItemUpdate, memoryActionItemRestore:
		return a.canModify(item, false)
	case memoryActionItemArchive:
		return a.canDelete(item, false)
	case memoryActionItemDelete:
		return a.canDelete(item, true)
	}
	return nil
}

// memoryMutate executes a staged mutation with encrypted replay receipts.
func (s *Server) memoryMutate(access *memoryAccess, r *http.Request, raw []byte, fn func(a *memoryAccess, m *memoryMutation) (int, any, error)) (int, []byte, error) {
	key := r.Header.Get("Idempotency-Key")
	requestHash := ""
	if key != "" {
		if !validUUID(key) {
			return 0, nil, invalid("Idempotency-Key must be a stable UUID; reuse it when retrying this request.")
		}
		path := strings.Replace(r.URL.Path, "/api/v1/account/tokens", "/api/v1/memory/tokens", 1)
		requestHash = digest(append([]byte(r.Method+" "+path+"\n"), raw...))
	}
	written, err := memoryGuarded(s, access, func(a *memoryAccess) (memoryWritten, error) {
		return s.memoryMutateLocked(a, key, requestHash, fn)
	})
	if err != nil {
		return 0, nil, err
	}
	if written.activity != nil && access.runtimeScriptToken == "" {
		s.publishSessionResourceActivity(access.runtimeSessionID, *written.activity)
	}
	return written.status, written.body, nil
}

func (s *Server) memoryReplayResponse(a *memoryAccess, replayKey string, replay memoryReplay) (memoryWritten, error) {
	if err := s.memoryAuthorizeReplay(a, replay); err != nil {
		return memoryWritten{}, err
	}
	body, err := s.memories.openReplay(replayKey, replay.SealedBody)
	if err != nil {
		return memoryWritten{}, problem(500, "REPLAY_UNAVAILABLE", "Saved response cannot be decrypted; preserve the original account secret for retries.")
	}
	// Receipts preserve the original result, with the same legacy normalization
	// applied to manifests so a retry cannot return a retired status or mode.
	if replay.Action == memoryActionTokenCreate || replay.Action == memoryActionTokenRevoke {
		var result struct {
			Token  MemoryToken `json:"token"`
			Secret string      `json:"secret,omitempty"`
		}
		if err := json.Unmarshal(body, &result); err != nil {
			return memoryWritten{}, err
		}
		if result.Token.Mode == "draft" || len(result.Token.Scopes) == 0 {
			normalizeLegacyMemoryToken(&result.Token)
			body, err = json.Marshal(result)
			if err != nil {
				return memoryWritten{}, err
			}
		}
	} else if replay.ItemID != "" {
		// Go's JSON encoder escapes quotes inside user text, so this exact
		// field can only occur as an item status in these receipts.
		body = bytes.Replace(body, []byte(`"status":"draft"`), []byte(`"status":"archived"`), 1)
		switch replay.Action {
		case memoryActionItemCreate, memoryActionItemUpdate, memoryActionItemRestore:
			var result struct {
				Item MemoryItemDetail `json:"item"`
			}
			if err := json.Unmarshal(body, &result); err != nil {
				return memoryWritten{}, err
			}
			view := s.memories.graphView(a)
			item := view.items[replay.ItemID]
			parsed := view.graph.bodies[item.ID]
			if s.memories.content[item.ID] != result.Item.Content {
				parsed.headings = extractMemoryHeadings(result.Item.Content)
				parsed.links = parseMemoryLinks(result.Item.Content)
			}
			result.Item = view.enrichDetail(result.Item, parsed.headings, view.graph.resolveLinks(item, parsed.links))
			body, err = json.Marshal(result)
			if err != nil {
				return memoryWritten{}, err
			}
		}
	}
	return memoryWritten{status: replay.Status, body: body}, nil
}

func (s *Server) memoryMutateLocked(a *memoryAccess, key, requestHash string, fn func(a *memoryAccess, m *memoryMutation) (int, any, error)) (memoryWritten, error) {
	now := s.now()
	replayKey, actorKey := memoryReplayKey(a, key)
	if replayKey != "" {
		if old, ok := s.memories.state.Replays[replayKey]; ok && now.Before(old.Expires) {
			if old.Hash != requestHash {
				return memoryWritten{}, problem(409, "IDEMPOTENCY_CONFLICT", "This Idempotency-Key was already used for another memory request.")
			}
			return s.memoryReplayResponse(a, replayKey, old)
		}
	}
	m := s.newMemoryMutation()
	status, payload, err := fn(a, m)
	if err != nil {
		m.abort()
		return memoryWritten{}, err
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		m.abort()
		return memoryWritten{}, err
	}
	if replayKey != "" {
		sealed, err := s.memories.sealReplay(replayKey, encoded)
		if err != nil {
			m.abort()
			return memoryWritten{}, err
		}
		if err := s.memories.reserveReplayCapacity(&m.next, a.userID, memoryControlAction(m.action), len(sealed)+len(requestHash), now); err != nil {
			m.abort()
			return memoryWritten{}, err
		}
		retention := memoryReplayRetention
		if m.action == memoryActionTokenCreate {
			retention = memoryTokenReplayRetention
		}
		m.next.Replays[replayKey] = memoryReplay{
			OwnerID: a.userID, ActorKey: actorKey, Action: m.action, Scope: m.scope, ProjectID: m.projectID,
			LibraryID: m.libraryID, ItemID: m.itemID, TokenID: m.tokenID, Hash: requestHash, Status: status,
			SealedBody: sealed, Expires: now.UTC().Add(retention),
		}
	}
	if err := m.commit(); err != nil {
		return memoryWritten{}, err
	}
	// Store the original item revision in receipts. Derive graph fields under
	// the current access on both the initial response and a replay.
	if enriched := s.memoryMutationDetail(a, payload); enriched != nil {
		encoded, err = json.Marshal(enriched)
		if err != nil {
			return memoryWritten{}, err
		}
	}
	return memoryWritten{status: status, body: encoded, activity: m.activity}, nil
}

func (s *Server) memoryMutationDetail(access *memoryAccess, payload any) map[string]any {
	result, ok := payload.(map[string]any)
	if !ok {
		return nil
	}
	detail, ok := result["item"].(MemoryItemDetail)
	if !ok {
		return nil
	}
	view := s.memories.graphView(access)
	return map[string]any{"item": view.detail(view.items[detail.ID], detail.Content, true)}
}

// memoryApply is the replay-free variant used by MCP tool calls.
func (s *Server) memoryApply(access *memoryAccess, fn func(a *memoryAccess, m *memoryMutation) (int, any, error)) (int, any, error) {
	type applied struct {
		status   int
		payload  any
		activity *sessionResourceActivity
	}
	value, err := memoryGuarded(s, access, func(a *memoryAccess) (applied, error) {
		m := s.newMemoryMutation()
		status, payload, err := fn(a, m)
		if err != nil {
			m.abort()
			return applied{}, err
		}
		if err := m.commit(); err != nil {
			return applied{}, err
		}
		if enriched := s.memoryMutationDetail(a, payload); enriched != nil {
			payload = enriched
		}
		return applied{status, payload, m.activity}, nil
	})
	if err != nil {
		return 0, nil, err
	}
	if value.activity != nil && access.runtimeScriptToken == "" {
		s.publishSessionResourceActivity(access.runtimeSessionID, *value.activity)
	}
	return value.status, value.payload, nil
}

// memoryReadRoute runs a read-only memory payload under the guarded memory lock.
func (s *Server) memoryReadRoute(access *memoryAccess, fn func(a *memoryAccess) (any, error)) (int, []byte, error) {
	payload, err := memoryGuarded(s, access, fn)
	if err != nil {
		return 0, nil, err
	}
	return memoryJSON(200, payload)
}

func (s *Server) memoryDispatch(access *memoryAccess, r *http.Request, raw []byte) (int, []byte, error) {
	switch r.Pattern {
	case "GET /api/v1/memory/libraries":
		return s.memoryReadRoute(access, func(a *memoryAccess) (any, error) { return s.memoryLibrariesPayload(a), nil })
	case "POST /api/v1/memory/libraries", "POST /api/v1/memory/libraries/{id}":
		var input memoryLibraryInput
		if err := decodeMemoryBody(raw, &input); err != nil {
			return 0, nil, err
		}
		return s.memoryMutate(access, r, raw, func(a *memoryAccess, m *memoryMutation) (int, any, error) {
			return s.memorySaveLibrary(m, a, r.PathValue("id"), input)
		})
	case "POST /api/v1/memory/libraries/{id}/delete":
		return s.memoryDeleteLibrary(access, r, raw)
	case "GET /api/v1/memory/scopes":
		return s.memoryReadRoute(access, func(a *memoryAccess) (any, error) {
			return s.memoryScopesPayload(a)
		})
	case "GET /api/v1/memory/items", "GET /api/v1/memory/items/list", "POST /api/v1/memory/items/list":
		query, err := parseMemoryListQuery(r, raw)
		if err != nil {
			return 0, nil, err
		}
		return s.memoryReadRoute(access, func(a *memoryAccess) (any, error) {
			return s.memoryListPayload(a, query)
		})
	case "POST /api/v1/memory/items", "POST /api/v1/memory/items/{id}":
		var input memorySaveInput
		if err := decodeMemoryBody(raw, &input); err != nil {
			return 0, nil, err
		}
		if input.Status != "" && !memoryStatus(input.Status) {
			return 0, nil, invalid("status must be active or archived.")
		}
		input.ID = r.PathValue("id")
		if input.ID == "" {
			input.ExpectedVersion = 0
			if err := s.memoryValidateSourceSession(access, input.SourceSessionID); err != nil {
				return 0, nil, err
			}
		} else {
			input.SourceSessionID = ""
		}
		return s.memoryMutate(access, r, raw, func(a *memoryAccess, m *memoryMutation) (int, any, error) {
			return s.memorySave(m, a, input)
		})
	case "GET /api/v1/memory/items/{id}":
		id := r.PathValue("id")
		query, err := memoryQuery(r, "section", "includeSources")
		if err != nil {
			return 0, nil, err
		}
		includeSources, err := memoryBool(query.Get("includeSources"), false)
		if err != nil {
			return 0, nil, err
		}
		return s.memoryReadRoute(access, func(a *memoryAccess) (any, error) {
			return s.memoryItemPayload(a, id, query.Get("section"), includeSources)
		})
	case "POST /api/v1/memory/items/batch-read":
		var input struct {
			IDs            []string `json:"ids"`
			BudgetBytes    int      `json:"budgetBytes,omitempty"`
			Section        string   `json:"section,omitempty"`
			IncludeSources bool     `json:"includeSources,omitempty"`
		}
		if err := decodeMemoryBody(raw, &input); err != nil {
			return 0, nil, err
		}
		budget, err := memoryBudget(input.BudgetBytes, memoryReadBudgetMin, memoryReadBudgetMax, memoryReadBudgetDef)
		if err != nil {
			return 0, nil, err
		}
		return s.memoryReadRoute(access, func(a *memoryAccess) (any, error) {
			return s.memoryReadPayload(a, input.IDs, budget, input.Section, input.IncludeSources)
		})
	case "GET /api/v1/memory/items/{id}/history":
		id := r.PathValue("id")
		return s.memoryReadRoute(access, func(a *memoryAccess) (any, error) {
			return s.memoryHistoryPayload(a, id)
		})
	case "POST /api/v1/memory/items/{id}/restore":
		var input struct {
			ExpectedVersion int `json:"expectedVersion"`
			TargetVersion   int `json:"targetVersion"`
		}
		if err := decodeMemoryBody(raw, &input); err != nil {
			return 0, nil, err
		}
		id := r.PathValue("id")
		return s.memoryMutate(access, r, raw, func(a *memoryAccess, m *memoryMutation) (int, any, error) {
			return s.memoryRestore(m, a, id, input.ExpectedVersion, input.TargetVersion)
		})
	case "POST /api/v1/memory/items/{id}/delete":
		var input struct {
			ExpectedVersion int  `json:"expectedVersion"`
			Permanent       bool `json:"permanent,omitempty"`
		}
		if err := decodeMemoryBody(raw, &input); err != nil {
			return 0, nil, err
		}
		id := r.PathValue("id")
		return s.memoryMutate(access, r, raw, func(a *memoryAccess, m *memoryMutation) (int, any, error) {
			return s.memoryDelete(m, a, id, input.ExpectedVersion, input.Permanent)
		})
	case "GET /api/v1/memory/index":
		query, err := parseMemoryIndexQuery(r)
		if err != nil {
			return 0, nil, err
		}
		return s.memoryReadRoute(access, func(a *memoryAccess) (any, error) {
			return s.memoryIndexPayload(a, query)
		})
	case "GET /api/v1/memory/tree":
		query, err := parseMemoryTreeQuery(r)
		if err != nil {
			return 0, nil, err
		}
		return s.memoryReadRoute(access, func(a *memoryAccess) (any, error) {
			return s.memoryTreePayload(a, query)
		})
	case "POST /api/v1/memory/search":
		var input memorySearchInput
		if err := decodeMemoryBody(raw, &input); err != nil {
			return 0, nil, err
		}
		return s.memoryReadRoute(access, func(a *memoryAccess) (any, error) {
			return s.memorySearchPayload(a, input)
		})
	case "GET /api/v1/memory/tokens", "GET /api/v1/account/tokens":
		return s.memoryReadRoute(access, func(a *memoryAccess) (any, error) {
			return s.memoryTokensPayload(a)
		})
	case "POST /api/v1/memory/tokens", "POST /api/v1/account/tokens":
		var input memoryTokenInput
		if err := decodeMemoryBody(raw, &input); err != nil {
			return 0, nil, err
		}
		if input.Mode != "read" && input.Mode != "write" {
			return 0, nil, invalid("mode must be read or write.")
		}
		var err error
		input.Scopes, err = normalizePATScopes(input.Scopes)
		if err != nil {
			return 0, nil, err
		}
		return s.memoryMutate(access, r, raw, func(a *memoryAccess, m *memoryMutation) (int, any, error) {
			return s.memoryCreateToken(m, a, input)
		})
	case "POST /api/v1/memory/tokens/{id}/revoke", "POST /api/v1/account/tokens/{id}/revoke":
		var input struct{}
		if err := decodeMemoryBody(raw, &input); err != nil {
			return 0, nil, err
		}
		id := r.PathValue("id")
		return s.memoryMutate(access, r, raw, func(a *memoryAccess, m *memoryMutation) (int, any, error) {
			return s.memoryRevokeToken(m, a, id)
		})
	}
	return 0, nil, missing()
}

func decodeMemoryBody(raw []byte, target any) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	return decodeBody(raw, target)
}

func memoryBudget(value, min, max, fallback int) (int, error) {
	if value == 0 {
		return fallback, nil
	}
	if value < min || value > max {
		return 0, invalid("budgetBytes must be between 1024 and 65536 for catalogs and searches, and 1024..524288 for memory reads.")
	}
	return value, nil
}

func memoryQuery(r *http.Request, allowed ...string) (url.Values, error) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, invalid("Memory query parameters must be URL encoded.")
	}
	for key := range query {
		known := false
		for _, candidate := range allowed {
			if key == candidate {
				known = true
				break
			}
		}
		if !known {
			return nil, invalid("Unsupported memory query parameter: " + key)
		}
	}
	return query, nil
}

func memoryInt(query url.Values, key string, fallback, min, max int) (int, error) {
	raw := query.Get(key)
	if raw == "" {
		return fallback, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < min || value > max {
		return 0, invalid("Invalid " + key + " value.")
	}
	return value, nil
}

func memoryBool(raw string, fallback bool) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return fallback, nil
	case "1", "true":
		return true, nil
	case "0", "false":
		return false, nil
	}
	return false, invalid("Boolean memory query parameters accept 1, true, 0 or false.")
}

type memoryListQuery struct {
	LibraryID string `json:"libraryId"`
	Scope     string `json:"scope"`
	ProjectID string `json:"projectId"`
	Status    string `json:"status"`
	Tag       string `json:"tag"`
	Limit     int    `json:"limit"`
	Offset    int    `json:"offset"`
}

func parseMemoryListQuery(r *http.Request, raw []byte) (memoryListQuery, error) {
	var result memoryListQuery
	if r.Method == "POST" {
		if _, err := memoryQuery(r); err != nil {
			return memoryListQuery{}, err
		}
		if err := decodeMemoryBody(raw, &result); err != nil {
			return memoryListQuery{}, err
		}
		if result.Limit == 0 {
			result.Limit = 50
		}
		if result.Limit < 1 || result.Limit > memoryListLimitMax || result.Offset < 0 || result.Offset > 1<<31-1 {
			return memoryListQuery{}, invalid("Use a limit of 1..200 and a nonnegative offset of at most 2147483647.")
		}
	} else {
		query, err := memoryQuery(r, "scope", "libraryId", "projectId", "status", "tag", "limit", "offset")
		if err != nil {
			return memoryListQuery{}, err
		}
		result = memoryListQuery{LibraryID: query.Get("libraryId"), Scope: query.Get("scope"), ProjectID: query.Get("projectId"), Status: query.Get("status"), Tag: query.Get("tag")}
		if result.Limit, err = memoryInt(query, "limit", 50, 1, memoryListLimitMax); err != nil {
			return memoryListQuery{}, err
		}
		if result.Offset, err = memoryInt(query, "offset", 0, 0, 1<<31-1); err != nil {
			return memoryListQuery{}, err
		}
	}
	if result.Status == "" {
		result.Status = "active"
	}
	if !memoryStatus(result.Status) {
		return memoryListQuery{}, invalid("status must be active or archived.")
	}
	if result.Scope == "" && result.LibraryID != "" {
		result.Scope = "library"
	}
	if result.Scope == "" && result.ProjectID != "" {
		result.Scope = "project"
	}
	if result.Scope == "" && result.Status == "active" {
		result.Scope = "global"
	}
	if result.Scope != "" {
		if err := memoryScope(result.Scope, result.ProjectID, result.LibraryID); err != nil {
			return memoryListQuery{}, err
		}
	}
	result.Tag = strings.TrimSpace(result.Tag)
	if result.Tag != "" {
		tags, err := memoryTags([]string{result.Tag})
		if err != nil || len(tags) != 1 {
			return memoryListQuery{}, invalid("tag must be a single normalized memory tag.")
		}
		result.Tag = tags[0]
	}
	return result, nil
}

func (s *Server) memoryScopesPayload(access *memoryAccess) (any, error) {
	scopes := []MemoryScopeInfo{}
	if access.tokenAllowsScope("global", "") {
		canWrite, canDelete := access.capabilities("global", "")
		info := MemoryScopeInfo{Scope: "global", Name: "全局记忆", Role: "owner", CanWrite: canWrite, CanDelete: canDelete}
		for _, item := range s.memories.state.Items {
			if item.Scope != "global" || item.OwnerID != access.userID {
				continue
			}
			countMemoryStatus(&info, item.Status)
		}
		scopes = append(scopes, info)
	}
	for _, id := range sortedKeys(access.libraryRoles) {
		if access.tokenAllowsScope("library", "", id) {
			scopes = append(scopes, s.memoryLibraryScope(access, s.memories.state.Libraries[id]))
		}
	}
	for _, projectID := range sortedKeys(access.roles) {
		if !access.tokenAllowsScope("project", projectID) {
			continue
		}
		role := access.roles[projectID]
		canWrite, canDelete := access.capabilities("project", projectID)
		info := MemoryScopeInfo{Scope: "project", ProjectID: projectID, Name: access.names[projectID], Role: role, CanWrite: canWrite, CanDelete: canDelete}
		for _, item := range s.memories.state.Items {
			if item.Scope != "project" || item.ProjectID != projectID {
				continue
			}
			countMemoryStatus(&info, item.Status)
		}
		scopes = append(scopes, info)
	}
	rank := map[string]int{"global": 0, "library": 1, "project": 2}
	sort.Slice(scopes, func(i, j int) bool {
		if scopes[i].Scope != scopes[j].Scope {
			return rank[scopes[i].Scope] < rank[scopes[j].Scope]
		}
		if scopes[i].Name != scopes[j].Name {
			return scopes[i].Name < scopes[j].Name
		}
		return scopes[i].ProjectID+scopes[i].LibraryID < scopes[j].ProjectID+scopes[j].LibraryID
	})
	return map[string]any{"scopes": scopes, "limits": s.memories.limits}, nil
}

func countMemoryStatus(info *MemoryScopeInfo, status string) {
	switch status {
	case "active":
		info.ActiveCount++
	case "archived":
		info.ArchivedCount++
	}
}

func (s *Server) memoryListPayload(access *memoryAccess, query memoryListQuery) (any, error) {
	if query.Scope != "" {
		if err := access.explicitScope(query.Scope, query.ProjectID, query.LibraryID); err != nil {
			return nil, err
		}
	}
	items := []MemoryItemSummary{}
	view := s.memories.graphView(access)
	for _, item := range s.memories.state.Items {
		if item.Status != query.Status || !access.canRead(item) {
			continue
		}
		if query.Scope == "global" && item.Scope != "global" {
			continue
		}
		if query.Scope == "project" && (item.Scope != "project" || item.ProjectID != query.ProjectID) {
			continue
		}
		if query.Scope == "library" && (item.Scope != "library" || item.LibraryID != query.LibraryID) {
			continue
		}
		if query.Tag != "" && !memoryHasTag(item.Tags, query.Tag) {
			continue
		}
		items = append(items, view.summary(item, false))
	}
	sortMemorySummaries(items)
	total := len(items)
	start := query.Offset
	if start > total {
		start = total
	}
	end := start + query.Limit
	if end > total {
		end = total
	}
	page := items[start:end]
	if page == nil {
		page = []MemoryItemSummary{}
	}
	return map[string]any{"items": page, "total": total, "hasMore": end < total}, nil
}

func memoryHasTag(tags []string, tag string) bool {
	for _, candidate := range tags {
		if candidate == tag {
			return true
		}
	}
	return false
}

func sortMemorySummaries(items []MemoryItemSummary) {
	sort.Slice(items, func(i, j int) bool {
		left, right := items[i], items[j]
		return memoryItemLess(left.Pinned, right.Pinned, left.SortOrder, right.SortOrder, left.UpdatedAt, right.UpdatedAt, left.ID, right.ID)
	})
}

type memoryIndexQuery struct {
	LibraryID     string
	ProjectID     string
	IncludeGlobal bool
	Tag           string
	Limit         int
	Budget        int
}

func parseMemoryIndexQuery(r *http.Request) (memoryIndexQuery, error) {
	query, err := memoryQuery(r, "libraryId", "projectId", "includeGlobal", "tag", "limit", "budgetBytes")
	if err != nil {
		return memoryIndexQuery{}, err
	}
	result := memoryIndexQuery{LibraryID: query.Get("libraryId"), ProjectID: query.Get("projectId")}
	if result.ProjectID != "" && !safeID(result.ProjectID) {
		return memoryIndexQuery{}, invalid("projectId must be a safe project identifier.")
	}
	if result.IncludeGlobal, err = memoryBool(query.Get("includeGlobal"), true); err != nil {
		return memoryIndexQuery{}, err
	}
	if result.ProjectID == "" && result.LibraryID == "" && !result.IncludeGlobal {
		return memoryIndexQuery{}, invalid("Select a projectId, libraryId or include global memory.")
	}
	if raw := strings.TrimSpace(query.Get("tag")); raw != "" {
		tags, err := memoryTags([]string{raw})
		if err != nil || len(tags) != 1 {
			return memoryIndexQuery{}, invalid("tag must be a single normalized memory tag.")
		}
		result.Tag = tags[0]
	}
	if result.Limit, err = memoryInt(query, "limit", 80, 1, memoryListLimitMax); err != nil {
		return memoryIndexQuery{}, err
	}
	if result.Budget, err = memoryInt(query, "budgetBytes", 32768, memoryIndexBudgetMin, memoryIndexBudgetMax); err != nil {
		return memoryIndexQuery{}, err
	}
	return result, nil
}

func (s *Server) memoryIndexPayload(access *memoryAccess, query memoryIndexQuery) (any, error) {
	if err := memoryRecallTarget(query.ProjectID, query.LibraryID); err != nil {
		return nil, err
	}
	if query.LibraryID != "" {
		if err := access.explicitScope("library", "", query.LibraryID); err != nil {
			return nil, err
		}
	}
	if query.ProjectID != "" {
		if err := access.explicitScope("project", query.ProjectID); err != nil {
			return nil, err
		}
	}
	items := []MemoryItemSummary{}
	view := s.memories.graphView(access)
	for _, item := range s.memories.state.Items {
		if item.Status != "active" || !access.canRead(item) {
			continue
		}
		inGlobal := item.Scope == "global" && query.IncludeGlobal
		inProject := item.Scope == "project" && query.ProjectID != "" && item.ProjectID == query.ProjectID
		inLibrary := item.Scope == "library" && (query.LibraryID != "" && item.LibraryID == query.LibraryID || query.ProjectID != "" && containsMemoryLibrary(access.projectLibraries[query.ProjectID], item.LibraryID))
		if !inGlobal && !inProject && !inLibrary {
			continue
		}
		if query.Tag != "" && !memoryHasTag(item.Tags, query.Tag) {
			continue
		}
		items = append(items, view.summary(item, false))
	}
	sortMemorySummaries(items)
	total := len(items)
	if len(items) > query.Limit {
		items = items[:query.Limit]
	}
	truncated := total > len(items)
	selected := []MemoryItemSummary{}
	response := map[string]any{"items": selected, "totalMatched": total, "truncated": truncated}
	for _, item := range items {
		response["items"] = append(selected, item)
		if memoryJSONSize(response) > query.Budget {
			response["items"] = selected
			truncated = true
			break
		}
		selected = append(selected, item)
	}
	response["items"] = selected
	response["truncated"] = truncated
	return response, nil
}

type memorySearchInput struct {
	LibraryID     string   `json:"libraryId,omitempty"`
	Query         string   `json:"query"`
	ProjectID     string   `json:"projectId,omitempty"`
	IncludeGlobal *bool    `json:"includeGlobal,omitempty"`
	AllProjects   bool     `json:"allProjects,omitempty"`
	Status        string   `json:"status,omitempty"`
	Tags          []string `json:"tags,omitempty"`
	Limit         int      `json:"limit,omitempty"`
	BudgetBytes   int      `json:"budgetBytes,omitempty"`
	SubtreeID     string   `json:"subtreeId,omitempty"`
	ExpandLinks   int      `json:"expandLinks,omitempty"`
}

func (s *Server) memorySearchPayload(access *memoryAccess, input memorySearchInput) (any, error) {
	if input.ExpandLinks != 0 && input.ExpandLinks != 1 {
		return nil, invalid("expandLinks must be 0 or 1.")
	}
	view := s.memories.graphView(access)
	subtree, err := view.subtree(input.SubtreeID)
	if err != nil {
		return nil, err
	}
	if err := memoryRecallTarget(input.ProjectID, input.LibraryID); err != nil {
		return nil, err
	}
	if input.LibraryID != "" {
		if input.AllProjects {
			return nil, invalid("libraryId cannot be combined with allProjects.")
		}
		if err := access.explicitScope("library", "", input.LibraryID); err != nil {
			return nil, err
		}
	}
	queryText := strings.TrimSpace(input.Query)
	if queryText == "" || len([]rune(queryText)) > memoryMaxQueryRunes {
		return nil, invalid("A search query of 1..500 characters is required.")
	}
	status := input.Status
	if status == "" {
		status = "active"
	}
	if !memoryStatus(status) {
		return nil, invalid("status must be active or archived.")
	}
	limit := input.Limit
	if limit == 0 {
		limit = 10
	}
	if limit < 1 || limit > memorySearchLimitMax {
		return nil, invalid("limit must be between 1 and 200.")
	}
	budget, err := memoryBudget(input.BudgetBytes, memoryIndexBudgetMin, memoryIndexBudgetMax, 32768)
	if err != nil {
		return nil, err
	}
	tags, err := memoryTags(input.Tags)
	if err != nil {
		return nil, err
	}
	includeGlobal := true
	if input.IncludeGlobal != nil {
		includeGlobal = *input.IncludeGlobal
	}
	projects := []string{}
	if input.ProjectID != "" {
		if !safeID(input.ProjectID) {
			return nil, invalid("projectId must be a safe project identifier.")
		}
		if err := access.explicitScope("project", input.ProjectID); err != nil {
			return nil, err
		}
		projects = append(projects, input.ProjectID)
	} else if input.AllProjects {
		for _, id := range sortedKeys(access.roles) {
			if access.tokenAllowsScope("project", id) {
				projects = append(projects, id)
			}
		}
	} else if !includeGlobal && input.LibraryID == "" && subtree == nil {
		return nil, invalid("Select a projectId, libraryId or allProjects, or include global memory.")
	}
	librarySet := map[string]bool{}
	if input.LibraryID != "" {
		librarySet[input.LibraryID] = true
	}
	projectSet := map[string]bool{}
	for _, id := range projects {
		projectSet[id] = true
		for _, libraryID := range access.projectLibraries[id] {
			librarySet[libraryID] = true
		}
	}
	if input.AllProjects {
		for id, lib := range s.memories.state.Libraries {
			if (lib.OwnerID == access.userID || access.libraryRoles[id] != "") && access.tokenAllowsScope("library", "", id) {
				librarySet[id] = true
			}
		}
	}
	allowed := map[string]bool{}
	for id, item := range s.memories.state.Items {
		if item.Status != status || !access.canRead(item) || subtree != nil && !subtree[id] {
			continue
		}
		inGlobal := includeGlobal && item.Scope == "global" && item.OwnerID == access.userID && access.tokenAllowsScope("global", "")
		inProject := item.Scope == "project" && projectSet[item.ProjectID] && access.roles[item.ProjectID] != ""
		inLibrary := item.Scope == "library" && librarySet[item.LibraryID]
		subtreeScope := subtree != nil && input.ProjectID == "" && input.LibraryID == "" && !input.AllProjects && item.Scope != "global"
		if !inGlobal && !inProject && !inLibrary && !subtreeScope {
			continue
		}
		if len(tags) > 0 {
			missingTag := false
			for _, tag := range tags {
				if !memoryHasTag(item.Tags, tag) {
					missingTag = true
					break
				}
			}
			if missingTag {
				continue
			}
		}
		allowed[id] = true
	}
	scored := s.memories.index.score(queryText, allowed, s.memories.content)
	sort.Slice(scored, func(i, j int) bool {
		if scored[i].Score != scored[j].Score {
			return scored[i].Score > scored[j].Score
		}
		left, right := s.memories.state.Items[scored[i].ID], s.memories.state.Items[scored[j].ID]
		return memoryItemLess(left.Pinned, right.Pinned, left.SortOrder, right.SortOrder, left.UpdatedAt, right.UpdatedAt, left.ID, right.ID)
	})
	total := len(scored)
	truncated := false
	if len(scored) > limit {
		// Truncate to the requested candidates first: snippets are only generated
		// for entries the caller will actually receive.
		scored = scored[:limit]
		truncated = true
	}
	hits := make([]MemorySearchHit, 0, len(scored))
	for _, result := range scored {
		item := s.memories.state.Items[result.ID]
		hits = append(hits, MemorySearchHit{Item: view.summary(item, false), Score: result.Score, Snippet: memorySnippet(s.memories.content[result.ID], queryText), MatchedBy: result.MatchedBy})
	}
	selected := []MemorySearchHit{}
	response := map[string]any{"hits": selected, "totalMatched": total, "truncated": truncated}
	if input.ExpandLinks == 1 {
		response["related"] = []MemoryRelatedHit{}
	}
	for _, hit := range hits {
		response["hits"] = append(selected, hit)
		if memoryJSONSize(response) > budget {
			response["hits"] = selected
			truncated = true
			break
		}
		selected = append(selected, hit)
	}
	response["hits"] = selected
	if input.ExpandLinks == 1 {
		related, cut := view.relatedHits(selected, budget-memoryJSONSize(response))
		response["related"] = related
		truncated = truncated || cut
	}
	response["truncated"] = truncated
	return response, nil
}

func (s *Server) memoryItemPayload(access *memoryAccess, id, section string, includeSources bool) (any, error) {
	item, ok := s.memories.state.Items[id]
	if !safeID(id) || !ok || !access.canRead(item) {
		return nil, missing()
	}
	detail := s.memories.graphView(access).detail(item, s.memories.content[id], includeSources)
	response := map[string]any{"item": detail}
	if section != "" {
		var matched bool
		detail.Content, matched = extractMemorySection(detail.Content, section)
		response["item"], response["section"], response["sectionMatched"] = detail, section, matched
	}
	if excess := memoryJSONSize(response) - memoryReadBudgetDef; excess > 0 {
		excess = trimMemoryReadDetail(excess, &detail)
		response["item"] = detail
		if excess > 0 && section != "" {
			// A long selector can consume the remaining budget when echoed.
			// Match the full selector and shorten only its echo.
			response["section"] = memoryMarkdownField(section)
			excess = memoryJSONSize(response) - memoryReadBudgetDef
		}
		if excess > 0 {
			return nil, problem(500, "MEMORY_READ_TOO_LARGE", "The memory item exceeds the single-item read budget.")
		}
	}
	return response, nil
}

func (s *Server) memoryReadPayload(access *memoryAccess, ids []string, budget int, section string, includeSources bool) (any, error) {
	if len(ids) == 0 || len(ids) > memoryMaxBatchIDs {
		return nil, invalid("Select 1..10 memory item ids.")
	}
	if section != "" && len(ids) != 1 {
		return nil, invalid("section requires exactly one memory item id.")
	}
	seen := map[string]bool{}
	for _, id := range ids {
		if !safeID(id) || !strings.HasPrefix(id, "mem_") {
			return nil, invalid("Memory item ids must look like mem_<hex>.")
		}
		if seen[id] {
			return nil, invalid("Memory item ids must be unique.")
		}
		seen[id] = true
	}
	details := []MemoryItemDetail{}
	missingIDs := []string{}
	view := s.memories.graphView(access)
	sectionMatched := false
	truncated := false
	for _, id := range ids {
		item, ok := s.memories.state.Items[id]
		if !ok || !access.canRead(item) {
			missingIDs = append(missingIDs, id)
			continue
		}
		detail := view.detail(item, s.memories.content[id], includeSources)
		if section != "" {
			detail.Content, sectionMatched = extractMemorySection(detail.Content, section)
		}
		truncated = truncated || len(detail.Children) < detail.ChildCount || len(detail.Backlinks) < detail.BacklinkCount
		details = append(details, detail)
	}
	response := map[string]any{"items": details, "missingIds": missingIDs, "truncated": truncated}
	if section != "" {
		response["section"], response["sectionMatched"] = section, sectionMatched
		if memoryJSONSize(map[string]any{"items": []MemoryItemDetail{}, "missingIds": []string{}, "truncated": true, "section": section, "sectionMatched": sectionMatched}) > budget {
			return nil, invalid("section is too long for budgetBytes.")
		}
	}
	excess := memoryJSONSize(response) - budget
	if excess <= 0 {
		return response, nil
	}
	if !truncated {
		excess-- // "true" is one byte shorter than "false".
	}
	response["truncated"] = true
	for excess > 0 && len(missingIDs) > 0 {
		last := len(missingIDs) - 1
		excess -= memoryJSONSize(missingIDs[last])
		if last > 0 {
			excess--
		}
		missingIDs = missingIDs[:last]
	}
	// Keep full bodies and counts. Trim optional graph data from the last
	// requested items first so earlier results retain more context.
	for i := len(details) - 1; i >= 0 && excess > 0; i-- {
		excess = trimMemoryReadDetail(excess, &details[i])
	}
	for excess > 0 && len(details) > 0 {
		last := len(details) - 1
		excess -= memoryJSONSize(details[last])
		if last > 0 {
			excess--
		}
		details = details[:last]
	}
	response["items"], response["missingIds"] = details, missingIDs
	return response, nil
}

func trimMemoryReadDetail(excess int, detail *MemoryItemDetail) int {
	excess = trimMemoryReadArray(excess, "backlinks", &detail.Backlinks)
	excess = trimMemoryReadArray(excess, "children", &detail.Children)
	excess = trimMemoryReadArray(excess, "links", &detail.Links)
	excess = trimMemoryReadArray(excess, "headings", &detail.Headings)
	excess = trimMemoryReadArray(excess, "ancestors", &detail.Ancestors)
	return trimMemoryReadArray(excess, "sources", &detail.Sources)
}

func trimMemoryReadArray[T any](excess int, key string, field *[]T) int {
	if excess <= 0 || len(*field) == 0 {
		return excess
	}
	// omitempty removes the array and its field name, colon and comma.
	excess -= memoryJSONSize(*field) + len(key) + len(`,"":`)
	*field = nil
	return excess
}

func (s *Server) memoryHistoryPayload(access *memoryAccess, id string) (any, error) {
	item, ok := s.memories.state.Items[id]
	if !safeID(id) || !ok || !access.canRead(item) {
		return nil, missing()
	}
	revisions := make([]MemoryRevision, 0, len(item.History))
	for _, revision := range item.History {
		content, err := s.memories.readBlob(revision.BlobID, revision.Size, revision.Hash)
		if err != nil {
			return nil, problem(500, "MEMORY_CONTENT_UNAVAILABLE", "A historical memory revision is unavailable; restore the original owner secret and a matching private backup.")
		}
		revisions = append(revisions, memoryRevisionDTO(revision, string(content)))
	}
	return map[string]any{"revisions": revisions}, nil
}

type memorySaveInput struct {
	LibraryID       string             `json:"libraryId,omitempty"`
	Scope           string             `json:"scope,omitempty"`
	ProjectID       string             `json:"projectId,omitempty"`
	ID              string             `json:"id,omitempty"`
	ExpectedVersion int                `json:"expectedVersion,omitempty"`
	Title           string             `json:"title"`
	Summary         string             `json:"summary"`
	Tags            []string           `json:"tags,omitempty"`
	Content         string             `json:"content"`
	Status          string             `json:"status,omitempty"`
	Pinned          *bool              `json:"pinned,omitempty"`
	ParentID        *string            `json:"parentId,omitempty"`
	SortOrder       *int               `json:"sortOrder,omitempty"`
	Aliases         *[]string          `json:"aliases,omitempty"`
	Sources         *[]MemorySourceRef `json:"sources,omitempty"`
	SourceSessionID string             `json:"sourceSessionId,omitempty"`
}

func (s *Server) memoryValidateSourceSession(access *memoryAccess, sessionID string) error {
	if sessionID == "" {
		return nil
	}
	if access.runtimeSessionID != "" {
		s.store.mu.Lock()
		record := s.store.state.Sessions[sessionID]
		allowed := record != nil && (record.Session.ProjectID != "" && access.tokenAllowsScope("project", record.Session.ProjectID) || record.Session.ProjectID == "" && len(access.token.Token.ProjectIDs) == 0 && record.Session.OwnerID == access.userID)
		s.store.mu.Unlock()
		if !allowed {
			return missing()
		}
	}
	if !safeID(sessionID) || !s.memorySessionReadable(access.userID, sessionID) {
		return missing()
	}
	return nil
}

func (s *Server) memorySave(m *memoryMutation, access *memoryAccess, input memorySaveInput) (int, any, error) {
	limits := m.store.limits
	title, err := memoryTitle(input.Title)
	if err != nil {
		return 0, nil, err
	}
	summary, err := memorySummaryText(input.Summary)
	if err != nil {
		return 0, nil, err
	}
	tags, err := memoryTags(input.Tags)
	if err != nil {
		return 0, nil, err
	}
	content, err := memoryContent(input.Content, limits.MaxContentBytes)
	if err != nil {
		return 0, nil, err
	}
	now := s.now().UTC()
	updating := input.ID != ""
	var current memoryItemRecord
	currentContent := ""
	if updating {
		var ok bool
		current, ok = m.next.Items[input.ID]
		if !safeID(input.ID) || !ok || !access.canRead(current) {
			return 0, nil, missing()
		}
		if err := memoryExpectedVersion(input.ExpectedVersion); err != nil {
			return 0, nil, err
		}
		if current.Version != input.ExpectedVersion {
			return 0, nil, memoryVersionConflict()
		}
		if err := access.canModify(current, false); err != nil {
			return 0, nil, err
		}
		if input.Scope == "" {
			input.Scope = current.Scope
		}
		if input.ProjectID == "" {
			input.ProjectID = current.ProjectID
		}
		if input.LibraryID == "" {
			input.LibraryID = current.LibraryID
		}
		if input.Scope != current.Scope || input.ProjectID != current.ProjectID || input.LibraryID != current.LibraryID {
			return 0, nil, invalid("A memory item cannot move between scopes or projects.")
		}
		currentContent = m.content[input.ID]
	} else {
		if input.Scope == "" && input.LibraryID != "" {
			input.Scope = "library"
		}
		if input.Scope == "" && input.ProjectID != "" {
			input.Scope = "project"
		}
		if err := memoryScope(input.Scope, input.ProjectID, input.LibraryID); err != nil {
			return 0, nil, err
		}
		if err := access.canCreate(input.Scope, input.ProjectID, input.LibraryID); err != nil {
			return 0, nil, err
		}
	}
	status := input.Status
	if status == "" {
		if updating {
			status = current.Status
		} else {
			status = "active"
		}
	}
	if !memoryStatus(status) {
		return 0, nil, invalid("status must be active or archived.")
	}
	if updating && status == "archived" && current.Status != "archived" {
		// Moving an item into "archived" through an update is the same operation as
		// memory_delete, so it must clear the same delete capability gate.
		if err := access.canDelete(current, false); err != nil {
			return 0, nil, err
		}
	}
	pinned := false
	if updating {
		pinned = current.Pinned
	}
	if input.Pinned != nil {
		pinned = *input.Pinned
	}
	parentID, sortOrder, aliases, sources := current.ParentID, current.SortOrder, current.Aliases, current.Sources
	if input.ParentID != nil {
		parentID = *input.ParentID
	}
	if input.SortOrder != nil {
		if err := validateMemorySortOrder(*input.SortOrder); err != nil {
			return 0, nil, err
		}
		sortOrder = *input.SortOrder
	}
	if input.Aliases != nil {
		aliases, err = memoryAliases(*input.Aliases)
		if err != nil {
			return 0, nil, err
		}
	}
	if input.Sources != nil {
		sources, err = memorySources(*input.Sources)
		if err != nil {
			return 0, nil, err
		}
	}
	if !updating {
		if len(m.next.Items) >= limits.MaxTotalItems {
			return 0, nil, problem(507, "MEMORY_QUOTA", "Shared memory reached the total item limit; archive or delete unused items.")
		}
		partition := memoryScopeKey(input.Scope, input.ProjectID, access.userID, input.LibraryID)
		count := 0
		for _, item := range m.next.Items {
			if memoryScopeKey(item.Scope, item.ProjectID, item.OwnerID, item.LibraryID) == partition {
				count++
			}
		}
		if count >= limits.MaxItemsPerScope {
			return 0, nil, problem(507, "MEMORY_QUOTA", "This memory scope reached its item limit; archive or delete unused items.")
		}
		id, err := newID("mem_")
		if err != nil {
			return 0, nil, err
		}
		record := memoryItemRecord{
			ID: id, Scope: input.Scope, ProjectID: input.ProjectID, LibraryID: input.LibraryID, OwnerID: access.userID, Status: status,
			Title: title, Summary: summary, Tags: tags, Pinned: pinned, Version: 1,
			ParentID: parentID, SortOrder: sortOrder, Aliases: aliases, Sources: sources, SourceSessionID: input.SourceSessionID,
			CreatedBy: access.userID, UpdatedBy: access.userID, CreatedAt: now, UpdatedAt: now,
		}
		if err := validateMemoryAncestry(m.next.Items, record); err != nil {
			return 0, nil, err
		}
		record.BlobID, record.Hash, record.Size, err = m.writeContent(content)
		if err != nil {
			return 0, nil, err
		}
		m.next.Items[id] = record
		m.content[id] = content
		m.activity = memoryActivity("created", record)
		m.action, m.scope, m.projectID, m.itemID = memoryActionItemCreate, record.Scope, record.ProjectID, id
		return 201, map[string]any{"item": memoryDetail(record, content, true)}, nil
	}
	versioned := current.Title != title || current.Summary != summary || !tagsEqual(current.Tags, tags) || !sourcesEqual(current.Sources, sources) || currentContent != content || current.Status != status
	metadata := current.Pinned != pinned || current.ParentID != parentID || current.SortOrder != sortOrder || !tagsEqual(current.Aliases, aliases)
	if !versioned && !metadata {
		m.action, m.scope, m.projectID, m.itemID = memoryActionItemUpdate, current.Scope, current.ProjectID, current.ID
		return 200, map[string]any{"item": memoryDetail(current, currentContent, true)}, nil
	}
	if current.ParentID != parentID {
		current.ParentID = parentID
		m.next.Items[current.ID] = current
		for id := range m.store.graph.descendants(current.ID) {
			if err := validateMemoryAncestry(m.next.Items, m.next.Items[id]); err != nil {
				return 0, nil, err
			}
		}
	}
	if versioned {
		snapshot := memoryRevisionRecord{Version: current.Version, Title: current.Title, Summary: current.Summary, Tags: current.Tags, Sources: cloneMemorySources(current.Sources), Size: current.Size, BlobID: current.BlobID, Hash: current.Hash, UpdatedBy: current.UpdatedBy, SavedAt: now}
		current.History = append([]memoryRevisionRecord{snapshot}, current.History...)
		m.trimHistory(&current)
	}
	if current.Version >= 1<<53-1 {
		return 0, nil, memoryVersionConflict()
	}
	// Any editable field change, including a pinned-only flip, advances the version
	// so compare-and-swap stays meaningful; only body/revision fields snapshot.
	current.Version++
	if currentContent != content {
		blobID, hash, size, err := m.writeContent(content)
		if err != nil {
			return 0, nil, err
		}
		current.BlobID, current.Hash, current.Size = blobID, hash, size
		m.content[input.ID] = content
	}
	current.Title, current.Summary, current.Tags = title, summary, tags
	action := "updated"
	if status == "archived" && current.Status != "archived" {
		action = "deleted"
	}
	current.Status, current.Pinned = status, pinned
	current.SortOrder, current.Aliases, current.Sources = sortOrder, aliases, sources
	current.UpdatedBy, current.UpdatedAt = access.userID, now
	m.next.Items[input.ID] = current
	m.activity = memoryActivity(action, current)
	m.action, m.scope, m.projectID, m.itemID = memoryActionItemUpdate, current.Scope, current.ProjectID, current.ID
	return 200, map[string]any{"item": memoryDetail(current, content, true)}, nil
}

func (s *Server) memoryRestore(m *memoryMutation, access *memoryAccess, id string, expectedVersion, targetVersion int) (int, any, error) {
	if err := memoryExpectedVersion(expectedVersion); err != nil {
		return 0, nil, err
	}
	if targetVersion < 1 {
		return 0, nil, invalid("targetVersion must reference a retained history revision.")
	}
	current, ok := m.next.Items[id]
	if !safeID(id) || !ok || !access.canRead(current) {
		return 0, nil, missing()
	}
	if current.Version != expectedVersion {
		return 0, nil, memoryVersionConflict()
	}
	if err := access.canModify(current, false); err != nil {
		return 0, nil, err
	}
	var target *memoryRevisionRecord
	for index := range current.History {
		if current.History[index].Version == targetVersion {
			target = &current.History[index]
			break
		}
	}
	if target == nil {
		return 0, nil, invalid("targetVersion is not retained in this item's history.")
	}
	content, err := m.store.readBlob(target.BlobID, target.Size, target.Hash)
	if err != nil {
		return 0, nil, problem(500, "MEMORY_CONTENT_UNAVAILABLE", "That historical memory revision is unavailable; restore the original owner secret and a matching private backup.")
	}
	now := s.now().UTC()
	snapshot := memoryRevisionRecord{Version: current.Version, Title: current.Title, Summary: current.Summary, Tags: current.Tags, Sources: cloneMemorySources(current.Sources), Size: current.Size, BlobID: current.BlobID, Hash: current.Hash, UpdatedBy: current.UpdatedBy, SavedAt: now}
	history := append([]memoryRevisionRecord{snapshot}, current.History...)
	blobID, hash, size, err := m.writeContent(string(content))
	if err != nil {
		return 0, nil, err
	}
	current.Version++
	current.Title, current.Summary, current.Tags, current.Sources = target.Title, target.Summary, target.Tags, cloneMemorySources(target.Sources)
	current.Size, current.BlobID, current.Hash = size, blobID, hash
	current.UpdatedBy, current.UpdatedAt = access.userID, now
	current.History = history
	m.trimHistory(&current)
	m.next.Items[id] = current
	m.content[id] = string(content)
	m.activity = memoryActivity("updated", current)
	m.action, m.scope, m.projectID, m.itemID = memoryActionItemRestore, current.Scope, current.ProjectID, id
	return 200, map[string]any{"item": memoryDetail(current, string(content), true)}, nil
}

func (s *Server) memoryDelete(m *memoryMutation, access *memoryAccess, id string, expectedVersion int, permanent bool) (int, any, error) {
	if err := memoryExpectedVersion(expectedVersion); err != nil {
		return 0, nil, err
	}
	item, ok := m.next.Items[id]
	if !safeID(id) || !ok || !access.canRead(item) {
		return 0, nil, missing()
	}
	if item.Version != expectedVersion {
		return 0, nil, memoryVersionConflict()
	}
	if err := access.canDelete(item, permanent); err != nil {
		return 0, nil, err
	}
	m.scope, m.projectID, m.itemID = item.Scope, item.ProjectID, item.ID
	if permanent {
		now := s.now().UTC()
		m.activity = memoryActivity("deleted", item)
		for _, childID := range m.store.graph.children[id] {
			child := m.next.Items[childID]
			child.ParentID = item.ParentID
			if child.Version < 1<<53-1 {
				child.Version++
			}
			child.UpdatedBy, child.UpdatedAt = access.userID, now
			m.next.Items[childID] = child
		}
		delete(m.next.Items, id)
		delete(m.content, id)
		m.retired = append(m.retired, item.BlobID)
		for _, revision := range item.History {
			m.retired = append(m.retired, revision.BlobID)
		}
		// Drop every receipt that could replay the deleted body back to any caller.
		for key, replay := range m.next.Replays {
			if replay.ItemID == id {
				delete(m.next.Replays, key)
			}
		}
		// The confirmation receipt must not reference the removed item, otherwise it
		// would violate the "no receipt points at a permanently deleted item"
		// invariant and could never be re-authorized.
		m.itemID = ""
		m.action = memoryActionItemDelete
		return 200, map[string]any{"ok": true, "archived": false}, nil
	}
	m.action = memoryActionItemArchive
	if item.Status == "archived" {
		return 200, map[string]any{"ok": true, "archived": true, "item": memorySummary(item)}, nil
	}
	now := s.now().UTC()
	snapshot := memoryRevisionRecord{Version: item.Version, Title: item.Title, Summary: item.Summary, Tags: item.Tags, Size: item.Size, BlobID: item.BlobID, Hash: item.Hash, UpdatedBy: item.UpdatedBy, SavedAt: now}
	item.History = append([]memoryRevisionRecord{snapshot}, item.History...)
	m.trimHistory(&item)
	item.Version++
	item.Status, item.UpdatedBy, item.UpdatedAt = "archived", access.userID, now
	m.next.Items[id] = item
	m.activity = memoryActivity("deleted", item)
	return 200, map[string]any{"ok": true, "archived": true, "item": memorySummary(item)}, nil
}

type memoryTokenInput struct {
	Name          string   `json:"name"`
	Mode          string   `json:"mode"`
	Scopes        []string `json:"scopes,omitempty"`
	AllowDelete   bool     `json:"allowDelete,omitempty"`
	AllScopes     bool     `json:"allScopes,omitempty"`
	IncludeGlobal *bool    `json:"includeGlobal,omitempty"`
	ProjectIDs    []string `json:"projectIds,omitempty"`
}

func (s *Server) memoryTokensPayload(access *memoryAccess) (any, error) {
	tokens := []MemoryToken{}
	for _, record := range s.memories.state.Tokens {
		if record.OwnerID != access.userID {
			continue
		}
		tokens = append(tokens, memoryTokenDTO(record.Token))
	}
	sort.Slice(tokens, func(i, j int) bool {
		if !tokens[i].CreatedAt.Equal(tokens[j].CreatedAt) {
			return tokens[i].CreatedAt.After(tokens[j].CreatedAt)
		}
		return tokens[i].ID < tokens[j].ID
	})
	return map[string]any{"tokens": tokens, "limits": s.memories.limits}, nil
}

func memoryTokenDTO(token MemoryToken) MemoryToken {
	if token.ProjectIDs == nil {
		token.ProjectIDs = []string{}
	}
	return token
}

func (s *Server) memoryCreateToken(m *memoryMutation, access *memoryAccess, input memoryTokenInput) (int, any, error) {
	if !label(input.Name, 128) || strings.TrimSpace(input.Name) != input.Name {
		return 0, nil, invalid("A memory token name of at most 128 characters is required.")
	}
	includeGlobal := true
	if input.IncludeGlobal != nil {
		includeGlobal = *input.IncludeGlobal
	}
	projectIDs := []string{}
	seen := map[string]bool{}
	for _, projectID := range input.ProjectIDs {
		if !safeID(projectID) || access.roles[projectID] == "" {
			return 0, nil, invalid("Token projectIds must reference projects you belong to.")
		}
		if seen[projectID] {
			continue
		}
		seen[projectID] = true
		projectIDs = append(projectIDs, projectID)
	}
	if len(projectIDs) > memoryTokenMaxScopes {
		return 0, nil, invalid("A memory token may reference at most 100 projects.")
	}
	// A token legitimately needs no project allowlist entry when it either grants
	// every project (allScopes) or includes the owner's global memory.
	if !input.AllScopes && !includeGlobal && len(projectIDs) == 0 {
		return 0, nil, invalid("A memory token needs at least one readable scope: set allScopes, includeGlobal or projectIds.")
	}
	now := s.now().UTC()
	m.store.pruneRevokedTokens(&m.next, access.userID, now)
	active := 0
	for _, record := range m.next.Tokens {
		if record.OwnerID == access.userID && record.Token.RevokedAt == nil {
			active++
		}
	}
	if active >= m.store.limits.MaxTokensPerUser {
		return 0, nil, problem(507, "MEMORY_QUOTA", "This account reached the memory token limit; revoke an unused token first.")
	}
	id, err := newID("memtok_")
	if err != nil {
		return 0, nil, err
	}
	secret, err := newID("amem_")
	if err != nil {
		return 0, nil, err
	}
	token := MemoryToken{ID: id, Name: input.Name, Prefix: secret[:memoryTokenPrefixLength], Mode: input.Mode, Scopes: input.Scopes, AllowDelete: input.AllowDelete, AllScopes: input.AllScopes, IncludeGlobal: includeGlobal, ProjectIDs: projectIDs, CreatedAt: now}
	m.next.Tokens[id] = memoryTokenRecord{Token: token, OwnerID: access.userID, Hash: digest([]byte(secret))}
	m.action, m.tokenID = memoryActionTokenCreate, id
	return 201, map[string]any{"token": memoryTokenDTO(token), "secret": secret}, nil
}

func (s *Server) memoryRevokeToken(m *memoryMutation, access *memoryAccess, id string) (int, any, error) {
	record, ok := m.next.Tokens[id]
	if !safeID(id) || !ok || record.OwnerID != access.userID {
		return 0, nil, missing()
	}
	now := s.now().UTC()
	if record.Token.RevokedAt == nil {
		record.Token.RevokedAt = &now
		m.next.Tokens[id] = record
	}
	// A revoked token must not be able to replay its creation response (which
	// carries the plaintext secret) or any other receipt it produced.
	for key, replay := range m.next.Replays {
		if replay.TokenID == id || replay.ActorKey == "token:"+id {
			delete(m.next.Replays, key)
		}
	}
	m.store.pruneRevokedTokens(&m.next, access.userID, now)
	m.action, m.tokenID = memoryActionTokenRevoke, id
	return 200, map[string]any{"token": memoryTokenDTO(record.Token)}, nil
}
