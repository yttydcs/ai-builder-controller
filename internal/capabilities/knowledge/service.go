package knowledge

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/jackc/pgx/v5"
)

const (
	MemoryIndexBudgetMin = 1024
	MemoryIndexBudgetMax = 65536
	MemoryReadBudgetMin  = 1024
	MemoryReadBudgetMax  = 1048576
	MemoryReadBudgetDef  = 524288
	MemoryListLimitMax   = 200
	MemorySearchLimitMax = 200
	MemoryTokenMaxScopes = 100
)

// Access is the per-request authorization snapshot. It is built from a
// short Controller-state lock and then used while holding only the memory lock.
// generation records the live Project membership revision the snapshot saw so a
// membership change between snapshot and commit can be detected and refreshed.
type Access struct {
	Verify             func() error
	RuntimeSessionID   string
	RuntimeScriptToken string
	UserID             string
	Cookie             bool
	Token              *TokenRecord
	ProjectLibraries   map[string][]string
	LibraryRoles       map[string]string
	Roles              map[string]string
	Names              map[string]string
	Generation         uint64
}

func (a *Access) tokenAllowsScope(scope, projectID string, libraryIDs ...string) bool {
	libraryID := LibraryID(libraryIDs)
	if a.Token == nil {
		return true
	}
	token := a.Token.Token
	if scope == "global" {
		return token.IncludeGlobal || token.AllScopes
	}
	if token.AllScopes {
		return true
	}
	for _, id := range token.ProjectIDs {
		if scope == "library" {
			for _, bound := range a.ProjectLibraries[id] {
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
func (a *Access) capabilities(scope, projectID string, libraryIDs ...string) (canWrite, canDelete bool) {
	if scope == "global" {
		canWrite, canDelete = a.RuntimeSessionID == "", a.RuntimeSessionID == ""
	} else {
		role := a.scopeRole(scope, projectID, LibraryID(libraryIDs))
		canWrite, canDelete = editable(role), role == "owner"
	}
	if a.Token != nil {
		if a.Token.Token.Mode == "read" {
			return false, false
		}
		if !a.Token.Token.AllowDelete {
			canDelete = false
		}
	}
	return canWrite, canDelete
}

func (a *Access) canRead(item ItemRecord) bool {
	if !a.tokenAllowsScope(item.Scope, item.ProjectID, item.LibraryID) {
		return false
	}
	if item.Scope == "global" {
		return item.OwnerID == a.UserID
	}
	return a.scopeRole(item.Scope, item.ProjectID, item.LibraryID) != ""
}

// explicitScope validates a scope named directly in a list/index/search body.
func (a *Access) explicitScope(scope, projectID string, libraryIDs ...string) error {
	libraryID := LibraryID(libraryIDs)
	if !a.tokenAllowsScope(scope, projectID, libraryID) {
		return ScopeDenied()
	}
	if scope != "global" && a.scopeRole(scope, projectID, libraryID) == "" {
		return missing()
	}
	return nil
}

func (a *Access) CanCreate(scope, projectID string, libraryIDs ...string) error {
	libraryID := LibraryID(libraryIDs)
	if a.RuntimeSessionID != "" && scope == "global" {
		return memoryTokenReadOnly()
	}
	if err := a.explicitScope(scope, projectID, libraryID); err != nil {
		return err
	}
	if scope != "global" && !editable(a.scopeRole(scope, projectID, libraryID)) {
		return memoryReadOnlyProject()
	}
	if a.Token != nil && a.Token.Token.Mode == "read" {
		return memoryTokenReadOnly()
	}
	return nil
}

func (a *Access) canModify(item ItemRecord, permanent bool) error {
	if a.RuntimeSessionID != "" && item.Scope == "global" {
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
	if a.Token != nil {
		token := a.Token.Token
		if token.Mode == "read" {
			return memoryTokenReadOnly()
		}
	}
	return nil
}

func (a *Access) canDelete(item ItemRecord, permanent bool) error {
	if err := a.canModify(item, permanent); err != nil {
		return err
	}
	if a.Token != nil && !a.Token.Token.AllowDelete {
		return memoryTokenDeleteDenied()
	}
	return nil
}

// Guarded runs fn while holding authFence.RLock and memories.mu. Because
// Controller membership changes acquire authFence.Lock before mutating state
// and bumping authGeneration, no membership removal can interleave between the
// generation check and the memory commit. Controller snapshots precede the
// guarded memory section; nothing holding memories.mu acquires store.mu.
func Guarded[T any](s *Service, access *Access, fn func(a *Access) (T, error)) (T, error) {
	var zero T
	if access.Verify != nil {
		if err := access.Verify(); err != nil {
			return zero, err
		}
	}
	current := access
	for attempt := 0; attempt < 3; attempt++ {
		s.control.Fence.RLock()
		if current.RuntimeSessionID != "" {
			var err error
			current, err = s.control.Refresh(current)
			if err != nil {
				s.control.Fence.RUnlock()
				return zero, err
			}
		}
		s.memories.mu.Lock()
		if err := s.memoryRevalidateLocked(current); err != nil {
			s.memories.mu.Unlock()
			s.control.Fence.RUnlock()
			return zero, err
		}
		if current.Generation == s.control.Generation() {
			current.refreshLibraryRoles(s.memories.state.Libraries)
			value, err := fn(current)
			s.memories.mu.Unlock()
			s.control.Fence.RUnlock()
			return value, err
		}
		s.memories.mu.Unlock()
		s.control.Fence.RUnlock()
		refreshed, err := s.control.Refresh(current)
		if err != nil {
			return zero, err
		}
		current = refreshed
	}
	return zero, conflict("Memory permissions changed while this request was running; retry it.")
}

// memoryRevalidateLocked re-checks the live credential while the memory lock is
// held, so a revocation committed before this point can never be bypassed.
func (s *Service) memoryRevalidateLocked(a *Access) error {
	if a.RuntimeSessionID != "" {
		return nil
	}
	if a.Token == nil || a.Verify != nil {
		return nil
	}
	record, ok := s.memories.state.Tokens[a.Token.Token.ID]
	if !ok || record.Token.RevokedAt != nil {
		return Unauthorized()
	}
	return nil
}

// Mutation stages a full manifest revision. Nothing is committed until
// commit(), so a failed write never desynchronizes memory from disk.
type Mutation struct {
	store   *memoryStore
	next    memoryState
	content map[string]string
	staged  []string
	retired []string
	// Receipt metadata describing what this mutation did. Replays are
	// re-authorized from it, so a receipt can never outlive its permission.
	action     string
	scope      string
	projectID  string
	libraryID  string
	itemID     string
	tokenID    string
	activity   *contract.ResourceActivity
	receiptKey string
	receipt    *Receipt
	purge      []map[string]string
}

func (s *Service) newMemoryMutation() *Mutation {
	return &Mutation{store: s.memories, next: cloneMemoryState(s.memories.state), content: cloneMemoryContent(s.memories.content)}
}

func (m *Mutation) writeContent(content string) (string, string, int, error) {
	raw := []byte(content)
	id, err := m.store.writeBlob(raw)
	if err != nil {
		return "", "", 0, err
	}
	m.staged = append(m.staged, id)
	return id, digest(raw), len(raw), nil
}

func (m *Mutation) trimHistory(item *ItemRecord) {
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
func (m *Mutation) abort() {
	m.store.removeUnreferenced(append(append([]string(nil), m.staged...), m.retired...)...)
}

func (m *Mutation) commit() error {
	if err := m.store.saveMutation(m.next, m.content, m.commitReceipts); err != nil {
		m.store.removeUnreferenced(m.staged...)
		return err
	}
	m.store.removeUnreferenced(m.retired...)
	return nil
}

// memoryWritten carries the committed HTTP status and serialized body of a
// mutation out of the guarded section.
type memoryWritten struct {
	status   int
	body     []byte
	activity *contract.ResourceActivity
}

// memoryReplayKey scopes an idempotency receipt to a single credential, so a
// restricted token can never replay a cookie response or another token's
// response, even when both reuse the same Idempotency-Key.
func memoryReplayKey(a *Access, key string) (replayKey, actorKey string) {
	if key == "" {
		return "", ""
	}
	actorKey = "Cookie:" + a.UserID
	if a.Token != nil {
		actorKey = "Token:" + a.Token.Token.ID
	}
	return actorKey + ":" + key, actorKey
}

// memoryAuthorizeReplay re-authorizes a stored receipt against the caller's live
// permissions before the sealed body is decrypted. It must run under memories.mu.
func (s *Service) memoryAuthorizeReplay(a *Access, replay Receipt) error {
	switch replay.Action {
	case memoryActionLibraryCreate, memoryActionLibraryUpdate, memoryActionLibraryDelete:
		if !a.Cookie {
			return AccountRequired("Memory library management requires an account sign-in.")
		}
		if replay.Action == memoryActionLibraryDelete {
			return nil
		}
		lib, ok := s.memories.state.Libraries[replay.LibraryID]
		if !ok || lib.OwnerID != a.UserID {
			return missing()
		}
		return nil
	case MemoryActionTokenCreate, MemoryActionTokenRevoke:
		if a.Token != nil {
			return AccountRequired("Memory access tokens cannot manage memory tokens or libraries; sign in with your account.")
		}
		record, ok := s.memories.state.Tokens[replay.TokenID]
		if !ok || record.OwnerID != a.UserID {
			if replay.Action == MemoryActionTokenCreate {
				return problem(409, "TOKEN_REVOKED", "That memory token no longer exists, so its creation response cannot be replayed.")
			}
			return missing()
		}
		if replay.Action == MemoryActionTokenCreate && record.Token.RevokedAt != nil {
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
		return a.CanCreate(item.Scope, item.ProjectID, item.LibraryID)
	case memoryActionItemUpdate, memoryActionItemRestore:
		return a.canModify(item, false)
	case memoryActionItemArchive:
		return a.canDelete(item, false)
	case memoryActionItemDelete:
		return a.canDelete(item, true)
	}
	return nil
}

// Mutate executes a staged mutation with encrypted replay receipts.
func (s *Service) Mutate(access *Access, ctx context.Context, key, requestHash string, fn func(a *Access, m *Mutation) (int, any, error)) (int, []byte, error) {
	written, err := Guarded(s, access, func(a *Access) (memoryWritten, error) {
		return s.memoryMutateLocked(ctx, a, key, requestHash, fn)
	})
	if err != nil {
		return 0, nil, err
	}
	if written.activity != nil && access.RuntimeScriptToken == "" {
		s.control.PublishActivity(access.RuntimeSessionID, *written.activity)
	}
	return written.status, written.body, nil
}

func (s *Service) memoryReplayResponse(a *Access, replayKey string, replay Receipt) (memoryWritten, error) {
	if err := s.memoryAuthorizeReplay(a, replay); err != nil {
		return memoryWritten{}, err
	}
	body, err := s.memories.openReplay(replayKey, replay.SealedBody)
	if err != nil {
		return memoryWritten{}, problem(500, "REPLAY_UNAVAILABLE", "Saved response cannot be decrypted; preserve the original account secret for retries.")
	}
	if replay.ItemID != "" {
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
				parsed.headings = Headings(result.Item.Content)
				parsed.links = Links(result.Item.Content)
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

func (s *Service) memoryMutateLocked(ctx context.Context, a *Access, key, requestHash string, fn func(a *Access, m *Mutation) (int, any, error)) (memoryWritten, error) {
	now := s.now()
	replayKey, actorKey := memoryReplayKey(a, key)
	if replayKey != "" {
		old, err := s.memories.lookupReplay(ctx, a.UserID, replayKey, requestHash, now)
		if err != nil {
			return memoryWritten{}, err
		}
		if old != nil {
			return s.memoryReplayResponse(a, replayKey, *old)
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
		retention := MemoryReplayRetention
		if m.action == MemoryActionTokenCreate {
			retention = MemoryTokenReplayRetention
		}
		m.receiptKey = replayKey
		m.receipt = &Receipt{
			OwnerID: a.UserID, ActorKey: actorKey, Action: m.action, Scope: m.scope, ProjectID: m.projectID,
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

func (s *Service) memoryMutationDetail(access *Access, payload any) map[string]any {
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

// Apply is the replay-free variant used by MCP tool calls.
func (s *Service) Apply(access *Access, fn func(a *Access, m *Mutation) (int, any, error)) (int, any, error) {
	type applied struct {
		status   int
		payload  any
		activity *contract.ResourceActivity
	}
	value, err := Guarded(s, access, func(a *Access) (applied, error) {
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
	if value.activity != nil && access.RuntimeScriptToken == "" {
		s.control.PublishActivity(access.RuntimeSessionID, *value.activity)
	}
	return value.status, value.payload, nil
}

func Budget(value, min, max, fallback int) (int, error) {
	if value == 0 {
		return fallback, nil
	}
	if value < min || value > max {
		return 0, invalid("budgetBytes must be between 1024 and 65536 for catalogs and searches, and 1024..524288 for memory reads.")
	}
	return value, nil
}

type ListQuery struct {
	LibraryID string `json:"libraryId"`
	Scope     string `json:"scope"`
	ProjectID string `json:"projectId"`
	Status    string `json:"status"`
	Tag       string `json:"tag"`
	Limit     int    `json:"limit"`
	Offset    int    `json:"offset"`
}

func (s *Service) Scopes(access *Access) (any, error) {
	scopes := []MemoryScopeInfo{}
	if access.tokenAllowsScope("global", "") {
		canWrite, canDelete := access.capabilities("global", "")
		info := MemoryScopeInfo{Scope: "global", Name: "全局记忆", Role: "owner", CanWrite: canWrite, CanDelete: canDelete}
		for _, item := range s.memories.state.Items {
			if item.Scope != "global" || item.OwnerID != access.UserID {
				continue
			}
			countMemoryStatus(&info, item.Status)
		}
		scopes = append(scopes, info)
	}
	for _, id := range sortedKeys(access.LibraryRoles) {
		if access.tokenAllowsScope("library", "", id) {
			scopes = append(scopes, s.memoryLibraryScope(access, s.memories.state.Libraries[id]))
		}
	}
	for _, projectID := range sortedKeys(access.Roles) {
		if !access.tokenAllowsScope("project", projectID) {
			continue
		}
		role := access.Roles[projectID]
		canWrite, canDelete := access.capabilities("project", projectID)
		info := MemoryScopeInfo{Scope: "project", ProjectID: projectID, Name: access.Names[projectID], Role: role, CanWrite: canWrite, CanDelete: canDelete}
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

func (s *Service) List(access *Access, query ListQuery) (any, error) {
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

type IndexQuery struct {
	LibraryID     string
	ProjectID     string
	IncludeGlobal bool
	Tag           string
	Limit         int
	Budget        int
}

func (s *Service) Index(access *Access, query IndexQuery) (any, error) {
	if err := RecallTarget(query.ProjectID, query.LibraryID); err != nil {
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
		inLibrary := item.Scope == "library" && (query.LibraryID != "" && item.LibraryID == query.LibraryID || query.ProjectID != "" && ContainsLibrary(access.ProjectLibraries[query.ProjectID], item.LibraryID))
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

type SearchInput struct {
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

func (s *Service) Search(access *Access, input SearchInput) (any, error) {
	if input.ExpandLinks != 0 && input.ExpandLinks != 1 {
		return nil, invalid("expandLinks must be 0 or 1.")
	}
	view := s.memories.graphView(access)
	subtree, err := view.subtree(input.SubtreeID)
	if err != nil {
		return nil, err
	}
	if err := RecallTarget(input.ProjectID, input.LibraryID); err != nil {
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
	if queryText == "" || len([]rune(queryText)) > MemoryMaxQueryRunes {
		return nil, invalid("A search query of 1..500 characters is required.")
	}
	status := input.Status
	if status == "" {
		status = "active"
	}
	if !ValidStatus(status) {
		return nil, invalid("status must be active or archived.")
	}
	limit := input.Limit
	if limit == 0 {
		limit = 10
	}
	if limit < 1 || limit > MemorySearchLimitMax {
		return nil, invalid("limit must be between 1 and 200.")
	}
	budget, err := Budget(input.BudgetBytes, MemoryIndexBudgetMin, MemoryIndexBudgetMax, 32768)
	if err != nil {
		return nil, err
	}
	tags, err := NormalizeTags(input.Tags)
	if err != nil {
		return nil, err
	}
	includeGlobal := true
	if input.IncludeGlobal != nil {
		includeGlobal = *input.IncludeGlobal
	}
	projects := []string{}
	if input.ProjectID != "" {
		if !validID(input.ProjectID) {
			return nil, invalid("projectId must be a safe project identifier.")
		}
		if err := access.explicitScope("project", input.ProjectID); err != nil {
			return nil, err
		}
		projects = append(projects, input.ProjectID)
	} else if input.AllProjects {
		for _, id := range sortedKeys(access.Roles) {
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
		for _, libraryID := range access.ProjectLibraries[id] {
			librarySet[libraryID] = true
		}
	}
	if input.AllProjects {
		for id, lib := range s.memories.state.Libraries {
			if (lib.OwnerID == access.UserID || access.LibraryRoles[id] != "") && access.tokenAllowsScope("library", "", id) {
				librarySet[id] = true
			}
		}
	}
	allowed := map[string]bool{}
	for id, item := range s.memories.state.Items {
		if item.Status != status || !access.canRead(item) || subtree != nil && !subtree[id] {
			continue
		}
		inGlobal := includeGlobal && item.Scope == "global" && item.OwnerID == access.UserID && access.tokenAllowsScope("global", "")
		inProject := item.Scope == "project" && projectSet[item.ProjectID] && access.Roles[item.ProjectID] != ""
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
	scored := s.memories.index.Score(queryText, allowed, s.memories.content)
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
		hits = append(hits, MemorySearchHit{Item: view.summary(item, false), Score: result.Score, Snippet: Snippet(s.memories.content[result.ID], queryText), MatchedBy: result.MatchedBy})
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

func (s *Service) Detail(access *Access, id, section string, includeSources bool) (any, error) {
	item, ok := s.memories.state.Items[id]
	if !validID(id) || !ok || !access.canRead(item) {
		return nil, missing()
	}
	detail := s.memories.graphView(access).detail(item, s.memories.content[id], includeSources)
	response := map[string]any{"item": detail}
	if section != "" {
		var matched bool
		detail.Content, matched = Section(detail.Content, section)
		response["item"], response["section"], response["sectionMatched"] = detail, section, matched
	}
	if excess := memoryJSONSize(response) - MemoryReadBudgetDef; excess > 0 {
		excess = trimMemoryReadDetail(excess, &detail)
		response["item"] = detail
		if excess > 0 && section != "" {
			// A long selector can consume the remaining budget when echoed.
			// Match the full selector and shorten only its echo.
			response["section"] = MarkdownField(section)
			excess = memoryJSONSize(response) - MemoryReadBudgetDef
		}
		if excess > 0 {
			return nil, problem(500, "MEMORY_READ_TOO_LARGE", "The memory item exceeds the single-item read budget.")
		}
	}
	return response, nil
}

func (s *Service) Read(access *Access, ids []string, budget int, section string, includeSources bool) (any, error) {
	if len(ids) == 0 || len(ids) > MemoryMaxBatchIDs {
		return nil, invalid("Select 1..10 memory item ids.")
	}
	if section != "" && len(ids) != 1 {
		return nil, invalid("section requires exactly one memory item id.")
	}
	seen := map[string]bool{}
	for _, id := range ids {
		if !validID(id) || !strings.HasPrefix(id, "mem_") {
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
			detail.Content, sectionMatched = Section(detail.Content, section)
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

func (s *Service) History(access *Access, id string) (any, error) {
	item, ok := s.memories.state.Items[id]
	if !validID(id) || !ok || !access.canRead(item) {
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

type SaveInput struct {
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

func (s *Service) ValidateSourceSession(access *Access, sessionID string) error {
	if sessionID == "" {
		return nil
	}
	ownerID, projectID, allowed := s.control.ReadableSession(access.UserID, sessionID)
	if !allowed {
		return missing()
	}
	if access.RuntimeSessionID != "" {
		if projectID != "" && !access.tokenAllowsScope("project", projectID) ||
			projectID == "" && (len(access.Token.Token.ProjectIDs) != 0 || ownerID != access.UserID) {
			return missing()
		}
	}
	return nil
}

func (s *Service) SaveItem(m *Mutation, access *Access, input SaveInput) (int, any, error) {
	limits := m.store.limits
	title, err := memoryTitle(input.Title)
	if err != nil {
		return 0, nil, err
	}
	summary, err := memorySummaryText(input.Summary)
	if err != nil {
		return 0, nil, err
	}
	tags, err := NormalizeTags(input.Tags)
	if err != nil {
		return 0, nil, err
	}
	content, err := memoryContent(input.Content, limits.MaxContentBytes)
	if err != nil {
		return 0, nil, err
	}
	now := s.now().UTC()
	updating := input.ID != ""
	var current ItemRecord
	currentContent := ""
	if updating {
		var ok bool
		current, ok = m.next.Items[input.ID]
		if !validID(input.ID) || !ok || !access.canRead(current) {
			return 0, nil, missing()
		}
		if err := ExpectedVersion(input.ExpectedVersion); err != nil {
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
		if err := ValidateScope(input.Scope, input.ProjectID, input.LibraryID); err != nil {
			return 0, nil, err
		}
		if err := access.CanCreate(input.Scope, input.ProjectID, input.LibraryID); err != nil {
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
	if !ValidStatus(status) {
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
		if err := ValidateSortOrder(*input.SortOrder); err != nil {
			return 0, nil, err
		}
		sortOrder = *input.SortOrder
	}
	if input.Aliases != nil {
		aliases, err = NormalizeAliases(*input.Aliases)
		if err != nil {
			return 0, nil, err
		}
	}
	if input.Sources != nil {
		sources, err = NormalizeSources(*input.Sources)
		if err != nil {
			return 0, nil, err
		}
	}
	if !updating {
		if len(m.next.Items) >= limits.MaxTotalItems {
			return 0, nil, problem(507, "MEMORY_QUOTA", "Shared memory reached the total item limit; archive or delete unused items.")
		}
		partition := memoryScopeKey(input.Scope, input.ProjectID, access.UserID, input.LibraryID)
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
		record := ItemRecord{
			ID: id, Scope: input.Scope, ProjectID: input.ProjectID, LibraryID: input.LibraryID, OwnerID: access.UserID, Status: status,
			Title: title, Summary: summary, Tags: tags, Pinned: pinned, Version: 1,
			ParentID: parentID, SortOrder: sortOrder, Aliases: aliases, Sources: sources, SourceSessionID: input.SourceSessionID,
			CreatedBy: access.UserID, UpdatedBy: access.UserID, CreatedAt: now, UpdatedAt: now,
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
		snapshot := RevisionRecord{Version: current.Version, Title: current.Title, Summary: current.Summary, Tags: current.Tags, Sources: cloneMemorySources(current.Sources), Size: current.Size, BlobID: current.BlobID, Hash: current.Hash, UpdatedBy: current.UpdatedBy, SavedAt: now}
		current.History = append([]RevisionRecord{snapshot}, current.History...)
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
	current.UpdatedBy, current.UpdatedAt = access.UserID, now
	m.next.Items[input.ID] = current
	m.activity = memoryActivity(action, current)
	m.action, m.scope, m.projectID, m.itemID = memoryActionItemUpdate, current.Scope, current.ProjectID, current.ID
	return 200, map[string]any{"item": memoryDetail(current, content, true)}, nil
}

func (s *Service) RestoreItem(m *Mutation, access *Access, id string, expectedVersion, targetVersion int) (int, any, error) {
	if err := ExpectedVersion(expectedVersion); err != nil {
		return 0, nil, err
	}
	if targetVersion < 1 {
		return 0, nil, invalid("targetVersion must reference a retained history revision.")
	}
	current, ok := m.next.Items[id]
	if !validID(id) || !ok || !access.canRead(current) {
		return 0, nil, missing()
	}
	if current.Version != expectedVersion {
		return 0, nil, memoryVersionConflict()
	}
	if err := access.canModify(current, false); err != nil {
		return 0, nil, err
	}
	var target *RevisionRecord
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
	snapshot := RevisionRecord{Version: current.Version, Title: current.Title, Summary: current.Summary, Tags: current.Tags, Sources: cloneMemorySources(current.Sources), Size: current.Size, BlobID: current.BlobID, Hash: current.Hash, UpdatedBy: current.UpdatedBy, SavedAt: now}
	history := append([]RevisionRecord{snapshot}, current.History...)
	blobID, hash, size, err := m.writeContent(string(content))
	if err != nil {
		return 0, nil, err
	}
	current.Version++
	current.Title, current.Summary, current.Tags, current.Sources = target.Title, target.Summary, target.Tags, cloneMemorySources(target.Sources)
	current.Size, current.BlobID, current.Hash = size, blobID, hash
	current.UpdatedBy, current.UpdatedAt = access.UserID, now
	current.History = history
	m.trimHistory(&current)
	m.next.Items[id] = current
	m.content[id] = string(content)
	m.activity = memoryActivity("updated", current)
	m.action, m.scope, m.projectID, m.itemID = memoryActionItemRestore, current.Scope, current.ProjectID, id
	return 200, map[string]any{"item": memoryDetail(current, string(content), true)}, nil
}

func (s *Service) DeleteItem(m *Mutation, access *Access, id string, expectedVersion int, permanent bool) (int, any, error) {
	if err := ExpectedVersion(expectedVersion); err != nil {
		return 0, nil, err
	}
	item, ok := m.next.Items[id]
	if !validID(id) || !ok || !access.canRead(item) {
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
			child.UpdatedBy, child.UpdatedAt = access.UserID, now
			m.next.Items[childID] = child
		}
		delete(m.next.Items, id)
		delete(m.content, id)
		m.retired = append(m.retired, item.BlobID)
		for _, revision := range item.History {
			m.retired = append(m.retired, revision.BlobID)
		}
		// Drop every receipt that could replay the deleted body back to any caller.
		m.purge = append(m.purge, map[string]string{"itemId": id})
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
	snapshot := RevisionRecord{Version: item.Version, Title: item.Title, Summary: item.Summary, Tags: item.Tags, Size: item.Size, BlobID: item.BlobID, Hash: item.Hash, UpdatedBy: item.UpdatedBy, SavedAt: now}
	item.History = append([]RevisionRecord{snapshot}, item.History...)
	m.trimHistory(&item)
	item.Version++
	item.Status, item.UpdatedBy, item.UpdatedAt = "archived", access.UserID, now
	m.next.Items[id] = item
	m.activity = memoryActivity("deleted", item)
	return 200, map[string]any{"ok": true, "archived": true, "item": memorySummary(item)}, nil
}

type TokenInput struct {
	Name          string   `json:"name"`
	Mode          string   `json:"mode"`
	Scopes        []string `json:"scopes,omitempty"`
	AllowDelete   bool     `json:"allowDelete,omitempty"`
	AllScopes     bool     `json:"allScopes,omitempty"`
	IncludeGlobal *bool    `json:"includeGlobal,omitempty"`
	ProjectIDs    []string `json:"projectIds,omitempty"`
}

func (s *Service) Tokens(access *Access) (any, error) {
	tokens := []MemoryToken{}
	for _, record := range s.memories.state.Tokens {
		if record.OwnerID != access.UserID {
			continue
		}
		tokens = append(tokens, TokenDTO(record.Token))
	}
	sort.Slice(tokens, func(i, j int) bool {
		if !tokens[i].CreatedAt.Equal(tokens[j].CreatedAt) {
			return tokens[i].CreatedAt.After(tokens[j].CreatedAt)
		}
		return tokens[i].ID < tokens[j].ID
	})
	return map[string]any{"tokens": tokens, "limits": s.memories.limits}, nil
}

func TokenDTO(token MemoryToken) MemoryToken {
	if token.ProjectIDs == nil {
		token.ProjectIDs = []string{}
	}
	return token
}

func (s *Service) CreateToken(m *Mutation, access *Access, input TokenInput) (int, any, error) {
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
		if !validID(projectID) || access.Roles[projectID] == "" {
			return 0, nil, invalid("Token projectIds must reference projects you belong to.")
		}
		if seen[projectID] {
			continue
		}
		seen[projectID] = true
		projectIDs = append(projectIDs, projectID)
	}
	if len(projectIDs) > MemoryTokenMaxScopes {
		return 0, nil, invalid("A memory token may reference at most 100 projects.")
	}
	// A token legitimately needs no project allowlist entry when it either grants
	// every project (allScopes) or includes the owner's global memory.
	if !input.AllScopes && !includeGlobal && len(projectIDs) == 0 {
		return 0, nil, invalid("A memory token needs at least one readable scope: set allScopes, includeGlobal or projectIds.")
	}
	now := s.now().UTC()
	m.store.pruneRevokedTokens(&m.next, access.UserID, now)
	active := 0
	for _, record := range m.next.Tokens {
		if record.OwnerID == access.UserID && record.Token.RevokedAt == nil {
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
	m.next.Tokens[id] = TokenRecord{Token: token, OwnerID: access.UserID, Hash: digest([]byte(secret))}
	m.action, m.tokenID = MemoryActionTokenCreate, id
	return 201, map[string]any{"token": TokenDTO(token), "secret": secret}, nil
}

func (s *Service) RevokeToken(m *Mutation, access *Access, id string) (int, any, error) {
	record, ok := m.next.Tokens[id]
	if !validID(id) || !ok || record.OwnerID != access.UserID {
		return 0, nil, missing()
	}
	now := s.now().UTC()
	if record.Token.RevokedAt == nil {
		record.Token.RevokedAt = &now
		m.next.Tokens[id] = record
	}
	// A revoked token must not be able to replay its creation response (which
	// carries the plaintext secret) or any other receipt it produced.
	m.purge = append(m.purge, map[string]string{"tokenId": id}, map[string]string{"actorKey": "Token:" + id})
	m.store.pruneRevokedTokens(&m.next, access.UserID, now)
	m.action, m.tokenID = MemoryActionTokenRevoke, id
	return 200, map[string]any{"token": TokenDTO(record.Token)}, nil
}

// authenticatePAT reports whether the Authorization header names a PAT, including
// failed authentication. Callers check the owner's live account and permissions.
func (s *Service) AuthenticatePAT(header, requiredScope string) (*TokenRecord, bool, error) {
	if !strings.HasPrefix(header, "Bearer amem_") {
		return nil, false, nil
	}
	secret := strings.TrimPrefix(header, "Bearer ")
	if len(secret) > 512 || len(secret) < 24 {
		return nil, true, Unauthorized()
	}
	hash := digest([]byte(secret))
	s.memories.mu.Lock()
	defer s.memories.mu.Unlock()
	record, ok := s.memories.state.Tokens[s.memories.tokensByHash[hash]]
	if !ok || record.Token.RevokedAt != nil {
		return nil, true, Unauthorized()
	}
	if requiredScope != "" && !slices.Contains(record.Token.Scopes, requiredScope) {
		if requiredScope == "memory" {
			return nil, true, ScopeDenied()
		}
		return nil, true, problem(http.StatusForbidden, "FORBIDDEN", "This personal access token does not grant the "+requiredScope+" scope.")
	}
	now := s.now()
	s.memories.touchToken(record.Token.ID, now)
	s.memories.flushTouched(now)
	return &record, true, nil
}

func (s *memoryStore) lookupReplay(ctx context.Context, user, key, hash string, now time.Time) (*Receipt, error) {
	return s.ledger.Lookup(ctx, user, key, hash, now)
}

func (m *Mutation) commitReceipts(ctx context.Context, tx pgx.Tx) error {
	return m.store.ledger.Commit(ctx, tx, m.receiptKey, m.receipt, m.purge)
}
