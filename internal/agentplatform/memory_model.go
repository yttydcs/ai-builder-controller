package agentplatform

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// memoryManifestVersion pins the private memory manifest schema. Version 2
// authenticates and encrypts replay receipts (sealedBody + per-credential scope).
// It is intentionally independent from the Controller state schema, which stays v3.
const memoryManifestVersion = 2

const (
	memoryMinSortOrder = -1_000_000
	memoryMaxSortOrder = 1_000_000
)

func validateMemorySortOrder(order int) error {
	if order < memoryMinSortOrder || order > memoryMaxSortOrder {
		return invalid(fmt.Sprintf("sortOrder must be between %d and %d.", memoryMinSortOrder, memoryMaxSortOrder))
	}
	return nil
}

const (
	maxMemoryManifest         = 32 << 20
	memoryOrdinaryManifestMax = 28 << 20
	memoryMaxTagCount         = 12
	memoryMaxTagRunes         = 40
	memoryMaxSourceCount      = 32
	memoryMaxSourcePathRunes  = 512
	memoryMaxSourceLabelRunes = 160
	memoryMaxTitleRunes       = 160
	memoryMaxSummaryRunes     = 240
	memoryMaxQueryRunes       = 500
	memoryMaxBatchIDs         = 10
	memoryTokenPrefixLength   = 12
	memoryReplayRetention     = 7 * 24 * time.Hour
	// memoryTokenReplayRetention keeps a sealed token-creation receipt alive only
	// briefly: it exists to deduplicate an immediate browser retry, never to serve
	// a long-lived plaintext secret.
	memoryTokenReplayRetention = 5 * time.Minute
	// Ordinary mutations stop at memoryMaxReplays / memoryOrdinaryManifestMax /
	// memoryMaxGlobalReplayBytes while administrative cleanup (token revocation
	// and permanent deletion) keeps dedicated count and byte reserves up to
	// memoryMaxControlReplays / maxMemoryManifest and may evict oldest receipts
	// so quota exhaustion can never block revocation or deletion.
	memoryMaxReplays            = 18000
	memoryMaxControlReplays     = 20000
	memoryMaxReplaysPerUser     = 2000
	memoryMaxReplayBytesPerUser = 4 << 20
	memoryMaxGlobalReplayBytes  = 12 << 20
	memoryMaxControlReplayCap   = 2000
	// Revoked tokens are retained briefly for auditability, then pruned so a long
	// running controller cannot fill the manifest with dead credentials.
	memoryRevokedTokenRetention = 30 * 24 * time.Hour
	memoryMaxRevokedPerUser     = 64
	memorySnippetRunes          = 400
)

// Replay receipt actions. They drive replay-time re-authorization so a stale
// receipt can never outlive the permission that produced it.
const (
	memoryActionItemCreate    = "item_create"
	memoryActionItemUpdate    = "item_update"
	memoryActionItemRestore   = "item_restore"
	memoryActionItemArchive   = "item_archive"
	memoryActionItemDelete    = "item_delete"
	memoryActionTokenCreate   = "token_create"
	memoryActionTokenRevoke   = "token_revoke"
	memoryActionLibraryCreate = "library_create"
	memoryActionLibraryUpdate = "library_update"
	memoryActionLibraryDelete = "library_delete"
)

func memoryControlAction(action string) bool {
	return action == memoryActionTokenRevoke || action == memoryActionItemDelete || action == memoryActionLibraryDelete
}

// MemoryLimits mirrors the published contract defaults. They are returned to
// the Dashboard and the MCP clients so agents can plan ahead.
type MemoryLimits struct {
	MaxContentBytes   int `json:"maxContentBytes"`
	MaxItemsPerScope  int `json:"maxItemsPerScope"`
	MaxTotalItems     int `json:"maxTotalItems"`
	MaxHistoryPerItem int `json:"maxHistoryPerItem"`
	MaxTokensPerUser  int `json:"maxTokensPerUser"`
}

func defaultMemoryLimits() MemoryLimits {
	return MemoryLimits{MaxContentBytes: 65536, MaxItemsPerScope: 2000, MaxTotalItems: 10000, MaxHistoryPerItem: 10, MaxTokensPerUser: 32}
}

type MemoryLibrary struct {
	ID          string    `json:"id"`
	OwnerID     string    `json:"ownerId"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	CreatedAt   time.Time `json:"createdAt"`
	UpdatedAt   time.Time `json:"updatedAt"`
}

type MemorySourceRef struct {
	Kind  string `json:"kind"`
	Path  string `json:"path"`
	Label string `json:"label,omitempty"`
}

type MemoryItemSummary struct {
	ParentID        string          `json:"parentId,omitempty"`
	SortOrder       int             `json:"sortOrder,omitempty"`
	Aliases         []string        `json:"aliases,omitempty"`
	SourceCount     int             `json:"sourceCount,omitempty"`
	ChildCount      int             `json:"childCount,omitempty"`
	LinkCount       int             `json:"linkCount,omitempty"`
	BacklinkCount   int             `json:"backlinkCount,omitempty"`
	Headings        []MemoryHeading `json:"headings,omitempty"`
	LibraryID       string          `json:"libraryId,omitempty"`
	ID              string          `json:"id"`
	Scope           string          `json:"scope"`
	ProjectID       string          `json:"projectId,omitempty"`
	OwnerID         string          `json:"ownerId"`
	Status          string          `json:"status"`
	Title           string          `json:"title"`
	Summary         string          `json:"summary"`
	Tags            []string        `json:"tags"`
	Pinned          bool            `json:"pinned"`
	Size            int             `json:"size"`
	Version         int             `json:"version"`
	HistoryCount    int             `json:"historyCount"`
	SourceSessionID string          `json:"sourceSessionId,omitempty"`
	CreatedBy       string          `json:"createdBy"`
	UpdatedBy       string          `json:"updatedBy"`
	CreatedAt       time.Time       `json:"createdAt"`
	UpdatedAt       time.Time       `json:"updatedAt"`
}

type MemoryItemDetail struct {
	MemoryItemSummary
	Content   string            `json:"content"`
	Sources   []MemorySourceRef `json:"sources,omitempty"`
	Ancestors []MemoryNodeRef   `json:"ancestors,omitempty"`
	Children  []MemoryNodeRef   `json:"children,omitempty"`
	Links     []MemoryLinkRef   `json:"links,omitempty"`
	Backlinks []MemoryNodeRef   `json:"backlinks,omitempty"`
}

type MemoryHeading struct {
	Level int    `json:"level"`
	Text  string `json:"text"`
	Slug  string `json:"slug"`
	Line  int    `json:"line"`
}

type MemoryLinkRef struct {
	Kind         string `json:"kind"`
	TargetID     string `json:"targetId"`
	Label        string `json:"label"`
	Resolved     bool   `json:"resolved"`
	Title        string `json:"title,omitempty"`
	Summary      string `json:"summary,omitempty"`
	FromWikilink bool   `json:"fromWikilink,omitempty"`
}

type MemoryNodeRef struct {
	ID         string `json:"id"`
	Scope      string `json:"scope,omitempty"`
	ProjectID  string `json:"projectId,omitempty"`
	LibraryID  string `json:"libraryId,omitempty"`
	ParentID   string `json:"parentId,omitempty"`
	Title      string `json:"title"`
	Summary    string `json:"summary,omitempty"`
	ChildCount int    `json:"childCount,omitempty"`
}

type MemoryTreeNode struct {
	MemoryItemSummary
	Children []MemoryTreeNode `json:"children"`
}

type MemoryRelatedHit struct {
	Item     MemoryItemSummary `json:"item"`
	Relation string            `json:"relation"`
	ViaIDs   []string          `json:"viaIds"`
}

type MemoryRevision struct {
	Version   int               `json:"version"`
	Title     string            `json:"title"`
	Summary   string            `json:"summary"`
	Tags      []string          `json:"tags"`
	Sources   []MemorySourceRef `json:"sources,omitempty"`
	Content   string            `json:"content"`
	Size      int               `json:"size"`
	UpdatedBy string            `json:"updatedBy"`
	SavedAt   time.Time         `json:"savedAt"`
}

type MemoryScopeInfo struct {
	Description   string `json:"description,omitempty"`
	LibraryID     string `json:"libraryId,omitempty"`
	Scope         string `json:"scope"`
	ProjectID     string `json:"projectId,omitempty"`
	Name          string `json:"name"`
	Role          string `json:"role"`
	CanWrite      bool   `json:"canWrite"`
	CanDelete     bool   `json:"canDelete"`
	ActiveCount   int    `json:"activeCount"`
	ArchivedCount int    `json:"archivedCount"`
}

type MemorySearchHit struct {
	Item      MemoryItemSummary `json:"item"`
	Score     float64           `json:"score"`
	Snippet   string            `json:"snippet"`
	MatchedBy []string          `json:"matchedBy"`
}

type MemoryToken struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	Prefix        string     `json:"prefix"`
	Mode          string     `json:"mode"`
	Scopes        []string   `json:"scopes"`
	AllowDelete   bool       `json:"allowDelete"`
	AllScopes     bool       `json:"allScopes"`
	IncludeGlobal bool       `json:"includeGlobal"`
	ProjectIDs    []string   `json:"projectIds"`
	CreatedAt     time.Time  `json:"createdAt"`
	LastUsedAt    *time.Time `json:"lastUsedAt,omitempty"`
	RevokedAt     *time.Time `json:"revokedAt,omitempty"`
}

// memoryItemRecord is the manifest projection of an item. Its Markdown body
// lives in an independently encrypted blob so the manifest stays small and
// memory content never appears in plaintext metadata.
type memoryItemRecord struct {
	ParentID        string                 `json:"parentId,omitempty"`
	SortOrder       int                    `json:"sortOrder,omitempty"`
	Aliases         []string               `json:"aliases,omitempty"`
	Sources         []MemorySourceRef      `json:"sources,omitempty"`
	LibraryID       string                 `json:"libraryId,omitempty"`
	ID              string                 `json:"id"`
	Scope           string                 `json:"scope"`
	ProjectID       string                 `json:"projectId,omitempty"`
	OwnerID         string                 `json:"ownerId"`
	Status          string                 `json:"status"`
	Title           string                 `json:"title"`
	Summary         string                 `json:"summary"`
	Tags            []string               `json:"tags,omitempty"`
	Pinned          bool                   `json:"pinned,omitempty"`
	Size            int                    `json:"size"`
	Version         int                    `json:"version"`
	BlobID          string                 `json:"blobId"`
	Hash            string                 `json:"hash"`
	History         []memoryRevisionRecord `json:"history,omitempty"`
	SourceSessionID string                 `json:"sourceSessionId,omitempty"`
	CreatedBy       string                 `json:"createdBy"`
	UpdatedBy       string                 `json:"updatedBy"`
	CreatedAt       time.Time              `json:"createdAt"`
	UpdatedAt       time.Time              `json:"updatedAt"`
}

type memoryRevisionRecord struct {
	Version   int               `json:"version"`
	Title     string            `json:"title"`
	Summary   string            `json:"summary"`
	Tags      []string          `json:"tags,omitempty"`
	Sources   []MemorySourceRef `json:"sources,omitempty"`
	Size      int               `json:"size"`
	BlobID    string            `json:"blobId"`
	Hash      string            `json:"hash"`
	UpdatedBy string            `json:"updatedBy"`
	SavedAt   time.Time         `json:"savedAt"`
}

type memoryTokenRecord struct {
	Token   MemoryToken `json:"token"`
	OwnerID string      `json:"ownerId"`
	Hash    string      `json:"hash"`
}

// memoryReplay is an encrypted idempotency receipt. The response body is sealed
// with AES-GCM using the replay key as additional authenticated data, so the
// manifest never contains plaintext memory content, request payloads or token
// secrets. ActorKey scopes the receipt to a single credential (cookie or token).
type memoryReplay struct {
	LibraryID  string    `json:"libraryId,omitempty"`
	OwnerID    string    `json:"ownerId"`
	ActorKey   string    `json:"actorKey"`
	Action     string    `json:"action"`
	Scope      string    `json:"scope,omitempty"`
	ProjectID  string    `json:"projectId,omitempty"`
	ItemID     string    `json:"itemId,omitempty"`
	TokenID    string    `json:"tokenId,omitempty"`
	Hash       string    `json:"hash"`
	Status     int       `json:"status"`
	SealedBody []byte    `json:"sealedBody"`
	Expires    time.Time `json:"expires"`
}

type memoryState struct {
	Libraries map[string]MemoryLibrary     `json:"libraries,omitempty"`
	Version   int                          `json:"version"`
	Items     map[string]memoryItemRecord  `json:"items"`
	Tokens    map[string]memoryTokenRecord `json:"tokens"`
	Replays   map[string]memoryReplay      `json:"replays"`
}

func emptyMemoryState() memoryState {
	return memoryState{Libraries: map[string]MemoryLibrary{}, Version: memoryManifestVersion, Items: map[string]memoryItemRecord{}, Tokens: map[string]memoryTokenRecord{}, Replays: map[string]memoryReplay{}}
}

func memorySummary(record memoryItemRecord) MemoryItemSummary {
	tags := record.Tags
	if tags == nil {
		tags = []string{}
	}
	return MemoryItemSummary{
		LibraryID: record.LibraryID, ID: record.ID, Scope: record.Scope, ProjectID: record.ProjectID, OwnerID: record.OwnerID,
		Status: record.Status, Title: record.Title, Summary: record.Summary, Tags: tags,
		ParentID: record.ParentID, SortOrder: record.SortOrder, Aliases: record.Aliases,
		SourceCount: len(record.Sources),
		Pinned:      record.Pinned, Size: record.Size, Version: record.Version, HistoryCount: len(record.History),
		SourceSessionID: record.SourceSessionID, CreatedBy: record.CreatedBy, UpdatedBy: record.UpdatedBy,
		CreatedAt: record.CreatedAt, UpdatedAt: record.UpdatedAt,
	}
}

func memoryDetail(record memoryItemRecord, content string, includeSources bool) MemoryItemDetail {
	detail := MemoryItemDetail{MemoryItemSummary: memorySummary(record), Content: content}
	if includeSources && len(record.Sources) > 0 {
		detail.Sources = cloneMemorySources(record.Sources)
	}
	return detail
}

func memoryRevisionDTO(revision memoryRevisionRecord, content string) MemoryRevision {
	tags := revision.Tags
	if tags == nil {
		tags = []string{}
	}
	return MemoryRevision{
		Version: revision.Version, Title: revision.Title, Summary: revision.Summary, Tags: tags,
		Sources: cloneMemorySources(revision.Sources), Content: content, Size: revision.Size,
		UpdatedBy: revision.UpdatedBy, SavedAt: revision.SavedAt,
	}
}

func cloneMemorySources(values []MemorySourceRef) []MemorySourceRef {
	if len(values) == 0 {
		return nil
	}
	out := make([]MemorySourceRef, len(values))
	copy(out, values)
	return out
}

func memorySources(values []MemorySourceRef) ([]MemorySourceRef, error) {
	if len(values) > memoryMaxSourceCount {
		return nil, invalid(fmt.Sprintf("At most %d sources are allowed per memory item.", memoryMaxSourceCount))
	}
	out := make([]MemorySourceRef, 0, len(values))
	seen := make(map[string]bool, len(values))
	for _, raw := range values {
		kind := strings.ToLower(strings.TrimSpace(raw.Kind))
		if kind == "" {
			kind = "other"
		}
		switch kind {
		case "code", "doc", "url", "session", "table", "other":
		default:
			return nil, invalid("Memory source kind must be one of code, doc, url, session, table, or other.")
		}
		path := strings.TrimSpace(raw.Path)
		if !utf8.ValidString(path) || path == "" || utf8.RuneCountInString(path) > memoryMaxSourcePathRunes {
			return nil, invalid(fmt.Sprintf("Memory source path must be 1..%d characters after trimming.", memoryMaxSourcePathRunes))
		}
		if strings.ContainsFunc(path, unicode.IsControl) {
			return nil, invalid("Memory source paths must be single-line text without control characters.")
		}
		label := strings.TrimSpace(raw.Label)
		if !utf8.ValidString(label) || utf8.RuneCountInString(label) > memoryMaxSourceLabelRunes {
			return nil, invalid(fmt.Sprintf("Memory source label must be at most %d characters.", memoryMaxSourceLabelRunes))
		}
		if strings.ContainsFunc(label, unicode.IsControl) {
			return nil, invalid("Memory source labels must be single-line text without control characters.")
		}
		key := kind + "\x00" + path
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, MemorySourceRef{Kind: kind, Path: path, Label: label})
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

func sourcesEqual(a, b []MemorySourceRef) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// memoryTitle trims and validates a title. Titles are single-line hints, so
// every control character (including tab, CR and LF) is rejected.
func memoryTitle(value string) (string, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" || utf8.RuneCountInString(trimmed) > memoryMaxTitleRunes {
		return "", invalid("A memory title of 1..160 characters is required.")
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) {
			return "", invalid("Memory titles must be single-line text without control characters.")
		}
	}
	return trimmed, nil
}

func memorySummaryText(value string) (string, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" || utf8.RuneCountInString(trimmed) > memoryMaxSummaryRunes {
		return "", invalid("A memory summary of 1..240 characters is required as a trigger hint.")
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) {
			return "", invalid("Memory summaries must be single-line text without control characters.")
		}
	}
	return trimmed, nil
}

// memoryTags normalizes tags to trimmed lowercase, deduplicating repeats.
func memoryTags(values []string) ([]string, error) {
	if len(values) > memoryMaxTagCount {
		return nil, invalid("At most 12 tags are allowed per memory item.")
	}
	out := make([]string, 0, len(values))
	seen := map[string]bool{}
	for _, raw := range values {
		tag := strings.ToLower(strings.TrimSpace(raw))
		if tag == "" || utf8.RuneCountInString(tag) > memoryMaxTagRunes {
			return nil, invalid("Memory tags must be 1..40 characters after trimming.")
		}
		for _, r := range tag {
			if unicode.IsSpace(r) || unicode.IsControl(r) {
				return nil, invalid("Memory tags must not contain whitespace or control characters.")
			}
		}
		if seen[tag] {
			continue
		}
		seen[tag] = true
		out = append(out, tag)
	}
	if out == nil {
		out = []string{}
	}
	return out, nil
}

func memoryContent(content string, maxBytes int) (string, error) {
	if !utf8.ValidString(content) {
		return "", invalid("Memory content must be valid UTF-8.")
	}
	if strings.ContainsRune(content, 0) {
		return "", invalid("Memory content must not contain NUL characters.")
	}
	if len(content) == 0 || len(content) > maxBytes {
		return "", invalid("Memory content must be 1..65536 UTF-8 bytes.")
	}
	return content, nil
}

func memoryScope(scope, projectID string, libraryIDs ...string) error {
	libraryID := memoryLibraryID(libraryIDs)
	switch scope {
	case "global":
		if projectID == "" && libraryID == "" {
			return nil
		}
	case "project":
		if safeID(projectID) && libraryID == "" {
			return nil
		}
	case "library":
		if projectID == "" && validMemoryLibraryID(libraryID) {
			return nil
		}
	}
	return invalid("Select global without an ID, project with only projectId, or library with only libraryId.")
}

func memoryLibraryID(ids []string) string {
	if len(ids) > 0 {
		return ids[0]
	}
	return ""
}
func validMemoryLibraryID(id string) bool { return safeID(id) && strings.HasPrefix(id, "memlib_") }

func normalizePATScopes(input []string) ([]string, error) {
	if len(input) == 0 {
		return []string{"memory"}, nil
	}
	var scopes []string
	for _, scope := range input {
		switch scope {
		case "memory", "files", "tables", "messages", "scripts", "sessions":
		default:
			return nil, invalid("scopes may include memory, files, tables, messages and scripts.")
		}
		if !slices.Contains(scopes, scope) {
			scopes = append(scopes, scope)
		}
	}
	return scopes, nil
}

func normalizeLegacyMemoryToken(token *MemoryToken) {
	if token.Mode == "draft" {
		token.Mode = "read"
	}
	if len(token.Scopes) == 0 {
		token.Scopes = []string{"memory"}
	}
}

func memoryStatus(status string) bool {
	return status == "active" || status == "archived"
}

func memoryExpectedVersion(version int) error {
	if version < 1 {
		return invalid("expectedVersion must be a positive integer from the current memory item.")
	}
	return nil
}

func memoryVersionConflict() error {
	return problem(http.StatusConflict, "MEMORY_CHANGED", "This memory item changed in another client; reload it before retrying.")
}

func memoryScopeDenied() error {
	return problem(http.StatusForbidden, "MEMORY_SCOPE_DENIED", "This memory access token cannot access that scope.")
}

func memoryTokenReadOnly() error {
	return problem(http.StatusForbidden, "MEMORY_TOKEN_READ_ONLY", "This memory token is read-only.")
}

func memoryTokenDeleteDenied() error {
	return problem(http.StatusForbidden, "MEMORY_TOKEN_DELETE_DENIED", "This memory token is not allowed to archive or delete items.")
}

func memoryReadOnlyProject() error {
	return problem(http.StatusForbidden, "PROJECT_READ_ONLY", "This project role can read memory but cannot change it.")
}

func memoryOwnerRequired() error {
	return problem(http.StatusForbidden, "PROJECT_OWNER_REQUIRED", "Only the project owner can permanently delete shared memory.")
}

func memoryAccountRequired(message string) error {
	return problem(http.StatusForbidden, "ACCOUNT_REQUIRED", message)
}

func memoryUnauthorized() error {
	return problem(http.StatusUnauthorized, "UNAUTHORIZED", "A valid memory token or account session is required.")
}
