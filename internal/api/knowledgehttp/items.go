package knowledgehttp

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/capabilities/knowledge"
)

func memoryJSON(status int, payload any) (int, []byte, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return 0, nil, err
	}
	return status, body, nil
}

// memoryReadRoute runs a read-only memory payload under the guarded memory lock.
func (s *Handler) memoryReadRoute(access *knowledge.Access, fn func(a *knowledge.Access) (any, error)) (int, []byte, error) {
	payload, err := knowledge.Guarded(s.service, access, fn)
	if err != nil {
		return 0, nil, err
	}
	return memoryJSON(200, payload)
}

func (s *Handler) Dispatch(access *knowledge.Access, r *http.Request, raw []byte) (int, []byte, error) {
	switch r.Pattern {
	case "GET /api/v1/memory/libraries":
		return s.memoryReadRoute(access, func(a *knowledge.Access) (any, error) { return s.service.Libraries(a), nil })
	case "POST /api/v1/memory/libraries", "POST /api/v1/memory/libraries/{id}":
		var input knowledge.LibraryInput
		if err := decodeMemoryBody(raw, &input); err != nil {
			return 0, nil, err
		}
		return s.mutateREST(access, r, raw, func(a *knowledge.Access, m *knowledge.Mutation) (int, any, error) {
			return s.service.SaveLibrary(m, a, r.PathValue("id"), input)
		})
	case "POST /api/v1/memory/libraries/{id}/delete":
		var input struct{}
		if err := decodeMemoryBody(raw, &input); err != nil {
			return 0, nil, err
		}
		key := r.Header.Get("Idempotency-Key")
		hash, err := memoryRequestHash(r, raw, key)
		if err != nil {
			return 0, nil, err
		}
		return s.service.DeleteLibrary(access, r.Context(), r.PathValue("id"), key, hash)
	case "GET /api/v1/memory/scopes":
		return s.memoryReadRoute(access, func(a *knowledge.Access) (any, error) {
			return s.service.Scopes(a)
		})
	case "GET /api/v1/memory/items", "GET /api/v1/memory/items/list", "POST /api/v1/memory/items/list":
		query, err := parseMemoryListQuery(r, raw)
		if err != nil {
			return 0, nil, err
		}
		return s.memoryReadRoute(access, func(a *knowledge.Access) (any, error) {
			return s.service.List(a, query)
		})
	case "POST /api/v1/memory/items", "POST /api/v1/memory/items/{id}":
		var input knowledge.SaveInput
		if err := decodeMemoryBody(raw, &input); err != nil {
			return 0, nil, err
		}
		if input.Status != "" && !knowledge.ValidStatus(input.Status) {
			return 0, nil, invalid("status must be active or archived.")
		}
		input.ID = r.PathValue("id")
		if input.ID == "" {
			input.ExpectedVersion = 0
			if err := s.service.ValidateSourceSession(access, input.SourceSessionID); err != nil {
				return 0, nil, err
			}
		} else {
			input.SourceSessionID = ""
		}
		return s.mutateREST(access, r, raw, func(a *knowledge.Access, m *knowledge.Mutation) (int, any, error) {
			return s.service.SaveItem(m, a, input)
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
		return s.memoryReadRoute(access, func(a *knowledge.Access) (any, error) {
			return s.service.Detail(a, id, query.Get("section"), includeSources)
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
		budget, err := knowledge.Budget(input.BudgetBytes, knowledge.MemoryReadBudgetMin, knowledge.MemoryReadBudgetMax, knowledge.MemoryReadBudgetDef)
		if err != nil {
			return 0, nil, err
		}
		return s.memoryReadRoute(access, func(a *knowledge.Access) (any, error) {
			return s.service.Read(a, input.IDs, budget, input.Section, input.IncludeSources)
		})
	case "GET /api/v1/memory/items/{id}/history":
		id := r.PathValue("id")
		return s.memoryReadRoute(access, func(a *knowledge.Access) (any, error) {
			return s.service.History(a, id)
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
		return s.mutateREST(access, r, raw, func(a *knowledge.Access, m *knowledge.Mutation) (int, any, error) {
			return s.service.RestoreItem(m, a, id, input.ExpectedVersion, input.TargetVersion)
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
		return s.mutateREST(access, r, raw, func(a *knowledge.Access, m *knowledge.Mutation) (int, any, error) {
			return s.service.DeleteItem(m, a, id, input.ExpectedVersion, input.Permanent)
		})
	case "GET /api/v1/memory/index":
		query, err := parseMemoryIndexQuery(r)
		if err != nil {
			return 0, nil, err
		}
		return s.memoryReadRoute(access, func(a *knowledge.Access) (any, error) {
			return s.service.Index(a, query)
		})
	case "GET /api/v1/memory/tree":
		query, err := parseMemoryTreeQuery(r)
		if err != nil {
			return 0, nil, err
		}
		return s.memoryReadRoute(access, func(a *knowledge.Access) (any, error) {
			return s.service.Tree(a, query)
		})
	case "POST /api/v1/memory/search":
		var input knowledge.SearchInput
		if err := decodeMemoryBody(raw, &input); err != nil {
			return 0, nil, err
		}
		return s.memoryReadRoute(access, func(a *knowledge.Access) (any, error) {
			return s.service.Search(a, input)
		})
	case "GET /api/v1/memory/tokens", "GET /api/v1/account/tokens":
		return s.memoryReadRoute(access, func(a *knowledge.Access) (any, error) {
			return s.service.Tokens(a)
		})
	case "POST /api/v1/memory/tokens", "POST /api/v1/account/tokens":
		var input knowledge.TokenInput
		if err := decodeMemoryBody(raw, &input); err != nil {
			return 0, nil, err
		}
		if input.Mode != "read" && input.Mode != "write" {
			return 0, nil, invalid("mode must be read or write.")
		}
		var err error
		input.Scopes, err = knowledge.NormalizePATScopes(input.Scopes)
		if err != nil {
			return 0, nil, err
		}
		return s.mutateREST(access, r, raw, func(a *knowledge.Access, m *knowledge.Mutation) (int, any, error) {
			return s.service.CreateToken(m, a, input)
		})
	case "POST /api/v1/memory/tokens/{id}/revoke", "POST /api/v1/account/tokens/{id}/revoke":
		var input struct{}
		if err := decodeMemoryBody(raw, &input); err != nil {
			return 0, nil, err
		}
		id := r.PathValue("id")
		return s.mutateREST(access, r, raw, func(a *knowledge.Access, m *knowledge.Mutation) (int, any, error) {
			return s.service.RevokeToken(m, a, id)
		})
	}
	return 0, nil, missing()
}

func decodeMemoryBody(raw []byte, target any) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	if err := api.DecodeJSON(raw, target); err != nil {
		return invalid("Invalid JSON body: " + err.Error())
	}
	return nil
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

func parseMemoryListQuery(r *http.Request, raw []byte) (knowledge.ListQuery, error) {
	var result knowledge.ListQuery
	if r.Method == "POST" {
		if _, err := memoryQuery(r); err != nil {
			return knowledge.ListQuery{}, err
		}
		if err := decodeMemoryBody(raw, &result); err != nil {
			return knowledge.ListQuery{}, err
		}
		if result.Limit == 0 {
			result.Limit = 50
		}
		if result.Limit < 1 || result.Limit > knowledge.MemoryListLimitMax || result.Offset < 0 || result.Offset > 1<<31-1 {
			return knowledge.ListQuery{}, invalid("Use a limit of 1..200 and a nonnegative offset of at most 2147483647.")
		}
	} else {
		query, err := memoryQuery(r, "scope", "libraryId", "projectId", "status", "tag", "limit", "offset")
		if err != nil {
			return knowledge.ListQuery{}, err
		}
		result = knowledge.ListQuery{LibraryID: query.Get("libraryId"), Scope: query.Get("scope"), ProjectID: query.Get("projectId"), Status: query.Get("status"), Tag: query.Get("tag")}
		if result.Limit, err = memoryInt(query, "limit", 50, 1, knowledge.MemoryListLimitMax); err != nil {
			return knowledge.ListQuery{}, err
		}
		if result.Offset, err = memoryInt(query, "offset", 0, 0, 1<<31-1); err != nil {
			return knowledge.ListQuery{}, err
		}
	}
	if result.Status == "" {
		result.Status = "active"
	}
	if !knowledge.ValidStatus(result.Status) {
		return knowledge.ListQuery{}, invalid("status must be active or archived.")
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
		if err := knowledge.ValidateScope(result.Scope, result.ProjectID, result.LibraryID); err != nil {
			return knowledge.ListQuery{}, err
		}
	}
	result.Tag = strings.TrimSpace(result.Tag)
	if result.Tag != "" {
		tags, err := knowledge.NormalizeTags([]string{result.Tag})
		if err != nil || len(tags) != 1 {
			return knowledge.ListQuery{}, invalid("tag must be a single normalized memory tag.")
		}
		result.Tag = tags[0]
	}
	return result, nil
}

func parseMemoryIndexQuery(r *http.Request) (knowledge.IndexQuery, error) {
	query, err := memoryQuery(r, "libraryId", "projectId", "includeGlobal", "tag", "limit", "budgetBytes")
	if err != nil {
		return knowledge.IndexQuery{}, err
	}
	result := knowledge.IndexQuery{LibraryID: query.Get("libraryId"), ProjectID: query.Get("projectId")}
	if result.ProjectID != "" && !validID(result.ProjectID) {
		return knowledge.IndexQuery{}, invalid("projectId must be a safe project identifier.")
	}
	if result.IncludeGlobal, err = memoryBool(query.Get("includeGlobal"), true); err != nil {
		return knowledge.IndexQuery{}, err
	}
	if result.ProjectID == "" && result.LibraryID == "" && !result.IncludeGlobal {
		return knowledge.IndexQuery{}, invalid("Select a projectId, libraryId or include global memory.")
	}
	if raw := strings.TrimSpace(query.Get("tag")); raw != "" {
		tags, err := knowledge.NormalizeTags([]string{raw})
		if err != nil || len(tags) != 1 {
			return knowledge.IndexQuery{}, invalid("tag must be a single normalized memory tag.")
		}
		result.Tag = tags[0]
	}
	if result.Limit, err = memoryInt(query, "limit", 80, 1, knowledge.MemoryListLimitMax); err != nil {
		return knowledge.IndexQuery{}, err
	}
	if result.Budget, err = memoryInt(query, "budgetBytes", 32768, knowledge.MemoryIndexBudgetMin, knowledge.MemoryIndexBudgetMax); err != nil {
		return knowledge.IndexQuery{}, err
	}
	return result, nil
}

func parseMemoryTreeQuery(r *http.Request) (knowledge.TreeQuery, error) {
	query, err := memoryQuery(r, "libraryId", "projectId", "includeGlobal", "rootId", "depth", "tag", "includeHeadings", "budgetBytes")
	if err != nil {
		return knowledge.TreeQuery{}, err
	}
	result := knowledge.TreeQuery{
		LibraryID: query.Get("libraryId"), ProjectID: query.Get("projectId"),
		RootID: query.Get("rootId"), Tag: query.Get("tag"),
	}
	includeGlobal, err := memoryBool(query.Get("includeGlobal"), true)
	if err != nil {
		return result, err
	}
	result.IncludeGlobal = &includeGlobal
	result.IncludeHeadings, err = memoryBool(query.Get("includeHeadings"), false)
	if err != nil {
		return result, err
	}
	depth, err := memoryInt(query, "depth", knowledge.MaxTreeDepth, 1, 8)
	if err != nil {
		return result, err
	}
	result.Depth = &depth
	budget, err := memoryInt(query, "budgetBytes", 32768, knowledge.MemoryIndexBudgetMin, knowledge.MemoryIndexBudgetMax)
	result.BudgetBytes = &budget
	return result, err
}

func (s *Handler) mutateREST(access *knowledge.Access, r *http.Request, raw []byte, fn func(*knowledge.Access, *knowledge.Mutation) (int, any, error)) (int, []byte, error) {
	key := r.Header.Get("Idempotency-Key")
	hash, err := memoryRequestHash(r, raw, key)
	if err != nil {
		return 0, nil, err
	}
	return s.service.Mutate(access, r.Context(), key, hash, fn)
}
func memoryRequestHash(r *http.Request, raw []byte, key string) (string, error) {
	if key == "" {
		return "", nil
	}
	if !api.ValidUUIDKey(key) {
		return "", invalid("Idempotency-Key must be a stable UUID; reuse it when retrying this request.")
	}
	path := strings.Replace(r.URL.Path, "/api/v1/account/tokens", "/api/v1/memory/tokens", 1)
	digest := sha256.Sum256(append([]byte(r.Method+" "+path+"\n"), raw...))
	return hex.EncodeToString(digest[:]), nil
}
