package agentplatform

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	// mcpProtocolVersionLatest is the default negotiated Streamable HTTP MCP
	// protocol version; mcpProtocolVersionPrevious is still accepted when a client
	// explicitly asks for it.
	mcpProtocolVersionLatest   = "2025-06-18"
	mcpProtocolVersionPrevious = "2025-03-26"
	mcpMaxBodyBytes            = 512 << 10
	mcpMaxBatchEntries         = 20
	mcpSearchLimitMax          = 50
)

type mcpError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type mcpResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *mcpError       `json:"error,omitempty"`
}

// mcpRequest is a structurally validated JSON-RPC 2.0 request. HasID separates a
// real notification (no "id" member) from requests with an invalid id.
type mcpRequest struct {
	ID     json.RawMessage
	HasID  bool
	Method string
	Params json.RawMessage
}

// mcpInvalidParams marks tool-argument problems that must surface as JSON-RPC
// -32602 Invalid params instead of a tool-level isError result.
type mcpInvalidParams struct {
	message string
}

func (e *mcpInvalidParams) Error() string { return e.message }

func mcpParams(message string) error { return &mcpInvalidParams{message: message} }

func (s *Server) memoryMCPGet(w http.ResponseWriter, r *http.Request) {
	if _, _, err := s.authenticatePAT(r, "memory"); err != nil {
		writeError(w, err)
		return
	}
	w.Header().Set("Allow", "POST")
	writeError(w, problem(http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Streamable HTTP MCP is served over POST only."))
}

func (s *Server) memoryMCPPost(w http.ResponseWriter, r *http.Request) {
	raw, err := s.readMemoryBody(w, r, mcpMaxBodyBytes)
	if err != nil {
		writeError(w, err)
		return
	}
	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer amem_") && !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer asess_") && !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer "+scriptTokenPrefix) {
		writeError(w, memoryUnauthorized())
		return
	}
	access, err := s.memoryAuthorization(r, false)
	if err != nil {
		writeError(w, err)
		return
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || !json.Valid(trimmed) {
		writeMCPError(w, nil, -32700, "Parse error: send a JSON-RPC 2.0 object or batch array.")
		return
	}
	if trimmed[0] == '[' {
		s.memoryMCPBatch(w, access, trimmed)
		return
	}
	request, envelopeErr := parseMCPRequest(trimmed)
	if envelopeErr != nil {
		writeMCPError(w, envelopeErr.id, envelopeErr.code, envelopeErr.message)
		return
	}
	if !request.HasID {
		// A valid JSON-RPC notification never receives a response body.
		w.WriteHeader(http.StatusAccepted)
		return
	}
	writeJSON(w, 200, s.memoryMCPResponse(access, request))
}

// memoryMCPBatch serves a JSON-RPC batch: at most 20 entries, an empty array is
// invalid, notification-only batches answer 202 with an empty body and mixed
// batches return responses only for entries that carried an id.
func (s *Server) memoryMCPBatch(w http.ResponseWriter, access *memoryAccess, raw []byte) {
	var entries []json.RawMessage
	if err := json.Unmarshal(raw, &entries); err != nil {
		writeMCPError(w, nil, -32700, "Parse error: the JSON-RPC batch array is malformed.")
		return
	}
	if len(entries) == 0 {
		writeMCPError(w, nil, -32600, "Invalid request: an empty JSON-RPC batch contains no requests.")
		return
	}
	if len(entries) > mcpMaxBatchEntries {
		writeMCPError(w, nil, -32600, "Invalid request: a JSON-RPC batch may contain at most 20 requests.")
		return
	}
	responses := make([]any, 0, len(entries))
	for _, entry := range entries {
		request, envelopeErr := parseMCPRequest(entry)
		if envelopeErr != nil {
			id := envelopeErr.id
			if len(bytes.TrimSpace(id)) == 0 {
				id = json.RawMessage("null")
			}
			responses = append(responses, mcpResponse{JSONRPC: "2.0", ID: id, Error: &mcpError{Code: envelopeErr.code, Message: envelopeErr.message}})
			continue
		}
		if !request.HasID {
			continue
		}
		responses = append(responses, s.memoryMCPResponse(access, request))
	}
	if len(responses) == 0 {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	writeJSON(w, 200, responses)
}

type mcpEnvelopeError struct {
	id      json.RawMessage
	code    int
	message string
}

// parseMCPRequest distinguishes invalid JSON (handled by the caller as -32700)
// from a structurally invalid JSON-RPC request (-32600). Missing or wrong types
// for jsonrpc, method, id and params are never treated as notifications.
func parseMCPRequest(raw json.RawMessage) (mcpRequest, *mcpEnvelopeError) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return mcpRequest{}, &mcpEnvelopeError{code: -32600, message: "Invalid request: a JSON-RPC 2.0 object is required."}
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &fields); err != nil {
		return mcpRequest{}, &mcpEnvelopeError{code: -32600, message: "Invalid request: a JSON-RPC 2.0 object is required."}
	}
	request := mcpRequest{}
	if idRaw, ok := fields["id"]; ok {
		if !validMCPID(idRaw) {
			return mcpRequest{}, &mcpEnvelopeError{code: -32600, message: "Invalid request: id must be a string or a number."}
		}
		request.HasID = true
		request.ID = json.RawMessage(bytes.TrimSpace(idRaw))
	}
	fail := func(message string) (mcpRequest, *mcpEnvelopeError) {
		return mcpRequest{}, &mcpEnvelopeError{id: request.ID, code: -32600, message: message}
	}
	var version string
	if rawVersion, ok := fields["jsonrpc"]; !ok || json.Unmarshal(rawVersion, &version) != nil || version != "2.0" {
		return fail("Invalid request: jsonrpc must be exactly \"2.0\".")
	}
	var method string
	if rawMethod, ok := fields["method"]; !ok || json.Unmarshal(rawMethod, &method) != nil || method == "" {
		return fail("Invalid request: method must be a non-empty string.")
	}
	request.Method = method
	if rawParams, ok := fields["params"]; ok {
		trimmedParams := bytes.TrimSpace(rawParams)
		if len(trimmedParams) == 0 || trimmedParams[0] != '{' {
			return fail("Invalid request: params must be a JSON object.")
		}
		request.Params = json.RawMessage(trimmedParams)
	}
	return request, nil
}

func validMCPID(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return false
	}
	switch trimmed[0] {
	case '"':
		var value string
		return json.Unmarshal(trimmed, &value) == nil
	case 't', 'f', 'n', '{', '[', ']', '}':
		return false
	}
	text := string(trimmed)
	if strings.ContainsAny(text, ".eE+") {
		return false
	}
	_, err := strconv.ParseInt(text, 10, 64)
	return err == nil
}

func validMCPJSONObject(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && trimmed[0] == '{' && json.Valid(trimmed)
}

func validateMCPMeta(raw json.RawMessage) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	if !validMCPJSONObject(raw) {
		return mcpParams("Invalid params: _meta must be a JSON object.")
	}
	return nil
}

// mcpStringList decodes a JSON array whose elements must all be JSON strings,
// rejecting null and non-string elements with -32602 instead of letting Go
// silently turn [null] into [""].
type mcpStringList []string

func (l *mcpStringList) UnmarshalJSON(raw []byte) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return errors.New("must be an array of strings")
	}
	var items []json.RawMessage
	if err := json.Unmarshal(trimmed, &items); err != nil {
		return err
	}
	out := make([]string, len(items))
	for i, item := range items {
		elem := bytes.TrimSpace(item)
		if len(elem) == 0 || elem[0] != '"' {
			return errors.New("array elements must be strings")
		}
		if err := json.Unmarshal(elem, &out[i]); err != nil {
			return err
		}
	}
	*l = out
	return nil
}

// rejectMCPNullFields enforces JSON Schema non-null types on top-level object
// properties so explicit nulls (e.g. limit:null) are rejected with -32602
// instead of silently collapsing to defaults.
func rejectMCPNullFields(raw json.RawMessage) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return mcpParams("Invalid params: arguments must be a JSON object.")
	}
	for key, value := range fields {
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return mcpParams("Invalid params: " + key + " cannot be null.")
		}
	}
	return nil
}

func (s *Server) memoryMCPResponse(access *memoryAccess, request mcpRequest) mcpResponse {
	result, errObj := s.memoryMCPHandle(access, request)
	if errObj != nil {
		return mcpResponse{JSONRPC: "2.0", ID: request.ID, Error: errObj}
	}
	return mcpResponse{JSONRPC: "2.0", ID: request.ID, Result: result}
}

func (s *Server) memoryMCPHandle(access *memoryAccess, request mcpRequest) (any, *mcpError) {
	switch request.Method {
	case "initialize":
		protocol := mcpProtocolVersionLatest
		if len(request.Params) == 0 {
			return nil, &mcpError{Code: -32602, Message: "Invalid params: initialize requires protocolVersion, capabilities and clientInfo."}
		}
		if err := rejectMCPNullFields(request.Params); err != nil {
			return nil, &mcpError{Code: -32602, Message: err.Error()}
		}
		var params struct {
			ProtocolVersion *string         `json:"protocolVersion"`
			Capabilities    json.RawMessage `json:"capabilities"`
			ClientInfo      json.RawMessage `json:"clientInfo"`
			Meta            json.RawMessage `json:"_meta"`
		}
		if err := decodeMCPStrict(request.Params, &params); err != nil {
			return nil, &mcpError{Code: -32602, Message: err.Error()}
		}
		if err := validateMCPMeta(params.Meta); err != nil {
			return nil, &mcpError{Code: -32602, Message: err.Error()}
		}
		if params.ProtocolVersion == nil || strings.TrimSpace(*params.ProtocolVersion) == "" {
			return nil, &mcpError{Code: -32602, Message: "Invalid params: initialize requires a non-empty protocolVersion string."}
		}
		if !validMCPJSONObject(params.Capabilities) {
			return nil, &mcpError{Code: -32602, Message: "Invalid params: initialize requires a capabilities object."}
		}
		if !validMCPJSONObject(params.ClientInfo) {
			return nil, &mcpError{Code: -32602, Message: "Invalid params: initialize requires a clientInfo object."}
		}
		var clientInfo struct {
			Name    *string `json:"name"`
			Version *string `json:"version"`
		}
		if err := json.Unmarshal(params.ClientInfo, &clientInfo); err != nil || clientInfo.Name == nil || strings.TrimSpace(*clientInfo.Name) == "" || clientInfo.Version == nil || strings.TrimSpace(*clientInfo.Version) == "" {
			return nil, &mcpError{Code: -32602, Message: "Invalid params: initialize clientInfo requires non-empty name and version strings."}
		}
		if *params.ProtocolVersion == mcpProtocolVersionPrevious {
			protocol = mcpProtocolVersionPrevious
		}
		return map[string]any{
			"protocolVersion": protocol,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]any{"name": "ai-builder-memory", "version": "1.0.0"},
			"instructions":    "Use memory_list_scopes, then memory_tree to browse the hierarchy or memory_index (L0) for a compact catalog. Use memory_search (L1) for ranked snippets, optionally within a subtree or with linked items. Use memory_read (L2) for the IDs or section you need. Write with memory_save and archive with memory_delete.",
		}, nil
	case "ping":
		if len(request.Params) > 0 {
			if err := rejectMCPNullFields(request.Params); err != nil {
				return nil, &mcpError{Code: -32602, Message: err.Error()}
			}
			var params struct {
				Meta json.RawMessage `json:"_meta"`
			}
			if err := decodeMCPStrict(request.Params, &params); err != nil {
				return nil, &mcpError{Code: -32602, Message: "Invalid params: ping accepts only an empty object or _meta."}
			}
			if err := validateMCPMeta(params.Meta); err != nil {
				return nil, &mcpError{Code: -32602, Message: err.Error()}
			}
		}
		return map[string]any{}, nil
	case "tools/list":
		if len(request.Params) > 0 {
			if err := rejectMCPNullFields(request.Params); err != nil {
				return nil, &mcpError{Code: -32602, Message: err.Error()}
			}
			var params struct {
				Cursor *string         `json:"cursor"`
				Meta   json.RawMessage `json:"_meta"`
			}
			if err := decodeMCPStrict(request.Params, &params); err != nil {
				return nil, &mcpError{Code: -32602, Message: err.Error()}
			}
			if err := validateMCPMeta(params.Meta); err != nil {
				return nil, &mcpError{Code: -32602, Message: err.Error()}
			}
		}
		return map[string]any{"tools": memoryMCPTools()}, nil
	case "tools/call":
		return s.memoryMCPCall(access, request.Params)
	default:
		return nil, &mcpError{Code: -32601, Message: "Method not found: " + request.Method}
	}
}

// decodeMCPStrict decodes tool arguments as a single JSON object, rejecting arrays,
// scalars, unknown fields, duplicate trailing values and wrong types.
func decodeMCPStrict(raw json.RawMessage, target any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return mcpParams("Invalid params: tool arguments must be a JSON object.")
	}
	if trimmed[0] != '{' {
		return mcpParams("Invalid params: tool arguments must be a JSON object.")
	}
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return mcpParams("Invalid params: " + err.Error())
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return mcpParams("Invalid params: exactly one JSON object of tool arguments is required.")
	}
	return nil
}

func (s *Server) memoryMCPCall(access *memoryAccess, rawParams json.RawMessage) (any, *mcpError) {
	if len(bytes.TrimSpace(rawParams)) == 0 {
		return nil, &mcpError{Code: -32602, Message: "Invalid params: tools/call requires a params object."}
	}
	if err := rejectMCPNullFields(rawParams); err != nil {
		return nil, &mcpError{Code: -32602, Message: err.Error()}
	}
	var params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
		Meta      json.RawMessage `json:"_meta"`
	}
	if err := decodeMCPStrict(rawParams, &params); err != nil {
		return nil, &mcpError{Code: -32602, Message: err.Error()}
	}
	if err := validateMCPMeta(params.Meta); err != nil {
		return nil, &mcpError{Code: -32602, Message: err.Error()}
	}
	if params.Name == "" {
		return nil, &mcpError{Code: -32602, Message: "Invalid params: tools/call requires a tool name."}
	}
	if !memoryMCPKnownTool(params.Name) {
		return nil, &mcpError{Code: -32601, Message: "Method not found: unknown memory tool " + params.Name}
	}
	arguments := params.Arguments
	if len(bytes.TrimSpace(arguments)) == 0 {
		arguments = json.RawMessage("{}")
	}
	if err := rejectMCPNullFields(arguments); err != nil {
		return nil, &mcpError{Code: -32602, Message: err.Error()}
	}
	payload, err := s.memoryTool(access, params.Name, arguments)
	if err != nil {
		var invalidParams *mcpInvalidParams
		if errors.As(err, &invalidParams) {
			return nil, &mcpError{Code: -32602, Message: invalidParams.Error()}
		}
		return mcpToolError(err), nil
	}
	return mcpToolResult(payload), nil
}

func mcpToolResult(payload any) any {
	encoded, err := json.Marshal(payload)
	if err != nil {
		encoded = []byte(`{"error":{"code":"INTERNAL_ERROR","message":"The result could not be encoded."}}`)
	}
	return map[string]any{
		"content":           []any{map[string]any{"type": "text", "text": string(encoded)}},
		"structuredContent": payload,
		"isError":           false,
	}
}

func mcpToolError(err error) any {
	declared := &apiError{status: 500, code: "INTERNAL_ERROR", message: "The controller could not complete the memory tool call."}
	var known *apiError
	if errors.As(err, &known) {
		declared = known
	}
	structured := map[string]any{"error": map[string]any{"code": declared.code, "message": declared.message}}
	encoded, _ := json.Marshal(structured)
	return map[string]any{
		"content":           []any{map[string]any{"type": "text", "text": string(encoded)}},
		"structuredContent": structured,
		"isError":           true,
	}
}

func (s *Server) memoryTool(access *memoryAccess, name string, arguments json.RawMessage) (any, error) {
	switch name {
	case "memory_list_scopes":
		var input struct{}
		if err := decodeMCPStrict(arguments, &input); err != nil {
			return nil, err
		}
		return s.memoryScopesPayloadGuarded(access)
	case "memory_index":
		var input struct {
			Status        string  `json:"status,omitempty"`
			LibraryID     *string `json:"libraryId,omitempty"`
			ProjectID     *string `json:"projectId,omitempty"`
			IncludeGlobal *bool   `json:"includeGlobal,omitempty"`
			Tag           *string `json:"tag,omitempty"`
			Limit         *int    `json:"limit,omitempty"`
		}
		if err := decodeMCPStrict(arguments, &input); err != nil {
			return nil, err
		}
		if input.Status != "" && input.Status != "active" {
			return nil, mcpParams("Invalid params: status must be active.")
		}
		query := memoryIndexQuery{IncludeGlobal: true, Limit: 80, Budget: 32768}
		if input.LibraryID != nil {
			query.LibraryID = strings.TrimSpace(*input.LibraryID)
		}
		if input.ProjectID != nil {
			query.ProjectID = strings.TrimSpace(*input.ProjectID)
		}
		if input.IncludeGlobal != nil {
			query.IncludeGlobal = *input.IncludeGlobal
		}
		if input.Tag != nil {
			query.Tag = strings.TrimSpace(*input.Tag)
		}
		if input.Limit != nil {
			if *input.Limit < 1 || *input.Limit > memoryListLimitMax {
				return nil, mcpParams("Invalid params: limit must be an integer between 1 and 200.")
			}
			query.Limit = *input.Limit
		}
		if query.ProjectID != "" && !safeID(query.ProjectID) {
			return nil, mcpParams("Invalid params: projectId must be a safe project identifier.")
		}
		if query.ProjectID == "" && query.LibraryID == "" && !query.IncludeGlobal {
			return nil, mcpParams("Invalid params: select a projectId, libraryId or include global memory.")
		}
		if query.Tag != "" {
			tags, err := memoryTags([]string{query.Tag})
			if err != nil || len(tags) != 1 {
				return nil, mcpParams("Invalid params: tag must be a single normalized memory tag.")
			}
			query.Tag = tags[0]
		}
		return s.memoryIndexPayloadGuarded(access, query)
	case "memory_tree":
		var query memoryTreeQuery
		if err := decodeMCPStrict(arguments, &query); err != nil {
			return nil, err
		}
		if query.Depth != nil && (*query.Depth < 1 || *query.Depth > 8) {
			return nil, mcpParams("Invalid params: depth must be an integer between 1 and 8.")
		}
		if query.BudgetBytes != nil && (*query.BudgetBytes < memoryIndexBudgetMin || *query.BudgetBytes > memoryIndexBudgetMax) {
			return nil, mcpParams("Invalid params: budgetBytes must be an integer between 1024 and 65536.")
		}
		return memoryGuarded(s, access, func(a *memoryAccess) (any, error) {
			return s.memoryTreePayload(a, query)
		})
	case "memory_read":
		var input struct {
			ID             *string       `json:"id,omitempty"`
			IDs            mcpStringList `json:"ids,omitempty"`
			BudgetBytes    *int          `json:"budgetBytes,omitempty"`
			Section        string        `json:"section,omitempty"`
			IncludeSources bool          `json:"includeSources,omitempty"`
		}
		if err := decodeMCPStrict(arguments, &input); err != nil {
			return nil, err
		}
		ids := append([]string(nil), input.IDs...)
		if input.ID != nil {
			single := strings.TrimSpace(*input.ID)
			if single == "" {
				return nil, mcpParams("Invalid params: id must be a non-empty memory item id.")
			}
			ids = append(ids, single)
		}
		if len(ids) < 1 || len(ids) > memoryMaxBatchIDs {
			return nil, mcpParams("Invalid params: provide id or 1..10 memory item ids.")
		}
		if input.Section != "" && len(ids) != 1 {
			return nil, mcpParams("Invalid params: section requires exactly one memory item id.")
		}
		budget := memoryReadBudgetDef
		if input.BudgetBytes != nil {
			if *input.BudgetBytes < memoryReadBudgetMin || *input.BudgetBytes > memoryReadBudgetMax {
				return nil, mcpParams("Invalid params: budgetBytes must be an integer between 1024 and 1048576.")
			}
			budget = *input.BudgetBytes
		}
		return s.memoryReadPayloadGuarded(access, ids, budget, input.Section, input.IncludeSources)
	case "memory_search":
		var input struct {
			Status        string        `json:"status,omitempty"`
			Query         *string       `json:"query"`
			LibraryID     *string       `json:"libraryId,omitempty"`
			ProjectID     *string       `json:"projectId,omitempty"`
			IncludeGlobal *bool         `json:"includeGlobal,omitempty"`
			AllProjects   *bool         `json:"allProjects,omitempty"`
			Tags          mcpStringList `json:"tags,omitempty"`
			Limit         *int          `json:"limit,omitempty"`
			SubtreeID     string        `json:"subtreeId,omitempty"`
			ExpandLinks   int           `json:"expandLinks,omitempty"`
		}
		if err := decodeMCPStrict(arguments, &input); err != nil {
			return nil, err
		}
		if input.Status != "" && input.Status != "active" {
			return nil, mcpParams("Invalid params: status must be active.")
		}
		if input.Query == nil || strings.TrimSpace(*input.Query) == "" || utf8.RuneCountInString(strings.TrimSpace(*input.Query)) > memoryMaxQueryRunes {
			return nil, mcpParams("Invalid params: query is required and must be 1..500 characters.")
		}
		if len(input.Tags) > memoryMaxTagCount {
			return nil, mcpParams("Invalid params: tags may contain at most 12 entries.")
		}
		if input.ExpandLinks != 0 && input.ExpandLinks != 1 {
			return nil, mcpParams("Invalid params: expandLinks must be 0 or 1.")
		}
		search := memorySearchInput{
			Query: *input.Query, IncludeGlobal: input.IncludeGlobal, Tags: []string(input.Tags),
			SubtreeID: input.SubtreeID, ExpandLinks: input.ExpandLinks,
		}
		if input.LibraryID != nil {
			search.LibraryID = strings.TrimSpace(*input.LibraryID)
		}
		if input.ProjectID != nil {
			search.ProjectID = strings.TrimSpace(*input.ProjectID)
		}
		if input.AllProjects != nil {
			search.AllProjects = *input.AllProjects
		}
		if input.Limit != nil {
			if *input.Limit < 1 || *input.Limit > mcpSearchLimitMax {
				return nil, mcpParams("Invalid params: limit must be an integer between 1 and 50.")
			}
			search.Limit = *input.Limit
		}
		return s.memorySearchPayloadGuarded(access, search)
	case "memory_save":
		var input struct {
			Scope           string             `json:"scope"`
			LibraryID       string             `json:"libraryId,omitempty"`
			ProjectID       string             `json:"projectId,omitempty"`
			ID              string             `json:"id,omitempty"`
			ExpectedVersion *int               `json:"expectedVersion,omitempty"`
			Title           string             `json:"title"`
			Summary         string             `json:"summary"`
			Tags            mcpStringList      `json:"tags,omitempty"`
			Content         string             `json:"content"`
			Status          string             `json:"status,omitempty"`
			Pinned          *bool              `json:"pinned,omitempty"`
			ParentID        *string            `json:"parentId,omitempty"`
			SortOrder       *int               `json:"sortOrder,omitempty"`
			Aliases         *mcpStringList     `json:"aliases,omitempty"`
			Sources         *[]MemorySourceRef `json:"sources,omitempty"`
		}
		if err := decodeMCPStrict(arguments, &input); err != nil {
			return nil, err
		}
		if input.Scope != "global" && input.Scope != "project" && input.Scope != "library" {
			return nil, mcpParams("Invalid params: scope must be global, project or library.")
		}
		if input.Title == "" || input.Summary == "" || input.Content == "" {
			return nil, mcpParams("Invalid params: title, summary and content are required.")
		}
		if len(input.Tags) > memoryMaxTagCount {
			return nil, mcpParams("Invalid params: tags may contain at most 12 entries.")
		}
		if input.ExpectedVersion != nil && *input.ExpectedVersion < 1 {
			return nil, mcpParams("Invalid params: expectedVersion must be an integer of at least 1.")
		}
		switch input.Status {
		case "", "active":
		case "archived":
			// Archiving is a delete-class operation and only memory_delete may do it.
			return nil, mcpParams("Invalid params: memory_save accepts status active; use memory_delete to archive.")
		default:
			return nil, mcpParams("Invalid params: status must be active.")
		}
		expectedVersion := 0
		if input.ExpectedVersion != nil {
			expectedVersion = *input.ExpectedVersion
		}
		if input.ID != "" && expectedVersion < 1 {
			return nil, mcpParams("Invalid params: expectedVersion is required when id is supplied.")
		}
		if input.ID == "" && input.ExpectedVersion != nil {
			return nil, mcpParams("Invalid params: expectedVersion can only be supplied when updating an existing id.")
		}
		if input.SortOrder != nil {
			if err := validateMemorySortOrder(*input.SortOrder); err != nil {
				return nil, mcpParams("Invalid params: " + err.Error())
			}
		}
		save := memorySaveInput{
			Scope: input.Scope, ProjectID: input.ProjectID, LibraryID: input.LibraryID, ID: input.ID, ExpectedVersion: expectedVersion,
			Title: input.Title, Summary: input.Summary, Tags: []string(input.Tags), Content: input.Content,
			Status: input.Status, Pinned: input.Pinned, ParentID: input.ParentID, SortOrder: input.SortOrder,
		}
		if input.Aliases != nil {
			aliases := []string(*input.Aliases)
			save.Aliases = &aliases
		}
		if input.Sources != nil {
			sources, err := memorySources(*input.Sources)
			if err != nil {
				return nil, mcpParams("Invalid params: " + err.Error())
			}
			save.Sources = &sources
		}
		_, payload, err := s.memoryApply(access, func(a *memoryAccess, m *memoryMutation) (int, any, error) {
			return s.memorySave(m, a, save)
		})
		return payload, err
	case "memory_delete":
		var input struct {
			ID              string `json:"id"`
			ExpectedVersion *int   `json:"expectedVersion"`
			Permanent       *bool  `json:"permanent,omitempty"`
		}
		if err := decodeMCPStrict(arguments, &input); err != nil {
			return nil, err
		}
		if input.ID == "" {
			return nil, mcpParams("Invalid params: id is required.")
		}
		if input.ExpectedVersion == nil || *input.ExpectedVersion < 1 {
			return nil, mcpParams("Invalid params: expectedVersion is required and must be at least 1.")
		}
		permanent := input.Permanent != nil && *input.Permanent
		_, payload, err := s.memoryApply(access, func(a *memoryAccess, m *memoryMutation) (int, any, error) {
			return s.memoryDelete(m, a, input.ID, *input.ExpectedVersion, permanent)
		})
		return payload, err
	}
	return nil, problem(500, "MCP_UNKNOWN_TOOL", "Unknown memory tool: "+name)
}

// Guarded wrappers keep MCP tool calls inside the same credential re-validation
// and membership-generation guard as the REST routes.
func (s *Server) memoryScopesPayloadGuarded(access *memoryAccess) (any, error) {
	return memoryGuarded(s, access, func(a *memoryAccess) (any, error) {
		return s.memoryScopesPayload(a)
	})
}

func (s *Server) memoryIndexPayloadGuarded(access *memoryAccess, query memoryIndexQuery) (any, error) {
	return memoryGuarded(s, access, func(a *memoryAccess) (any, error) {
		return s.memoryIndexPayload(a, query)
	})
}

func (s *Server) memoryReadPayloadGuarded(access *memoryAccess, ids []string, budget int, section string, includeSources bool) (any, error) {
	return memoryGuarded(s, access, func(a *memoryAccess) (any, error) {
		return s.memoryReadPayload(a, ids, budget, section, includeSources)
	})
}

func (s *Server) memorySearchPayloadGuarded(access *memoryAccess, input memorySearchInput) (any, error) {
	return memoryGuarded(s, access, func(a *memoryAccess) (any, error) {
		return s.memorySearchPayload(a, input)
	})
}

func writeMCPError(w http.ResponseWriter, id json.RawMessage, code int, message string) {
	if len(bytes.TrimSpace(id)) == 0 {
		id = json.RawMessage("null")
	}
	writeJSON(w, 200, mcpResponse{JSONRPC: "2.0", ID: id, Error: &mcpError{Code: code, Message: message}})
}

func memoryMCPTools() []any {
	stringSchema := func(description string) map[string]any {
		return map[string]any{"type": "string", "description": description}
	}
	return []any{
		map[string]any{
			"name":        "memory_list_scopes",
			"description": "List the memory scopes visible to this token with live roles and item counts.",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false},
		},
		map[string]any{
			"name":        "memory_index",
			"description": "L0 catalog of active memory items (no body text). Start here for progressive disclosure.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"status":        map[string]any{"type": "string", "enum": []string{"active"}},
					"libraryId":     stringSchema("Optional independent library; cannot be combined with projectId."),
					"projectId":     stringSchema("Optional project whose default and bound libraries are included alongside global memory."),
					"includeGlobal": map[string]any{"type": "boolean", "description": "Include the token owner's global memory. Defaults to true."},
					"tag":           stringSchema("Optional normalized tag filter."),
					"limit":         map[string]any{"type": "integer", "minimum": 1, "maximum": 200, "description": "Maximum catalog entries. Defaults to 80."},
				},
				"additionalProperties": false,
			},
		},
		map[string]any{
			"name":        "memory_tree",
			"description": "Browse active memory items as a bounded hierarchy, optionally under one root.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"libraryId":       stringSchema("Optional independent library; cannot be combined with projectId."),
					"projectId":       stringSchema("Optional project whose default and bound libraries are included."),
					"includeGlobal":   map[string]any{"type": "boolean", "default": true},
					"rootId":          stringSchema("Optional memory item ID selecting a subtree."),
					"depth":           map[string]any{"type": "integer", "minimum": 1, "maximum": 8, "default": 6},
					"tag":             stringSchema("Optional normalized tag filter."),
					"includeHeadings": map[string]any{"type": "boolean", "default": false},
					"budgetBytes":     map[string]any{"type": "integer", "minimum": 1024, "maximum": 65536, "default": 32768},
				},
				"additionalProperties": false,
			},
		},
		map[string]any{
			"name":        "memory_read",
			"description": "L2 read of explicit memory IDs (pass id for one item or ids for 1..10 items) with a tool-payload (structuredContent) byte budget. Inaccessible IDs are reported in missingIds.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id":             stringSchema("Optional single memory ID alias when reading one item."),
					"ids":            map[string]any{"type": "array", "minItems": 1, "maxItems": 10, "items": map[string]any{"type": "string"}},
					"budgetBytes":    map[string]any{"type": "integer", "minimum": 1024, "maximum": 1048576, "description": "Byte budget for the tool result JSON payload (structuredContent). Defaults to 524288."},
					"section":        stringSchema("Optional heading text or slug, valid when reading one item."),
					"includeSources": map[string]any{"type": "boolean", "default": false, "description": "Include hidden provenance sources only when tracing back to original code, docs, or URLs."},
				},
				"additionalProperties": false,
			},
		},
		map[string]any{
			"name":        "memory_search",
			"description": "L1 deterministic Chinese-aware BM25 search with bounded snippets.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"status":        map[string]any{"type": "string", "enum": []string{"active"}},
					"query":         stringSchema("Search query, 1..500 characters."),
					"libraryId":     stringSchema("Optional independent library; cannot be combined with projectId."),
					"projectId":     stringSchema("Optional project whose default and bound libraries are searched alongside global memory."),
					"includeGlobal": map[string]any{"type": "boolean", "description": "Include global memory. Defaults to true."},
					"allProjects":   map[string]any{"type": "boolean", "description": "Search every readable project. Defaults to false."},
					"tags":          map[string]any{"type": "array", "maxItems": 12, "items": map[string]any{"type": "string"}},
					"limit":         map[string]any{"type": "integer", "minimum": 1, "maximum": 50, "description": "Maximum hits. Defaults to 10."},
					"subtreeId":     stringSchema("Optional memory item ID selecting a subtree."),
					"expandLinks":   map[string]any{"type": "integer", "minimum": 0, "maximum": 1, "default": 0},
				},
				"required":             []string{"query"},
				"additionalProperties": false,
			},
		},
		map[string]any{
			"name":        "memory_save",
			"description": "Create a memory item, or update it when id and expectedVersion are supplied. Archiving is done exclusively through memory_delete.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"scope":           map[string]any{"type": "string", "enum": []string{"global", "project", "library"}},
					"libraryId":       stringSchema("Required when scope is library."),
					"projectId":       stringSchema("Required when scope is project."),
					"id":              stringSchema("Existing item ID for updates."),
					"expectedVersion": map[string]any{"type": "integer", "minimum": 1, "description": "Required for updates; mismatch returns 409 MEMORY_CHANGED."},
					"title":           stringSchema("1..160 character single-line title."),
					"summary":         stringSchema("1..240 character trigger hint."),
					"tags":            map[string]any{"type": "array", "maxItems": 12, "items": map[string]any{"type": "string"}},
					"content":         stringSchema("Markdown body, 1..65536 UTF-8 bytes."),
					"status":          map[string]any{"type": "string", "enum": []string{"active"}},
					"pinned":          map[string]any{"type": "boolean"},
					"parentId":        stringSchema("Optional parent in the same scope. Set to an empty string to move to the root."),
					"sortOrder":       map[string]any{"type": "integer", "minimum": memoryMinSortOrder, "maximum": memoryMaxSortOrder},
					"aliases": map[string]any{"type": "array", "maxItems": 16, "items": map[string]any{"type": "string", "minLength": 1, "maxLength": 60}},
					"sources": map[string]any{
						"type":        "array",
						"maxItems":    memoryMaxSourceCount,
						"description": "Optional hidden provenance sources (code/doc/url/session/table/other), omitted from normal reads unless includeSources=true.",
						"items": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"kind":  map[string]any{"type": "string", "enum": []string{"code", "doc", "url", "session", "table", "other"}},
								"path":  stringSchema("Source path, repo directory, doc path, or URL (1..512 characters)."),
								"label": stringSchema("Optional short description (at most 160 characters)."),
							},
							"required":             []string{"path"},
							"additionalProperties": false,
						},
					},
				},
				"required":             []string{"scope", "title", "summary", "content"},
				"additionalProperties": false,
			},
		},
		map[string]any{
			"name":        "memory_delete",
			"description": "Archive a memory item by default, or permanently remove it with its history.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id":              stringSchema("Memory item ID."),
					"expectedVersion": map[string]any{"type": "integer", "minimum": 1},
					"permanent":       map[string]any{"type": "boolean", "description": "Permanently delete with every retained revision."},
				},
				"required":             []string{"id", "expectedVersion"},
				"additionalProperties": false,
			},
		},
	}
}

func memoryMCPKnownTool(name string) bool {
	switch name {
	case "memory_list_scopes", "memory_index", "memory_tree", "memory_read", "memory_search", "memory_save", "memory_delete":
		return true
	}
	return false
}
