package knowledgehttp

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/contract"
)

const mcpMaxBodyBytes = 512 << 10
const MaxMCPBatchEntries = 20

type MCPCall func(MCPRequest) MCPResponse
type MCPCredentials func(*http.Request) (MCPCall, error)

type MCPError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type MCPResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *MCPError       `json:"error,omitempty"`
}

// MCPRequest is a structurally validated JSON-RPC 2.0 request. HasID separates a
// real notification (no "id" member) from requests with an invalid id.
type MCPRequest struct {
	ID     json.RawMessage
	HasID  bool
	Method string
	Params json.RawMessage
}

func serveMCPGet(check func(*http.Request) error, w http.ResponseWriter, r *http.Request) {
	if err := check(r); err != nil {
		api.WriteError(w, err)
		return
	}
	w.Header().Set("Allow", "POST")
	api.WriteError(w, contract.NewProblem(http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Streamable HTTP MCP is served over POST only."))
}

func serveMCPPost(authorize MCPCredentials, w http.ResponseWriter, r *http.Request) {
	raw, err := ReadBody(w, r, mcpMaxBodyBytes)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	call, err := authorize(r)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || !json.Valid(trimmed) {
		writeMCPError(w, nil, -32700, "Parse error: send a JSON-RPC 2.0 object or batch array.")
		return
	}
	if trimmed[0] == '[' {
		serveMCPBatch(w, call, trimmed)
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
	api.WriteJSON(w, 200, call(request))
}

// memoryMCPBatch serves a JSON-RPC batch: at most 20 entries, an empty array is
// invalid, notification-only batches answer 202 with an empty body and mixed
// batches return responses only for entries that carried an id.
func serveMCPBatch(w http.ResponseWriter, call MCPCall, raw []byte) {
	var entries []json.RawMessage
	if err := json.Unmarshal(raw, &entries); err != nil {
		writeMCPError(w, nil, -32700, "Parse error: the JSON-RPC batch array is malformed.")
		return
	}
	if len(entries) == 0 {
		writeMCPError(w, nil, -32600, "Invalid request: an empty JSON-RPC batch contains no requests.")
		return
	}
	if len(entries) > MaxMCPBatchEntries {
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
			responses = append(responses, MCPResponse{JSONRPC: "2.0", ID: id, Error: &MCPError{Code: envelopeErr.code, Message: envelopeErr.message}})
			continue
		}
		if !request.HasID {
			continue
		}
		responses = append(responses, call(request))
	}
	if len(responses) == 0 {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	api.WriteJSON(w, 200, responses)
}

type mcpEnvelopeError struct {
	id      json.RawMessage
	code    int
	message string
}

// parseMCPRequest distinguishes invalid JSON (handled by the caller as -32700)
// from a structurally invalid JSON-RPC request (-32600). Missing or wrong types
// for jsonrpc, method, id and params are never treated as notifications.
func parseMCPRequest(raw json.RawMessage) (MCPRequest, *mcpEnvelopeError) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return MCPRequest{}, &mcpEnvelopeError{code: -32600, message: "Invalid request: a JSON-RPC 2.0 object is required."}
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &fields); err != nil {
		return MCPRequest{}, &mcpEnvelopeError{code: -32600, message: "Invalid request: a JSON-RPC 2.0 object is required."}
	}
	request := MCPRequest{}
	if idRaw, ok := fields["id"]; ok {
		if !validMCPID(idRaw) {
			return MCPRequest{}, &mcpEnvelopeError{code: -32600, message: "Invalid request: id must be a string or a number."}
		}
		request.HasID = true
		request.ID = json.RawMessage(bytes.TrimSpace(idRaw))
	}
	fail := func(message string) (MCPRequest, *mcpEnvelopeError) {
		return MCPRequest{}, &mcpEnvelopeError{id: request.ID, code: -32600, message: message}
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

func ValidMCPJSONObject(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && trimmed[0] == '{' && json.Valid(trimmed)
}

func writeMCPError(w http.ResponseWriter, id json.RawMessage, code int, message string) {
	if len(bytes.TrimSpace(id)) == 0 {
		id = json.RawMessage("null")
	}
	api.WriteJSON(w, 200, MCPResponse{JSONRPC: "2.0", ID: id, Error: &MCPError{Code: code, Message: message}})
}
