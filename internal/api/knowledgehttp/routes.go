package knowledgehttp

import (
	"net/http"
	"strings"

	"github.com/ai-builder/controller/internal/api"
)

type Routes struct {
	ExternalTokens bool
	REST           RESTCredentials
	MCP            MCPCredentials
	MCPGet         func(*http.Request) error
}

func OwnsPath(path string) bool {
	return strings.HasPrefix(path, "/api/v1/memory/") || path == "/api/v1/mcp/memory" || path == "/mcp/memory"
}

func Register(r api.Registrar, auth Routes) {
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
		if auth.ExternalTokens && strings.Contains(pattern, "/tokens") {
			continue
		}
		r.HandleHTTP(pattern, func(w http.ResponseWriter, req *http.Request) { serveREST(auth.REST, w, req) })
	}
	for _, path := range []string{"/api/v1/mcp/memory", "/mcp/memory"} {
		r.HandleHTTP("GET "+path, func(w http.ResponseWriter, req *http.Request) { serveMCPGet(auth.MCPGet, w, req) })
		r.HandleHTTP("POST "+path, func(w http.ResponseWriter, req *http.Request) { serveMCPPost(auth.MCP, w, req) })
	}
}
