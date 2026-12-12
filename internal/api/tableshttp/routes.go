package tableshttp

import (
	"net/http"
	"strings"

	"github.com/ai-builder/controller/internal/api"
)

type Routes struct {
	Table               func(http.ResponseWriter, *http.Request, string)
	PublicTable         func(http.ResponseWriter, *http.Request, string)
	Collaboration       http.HandlerFunc
	PublicCollaboration http.HandlerFunc
	PublicAsset         http.HandlerFunc
}

func Register(r api.Registrar, handlers Routes) {
	patterns := map[string]string{
		"GET /api/v1/tables": "list", "POST /api/v1/tables": "create",
		"GET /api/v1/tables/{id}": "schema", "POST /api/v1/tables/{id}": "update",
		"POST /api/v1/tables/{id}/delete":                  "delete-table",
		"POST /api/v1/tables/{id}/columns":                 "column",
		"POST /api/v1/tables/{id}/columns/{colId}":         "column",
		"POST /api/v1/tables/{id}/columns/{colId}/delete":  "drop-column",
		"POST /api/v1/tables/{id}/query":                   "query",
		"GET /api/v1/tables/{id}/rows/{rowId}":             "get-row",
		"GET /api/v1/tables/{id}/shares":                   "list-shares",
		"POST /api/v1/tables/{id}/shares":                  "create-share",
		"POST /api/v1/tables/{id}/shares/{shareId}/revoke": "revoke-share",
		"POST /api/v1/tables/{id}/open-share":              "open-share",
		"GET /api/v1/tables/{id}/snapshots":                "list-snapshots",
		"POST /api/v1/tables/{id}/snapshots":               "create-snapshot",
		"GET /api/v1/tables/{id}/presence":                 "presence",
		"POST /api/v1/tables/{id}/presence":                "presence",
	}
	for _, action := range []string{"append", "upsert", "patch", "delete", "claim", "release"} {
		patterns["POST /api/v1/tables/{id}/rows/"+action] = action
	}
	for pattern, action := range patterns {
		r.HandleHTTP(pattern, func(w http.ResponseWriter, r *http.Request) { handlers.Table(w, r, action) })
	}
	for _, action := range []string{"open", "query", "rows/append", "rows/patch", "presence"} {
		r.HandleHTTP("POST /api/v1/public-table-shares/{token}/"+action, func(w http.ResponseWriter, r *http.Request) {
			handlers.PublicTable(w, r, strings.TrimPrefix(action, "rows/"))
		})
	}
	r.HandleHTTP("GET /api/v1/tables/{id}/collab", handlers.Collaboration)
	r.HandleHTTP("GET /api/v1/public-table-shares/{token}/collab", handlers.PublicCollaboration)
	r.HandleHTTP("GET /api/v1/public-table-shares/{token}/assets/{assetId}", handlers.PublicAsset)
}
