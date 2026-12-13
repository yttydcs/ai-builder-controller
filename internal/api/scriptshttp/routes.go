package scriptshttp

import (
	"errors"
	"net/http"

	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/capabilities/scripts"
	"github.com/ai-builder/controller/internal/contract"
)

type Control struct {
	Dispatch func(*http.Request, scripts.Request) (int, any, error)
	Payload  func(*http.Request) (any, error)
	Events   func(*http.Request, scripts.NodeEvent) error
}

func Register(r api.Registrar, c Control) {
	routes := map[string]string{
		"GET /api/v1/scripts": "list", "POST /api/v1/scripts": "create", "GET /api/v1/scripts/{id}": "show",
		"POST /api/v1/scripts/{id}": "edit", "POST /api/v1/scripts/{id}/delete": "delete",
		"POST /api/v1/scripts/{id}/run": "run", "GET /api/v1/scripts/{id}/runs": "script-runs",
		"GET /api/v1/script-runs": "runs", "GET /api/v1/script-runs/{runId}": "status",
		"POST /api/v1/script-runs/{runId}/progress": "progress", "GET /api/v1/script-runs/{runId}/logs": "logs",
		"POST /api/v1/script-runs/{runId}/cancel": "cancel",
	}
	for pattern, action := range routes {
		body := api.BodyPolicy{}
		if pattern[0] == 'P' {
			body = api.AutomationJSON
		}
		r.Handle(pattern, body, func(w http.ResponseWriter, req *http.Request, raw []byte) {
			var key string
			if action == "run" {
				key = req.Header.Get("Idempotency-Key")
			}
			status, result, err := c.Dispatch(req, scripts.Request{ID: req.PathValue("id"), RunID: req.PathValue("runId"), Action: action,
				Query: req.URL.Query(), Body: raw, CLI: req.Header.Get("X-AIBuilder-Client") == "cli", IdempotencyKey: key, ValidKey: api.ValidUUIDKey(key)})
			respond(w, status, result, err)
		})
	}
	r.HandleHTTP("GET /api/v1/machines/{id}/script-runs/{runId}/payload", func(w http.ResponseWriter, req *http.Request) {
		body, err := c.Payload(req)
		respond(w, 200, body, err)
	})
	r.Handle("POST /api/v1/machines/{id}/script-runs/{runId}/events", api.AutomationJSON, func(w http.ResponseWriter, req *http.Request, raw []byte) {
		var event scripts.NodeEvent
		if err := api.DecodeJSON(raw, &event); err != nil {
			api.WriteError(w, contract.NewProblem(400, "INVALID_ARGUMENT", "Invalid JSON body: "+err.Error()))
			return
		}
		err := c.Events(req, event)
		var p *contract.Problem
		if errors.As(err, &p) && (p.Code == "CASE_LEASE_STALE" || p.Code == "INSTANCE_CHANGED" || p.Code == "NOT_FOUND") {
			err = nil
		}
		respond(w, 200, map[string]bool{"ok": true}, err)
	})
}

func respond(w http.ResponseWriter, status int, body any, err error) {
	if err != nil {
		api.WriteError(w, scripts.DBError(err))
		return
	}
	api.WriteJSON(w, status, body)
}
