package messaginghttp

import (
	"errors"
	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/capabilities/messaging"
	"github.com/ai-builder/controller/internal/contract"
	"net/http"
	"strings"
)

type Execute func(*http.Request, string, []byte) (int, any, error)

func Register(r api.Registrar, store func() *messaging.Store, execute Execute) {
	for _, pattern := range []string{
		"GET /api/v1/event-sources", "POST /api/v1/event-sources", "GET /api/v1/event-sources/{id}", "POST /api/v1/event-sources/{id}",
		"POST /api/v1/event-sources/{id}/delete", "POST /api/v1/event-sources/{id}/emit", "GET /api/v1/event-sources/{id}/events",
		"POST /api/v1/event-sources/{id}/create-standard-table", "GET /api/v1/events/{id}",
		"GET /api/v1/event-sources/{id}/subscriptions", "POST /api/v1/event-sources/{id}/subscriptions",
		"POST /api/v1/event-subscriptions/{id}", "POST /api/v1/event-subscriptions/{id}/delete",
		"GET /api/v1/event-deliveries", "POST /api/v1/event-deliveries/{id}/replay",
		"GET /api/v1/channels", "POST /api/v1/channels", "GET /api/v1/channels/{id}", "GET /api/v1/channels/{id}/sends", "POST /api/v1/channels/{id}",
		"POST /api/v1/channels/{id}/delete", "POST /api/v1/channels/{id}/send", "POST /api/v1/channels/{id}/test",
		"GET /api/v1/messages/routes", "POST /api/v1/messages/routes", "GET /api/v1/messages/routes/{id}",
		"POST /api/v1/messages/routes/{id}", "POST /api/v1/messages/routes/{id}/delete",
		"PATCH /api/v1/messages/routes/{id}", "DELETE /api/v1/messages/routes/{id}",
		"GET /api/v1/messages/topology",
		"GET /api/v1/messages/events/{id}/trace",
		"GET /api/v1/messages/runs", "POST /api/v1/messages/runs", "GET /api/v1/messages/runs/{id}",
		"POST /api/v1/messages/runs/{id}/pause", "POST /api/v1/messages/runs/{id}/resume", "POST /api/v1/messages/runs/{id}/cancel",
		"POST /api/v1/messages/runs/{id}/retry-failed",
		"GET /api/v1/messages/email-actions/{token}", "POST /api/v1/messages/email-actions/{token}",
		"GET /api/v1/messages/identity-bindings", "POST /api/v1/messages/identity-bindings",
		"POST /api/v1/messages/identity-bindings/{id}/delete", "POST /api/v1/messages/identity-bindings/challenge",
		"POST /api/v1/sessions/{id}/emit-event", "POST /api/v1/sessions/{id}/messages/emit",
		"GET /api/v1/messages/interactions", "POST /api/v1/messages/interactions/{id}/respond",
	} {
		r.HandleHTTP(pattern, func(w http.ResponseWriter, req *http.Request) {
			if store() == nil {
				api.WriteError(w, unconfigured())
				return
			}
			raw, err := api.ReadJSON(w, req, api.AutomationJSON)
			if err != nil {
				api.WriteError(w, err)
				return
			}
			if strings.Contains(pattern, "/email-actions/") {
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Referrer-Policy", "no-referrer")
			}
			status, data, err := execute(req, pattern, raw)
			if err != nil {
				var p *contract.Problem
				if pattern == "POST /api/v1/messages/interactions/{id}/respond" && errors.As(err, &p) &&
					(p.Code == "SESSION_OWNER_REQUIRED" || p.Code == "WEB_CONFIRMATION_REQUIRED") {
					detail := map[string]string{"code": string(p.Code), "message": p.Message}
					api.WriteJSON(w, p.Status, map[string]any{"code": string(p.Code), "message": p.Message, "error": detail})
					return
				}
				api.WriteError(w, messaging.DBError(err))
				return
			}
			api.WriteJSON(w, status, data)
		})
	}
	r.HandleHTTP("POST /api/v1/hooks/{id}", func(w http.ResponseWriter, req *http.Request) {
		s := store()
		if s == nil {
			api.WriteError(w, unconfigured())
			return
		}
		serveHook(s, w, req)
	})
}

func unconfigured() error {
	return contract.NewProblem(503, "DATA_STORE_UNCONFIGURED", "Configure PostgreSQL to use messages.")
}

func ChangesAuthorization(method, pattern string) bool {
	return method == http.MethodPatch || method == http.MethodDelete || method == http.MethodPost && (pattern == "POST /api/v1/event-sources/{id}/delete" ||
		pattern == "POST /api/v1/channels/{id}/delete" || strings.HasPrefix(pattern, "POST /api/v1/messages/routes") ||
		strings.HasSuffix(pattern, "/subscriptions") || strings.HasPrefix(pattern, "POST /api/v1/event-subscriptions/") ||
		pattern == "POST /api/v1/messages/identity-bindings/{id}/delete")
}

func Request(r *http.Request, pattern string, raw []byte) messaging.Request {
	return messaging.Request{ID: r.PathValue("id"), Token: r.PathValue("token"), Method: r.Method, Pattern: pattern, Key: r.Header.Get("Idempotency-Key"), Query: r.URL.Query(), Body: raw}
}
