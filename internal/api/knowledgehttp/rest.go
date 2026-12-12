package knowledgehttp

import (
	"log/slog"
	"net/http"
	"strings"

	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/contract"
)

type RESTSession struct {
	Subject  contract.Subject
	Dispatch func([]byte) (int, []byte, error)
}

type RESTCredentials func(*http.Request, bool) (RESTSession, error)

func serveREST(resolve RESTCredentials, w http.ResponseWriter, r *http.Request) {
	raw, err := ReadBody(w, r, 1<<20)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	tokensOnly := strings.HasPrefix(r.URL.Path, "/api/v1/memory/tokens") || strings.HasPrefix(r.URL.Path, "/api/v1/account/tokens")
	session, err := resolve(r, tokensOnly)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	if session.Subject.BrowserSession && r.Method == "POST" {
		if err := api.RequireBrowserHeader(r); err != nil {
			api.WriteError(w, err)
			return
		}
		if Mutates(r.Pattern) && !api.ValidUUIDKey(r.Header.Get("Idempotency-Key")) {
			api.WriteError(w, contract.NewProblem(400, "INVALID_ARGUMENT", "Idempotency-Key must be a stable UUID; reuse it when retrying this request."))
			return
		}
	}
	status, body, err := session.Dispatch(raw)
	if err != nil {
		slog.Error("memory dispatch failed", "pattern", r.Pattern, "userId", session.Subject.ID, "error", err)
		api.WriteError(w, err)
		return
	}
	w.WriteHeader(status)
	_, _ = w.Write(body)
}
