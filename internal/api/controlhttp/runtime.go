package controlhttp

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control"
	"github.com/ai-builder/controller/internal/control/sessions"
	"github.com/jackc/pgx/v5"
)

type runtimeActor struct {
	account Actor
	source  sessions.Session
	secret  string
}

func (h *Handler) runtimeActor(r *http.Request) (runtimeActor, error) {
	secret := bearer(r)
	if strings.HasPrefix(secret, "asess_") {
		s, err := h.Control.Sessions.Runtime(r.Context(), secret)
		return runtimeActor{secret: secret, source: s}, err
	}
	a, err := h.Actor(r, "")
	return runtimeActor{account: a}, err
}

func (h *Handler) runtimeViewer(a runtimeActor, id string, token string) sessions.VerifyViewer {
	if a.secret == "" {
		return h.Viewer(a.account, token)
	}
	return func(ctx context.Context, tx pgx.Tx) (sessions.Viewer, error) {
		s, err := h.Control.Sessions.RuntimeTx(ctx, tx, a.secret, false)
		if err != nil {
			return sessions.Viewer{}, err
		}
		if id != "" {
			if _, err = h.Control.Sessions.RuntimeTargetTx(ctx, tx, s, id); err != nil {
				return sessions.Viewer{}, err
			}
		}
		return sessions.Viewer{UserID: s.OwnerID}, nil
	}
}

func (h *Handler) registerRuntime(r api.Registrar) {
	r.Handle("POST /api/v1/runtime/sessions/start", controlJSON, h.runtimeStart)
	r.HandleHTTP("GET /api/v1/runtime/status", func(w http.ResponseWriter, req *http.Request) {
		a, err := h.runtimeActor(req)
		if err != nil {
			api.WriteError(w, err)
			return
		}
		if a.secret != "" {
			result, err := h.Control.Sessions.View(req.Context(), h.runtimeViewer(a, a.source.ID, ""), a.source.ID, h.now())
			respond(w, 200, map[string]any{"session": result, "projectId": a.source.ProjectID}, err)
			return
		}
		projects, err := h.Control.Identity.Projects(req.Context(), a.account.Principal.UserID)
		respond(w, 200, map[string]any{"projects": projects, "memoryScopes": []string{"global"}}, err)
	})
	r.HandleHTTP("GET /api/v1/runtime/sessions/{id}/read", func(w http.ResponseWriter, req *http.Request) {
		a, err := h.runtimeActor(req)
		if err != nil {
			api.WriteError(w, err)
			return
		}
		id := req.PathValue("id")
		verify := h.runtimeViewer(a, id, req.Header.Get("X-Share-View-Token"))
		if view := req.URL.Query().Get("view"); view != "" && view != "events" {
			api.WriteError(w, invalid("Use the events view for a paginated runtime read."))
			return
		}
		value, err := h.Control.Sessions.View(req.Context(), verify, id, h.now())
		if err != nil {
			api.WriteError(w, err)
			return
		}
		after, err := queryInt(req, "after", 0)
		if err != nil {
			api.WriteError(w, err)
			return
		}
		page, err := h.Control.Sessions.Events(req.Context(), verify, id, after, 200, h.now())
		respond(w, 200, map[string]any{"session": value, "view": "events", "events": page.Events, "nextSequence": page.NextSequence}, err)
	})
	r.Handle("POST /api/v1/runtime/sessions/{id}/wait", controlJSON, h.runtimeWait)
	for _, action := range []string{"send", "answer", "cancel", "watch"} {
		r.Handle("POST /api/v1/runtime/sessions/{id}/"+action, controlJSON, h.runtimeAction(action))
	}
	r.Handle("GET /api/v1/sessions/{id}/inbox", api.BodyPolicy{}, h.inboxHTTP)
	r.Handle("PUT /api/v1/sessions/{id}/inbox/order", controlJSON, h.inboxHTTP)
	r.Handle("POST /api/v1/sessions/{id}/inbox/{envelopeId}/steer", controlJSON, h.inboxHTTP)
	h.account(r, "DELETE /api/v1/sessions/{id}/inbox/{envelopeId}", SessionOwner, true, func(req *http.Request, a Actor, _ []byte) (int, any, error) {
		err := h.Control.Sessions.RemoveInbox(req.Context(), a.Principal.UserID, req.PathValue("id"), req.PathValue("envelopeId"))
		if err == nil {
			h.changed(req, "session", req.PathValue("id"))
		}
		return 200, map[string]bool{"ok": true}, err
	})
}

func (h *Handler) runtimeWait(w http.ResponseWriter, r *http.Request, raw []byte) {
	var in struct {
		TimeoutMS *int `json:"timeoutMs"`
	}
	if err := decode(raw, &in); err != nil {
		api.WriteError(w, err)
		return
	}
	timeout := 20000
	if in.TimeoutMS != nil {
		timeout = *in.TimeoutMS
	}
	if timeout < 0 || timeout > 60000 {
		api.WriteError(w, invalid("timeoutMs must be between 0 and 60000."))
		return
	}
	a, err := h.runtimeActor(r)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	id := r.PathValue("id")
	verify := h.runtimeViewer(a, id, r.Header.Get("X-Share-View-Token"))
	timeLimit := time.NewTimer(time.Duration(timeout) * time.Millisecond)
	defer timeLimit.Stop()
	expired := timeout == 0
	for {
		wake, release := h.Control.Runtime.Watch(control.WakeKey{Kind: "session", ID: id})
		value, err := h.Control.Sessions.View(r.Context(), verify, id, h.now())
		busy := value.Status == "opening" || value.Status == "running"
		if err != nil || !busy || expired {
			release()
			respond(w, 200, map[string]any{"session": value, "timedOut": expired && busy, "pendingPermissions": map[string]any{}}, err)
			return
		}
		select {
		case <-r.Context().Done():
			release()
			return
		case <-timeLimit.C:
			expired = true
		case <-wake:
		}
		release()
	}
}

func (h *Handler) runtimeAction(action string) func(http.ResponseWriter, *http.Request, []byte) {
	return func(w http.ResponseWriter, r *http.Request, raw []byte) {
		a, err := h.runtimeActor(r)
		if err != nil {
			api.WriteError(w, err)
			return
		}
		repo := h.Control.Sessions
		id := r.PathValue("id")
		user := a.account.Principal.UserID
		receiptUser := user
		if a.secret != "" {
			user = a.source.OwnerID
			receiptUser = "runtime:" + a.source.ID
		}
		var tr pgx.Tx
		out, err := h.mutation.Execute(r.Context(), r, receiptUser, raw, h.now(), func(ctx context.Context, tx pgx.Tx) error {
			tr = tx
			if a.secret == "" {
				return h.requireScope(ctx, tx, r, a.account, SessionOwner, raw)
			}
			current, err := repo.RuntimeTx(ctx, tx, a.secret, true)
			if err != nil {
				return err
			}
			_, err = repo.RuntimeTargetTx(ctx, tx, current, id)
			return err
		}, func(ctx context.Context) (int, any, error) {
			req := r.WithContext(ctx)
			switch action {
			case "watch":
				var in struct {
					NotifySessionID string `json:"notifySessionId"`
				}
				if err := decode(raw, &in); err != nil {
					return 0, nil, err
				}
				if a.secret != "" {
					if in.NotifySessionID != "" && in.NotifySessionID != a.source.ID {
						return 0, nil, problem(403, "RUNTIME_SCOPE_DENIED", "A runtime watch must notify its source session.")
					}
					in.NotifySessionID = a.source.ID
				}
				if _, err := repo.OwnedTx(ctx, tr, user, in.NotifySessionID); err != nil {
					return 0, nil, err
				}
				return 200, map[string]bool{"ok": true}, repo.PutWatchTx(ctx, tr, id, sessions.Watch{WatcherSessionID: in.NotifySessionID, CreatedAt: h.now()})
			case "send":
				var in struct {
					Message string `json:"message"`
				}
				if err := decode(raw, &in); err != nil {
					return 0, nil, err
				}
				if strings.TrimSpace(in.Message) == "" || len(in.Message) > 100000 {
					return 0, nil, invalid("A message of at most 100000 characters is required.")
				}
				value, changes, err := repo.EnqueueInboxTx(ctx, tr, id, digest([]byte(receiptUser+"\n"+r.Header.Get("Idempotency-Key"))), sessions.InboxEntry{Kind: "message", Text: in.Message, SenderUserID: user, Source: "runtime"}, h.now())
				if err == nil {
					h.changes(req, changes)
				}
				return 202, map[string]any{"ok": true, "envelopeId": value.ID, "delivery": "queued"}, err
			case "answer":
				var in struct {
					RequestID string `json:"requestId"`
					OptionID  string `json:"optionId"`
				}
				if err := decode(raw, &in); err != nil {
					return 0, nil, err
				}
				if !contract.EntityID(in.RequestID).Valid() || !contract.EntityID(in.OptionID).Valid() {
					return 0, nil, invalid("Choose a permission request and option.")
				}
				cmd, changes, err := repo.Permission(ctx, user, id, in.RequestID, in.OptionID, a.secret != "", h.now())
				if err == nil {
					h.changes(req, changes)
				}
				return 202, map[string]any{"commandId": cmd.ID}, err
			default:
				_, cmd, changes, err := repo.RequestCommand(ctx, user, id, "interrupt", nil, h.now())
				if err == nil {
					h.changes(req, changes)
				}
				return 202, map[string]any{"ok": true, "commandId": cmd.ID}, err
			}
		})
		respond(w, out.Status, out.Body, err)
	}
}
