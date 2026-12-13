package controlhttp

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control/sessions"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

func (h *Handler) inboxHTTP(w http.ResponseWriter, req *http.Request, raw []byte) {
	actor, err := h.Actor(req, "")
	if err != nil {
		api.WriteError(w, err)
		return
	}
	ctx, user, id := req.Context(), actor.Principal.UserID, req.PathValue("id")
	repo := h.Control.Sessions
	authorize := func(ctx context.Context, tx pgx.Tx) error {
		err := h.requireScope(ctx, tx, req, actor, SessionOwner, raw)
		var denied *contract.Problem
		if errors.As(err, &denied) && denied.Status == 404 {
			return problem(403, "SESSION_OWNER_REQUIRED", "Only the session owner can manage queued messages.")
		}
		return err
	}
	if req.Method == http.MethodGet || req.Method == http.MethodHead {
		var items []sessions.InboxItem
		err := pgutil.Transact(ctx, h.mutation.Pool, func(tx pgx.Tx) error {
			if err := authorize(ctx, tx); err != nil {
				return err
			}
			items, err = repo.InboxItemsTx(ctx, tx, id)
			return err
		})
		respond(w, 200, map[string]any{"items": items}, err)
		return
	}

	// Match messageHTTP: fetch external resources outside the transaction, then reauthorize and recheck the receipt.
	var staged *messageInput
	var sender string
	var stageErr error
	prefetch := errors.New("prefetch queued message resources")
	apply := func(ctx context.Context) (int, any, error) {
		tx := pgutil.CurrentTransaction(ctx, h.mutation.Pool)
		r := req.WithContext(ctx)
		if req.Method == http.MethodPut {
			var in struct {
				EnvelopeIDs []string `json:"envelopeIds"`
			}
			if err := decode(raw, &in); err != nil {
				return 0, nil, err
			}
			if err := repo.OrderInboxTx(ctx, tx, id, in.EnvelopeIDs); err != nil {
				return 0, nil, err
			}
			items, err := repo.InboxItemsTx(ctx, tx, id)
			if err == nil {
				h.changed(r, "session", id)
			}
			return 200, map[string]any{"items": items}, err
		}
		s, err := repo.OwnedTx(ctx, tx, user, id)
		if err != nil {
			return 0, nil, err
		}
		m, err := h.Control.Fleet.Machine(ctx, user, s.Target().MachineID, h.now())
		if err != nil {
			return 0, nil, err
		}
		if !m.Online {
			return 0, nil, problem(409, "MACHINE_OFFLINE", "The selected Node is offline.")
		}
		cmd, changes, err := repo.SteerInboxTx(ctx, tx, s, req.PathValue("envelopeId"), h.now(),
			func(ctx context.Context, current sessions.Session, entry sessions.InboxEntry, _ time.Time) (sessions.PreparedMessage, error) {
				if stageErr != nil {
					return sessions.PreparedMessage{}, stageErr
				}
				var in messageInput
				if err := decode(entry.Message, &in); err != nil {
					return sessions.PreparedMessage{}, err
				}
				if staged == nil && in.needsPrefetch() {
					sender, staged = entry.SenderUserID, &in
					return sessions.PreparedMessage{}, prefetch
				}
				return h.assembleMessage(ctx, current, m, entry.SenderUserID, entry.SenderName, in)
			})
		if err != nil {
			return 0, nil, err
		}
		h.changes(r, changes)
		body := map[string]any{"ok": true, "mode": "deliver"}
		if cmd.ID != "" {
			body["commandId"], body["mode"] = cmd.ID, cmd.Type
			if cmd.Type == "interrupt" {
				body["mode"] = "interrupt_and_send"
			}
		}
		return 200, body, nil
	}
	execute := func(ctx context.Context) (api.Response, error) {
		if req.Method == http.MethodPost {
			defer h.MessageSkillsLock()()
		}
		return h.mutation.Execute(ctx, req, user, raw, h.now(), authorize, apply)
	}
	out, err := execute(ctx)
	if errors.Is(err, prefetch) {
		ctx, stageErr = h.prefetchMessage(ctx, sender, id, *staged)
		out, err = execute(ctx)
	}
	respond(w, out.Status, out.Body, err)
}
