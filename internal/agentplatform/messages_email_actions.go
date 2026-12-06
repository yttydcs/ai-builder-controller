package agentplatform

import (
	"context"
	"crypto/hmac"
	"encoding/base64"
	"errors"
	"net/http"
	"net/mail"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const messageEmailActionLifetime = 15 * time.Minute

type messageEmailAction struct {
	id, interactionID, optionID, userID string
	expiresAt                           time.Time
	usedAt                              *time.Time
}

func (s *Server) signEmailAction(id string) string {
	sig := macSHA256([]byte(s.adminHash), []byte("aib-message-email-action-v1\x00"+id))
	return id + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func (s *Server) issueEmailAction(ctx context.Context, item MessageInteraction, opt PermissionOptionMeta, user, delivery string) (string, error) {
	if item.Status != "open" || !opt.ExternalAllowed || !permissionOptionExternalAllowed(item.RequestRef, opt.ID, opt.Kind) || user == "" {
		return "", messageForbidden()
	}
	id := "act_" + digest([]byte(delivery + "\x00" + item.ID + "\x00" + opt.ID + "\x00" + user))[:32]
	now := s.now()
	expiry := now.Add(messageEmailActionLifetime)
	if item.ExpiresAt != nil && item.ExpiresAt.Before(expiry) {
		expiry = *item.ExpiresAt
	}
	if !expiry.After(now) {
		return "", nil
	}
	err := s.messages.pg.QueryRow(ctx, `INSERT INTO aib_action_tokens(id,interaction_id,option_id,user_id,expires_at)
 VALUES($1,$2,$3,$4,$5) ON CONFLICT(id) DO UPDATE SET id=EXCLUDED.id RETURNING expires_at`,
		id, item.ID, opt.ID, user, expiry).Scan(&expiry)
	if err != nil || !expiry.After(now) {
		return "", err
	}
	return s.signEmailAction(id), nil
}

func (s *Server) attachEmailActions(ctx context.Context, cfg channelConfig, in *channelMessage, delivery string) error {
	if in.To == "" {
		in.To = cfg.DefaultTo
	}
	recipient, err := mail.ParseAddress(in.To)
	if err != nil {
		// Group or multi-recipient sends cannot safely carry account-bound actions.
		return nil
	}
	item, err := loadMessageInteraction(ctx, s.messages.pg, in.interactionID)
	if err != nil || item.Status != "open" {
		return err
	}
	user := ""
	s.store.mu.Lock()
	st := &s.store.state
	for id, account := range st.Users {
		if !strings.EqualFold(account.User.Email, recipient.Address) {
			continue
		}
		allowed, err := s.messageResponseAllowed(ctx, st, moduleIdentity{userID: id}, item)
		if err != nil {
			s.store.mu.Unlock()
			return err
		}
		if allowed {
			user = id
			break
		}
	}
	s.store.mu.Unlock()
	if user == "" {
		return nil
	}
	for _, opt := range item.Options {
		if !opt.ExternalAllowed || !permissionOptionExternalAllowed(item.RequestRef, opt.ID, opt.Kind) {
			continue
		}
		token, err := s.issueEmailAction(ctx, item, opt, user, delivery)
		if err != nil {
			return err
		}
		if token != "" {
			in.Text += "\n\n" + opt.Name + "\n" + strings.TrimRight(in.confirmOrigin, "/") + "/?emailActionToken=" + token
		}
	}
	return nil
}

func (s *Server) loadEmailAction(ctx context.Context, db tableDB, token string) (messageEmailAction, error) {
	var action messageEmailAction
	id, _, ok := strings.Cut(token, ".")
	if !ok || !validScriptID(id, "act_") || !hmac.Equal([]byte(token), []byte(s.signEmailAction(id))) {
		return action, missing()
	}
	err := db.QueryRow(ctx, "SELECT id,interaction_id,option_id,user_id,expires_at,used_at FROM aib_action_tokens WHERE id=$1", id).Scan(&action.id, &action.interactionID, &action.optionID, &action.userID, &action.expiresAt, &action.usedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		err = missing()
	}
	return action, err
}

func (s *Server) emailConfirmationIdentity(st *state, r *http.Request) (moduleIdentity, error) {
	// The signed recipient-bound link supplies the per-action secret. Require
	// the same browser origin and JSON gates used before obtaining a CSRF token.
	if err := s.browserRequest(r, true); err != nil {
		return moduleIdentity{}, err
	}
	if r.Header.Get("Authorization") != "" {
		return moduleIdentity{}, problem(403, "ACCOUNT_REQUIRED", "Sign in with the account that received this link.")
	}
	p, err := s.authenticateCookie(st, r)
	return moduleIdentity{userID: p.UserID}, err
}

func (s *Server) messageEmailActionAPI(r *http.Request, a moduleIdentity) (int, any, error) {
	ctx, token := r.Context(), r.PathValue("token")
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		action, err := s.loadEmailAction(ctx, s.messages.pg, token)
		if err != nil {
			return 0, nil, err
		}
		item, err := loadMessageInteraction(ctx, s.messages.pg, action.interactionID)
		if err != nil {
			return 0, nil, err
		}
		optionName := ""
		optionAllowed := false
		for _, opt := range item.Options {
			if opt.ID == action.optionID {
				optionName, optionAllowed = opt.Name, opt.ExternalAllowed && permissionOptionExternalAllowed(item.RequestRef, opt.ID, opt.Kind)
				break
			}
		}
		s.store.mu.Lock()
		st := &s.store.state
		rec := st.Sessions[item.SubjectID]
		canSee, err := s.messageResponseAllowed(ctx, st, a, item)
		canSee = canSee && a.userID == action.userID
		canConfirm := canSee && optionAllowed && action.usedAt == nil && s.now().Before(action.expiresAt) && messageInteractionOpen(rec, item, s.now())
		s.store.mu.Unlock()
		if err != nil {
			return 0, nil, err
		}
		if !canSee {
			item = MessageInteraction{ID: item.ID, Status: item.Status, Version: item.Version, Options: []PermissionOptionMeta{}}
			optionName = ""
		}
		item.CanRespond = canConfirm
		return 200, map[string]any{"interaction": item, "optionId": action.optionID, "optionName": optionName, "expiresAt": action.expiresAt, "canConfirm": canConfirm}, nil
	}
	if r.Method != http.MethodPost || a.userID == "" || a.token != nil || a.session != nil || a.run != nil {
		return 0, nil, messageForbidden()
	}
	db := s.messages.pg
	action, err := s.loadEmailAction(ctx, db, token)
	if err != nil {
		return 0, nil, err
	}
	if action.userID != a.userID {
		return 0, nil, messageForbidden()
	}
	// Hold the live authorization lock through the terminal preview so removed
	// approvers cannot read a used, expired or already resolved interaction.
	s.store.mu.Lock()
	item, err := loadMessageInteraction(ctx, db, action.interactionID)
	if err != nil {
		s.store.mu.Unlock()
		return 0, nil, err
	}
	allowed, err := s.messageResponseAllowed(ctx, &s.store.state, a, item)
	s.store.mu.Unlock()
	if err != nil {
		return 0, nil, err
	}
	if !allowed {
		return 0, nil, messageForbidden()
	}
	if action.usedAt != nil || !s.now().Before(action.expiresAt) {
		outcome := "expired"
		if action.usedAt != nil {
			outcome = "lost_race"
		}
		return 409, map[string]any{"interaction": item, "outcome": outcome}, nil
	}
	// The signed action ID also identifies the authoritative response. It can
	// be replayed after a crash between responding and recording consumption.
	status, data, err := s.respondMessageInteraction(ctx,
		messageResponseIdentity{moduleIdentity: a, expiresAt: &action.expiresAt},
		action.interactionID, action.optionID, "", action.id, "email")
	if err != nil || status != 200 {
		return status, data, err
	}
	tag, err := db.Exec(ctx, "UPDATE aib_action_tokens SET used_at=$2 WHERE id=$1 AND used_at IS NULL", action.id, s.now())
	if err == nil && tag.RowsAffected() == 0 {
		return 409, map[string]any{"interaction": data.(map[string]any)["interaction"], "outcome": "lost_race"}, nil
	}
	return status, data, err
}
