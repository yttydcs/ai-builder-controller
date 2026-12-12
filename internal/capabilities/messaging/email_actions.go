package messaging

import (
	"context"
	"crypto/hmac"
	"encoding/base64"
	"errors"
	"net/http"
	"net/mail"
	"strings"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

const messageEmailActionLifetime = 15 * time.Minute

type messageEmailAction struct {
	Id, InteractionID, OptionID, UserID string
	ExpiresAt                           time.Time
	UsedAt                              *time.Time
}

func (s *Store) signEmailAction(id string) string {
	sig := MacSHA256([]byte(s.control.SigningKey), []byte("aib-message-email-action-v1\x00"+id))
	return id + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func (s *Store) IssueEmailAction(ctx context.Context, item MessageInteraction, opt contract.PermissionOption, user, delivery string) (string, error) {
	if item.Status != "open" || !opt.ExternalAllowed || !PermissionOptionExternalAllowed(item.RequestRef, opt.ID, opt.Kind) || user == "" {
		return "", Forbidden()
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
	err := s.Pool.QueryRow(ctx, `INSERT INTO aib_action_tokens(id,interaction_id,option_id,user_id,expires_at)
 VALUES($1,$2,$3,$4,$5) ON CONFLICT(id) DO UPDATE SET id=EXCLUDED.id RETURNING expires_at`,
		id, item.ID, opt.ID, user, expiry).Scan(&expiry)
	if err != nil || !expiry.After(now) {
		return "", err
	}
	return s.signEmailAction(id), nil
}

func (s *Store) LoadEmailAction(ctx context.Context, db pgutil.DB, token string) (messageEmailAction, error) {
	var action messageEmailAction
	id, _, ok := strings.Cut(token, ".")
	if !ok || !validPrefixedID(id, "act_") || !hmac.Equal([]byte(token), []byte(s.signEmailAction(id))) {
		return action, missing()
	}
	err := db.QueryRow(ctx, "SELECT id,interaction_id,option_id,user_id,expires_at,used_at FROM aib_action_tokens WHERE id=$1", id).Scan(&action.Id, &action.InteractionID, &action.OptionID, &action.UserID, &action.ExpiresAt, &action.UsedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		err = missing()
	}
	return action, err
}

func (s *Store) AttachEmailActions(ctx context.Context, cfg ChannelConfig, in *ChannelMessage, delivery string) error {
	if in.To == "" {
		in.To = cfg.DefaultTo
	}
	recipient, err := mail.ParseAddress(in.To)
	if err != nil {
		// Group or multi-recipient sends cannot safely carry account-bound actions.
		return nil
	}
	item, err := LoadMessageInteraction(ctx, s.Pool, in.InteractionID)
	if err != nil || item.Status != "open" {
		return err
	}
	user, err := s.control.EmailApprover(ctx, recipient.Address, item)
	if err != nil {
		return err
	}
	if user == "" {
		return nil
	}
	for _, opt := range item.Options {
		if !opt.ExternalAllowed || !PermissionOptionExternalAllowed(item.RequestRef, opt.ID, opt.Kind) {
			continue
		}
		token, err := s.IssueEmailAction(ctx, item, opt, user, delivery)
		if err != nil {
			return err
		}
		if token != "" {
			in.Text += "\n\n" + opt.Name + "\n" + strings.TrimRight(in.ConfirmOrigin, "/") + "/?emailActionToken=" + token
		}
	}
	return nil
}

func (s *Store) EmailAction(ctx context.Context, a Actor, r Request) (int, any, error) {
	token := r.Token
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		action, err := s.LoadEmailAction(ctx, s.Pool, token)
		if err != nil {
			return 0, nil, err
		}
		item, err := LoadMessageInteraction(ctx, s.Pool, action.InteractionID)
		if err != nil {
			return 0, nil, err
		}
		optionName := ""
		optionAllowed := false
		for _, opt := range item.Options {
			if opt.ID == action.OptionID {
				optionName, optionAllowed = opt.Name, opt.ExternalAllowed && PermissionOptionExternalAllowed(item.RequestRef, opt.ID, opt.Kind)
				break
			}
		}
		var canSee, open bool
		if a.Session == nil && a.Run == nil && !a.PAT && a.UserID == action.UserID {
			canSee, open, err = s.control.EmailView(ctx, a.UserID, item)
		}
		canConfirm := canSee && open && optionAllowed && action.UsedAt == nil && s.now().Before(action.ExpiresAt)

		if err != nil {
			return 0, nil, err
		}
		if !canSee {
			item = MessageInteraction{ID: item.ID, Status: item.Status, Version: item.Version, Options: []contract.PermissionOption{}}
			optionName = ""
		}
		item.CanRespond = canConfirm
		return 200, map[string]any{"interaction": item, "optionId": action.OptionID, "optionName": optionName, "expiresAt": action.ExpiresAt, "canConfirm": canConfirm}, nil
	}
	if r.Method != http.MethodPost || a.UserID == "" || a.PAT || a.Session != nil || a.Run != nil {
		return 0, nil, Forbidden()
	}
	db := s.Pool
	action, err := s.LoadEmailAction(ctx, db, token)
	if err != nil {
		return 0, nil, err
	}
	if action.UserID != a.UserID {
		return 0, nil, Forbidden()
	}
	// Hold the live authorization lock through the terminal preview so removed
	// approvers cannot read a used, expired or already resolved interaction.
	item, err := LoadMessageInteraction(ctx, db, action.InteractionID)
	if err != nil {
		return 0, nil, err
	}
	allowed, _, err := s.control.EmailView(ctx, a.UserID, item)
	if err != nil {
		return 0, nil, err
	}
	if !allowed {
		return 0, nil, Forbidden()
	}
	if action.UsedAt != nil || !s.now().Before(action.ExpiresAt) {
		outcome := "expired"
		if action.UsedAt != nil {
			outcome = "lost_race"
		}
		return 409, map[string]any{"interaction": item, "outcome": outcome}, nil
	}
	// The signed action ID also identifies the authoritative response. It can
	// be replayed after a crash between responding and recording consumption.
	status, data, err := s.Respond(ctx, ResponseIdentity{UserID: a.UserID, ExpiresAt: &action.ExpiresAt},
		action.InteractionID, action.OptionID, "", action.Id, "email")
	if err != nil || status != 200 {
		return status, data, err
	}
	tag, err := db.Exec(ctx, "UPDATE aib_action_tokens SET used_at=$2 WHERE id=$1 AND used_at IS NULL", action.Id, s.now())
	if err == nil && tag.RowsAffected() == 0 {
		return 409, map[string]any{"interaction": data.(map[string]any)["interaction"], "outcome": "lost_race"}, nil
	}
	return status, data, err
}
