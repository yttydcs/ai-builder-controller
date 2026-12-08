package agentplatform

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type MessageIdentityBinding struct {
	ID          string    `json:"id"`
	Provider    string    `json:"provider"`
	AppID       string    `json:"appId"`
	ExternalID  string    `json:"externalId"`
	DisplayName string    `json:"displayName"`
	UserID      string    `json:"userId"`
	VerifiedVia string    `json:"verifiedVia"`
	VerifiedAt  time.Time `json:"verifiedAt"`
	CreatedAt   time.Time `json:"createdAt"`
}

const identityBindingFields = "id,provider,app_id,external_id,display_name,user_id,verified_via,verified_at,created_at"

func scanIdentityBinding(row pgx.Row) (b MessageIdentityBinding, err error) {
	err = row.Scan(&b.ID, &b.Provider, &b.AppID, &b.ExternalID, &b.DisplayName, &b.UserID, &b.VerifiedVia, &b.VerifiedAt, &b.CreatedAt)
	return
}

func lookupMessageBinding(ctx context.Context, db tableDB, provider, app, external string) (string, string, error) {
	var user, via string
	err := db.QueryRow(ctx, `SELECT user_id,verified_via FROM aib_identity_bindings
 WHERE provider=$1 AND app_id=$2 AND external_id=$3 AND revoked_at IS NULL
 AND verified_via IN ('bot_code','oauth','manual') AND (provider<>'feishu' OR verified_via<>'bot_code' OR feishu_ws_verified)`, provider, app, external).Scan(&user, &via)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", nil
	}
	return user, via, err
}

func trustedMessageBinding(st *state, user, via string) bool {
	// Older versions labeled directory-derived bindings as manual.
	return st.Users[user] != nil && (via != "manual" || isSiteAdmin(st, user))
}

func boundMessageUser(ctx context.Context, db tableDB, st *state, provider, app, external string) (string, error) {
	user, via, err := lookupMessageBinding(ctx, db, provider, app, external)
	if !trustedMessageBinding(st, user, via) {
		user = ""
	}
	return user, err
}

func (s *Server) messageIdentityBindings(r *http.Request, a moduleIdentity, pattern string, raw []byte) (int, any, error) {
	ctx, db := r.Context(), s.messages.pg
	// Account-level identity proof must not be created by a delegated Agent or PAT.
	if a.session != nil || a.run != nil || a.token != nil {
		return 0, nil, messageForbidden()
	}
	s.store.mu.Lock()
	siteAdmin := isSiteAdmin(&s.store.state, a.userID)
	s.store.mu.Unlock()
	switch pattern {
	case "POST /api/v1/messages/identity-bindings/challenge":
		return s.startFeishuIdentityChallenge(ctx, a, raw)
	case "GET /api/v1/messages/identity-bindings":
		rows, err := db.Query(ctx, "SELECT "+identityBindingFields+" FROM aib_identity_bindings WHERE user_id=$1 AND revoked_at IS NULL AND (verified_via IN ('bot_code','oauth') OR ($2 AND verified_via='manual')) AND (provider<>'feishu' OR verified_via<>'bot_code' OR feishu_ws_verified) ORDER BY created_at,id", a.userID, siteAdmin)
		if err != nil {
			return 0, nil, err
		}
		bindings, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (MessageIdentityBinding, error) { return scanIdentityBinding(row) })
		return 200, map[string]any{"bindings": bindings}, err
	case "POST /api/v1/messages/identity-bindings/{id}/delete":
		tag, err := db.Exec(ctx, "UPDATE aib_identity_bindings SET revoked_at=$3 WHERE id=$1 AND user_id=$2", r.PathValue("id"), a.userID, s.now())
		if err != nil {
			return 0, nil, err
		}
		if tag.RowsAffected() == 0 {
			return 0, nil, missing()
		}
		return 200, map[string]bool{"ok": true}, nil
	}
	var in struct {
		Provider    string `json:"provider"`
		ChannelID   string `json:"channelId"`
		AppID       string `json:"appId"`
		ExternalID  string `json:"externalId"`
		DisplayName string `json:"displayName"`
	}
	if err := decodeBody(raw, &in); err != nil {
		return 0, nil, err
	}
	if !siteAdmin {
		return 0, nil, problem(403, "IDENTITY_VERIFICATION_REQUIRED", "Use a Feishu bot code challenge to verify your identity.")
	}
	if in.Provider != "feishu" && in.Provider != "dingtalk" && in.Provider != "email" ||
		!label(in.ExternalID, 256) || !bounded(in.DisplayName, 256) ||
		in.Provider == "feishu" && (!strings.HasPrefix(in.ExternalID, "ou_") || !safeID(in.ExternalID)) {
		return 0, nil, invalid("Provide a supported provider and valid externalId.")
	}
	if in.ChannelID != "" {
		channel, err := loadMessageChannel(ctx, db, in.ChannelID, false)
		if err != nil {
			return 0, nil, err
		}
		if s.messageRole(a, channel.Scope, channel.OwnerID, channel.ProjectID) == "" {
			return 0, nil, missing()
		}
		cfg, err := s.channelConfiguration(channel)
		if err != nil {
			return 0, nil, err
		}
		if in.Provider != channel.Provider || in.AppID != "" && in.AppID != cfg.AppID {
			return 0, nil, invalid("The provider and appId must match the channel.")
		}
		in.AppID = cfg.AppID
	}
	if !label(in.AppID, 256) {
		return 0, nil, invalid("Provide an appId or select a channel with a configured appId.")
	}
	id, err := newID("ibind_")
	if err != nil {
		return 0, nil, err
	}
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	if !isSiteAdmin(&s.store.state, a.userID) {
		return 0, nil, messageForbidden()
	}
	b, err := scanIdentityBinding(db.QueryRow(ctx, `INSERT INTO aib_identity_bindings
 (id,provider,app_id,external_id,display_name,user_id,verified_via,verified_at,created_at)
 VALUES($1,$2,$3,$4,$5,$6,'manual',$7,$7)
 ON CONFLICT(provider,app_id,external_id) DO UPDATE SET display_name=EXCLUDED.display_name,
 user_id=EXCLUDED.user_id,verified_via='manual',verified_at=EXCLUDED.verified_at,revoked_at=NULL
 WHERE aib_identity_bindings.revoked_at IS NOT NULL OR aib_identity_bindings.user_id=EXCLUDED.user_id OR aib_identity_bindings.verified_via NOT IN ('manual','bot_code','oauth')
 RETURNING `+identityBindingFields, id, in.Provider, in.AppID, in.ExternalID, in.DisplayName, a.userID, s.now()))
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil, problem(409, "IDENTITY_ALREADY_BOUND", "This external identity already has an active binding.")
	}
	return 201, map[string]any{"binding": b}, err
}
