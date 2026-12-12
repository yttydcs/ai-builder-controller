package messaging

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"errors"
	"github.com/jackc/pgx/v5"
	"strings"
	"time"
)

func (s *Store) Identities(ctx context.Context, a Actor, r Request) (int, any, error) {
	db, pattern, raw := s.Pool, r.Pattern, r.Body
	// Account-level identity proof must not be created by a delegated Agent or PAT.
	if a.Session != nil || a.Run != nil || a.PAT {
		return 0, nil, Forbidden()
	}
	siteAdmin := s.control.SiteAdmin(a.UserID)
	switch pattern {
	case "POST /api/v1/messages/identity-bindings/challenge":
		return s.startFeishuIdentityChallenge(ctx, a, raw)
	case "GET /api/v1/messages/identity-bindings":
		rows, err := db.Query(ctx, "SELECT "+IdentityBindingFields+" FROM aib_identity_bindings WHERE user_id=$1 AND revoked_at IS NULL AND (verified_via IN ('bot_code','oauth') OR ($2 AND verified_via='manual')) AND (provider<>'feishu' OR verified_via<>'bot_code' OR feishu_ws_verified) ORDER BY created_at,id", a.UserID, siteAdmin)
		if err != nil {
			return 0, nil, err
		}
		bindings, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (MessageIdentityBinding, error) {
			return ScanIdentityBinding(row)
		})
		return 200, map[string]any{"bindings": bindings}, err
	case "POST /api/v1/messages/identity-bindings/{id}/delete":
		tag, err := db.Exec(ctx, "UPDATE aib_identity_bindings SET revoked_at=$3 WHERE id=$1 AND user_id=$2", r.ID, a.UserID, s.now())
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
	if err := s.control.Decode(raw, &in); err != nil {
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
		channel, err := LoadChannel(ctx, db, in.ChannelID, false)
		if err != nil {
			return 0, nil, err
		}
		if a.Role(channel.Scope, channel.OwnerID, channel.ProjectID) == "" {
			return 0, nil, missing()
		}
		cfg, err := s.ChannelConfiguration(channel)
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
	s.control.AuthFence.RLock()
	defer s.control.AuthFence.RUnlock()
	if !s.control.SiteAdmin(a.UserID) {
		return 0, nil, Forbidden()
	}
	b, err := ScanIdentityBinding(db.QueryRow(ctx, `INSERT INTO aib_identity_bindings
 (id,provider,app_id,external_id,display_name,user_id,verified_via,verified_at,created_at)
 VALUES($1,$2,$3,$4,$5,$6,'manual',$7,$7)
 ON CONFLICT(provider,app_id,external_id) DO UPDATE SET display_name=EXCLUDED.display_name,
 user_id=EXCLUDED.user_id,verified_via='manual',verified_at=EXCLUDED.verified_at,revoked_at=NULL
 WHERE aib_identity_bindings.revoked_at IS NOT NULL OR aib_identity_bindings.user_id=EXCLUDED.user_id OR aib_identity_bindings.verified_via NOT IN ('manual','bot_code','oauth')
 RETURNING `+IdentityBindingFields, id, in.Provider, in.AppID, in.ExternalID, in.DisplayName, a.UserID, s.now()))
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil, problem(409, "IDENTITY_ALREADY_BOUND", "This external identity already has an active binding.")
	}
	return 201, map[string]any{"binding": b}, err
}

func (s *Store) startFeishuIdentityChallenge(ctx context.Context, a Actor, raw []byte) (int, any, error) {
	var in struct {
		Provider  string `json:"provider"`
		ChannelID string `json:"channelId"`
	}
	if err := s.control.Decode(raw, &in); err != nil {
		return 0, nil, err
	}
	if in.Provider != "feishu" || !safeID(in.ChannelID) {
		return 0, nil, invalid("Choose a Feishu channel for the bot code challenge.")
	}
	c, err := LoadChannel(ctx, s.Pool, in.ChannelID, false)
	if err != nil {
		return 0, nil, err
	}
	if a.Role(c.Scope, c.OwnerID, c.ProjectID) == "" {
		return 0, nil, missing()
	}
	cfg, err := s.ChannelConfiguration(c)
	if err != nil {
		return 0, nil, err
	}
	if !FeishuStreamConfigured(c, cfg) || !ChannelReady(c, cfg, true) {
		return 0, nil, problem(422, "CHANNEL_UNCONFIGURED", "Configure a Feishu App long connection to bind an identity.")
	}
	if _, err := s.FeishuTenantToken(ctx, cfg); err != nil {
		return 0, nil, err
	}
	id, err := newID("ichal_")
	if err != nil {
		return 0, nil, err
	}
	var codeBytes [10]byte
	if _, err := rand.Read(codeBytes[:]); err != nil {
		return 0, nil, err
	}
	code := "AIB-" + base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(codeBytes[:])
	now := s.now().UTC()
	challenge := MessageIdentityChallenge{ID: id, Code: code, Provider: c.Provider, AppID: cfg.AppID, ChannelID: c.ID, ExpiresAt: now.Add(10 * time.Minute)}
	s.control.AuthFence.RLock()
	defer s.control.AuthFence.RUnlock()
	if !s.control.ChannelProofAllowed(a.UserID, c) {
		return 0, nil, missing()
	}
	err = pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		current, err := LoadChannel(ctx, tx, c.ID, true)
		if err != nil {
			return err
		}
		if current.Version != c.Version {
			return conflict("The Feishu channel changed during verification.")
		}
		_, err = tx.Exec(ctx, `WITH expired AS (
 DELETE FROM aib_identity_challenges WHERE id IN (
 SELECT id FROM aib_identity_challenges WHERE expires_at<$6 AND reply_after IS NULL
 ORDER BY expires_at LIMIT 32 FOR UPDATE SKIP LOCKED)
 ) INSERT INTO aib_identity_challenges(id,code_hash,provider,app_id,channel_id,user_id,expires_at,channel_version)
 VALUES($1,$2,'feishu',$3,$4,$5,$7,$8)`, id, s.FeishuIdentityCodeHash(code), cfg.AppID, c.ID, a.UserID, now, challenge.ExpiresAt, c.Version)
		return err
	})
	return 201, map[string]any{"challenge": challenge}, err
}

func (s *Store) consumeFeishuIdentityChallenge(ctx context.Context, c MessageChannel, cfg ChannelConfig, in EventInput) error {
	if !in.FeishuStreamAuthenticated || !FeishuStreamConfigured(c, cfg) {
		return WebhookDenied()
	}
	s.control.AuthFence.RLock()
	defer s.control.AuthFence.RUnlock()
	now := s.now().UTC()
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		current, err := LoadChannel(ctx, tx, c.ID, true)
		if err != nil {
			return err
		}
		if current.Version != c.Version || !ChannelReady(current, cfg, true) {
			return conflict("The Feishu channel changed during verification.")
		}
		var challengeID, userID string
		err = tx.QueryRow(ctx, `SELECT id,user_id FROM aib_identity_challenges
 WHERE code_hash=$1 AND provider='feishu' AND app_id=$2 AND channel_id=$3 AND expires_at>$4 AND used_at IS NULL AND channel_version=$5 FOR UPDATE`,
			s.FeishuIdentityCodeHash(in.FeishuCode), cfg.AppID, c.ID, now, current.Version).Scan(&challengeID, &userID)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if !s.control.ChannelProofAllowed(userID, c) {
			return nil
		}
		bindingID, err := newID("ibind_")
		if err != nil {
			return err
		}
		admins := s.control.SiteAdmins()
		tag, err := tx.Exec(ctx, `INSERT INTO aib_identity_bindings
 (id,provider,app_id,external_id,user_id,verified_via,verified_at,created_at,feishu_ws_verified)
 VALUES($1,'feishu',$2,$3,$4,'bot_code',$5,$5,true)
 ON CONFLICT(provider,app_id,external_id) DO UPDATE SET user_id=EXCLUDED.user_id,
 verified_via=EXCLUDED.verified_via,verified_at=EXCLUDED.verified_at,revoked_at=NULL,feishu_ws_verified=true
 WHERE aib_identity_bindings.revoked_at IS NOT NULL OR aib_identity_bindings.user_id=EXCLUDED.user_id
 OR aib_identity_bindings.verified_via NOT IN ('bot_code','oauth','manual')
 OR (aib_identity_bindings.verified_via='manual' AND NOT(aib_identity_bindings.user_id=ANY($6)))`,
			bindingID, cfg.AppID, in.Sender, userID, now, admins)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return problem(409, "IDENTITY_ALREADY_BOUND", "This Feishu identity already has an active binding.")
		}
		_, err = tx.Exec(ctx, "UPDATE aib_identity_challenges SET used_at=$2,external_id=$3,reply_after=$2 WHERE id=$1",
			challengeID, now, in.Sender)
		return err
	})
}
