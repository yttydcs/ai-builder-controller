package agentplatform

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

type messageIdentityChallenge struct {
	ID        string    `json:"id"`
	Code      string    `json:"code"`
	Provider  string    `json:"provider"`
	AppID     string    `json:"appId"`
	ChannelID string    `json:"channelId"`
	ExpiresAt time.Time `json:"expiresAt"`
}

func (s *Server) feishuIdentityCodeHash(code string) string {
	return hex.EncodeToString(macSHA256([]byte(s.adminHash), []byte("feishu-identity-v1\x00"+code)))
}

func (s *Server) startFeishuIdentityChallenge(ctx context.Context, a moduleIdentity, raw []byte) (int, any, error) {
	var in struct {
		Provider  string `json:"provider"`
		ChannelID string `json:"channelId"`
	}
	if err := decodeBody(raw, &in); err != nil {
		return 0, nil, err
	}
	if in.Provider != "feishu" || !safeID(in.ChannelID) {
		return 0, nil, invalid("Choose a Feishu channel for the bot code challenge.")
	}
	c, err := loadMessageChannel(ctx, s.messages.pg, in.ChannelID, false)
	if err != nil {
		return 0, nil, err
	}
	if s.messageRole(a, c.Scope, c.OwnerID, c.ProjectID) == "" {
		return 0, nil, missing()
	}
	cfg, err := s.channelConfiguration(c)
	if err != nil {
		return 0, nil, err
	}
	if !feishuStreamConfigured(c, cfg) || !channelReady(c, cfg, true) {
		return 0, nil, problem(422, "CHANNEL_UNCONFIGURED", "Configure a Feishu App long connection to bind an identity.")
	}
	if _, err := s.feishuTenantToken(ctx, cfg); err != nil {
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
	challenge := messageIdentityChallenge{ID: id, Code: code, Provider: c.Provider, AppID: cfg.AppID, ChannelID: c.ID, ExpiresAt: now.Add(10 * time.Minute)}
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	if a.scriptRole(&s.store.state, c.OwnerID, c.ProjectID) == "" {
		return 0, nil, missing()
	}
	err = pgx.BeginFunc(ctx, s.messages.pg, func(tx pgx.Tx) error {
		current, err := loadMessageChannel(ctx, tx, c.ID, true)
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
 VALUES($1,$2,'feishu',$3,$4,$5,$7,$8)`, id, s.feishuIdentityCodeHash(code), cfg.AppID, c.ID, a.userID, now, challenge.ExpiresAt, c.Version)
		return err
	})
	return 201, map[string]any{"challenge": challenge}, err
}

func (s *Server) consumeFeishuIdentityChallenge(ctx context.Context, c MessageChannel, cfg channelConfig, in eventEmitInput) error {
	if !in.feishuStreamAuthenticated || !feishuStreamConfigured(c, cfg) {
		return webhookDenied()
	}
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	st := &s.store.state
	now := s.now().UTC()
	return pgx.BeginFunc(ctx, s.messages.pg, func(tx pgx.Tx) error {
		current, err := loadMessageChannel(ctx, tx, c.ID, true)
		if err != nil {
			return err
		}
		if current.Version != c.Version || !channelReady(current, cfg, true) {
			return conflict("The Feishu channel changed during verification.")
		}
		var challengeID, userID string
		err = tx.QueryRow(ctx, `SELECT id,user_id FROM aib_identity_challenges
 WHERE code_hash=$1 AND provider='feishu' AND app_id=$2 AND channel_id=$3 AND expires_at>$4 AND used_at IS NULL AND channel_version=$5 FOR UPDATE`,
			s.feishuIdentityCodeHash(in.feishuCode), cfg.AppID, c.ID, now, current.Version).Scan(&challengeID, &userID)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if st.Users[userID] == nil || (moduleIdentity{userID: userID}).scriptRole(st, c.OwnerID, c.ProjectID) == "" {
			return nil
		}
		bindingID, err := newID("ibind_")
		if err != nil {
			return err
		}
		admins := []string{}
		for id := range st.Users {
			if isSiteAdmin(st, id) {
				admins = append(admins, id)
			}
		}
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

func (s *Server) deliverFeishuIdentityReply(ctx context.Context) (bool, error) {
	db, now := s.messages.pg, s.now().UTC()
	lease := now.Add(time.Minute)
	var id, channelID, appID, recipient string
	err := db.QueryRow(ctx, `UPDATE aib_identity_challenges SET reply_after=$2 WHERE id=(
 SELECT id FROM aib_identity_challenges WHERE reply_after<=$1
 ORDER BY reply_after,id LIMIT 1 FOR UPDATE SKIP LOCKED)
 RETURNING id,channel_id,app_id,external_id`, now, lease).Scan(&id, &channelID, &appID, &recipient)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	c, err := loadMessageChannel(ctx, db, channelID, false)
	if err != nil {
		return true, err
	}
	cfg, err := s.channelConfiguration(c)
	if err != nil {
		return true, err
	}
	if cfg.AppID == appID && channelReady(c, cfg, true) {
		// The security acknowledgement always uses the app bot's private
		// recipient address, even when business notifications use a robot URL.
		cfg.BotWebhookURL = ""
		call, cancel := context.WithTimeout(ctx, 20*time.Second)
		_, err = s.sendFeishu(call, cfg, channelMessage{To: recipient, Text: "飞书身份已绑定到 AI Builder。"}, id)
		cancel()
		if err != nil {
			return true, err
		}
	}
	_, err = db.Exec(ctx, "UPDATE aib_identity_challenges SET reply_after=NULL WHERE id=$1 AND reply_after=$2", id, lease)
	return true, err
}
