package messaging

import (
	"context"
	"encoding/hex"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

type MessageIdentityChallenge struct {
	ID        string    `json:"id"`
	Code      string    `json:"code"`
	Provider  string    `json:"provider"`
	AppID     string    `json:"appId"`
	ChannelID string    `json:"channelId"`
	ExpiresAt time.Time `json:"expiresAt"`
}

func (s *Store) FeishuIdentityCodeHash(code string) string {
	return hex.EncodeToString(MacSHA256([]byte(s.control.SigningKey), []byte("feishu-identity-v1\x00"+code)))
}

func (s *Store) DeliverFeishuIdentityReply(ctx context.Context) (bool, error) {
	db, now := s.Pool, s.now().UTC()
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
	c, err := LoadChannel(ctx, db, channelID, false)
	if err != nil {
		return true, err
	}
	cfg, err := s.ChannelConfiguration(c)
	if err != nil {
		return true, err
	}
	if cfg.AppID == appID && ChannelReady(c, cfg, true) {
		// The security acknowledgement always uses the app bot's private
		// recipient address, even when business notifications use a robot URL.
		cfg.BotWebhookURL = ""
		call, cancel := context.WithTimeout(ctx, 20*time.Second)
		_, err = s.SendFeishu(call, cfg, ChannelMessage{To: recipient, Text: "飞书身份已绑定到 AI Builder。"}, id)
		cancel()
		if err != nil {
			return true, err
		}
	}
	_, err = db.Exec(ctx, "UPDATE aib_identity_challenges SET reply_after=NULL WHERE id=$1 AND reply_after=$2", id, lease)
	return true, err
}
