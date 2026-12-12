package messaging

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

func WebhookDenied() error {
	return problem(401, "INVALID_WEBHOOK_SIGNATURE", "Webhook authentication failed.")
}

func (s *Store) FeishuSignedRequest(r *http.Request, cfg ChannelConfig, raw []byte) (string, time.Time) {
	ts, nonce := r.Header.Get("X-Lark-Request-Timestamp"), r.Header.Get("X-Lark-Request-Nonce")
	seconds, err := strconv.ParseInt(ts, 10, 64)
	received := time.Unix(seconds, 0)
	if cfg.EncryptKey == "" || err != nil || !label(nonce, 256) || s.now().Sub(received).Abs() > 5*time.Minute {
		return "", time.Time{}
	}
	sum := sha256.Sum256(append([]byte(ts+nonce+cfg.EncryptKey), raw...))
	if !hmac.Equal([]byte(hex.EncodeToString(sum[:])), []byte(r.Header.Get("X-Lark-Signature"))) {
		return "", time.Time{}
	}
	return nonce, received.Add(5 * time.Minute)
}

// Reserve a signed request while processing it. Its nonce becomes a receipt
// only after the downstream operation commits. A failed operation releases
// the reservation and a crashed process leaves only a bounded lease.
func (s *Store) AcceptSignedFeishuRequest(ctx context.Context, appID, nonce string, expiry time.Time, accept func(context.Context) error) error {
	id, err := newID("fclaim_")
	if err != nil {
		return err
	}
	now, proof := s.now(), digest([]byte(nonce))
	db := s.Pool
	tag, err := db.Exec(ctx, `WITH expired AS (
 DELETE FROM aib_feishu_ingress_receipts WHERE (app_id,proof) IN (
 SELECT app_id,proof FROM aib_feishu_ingress_receipts
 WHERE expires_at<$4 AND (lease_until IS NULL OR lease_until<=$4) AND (app_id,proof)<>($1,$2)
 ORDER BY expires_at LIMIT 32 FOR UPDATE SKIP LOCKED)
 ) INSERT INTO aib_feishu_ingress_receipts(app_id,proof,expires_at,claim_id,lease_until) VALUES($1,$2,$3,$5,$6)
 ON CONFLICT(app_id,proof) DO UPDATE SET expires_at=EXCLUDED.expires_at,claim_id=EXCLUDED.claim_id,lease_until=EXCLUDED.lease_until
 WHERE aib_feishu_ingress_receipts.lease_until<=$4`, appID, proof, expiry, now, id, now.Add(time.Minute))
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return WebhookDenied()
	}
	business, cancelBusiness := context.WithTimeout(ctx, 30*time.Second)
	err = accept(business)
	cancelBusiness()
	finish, cancelFinish := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancelFinish()
	if err != nil {
		_, releaseErr := db.Exec(finish, "DELETE FROM aib_feishu_ingress_receipts WHERE app_id=$1 AND proof=$2 AND claim_id=$3", appID, proof, id)
		return errors.Join(err, releaseErr)
	}
	tag, err = db.Exec(finish, `UPDATE aib_feishu_ingress_receipts SET claim_id='',lease_until=NULL
 WHERE app_id=$1 AND proof=$2 AND claim_id=$3`, appID, proof, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return conflict("The Feishu request lease expired before it could be acknowledged.")
	}
	return nil
}

func VerifyFeishuHook(r *http.Request, cfg ChannelConfig, raw []byte, tokenAuthenticated bool) ([]byte, error) {
	var envelope struct {
		Encrypt, Token, Type string
		Header               struct{ Token string }
	}
	if json.Unmarshal(raw, &envelope) != nil {
		return nil, invalid("Invalid Feishu event.")
	}
	verified := tokenAuthenticated
	if cfg.EncryptKey != "" && envelope.Type != "url_verification" {
		signature := r.Header.Get("X-Lark-Signature")
		timestamp, nonce := r.Header.Get("X-Lark-Request-Timestamp"), r.Header.Get("X-Lark-Request-Nonce")
		if timestamp != "" && nonce != "" {
			sum := sha256.Sum256(append([]byte(timestamp+nonce+cfg.EncryptKey), raw...))
			verified = verified || hmac.Equal([]byte(hex.EncodeToString(sum[:])), []byte(signature))
		}
	}
	encrypted := envelope.Encrypt != ""
	if encrypted {
		value, err := base64.StdEncoding.DecodeString(envelope.Encrypt)
		if err != nil || len(value) < 2*aes.BlockSize || len(value)%aes.BlockSize != 0 || cfg.EncryptKey == "" {
			return nil, WebhookDenied()
		}
		key := sha256.Sum256([]byte(cfg.EncryptKey))
		block, err := aes.NewCipher(key[:])
		if err != nil {
			return nil, WebhookDenied()
		}
		raw = value[aes.BlockSize:]
		cipher.NewCBCDecrypter(block, value[:aes.BlockSize]).CryptBlocks(raw, raw)
		n := int(raw[len(raw)-1])
		if n < 1 || n > aes.BlockSize || n > len(raw) {
			return nil, WebhookDenied()
		}
		for _, b := range raw[len(raw)-n:] {
			if int(b) != n {
				return nil, WebhookDenied()
			}
		}
		raw = raw[:len(raw)-n]
		if json.Unmarshal(raw, &envelope) != nil {
			return nil, WebhookDenied()
		}
	}
	verification := cfg.VerificationToken
	if verification == "" {
		verification = cfg.Secret
	}
	if verification != "" && (!encrypted || cfg.EncryptKey == "" || envelope.Type == "url_verification") {
		token := envelope.Header.Token
		if token == "" {
			token = envelope.Token
		}
		verified = verified || hmac.Equal([]byte(verification), []byte(token))
	}
	if !verified {
		return nil, WebhookDenied()
	}
	return raw, nil
}

func (s *Store) VerifyDingTalkHook(r *http.Request, cfg ChannelConfig) bool {
	ts := r.Header.Get("timestamp")
	received, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || s.now().Sub(time.UnixMilli(received)).Abs() > 5*time.Minute {
		return false
	}
	key := cfg.AppSecret
	if key == "" {
		key = cfg.Secret
	}
	if key == "" {
		return false
	}
	sig := base64.StdEncoding.EncodeToString(MacSHA256([]byte(key), []byte(ts+"\n"+key)))
	actual := r.Header.Get("sign")
	if decoded, err := urlQueryUnescapeSignature(actual); err == nil {
		actual = decoded
	}
	return hmac.Equal([]byte(sig), []byte(actual))
}

func urlQueryUnescapeSignature(s string) (string, error) {
	// Raw Base64 signatures contain '+', which is significant.
	if !strings.Contains(s, "%") {
		return s, nil
	}
	return url.PathUnescape(s)
}

func DecodeBotEvent(provider string, raw []byte, configs ...ChannelConfig) (EventInput, string, error) {
	if provider == "feishu" {
		var botUserID string
		if len(configs) > 0 {
			botUserID = configs[0].BotUserID
		}
		return decodeFeishuEvent(raw, botUserID)
	}
	var in EventInput
	var payload map[string]any
	if json.Unmarshal(raw, &payload) != nil || payload == nil {
		return in, "", invalid("Invalid bot event.")
	}
	at := func(m map[string]any, keys ...string) string {
		for _, key := range keys[:len(keys)-1] {
			m, _ = m[key].(map[string]any)
		}
		value, _ := m[keys[len(keys)-1]].(string)
		return value
	}
	var senderID string
	switch provider {
	case "dingtalk":
		senderID = at(payload, "senderId")
		if senderID != "" && senderID == at(payload, "chatbotUserId") {
			return in, senderID, nil
		}
		in.EventType = "dingtalk.message"
		in.DedupKey = at(payload, "msgId")
		in.Sender = at(payload, "senderNick")
		if in.Sender == "" {
			in.Sender = senderID
		}
		in.Summary = at(payload, "text", "content")
		delete(payload, "sessionWebhook")
		delete(payload, "sessionWebhookExpiredTime")
	}
	if senderID == "" && in.DedupKey == "" {
		return in, "", invalid("Bot events require a provider message ID or sender.")
	}
	if strings.TrimSpace(in.Summary) == "" {
		in.Summary = "[" + provider + " message]"
	}
	var err error
	in.Payload, err = json.Marshal(payload)
	return in, senderID, err
}

func (s *Store) ReceiveChannelEvent(ctx context.Context, c MessageChannel, cfg ChannelConfig, in EventInput, senderID string, cursor map[string]any) (e PlatformEvent, dedup bool, err error) {
	if c.Provider != "webhook" && (in.Summary == "" || senderID != "" && (senderID == cfg.BotUserID || c.Provider == "email" && strings.EqualFold(senderID, cfg.SMTPFrom))) {
		if cursor != nil {
			err = s.ChannelStatus(ctx, c, cursor)
		}
		return
	}
	if c.Provider == "feishu" && in.FeishuCode != "" {
		// Discard ownership codes from ordinary messages so they never enter
		// route payloads or inboxes, including on rejected verification attempts.
		if in.FeishuStreamAuthenticated && in.feishuChatType == "p2p" && cfg.AppID != "" && in.FeishuAppID == cfg.AppID &&
			strings.HasPrefix(senderID, "ou_") && safeID(senderID) {
			err = s.consumeFeishuIdentityChallenge(ctx, c, cfg, in)
		}
		return
	}
	err = pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		current, err := LoadChannel(ctx, tx, c.ID, true)
		if err != nil {
			return err
		}
		if !current.Enabled || !current.InboundEnabled || current.Version != c.Version {
			return conflict("The channel changed during receipt. Retry the current configuration.")
		}
		if in.DedupKey != "" && c.Provider != "webhook" {
			var echo bool
			if err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM aib_channel_sends WHERE channel_id=$1 AND message_id=$2)", c.ID, in.DedupKey).Scan(&echo); err != nil {
				return err
			}
			if echo {
				if cursor != nil {
					_, err = tx.Exec(ctx, "UPDATE aib_channels SET status_summary=status_summary || $2::jsonb WHERE id=$1", c.ID, cursor)
				}
				return err
			}
		}
		src, err := LoadSource(ctx, tx, c.SourceID)
		if err != nil {
			return err
		}
		threadRouteMatched := false
		in.threadRouteMatched = &threadRouteMatched
		if c.Provider == "feishu" && cfg.AppID != "" && in.FeishuAppID == cfg.AppID && len(in.ConversationKeys) != 0 {
			err = tx.QueryRow(ctx, `SELECT session_id,route_target_id,case_id FROM aib_conversation_links
 WHERE channel_id=$1 AND app_id=$2 AND thread_key=ANY($3)
 ORDER BY array_position($3,thread_key) LIMIT 1`, c.ID, cfg.AppID, in.ConversationKeys).Scan(&in.threadSessionID, &in.threadRouteTargetID, &in.threadCaseID)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		}
		e, dedup, err = s.EmitEventTx(ctx, tx, src, in, 0, "", s.now())
		if err != nil {
			return err
		}
		if !dedup && !e.CircuitBroken && (in.threadSessionID != "" || in.threadCaseID != "") {
			if err := s.linkFeishuReply(ctx, tx, c, cfg, in, e); err != nil {
				return err
			}
		}
		patch := map[string]any{"lastReceivedAt": s.now(), "status": "connected", "connected": true, "lastError": ""}
		for k, v := range cursor {
			patch[k] = v
		}
		_, err = tx.Exec(ctx, "UPDATE aib_channels SET status_summary=status_summary || $2::jsonb WHERE id=$1", c.ID, patch)
		return err
	})
	if err == nil && e.ID != "" {
		s.Signal()
	}
	return
}

func (s *Store) linkFeishuReply(ctx context.Context, tx pgx.Tx, c MessageChannel, cfg ChannelConfig, in EventInput, event PlatformEvent) error {
	sessionID, routeTarget := in.threadSessionID, in.threadRouteTargetID
	now := s.now().UTC()
	for _, key := range []string{in.DedupKey, in.threadKey} {
		if in.FeishuStreamAuthenticated && key != "" {
			if _, err := tx.Exec(ctx, `INSERT INTO aib_conversation_links(channel_id,thread_key,session_id,app_id,created_at,route_target_id,case_id)
 VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(channel_id,thread_key) DO NOTHING`, c.ID, key, sessionID, cfg.AppID, now, routeTarget, in.threadCaseID); err != nil {
				return err
			}
		}
	}
	if in.threadCaseID != "" {
		id, err := newID("dlv_")
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO aib_event_deliveries
(id,event_id,source_id,target_kind,target_id,lane,status,next_retry_at,created_at,updated_at,ingress_app_id,ingress_ws_verified)
VALUES($1,$2,$3,'case',$4,'realtime','pending',$5,$5,$5,$6,$7)`, id, event.ID, event.SourceID, in.threadCaseID, now, cfg.AppID, in.FeishuStreamAuthenticated)
		return err
	}
	if routeTarget != "" || in.threadRouteMatched != nil && *in.threadRouteMatched {
		// The linked target was expanded with the ordinary route.
		// A skipped route stays skipped even when the thread is linked.
		return nil
	}
	id, err := newID("dlv_")
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO aib_event_deliveries
 (id,event_id,source_id,target_kind,target_id,lane,status,next_retry_at,created_at,updated_at,ingress_app_id,ingress_ws_verified,route_target_id)
 SELECT $1,$2,$3,'session',$4,'realtime','pending',$5,$5,$5,$6,$7,$8
 WHERE NOT EXISTS (SELECT 1 FROM aib_event_deliveries WHERE event_id=$2 AND target_kind='session' AND target_id=$4)`, id, event.ID, event.SourceID, sessionID, now, cfg.AppID, in.FeishuStreamAuthenticated, routeTarget)
	return err
}
