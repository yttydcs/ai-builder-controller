package agentplatform

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

func webhookDenied() error {
	return problem(401, "INVALID_WEBHOOK_SIGNATURE", "Webhook authentication failed.")
}

func (s *Server) handleMessageHook(w http.ResponseWriter, r *http.Request) {
	if s.messages == nil {
		writeError(w, missing())
		return
	}
	ctx := r.Context()
	c, err := loadMessageChannel(ctx, s.messages.pg, r.PathValue("id"), false)
	if err != nil {
		writeError(w, messageDBError(err))
		return
	}
	if !c.Enabled || !c.InboundEnabled || c.Provider == "email" {
		writeError(w, missing())
		return
	}
	cfg, err := s.channelConfiguration(c)
	if err != nil {
		writeError(w, messageDBError(err))
		return
	}
	if !channelReady(c, cfg, true) {
		writeError(w, missing())
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		writeError(w, problem(413, "REQUEST_TOO_LARGE", "Webhook JSON exceeds the request limit."))
		return
	}
	tokenAuthenticated := false
	if token := r.Header.Get("X-Webhook-Token"); token != "" && c.tokenHash != "" {
		hash := sha256.Sum256([]byte(token))
		tokenAuthenticated = hmac.Equal([]byte(c.tokenHash), []byte(hex.EncodeToString(hash[:])))
	}
	switch c.Provider {
	case "webhook":
		header := cfg.SignatureHeader
		if header == "" {
			header = "X-Hub-Signature-256"
		}
		signature := "sha256=" + hex.EncodeToString(macSHA256([]byte(cfg.Secret), raw))
		if !tokenAuthenticated && (cfg.Secret == "" || !hmac.Equal([]byte(signature), []byte(r.Header.Get(header)))) {
			writeError(w, webhookDenied())
			return
		}
	case "feishu":
		raw, err = verifyFeishuHook(r, cfg, raw, tokenAuthenticated)
		if err != nil {
			writeError(w, err)
			return
		}
		var challenge struct{ Type, Challenge string }
		if json.Unmarshal(raw, &challenge) == nil && challenge.Type == "url_verification" {
			writeJSON(w, 200, map[string]string{"challenge": challenge.Challenge})
			return
		}
	case "dingtalk":
		if !tokenAuthenticated && !s.verifyDingTalkHook(r, cfg) {
			writeError(w, webhookDenied())
			return
		}
	}
	var in eventEmitInput
	var senderID string
	if c.Provider == "webhook" {
		var decoded map[string]json.RawMessage
		if !json.Valid(raw) {
			writeError(w, invalid("Webhook requests require JSON."))
			return
		}
		if json.Unmarshal(raw, &decoded) == nil && decoded != nil {
			if err := json.Unmarshal(raw, &in); err != nil {
				writeError(w, invalid("Invalid event metadata."))
				return
			}
		}
		if in.DedupKey == "" {
			in.DedupKey = r.Header.Get("Idempotency-Key")
		}
		if in.Summary == "" {
			in.Summary = "Webhook · " + c.Name
		}
		if len(in.Payload) == 0 {
			in.Payload = raw
		}
	} else {
		in, senderID, err = decodeBotEvent(c.Provider, raw, cfg)
		if err != nil {
			writeError(w, err)
			return
		}
	}
	if in.Summary == "" {
		writeJSON(w, 200, map[string]bool{"ok": true, "ignored": true})
		return
	}
	e, dedup, err := s.receiveChannelEvent(ctx, c, cfg, in, senderID, nil)
	if err != nil {
		writeError(w, messageDBError(err))
		return
	}
	if e.ID == "" {
		writeJSON(w, 200, map[string]bool{"ok": true, "ignored": true})
		return
	}
	// Provider callbacks require a 200 ACK after durable acceptance.
	status := 200
	if c.Provider == "webhook" && !dedup {
		status = 201
	}
	writeJSON(w, status, map[string]any{"ok": true, "event": e, "deduplicated": dedup})
}

func verifyFeishuHook(r *http.Request, cfg channelConfig, raw []byte, tokenAuthenticated bool) ([]byte, error) {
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
	if envelope.Encrypt != "" {
		value, err := base64.StdEncoding.DecodeString(envelope.Encrypt)
		if err != nil || len(value) < 2*aes.BlockSize || len(value)%aes.BlockSize != 0 || cfg.EncryptKey == "" {
			return nil, webhookDenied()
		}
		key := sha256.Sum256([]byte(cfg.EncryptKey))
		block, err := aes.NewCipher(key[:])
		if err != nil {
			return nil, webhookDenied()
		}
		raw = value[aes.BlockSize:]
		cipher.NewCBCDecrypter(block, value[:aes.BlockSize]).CryptBlocks(raw, raw)
		n := int(raw[len(raw)-1])
		if n < 1 || n > aes.BlockSize || n > len(raw) {
			return nil, webhookDenied()
		}
		for _, b := range raw[len(raw)-n:] {
			if int(b) != n {
				return nil, webhookDenied()
			}
		}
		raw = raw[:len(raw)-n]
		if json.Unmarshal(raw, &envelope) != nil {
			return nil, webhookDenied()
		}
	}
	verification := cfg.VerificationToken
	if verification == "" {
		verification = cfg.Secret
	}
	if verification != "" && (cfg.EncryptKey == "" || envelope.Type == "url_verification") {
		token := envelope.Header.Token
		if token == "" {
			token = envelope.Token
		}
		verified = verified || hmac.Equal([]byte(verification), []byte(token))
	}
	if !verified {
		return nil, webhookDenied()
	}
	return raw, nil
}

func (s *Server) verifyDingTalkHook(r *http.Request, cfg channelConfig) bool {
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
	sig := base64.StdEncoding.EncodeToString(macSHA256([]byte(key), []byte(ts+"\n"+key)))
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

func decodeBotEvent(provider string, raw []byte, configs ...channelConfig) (eventEmitInput, string, error) {
	if provider == "feishu" {
		var botUserID string
		if len(configs) > 0 {
			botUserID = configs[0].BotUserID
		}
		return decodeFeishuEvent(raw, botUserID)
	}
	var in eventEmitInput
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

func (s *Server) receiveChannelEvent(ctx context.Context, c MessageChannel, cfg channelConfig, in eventEmitInput, senderID string, cursor map[string]any) (e PlatformEvent, dedup bool, err error) {
	if c.Provider != "webhook" && (in.Summary == "" || senderID != "" && (senderID == cfg.BotUserID || c.Provider == "email" && strings.EqualFold(senderID, cfg.SMTPFrom))) {
		if cursor != nil {
			err = s.channelStatus(ctx, c, cursor)
		}
		return
	}
	err = pgx.BeginFunc(ctx, s.messages.pg, func(tx pgx.Tx) error {
		current, err := loadMessageChannel(ctx, tx, c.ID, true)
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
		src, err := loadEventSource(ctx, tx, c.SourceID)
		if err != nil {
			return err
		}
		e, dedup, err = emitEventTx(ctx, tx, src, in, 0, "", s.now())
		if err != nil {
			return err
		}
		patch := map[string]any{"lastReceivedAt": s.now(), "status": "connected", "connected": true, "lastError": ""}
		for k, v := range cursor {
			patch[k] = v
		}
		_, err = tx.Exec(ctx, "UPDATE aib_channels SET status_summary=status_summary || $2::jsonb WHERE id=$1", c.ID, patch)
		return err
	})
	if err == nil && e.ID != "" {
		s.messages.signal()
	}
	return
}
