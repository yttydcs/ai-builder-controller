package messaginghttp

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/contract"
	"io"
	"net/http"
	"time"

	"github.com/ai-builder/controller/internal/capabilities/messaging"
)

func serveHook(s *messaging.Store, w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	c, err := messaging.LoadChannel(ctx, s.Pool, r.PathValue("id"), false)
	if err != nil {
		api.WriteError(w, messaging.DBError(err))
		return
	}
	if !c.Enabled || !c.InboundEnabled || c.Provider == "email" {
		api.WriteError(w, missing())
		return
	}
	cfg, err := s.ChannelConfiguration(c)
	if err != nil {
		api.WriteError(w, messaging.DBError(err))
		return
	}
	if !messaging.ChannelReady(c, cfg, true) {
		api.WriteError(w, missing())
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		api.WriteError(w, contract.NewProblem(413, "REQUEST_TOO_LARGE", "Webhook JSON exceeds the request limit."))
		return
	}
	tokenAuthenticated := false
	if token := r.Header.Get("X-Webhook-Token"); token != "" && c.TokenHash != "" {
		hash := sha256.Sum256([]byte(token))
		tokenAuthenticated = hmac.Equal([]byte(c.TokenHash), []byte(hex.EncodeToString(hash[:])))
	}
	var nonce string
	var expiry time.Time
	switch c.Provider {
	case "webhook":
		header := cfg.SignatureHeader
		if header == "" {
			header = "X-Hub-Signature-256"
		}
		signature := "sha256=" + hex.EncodeToString(messaging.MacSHA256([]byte(cfg.Secret), raw))
		if !tokenAuthenticated && (cfg.Secret == "" || !hmac.Equal([]byte(signature), []byte(r.Header.Get(header)))) {
			api.WriteError(w, messaging.WebhookDenied())
			return
		}
	case "feishu":
		nonce, expiry = s.FeishuSignedRequest(r, cfg, raw)
		raw, err = messaging.VerifyFeishuHook(r, cfg, raw, tokenAuthenticated)
		if err != nil {
			api.WriteError(w, err)
			return
		}
		var challenge struct{ Type, Challenge string }
		if json.Unmarshal(raw, &challenge) == nil && challenge.Type == "url_verification" {
			api.WriteJSON(w, 200, map[string]string{"challenge": challenge.Challenge})
			return
		}
		var action struct {
			Header struct {
				EventType string `json:"event_type"`
			} `json:"header"`
		}
		if json.Unmarshal(raw, &action) == nil && action.Header.EventType == "card.action.trigger" {
			api.WriteError(w, messaging.WebhookDenied())
			return
		}

	case "dingtalk":
		if !tokenAuthenticated && !s.VerifyDingTalkHook(r, cfg) {
			api.WriteError(w, messaging.WebhookDenied())
			return
		}
	}
	var in messaging.EventInput
	var senderID string
	if c.Provider == "webhook" {
		var decoded map[string]json.RawMessage
		if !json.Valid(raw) {
			api.WriteError(w, invalid("Webhook requests require JSON."))
			return
		}
		if json.Unmarshal(raw, &decoded) == nil && decoded != nil {
			if err := json.Unmarshal(raw, &in); err != nil {
				api.WriteError(w, invalid("Invalid event metadata."))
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
		in, senderID, err = messaging.DecodeBotEvent(c.Provider, raw, cfg)
		if err != nil {
			api.WriteError(w, err)
			return
		}
	}
	var e messaging.PlatformEvent
	var dedup bool
	accept := func(ctx context.Context) error {
		if in.Summary == "" {
			return nil
		}
		var err error
		e, dedup, err = s.ReceiveChannelEvent(ctx, c, cfg, in, senderID, nil)
		return err
	}
	if nonce != "" && cfg.AppID != "" {
		err = s.AcceptSignedFeishuRequest(ctx, cfg.AppID, nonce, expiry, accept)
	} else {
		err = accept(ctx)
	}
	if err != nil {
		api.WriteError(w, messaging.DBError(err))
		return
	}
	if e.ID == "" {
		api.WriteJSON(w, 200, map[string]bool{"ok": true, "ignored": true})
		return
	}
	// Provider callbacks require a 200 ACK after durable acceptance.
	status := 200
	if c.Provider == "webhook" && !dedup {
		status = 201
	}
	api.WriteJSON(w, status, map[string]any{"ok": true, "event": e, "deduplicated": dedup})
}

func missing() error {
	return contract.NewProblem(404, "NOT_FOUND", "The requested resource does not exist.")
}
func invalid(message string) error { return contract.NewProblem(400, "INVALID_ARGUMENT", message) }
