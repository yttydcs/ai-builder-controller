package agentplatform

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

var nonPublicMessageNetworks = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2001::/32"),
	netip.MustParsePrefix("2002::/16"),
}

func publicMessageIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, p := range nonPublicMessageNetworks {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

func messageDial(ctx context.Context, network, address string, allowPrivate bool) (net.Conn, error) {
	d := net.Dialer{Timeout: 8 * time.Second}
	if allowPrivate {
		return d.DialContext(ctx, network, address)
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	for _, ip := range ips {
		if !publicMessageIP(ip) {
			return nil, errors.New("channel endpoint resolves to a private address")
		}
	}
	var dialErr error
	for _, ip := range ips {
		conn, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		dialErr = err
	}
	return nil, errors.Join(errors.New("could not connect to channel endpoint"), dialErr)
}

func messageHTTPClient(allowPrivate bool) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		return messageDial(ctx, network, address, allowPrivate)
	}
	return &http.Client{Transport: transport, Timeout: 15 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
}

func macSHA256(key, body []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(body)
	return mac.Sum(nil)
}

type channelHTTPError int

func (e channelHTTPError) Error() string {
	return fmt.Sprintf("provider returned HTTP %d", e)
}

func (d *messageStore) postChannelJSON(ctx context.Context, endpoint string, headers map[string]string, body any) ([]byte, error) {
	return d.channelJSON(ctx, http.MethodPost, endpoint, headers, body)
}

func (d *messageStore) channelJSON(ctx context.Context, method, endpoint string, headers map[string]string, body any) ([]byte, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	r, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	r.Header.Set("Content-Type", "application/json")
	for key, value := range headers {
		if strings.EqualFold(key, "Host") || strings.EqualFold(key, "Proxy-Authorization") {
			continue
		}
		r.Header.Set(key, value)
	}
	resp, err := d.http.Do(r)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	reply, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if resp.StatusCode/100 != 2 {
		// Callers can inspect provider codes while the error itself stays safe to report.
		return reply, channelHTTPError(resp.StatusCode)
	}
	return reply, err
}

func channelProviderError() error {
	return problem(502, "CHANNEL_SEND_FAILED", "The channel provider could not accept the message. Check its configuration and connection.")
}

func (s *Server) sendChannel(ctx context.Context, c MessageChannel, in channelMessage, delivery string) (string, error) {
	if !c.Enabled || !c.OutboundEnabled {
		return "", messageForbidden()
	}
	if strings.TrimSpace(in.Text) == "" && len(in.Payload) == 0 {
		return "", invalid("Provide message text or a JSON payload.")
	}
	cfg, err := s.channelConfiguration(c)
	if err != nil {
		return "", err
	}
	id, err := newID("send_")
	if err != nil {
		return "", err
	}
	db := s.messages.pg
	if delivery != "" {
		var prior string
		err = db.QueryRow(ctx, "SELECT message_id FROM aib_channel_sends WHERE id=$1 AND status='succeeded'", delivery).Scan(&prior)
		if err == nil {
			return prior, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return "", err
		}
		id = delivery
	}
	if in.Subject == "" {
		in.Subject = in.Title
	}
	if in.To == "" {
		in.To = cfg.DefaultTo
	}
	if !channelReady(c, cfg, false) {
		return "", problem(422, "CHANNEL_UNCONFIGURED", "Complete the outbound channel configuration.")
	}
	if c.Provider == "email" && in.interactionID != "" && in.confirmOrigin != "" {
		if err := s.attachEmailActions(ctx, cfg, &in, id); err != nil {
			return "", err
		}
	}
	messageID, sendErr := s.channelSendProvider(ctx, c, cfg, in, id)
	now := s.now()
	if sendErr != nil {
		messageID = ""
		var api *apiError
		if !errors.As(sendErr, &api) {
			sendErr = channelProviderError()
		}
	}
	providerID := messageID
	if messageID == "" && sendErr == nil {
		messageID = id
	}
	status, errorText := "succeeded", ""
	patch := map[string]any{"lastSentAt": now, "lastError": ""}
	if sendErr != nil {
		status, errorText = "failed", sendErr.Error()
		patch = map[string]any{"lastError": errorText}
	}
	err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		op, conversation, providerApp := "send", "", ""
		if c.Provider == "feishu" {
			providerApp = cfg.AppID
			switch {
			case strings.HasPrefix(in.To, "reply:") || strings.HasPrefix(in.To, "om_"):
				op, conversation = "reply", strings.TrimPrefix(in.To, "reply:")
			case strings.HasPrefix(in.To, "oc_"):
				conversation = in.To
			}
		}
		version := max(1, in.contentVersion)
		var retryAt *time.Time
		if in.interactionID != "" && providerID != "" && providerApp != "" {
			var currentVersion int64
			var currentStatus string
			if err := tx.QueryRow(ctx, "SELECT version,status FROM aib_interactions WHERE id=$1 FOR UPDATE", in.interactionID).
				Scan(&currentVersion, &currentStatus); err != nil {
				return err
			}
			if currentVersion > int64(version) && currentStatus != "open" {
				retryAt = &now
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO aib_channel_sends
 (id,channel_id,delivery_id,message_id,status,last_error,created_at,provider_message_id,interaction_id,op,content_version,conversation_ref,recipient_ref,provider_app_id,card_retry_at)
 VALUES($1,$2,nullif($3,''),$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
 ON CONFLICT (id) DO UPDATE SET message_id=excluded.message_id,status=excluded.status,last_error=excluded.last_error,
 provider_message_id=excluded.provider_message_id,content_version=excluded.content_version,card_retry_at=excluded.card_retry_at`,
			id, c.ID, delivery, messageID, status, errorText, now, providerID, in.interactionID, op, version, conversation, in.To, providerApp, retryAt); err != nil {
			return err
		}
		if c.Provider == "feishu" && providerID != "" && providerApp != "" && (in.sessionID != "" || in.caseID != "") {
			if _, err := tx.Exec(ctx, `INSERT INTO aib_conversation_links(channel_id,thread_key,session_id,app_id,created_at,case_id)
 VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(channel_id,thread_key) DO NOTHING`, c.ID, providerID, in.sessionID, providerApp, now, in.caseID); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, "UPDATE aib_channels SET status_summary=status_summary || $3::jsonb WHERE id=$1 AND version=$2", c.ID, c.Version, patch)
		return err
	})
	if err != nil {
		return "", err
	}
	return messageID, sendErr
}

func (s *Server) channelSendProvider(ctx context.Context, c MessageChannel, cfg channelConfig, in channelMessage, id string) (string, error) {
	d := s.messages
	switch c.Provider {
	case "webhook":
		headers := map[string]string{}
		for k, v := range cfg.Headers {
			headers[k] = v
		}
		headers["Idempotency-Key"] = id
		if cfg.Secret != "" {
			header := cfg.SignatureHeader
			if header == "" {
				header = "X-Hub-Signature-256"
			}
			raw, err := json.Marshal(in)
			if err != nil {
				return "", err
			}
			headers[header] = "sha256=" + hex.EncodeToString(macSHA256([]byte(cfg.Secret), raw))
			_, err = d.postChannelJSON(ctx, cfg.WebhookURL, headers, json.RawMessage(raw))
			return "", err
		}
		_, err := d.postChannelJSON(ctx, cfg.WebhookURL, headers, in)
		return "", err
	case "feishu":
		return s.sendFeishu(ctx, cfg, in, id)
	case "dingtalk":
		return s.sendDingTalk(ctx, cfg, in)
	case "email":
		return s.sendEmail(ctx, cfg, in, id)
	}
	return "", invalid("Unsupported channel provider.")
}

func (s *Server) sendFeishu(ctx context.Context, cfg channelConfig, in channelMessage, id string) (string, error) {
	d := s.messages
	const origin = "https://open.feishu.cn"
	var payload map[string]json.RawMessage
	var msgType string
	if json.Unmarshal(in.Payload, &payload) == nil {
		_ = json.Unmarshal(payload["msg_type"], &msgType)
	}
	msgType = strings.TrimSpace(msgType)
	if msgType == "" {
		msgType = "text"
		content, _ := json.Marshal(map[string]string{"text": in.Text})
		payload = map[string]json.RawMessage{"msg_type": json.RawMessage(`"text"`), "content": content}
	}
	if cfg.BotWebhookURL != "" {
		if cfg.BotSecret != "" {
			ts := strconv.FormatInt(s.now().Unix(), 10)
			payload["timestamp"], _ = json.Marshal(ts)
			payload["sign"], _ = json.Marshal(base64.StdEncoding.EncodeToString(macSHA256([]byte(ts+"\n"+cfg.BotSecret), nil)))
		}
		raw, err := d.postChannelJSON(ctx, cfg.BotWebhookURL, nil, payload)
		var res struct {
			Code       int `json:"code"`
			StatusCode int
		}
		if decodeErr := json.Unmarshal(raw, &res); decodeErr != nil || err != nil || res.Code != 0 || res.StatusCode != 0 {
			return "", feishuWebhookError(res.Code)
		}
		return "", nil
	}
	target := strings.TrimSpace(in.To)
	if target == "" {
		return "", invalid("Specify a Feishu chat ID, user ID, email, or reply message ID in to.")
	}
	endpoint := origin + "/open-apis/im/v1/messages"
	body := map[string]string{"msg_type": msgType, "uuid": digest([]byte(id))[:32]}
	switch {
	case strings.HasPrefix(target, "reply:") || strings.HasPrefix(target, "om_"):
		messageID := strings.TrimSpace(strings.TrimPrefix(target, "reply:"))
		if !strings.HasPrefix(messageID, "om_") || len(messageID) == len("om_") {
			return "", invalid("Specify a Feishu message ID starting with om_ after reply:.")
		}
		endpoint += "/" + url.PathEscape(messageID) + "/reply"
	default:
		receiveIDType := "chat_id"
		switch {
		case strings.HasPrefix(target, "ou_"):
			receiveIDType = "open_id"
		case strings.HasPrefix(target, "on_"):
			receiveIDType = "union_id"
		case strings.Contains(target, "@"):
			receiveIDType = "email"
		}
		endpoint += "?receive_id_type=" + receiveIDType
		body["receive_id"] = target
	}
	content := payload["content"]
	if msgType == "interactive" && len(payload["card"]) > 0 {
		content = payload["card"]
	}
	if len(content) == 0 || (content[0] != '"' && content[0] != '{' && content[0] != '[') {
		return "", invalid("Provide Feishu message content as a JSON object, array, or string.")
	}
	body["content"] = string(content)
	if content[0] == '"' {
		var value string
		_ = json.Unmarshal(content, &value)
		body["content"] = value
	}

	token, err := s.feishuTenantToken(ctx, cfg)
	if err != nil {
		return "", err
	}
	raw, err := d.postChannelJSON(ctx, endpoint, map[string]string{"Authorization": "Bearer " + token}, body)
	var result struct {
		Code int
		Data struct {
			ID string `json:"message_id"`
		}
	}
	if decodeErr := json.Unmarshal(raw, &result); decodeErr != nil || err != nil || result.Code != 0 || result.Data.ID == "" {
		return "", feishuSendError(result.Code, err)
	}
	return result.Data.ID, nil
}

func (s *Server) feishuTenantToken(ctx context.Context, cfg channelConfig) (string, error) {
	raw, err := s.messages.postChannelJSON(ctx, "https://open.feishu.cn"+"/open-apis/auth/v3/tenant_access_token/internal", nil, map[string]string{"app_id": cfg.AppID, "app_secret": cfg.AppSecret})
	var auth struct {
		Code  int
		Token string `json:"tenant_access_token"`
	}
	if decodeErr := json.Unmarshal(raw, &auth); decodeErr != nil || err != nil || auth.Code != 0 || auth.Token == "" {
		return "", feishuAuthError(auth.Code, err)
	}
	return auth.Token, nil
}

func feishuCredentialCode(code int) bool {
	switch code {
	case 10005, 10015, 20002, 20048, 20130:
		return true
	}
	return false
}

func feishuAuthError(code int, err error) error {
	switch code {
	case 10014, 20009, 20069:
		return problem(422, "FEISHU_APP_UNAVAILABLE", "Check that the Feishu app is published, installed and enabled for this tenant.")
	}
	var status channelHTTPError
	if feishuCredentialCode(code) || errors.As(err, &status) && (status == 400 || status == 401 || status == 403) {
		return problem(422, "FEISHU_INVALID_CREDENTIALS", "Check the Feishu App ID and App Secret in the developer console.")
	}
	return problem(502, "FEISHU_AUTH_FAILED", "Feishu did not issue an application token. Check the app credentials, status and connection.")
}

func feishuSendError(code int, err error) error {
	switch code {
	case 230006:
		return problem(422, "FEISHU_BOT_DISABLED", "Enable the bot capability for this Feishu app and publish a new version.")
	case 230002:
		return problem(422, "FEISHU_GROUP_ACCESS", "Add the Feishu app bot to the target group and check the group ID.")
	case 230013, 230029:
		return problem(422, "FEISHU_TARGET_UNAVAILABLE", "Check that the recipient is within the Feishu app bot's availability scope.")
	case 10020, 10037, 230001, 230034, 230110:
		return problem(422, "FEISHU_INVALID_MESSAGE", "Check the Feishu recipient or original message ID and the message content.")
	case 230027, 99991672:
		return problem(422, "FEISHU_MESSAGE_PERMISSION", "Grant the Feishu app im:message or im:message:send_as_bot permission and publish a new version.")
	case 230018, 230035, 230053:
		return problem(422, "FEISHU_TARGET_RESTRICTED", "Check whether the group, recipient or tenant settings restrict messages from the Feishu app bot.")
	case 230020:
		return problem(502, "FEISHU_RATE_LIMITED", "Feishu is limiting message frequency. Reduce the send rate and retry.")
	}
	var status channelHTTPError
	if errors.As(err, &status) {
		switch status {
		case 403:
			return problem(422, "FEISHU_MESSAGE_PERMISSION", "Check the Feishu app bot's messaging permissions and target availability.")
		case 400, 404:
			return problem(422, "FEISHU_INVALID_MESSAGE", "Check the Feishu recipient or original message ID and the message content.")
		}
	}
	return problem(502, "FEISHU_SEND_FAILED", "Feishu rejected the message. Check the app bot, recipient and connection.")
}

func feishuWebhookError(code int) error {
	if code == 19021 {
		return problem(422, "FEISHU_WEBHOOK_SIGNATURE", "Check the Feishu group bot signing secret and the Controller clock.")
	}
	return problem(502, "FEISHU_WEBHOOK_FAILED", "The Feishu group bot rejected the message. Check the webhook configuration and content.")
}

func (s *Server) sendDingTalk(ctx context.Context, cfg channelConfig, in channelMessage) (string, error) {
	d := s.messages
	if cfg.BotWebhookURL != "" {
		u, err := url.Parse(cfg.BotWebhookURL)
		if err != nil {
			return "", err
		}
		if cfg.BotSecret != "" {
			q, ts := u.Query(), strconv.FormatInt(s.now().UnixMilli(), 10)
			q.Set("timestamp", ts)
			q.Set("sign", base64.StdEncoding.EncodeToString(macSHA256([]byte(cfg.BotSecret), []byte(ts+"\n"+cfg.BotSecret))))
			u.RawQuery = q.Encode()
		}
		raw, err := d.postChannelJSON(ctx, u.String(), nil, map[string]any{"msgtype": "text", "text": map[string]string{"content": in.Text}})
		if err != nil {
			return "", err
		}
		var result struct{ ErrCode int }
		if json.Unmarshal(raw, &result) != nil || result.ErrCode != 0 {
			return "", channelProviderError()
		}
		return "", nil
	}
	if in.To == "" {
		return "", invalid("Specify a DingTalk group conversation ID in to.")
	}
	const origin = "https://api.dingtalk.com"
	raw, err := d.postChannelJSON(ctx, origin+"/v1.0/oauth2/accessToken", nil, map[string]string{"appKey": cfg.AppID, "appSecret": cfg.AppSecret})
	if err != nil {
		return "", err
	}
	var auth struct{ AccessToken string }
	if json.Unmarshal(raw, &auth) != nil || auth.AccessToken == "" {
		return "", channelProviderError()
	}
	param, _ := json.Marshal(map[string]string{"content": in.Text})
	raw, err = d.postChannelJSON(ctx, origin+"/v1.0/robot/groupMessages/send", map[string]string{"x-acs-dingtalk-access-token": auth.AccessToken},
		map[string]string{"robotCode": cfg.AppID, "openConversationId": in.To, "msgKey": "sampleText", "msgParam": string(param)})
	if err != nil {
		return "", err
	}
	var result struct{ ProcessQueryKey string }
	if json.Unmarshal(raw, &result) != nil || result.ProcessQueryKey == "" {
		return "", channelProviderError()
	}
	return result.ProcessQueryKey, nil
}
