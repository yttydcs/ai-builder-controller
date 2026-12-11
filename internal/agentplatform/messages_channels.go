package agentplatform

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type channelConfig struct {
	WebhookURL        string            `json:"webhookUrl,omitempty"`
	Secret            string            `json:"secret,omitempty"`
	HasSecret         bool              `json:"hasSecret,omitempty"`
	SignatureHeader   string            `json:"signatureHeader,omitempty"`
	Headers           map[string]string `json:"headers,omitempty"`
	StreamMode        bool              `json:"streamMode"`
	AppID             string            `json:"appId,omitempty"`
	AppSecret         string            `json:"appSecret,omitempty"`
	HasAppSecret      bool              `json:"hasAppSecret,omitempty"`
	BotWebhookURL     string            `json:"botWebhookUrl,omitempty"`
	BotSecret         string            `json:"botSecret,omitempty"`
	HasBotSecret      bool              `json:"hasBotSecret,omitempty"`
	VerificationToken string            `json:"verificationToken,omitempty"`
	EncryptKey        string            `json:"encryptKey,omitempty"`
	BotUserID         string            `json:"botUserId,omitempty"`
	IMAPHost          string            `json:"imapHost,omitempty"`
	IMAPPort          int               `json:"imapPort,omitempty"`
	IMAPUser          string            `json:"imapUser,omitempty"`
	IMAPPassword      string            `json:"imapPassword,omitempty"`
	HasIMAPPassword   bool              `json:"hasImapPassword,omitempty"`
	IMAPTLS           bool              `json:"imapTls"`
	IMAPFolder        string            `json:"imapFolder,omitempty"`
	SMTPHost          string            `json:"smtpHost,omitempty"`
	SMTPPort          int               `json:"smtpPort,omitempty"`
	SMTPUser          string            `json:"smtpUser,omitempty"`
	SMTPPassword      string            `json:"smtpPassword,omitempty"`
	HasSMTPPassword   bool              `json:"hasSmtpPassword,omitempty"`
	SMTPFrom          string            `json:"smtpFrom,omitempty"`
	SMTPTLS           bool              `json:"smtpTls,omitempty"`
	DefaultTo         string            `json:"defaultTo,omitempty"`
}

func (c channelConfig) masked() channelConfig {
	c.HasSecret, c.HasAppSecret, c.HasBotSecret = c.Secret != "", c.AppSecret != "", c.BotSecret != ""
	c.HasIMAPPassword, c.HasSMTPPassword = c.IMAPPassword != "", c.SMTPPassword != ""
	c.Secret, c.AppSecret, c.BotSecret, c.VerificationToken, c.EncryptKey = "", "", "", "", ""
	c.IMAPPassword, c.SMTPPassword = "", ""
	c.Headers = nil
	// Robot URLs contain credential material in their path or query.
	c.BotWebhookURL = ""
	if u, err := url.Parse(c.WebhookURL); err == nil && u.Host != "" {
		c.WebhookURL = u.Scheme + "://" + u.Host
	}
	return c
}

type channelStatus struct {
	Status         string     `json:"status,omitempty"`
	Connected      bool       `json:"connected"`
	LastReceivedAt *time.Time `json:"lastReceivedAt,omitempty"`
	LastSentAt     *time.Time `json:"lastSentAt,omitempty"`
	LastError      string     `json:"lastError,omitempty"`
	UIDValidity    uint32     `json:"uidValidity,omitempty"`
	LastUID        uint32     `json:"lastUid,omitempty"`
}

type MessageChannelCapabilities struct {
	Receive      bool `json:"receive"`
	Send         bool `json:"send"`
	CardCallback bool `json:"cardCallback"`
	UpdateCard   bool `json:"updateCard"`
}

type channelCapabilityPreferences struct {
	Receive      *bool `json:"receive,omitempty"`
	Send         *bool `json:"send,omitempty"`
	CardCallback *bool `json:"cardCallback,omitempty"`
	UpdateCard   *bool `json:"updateCard,omitempty"`
}

func channelCapabilityEnabled(preference *bool) bool {
	return preference == nil || *preference
}

func channelCapabilities(c MessageChannel, cfg channelConfig) MessageChannelCapabilities {
	receive, send := channelReady(c, cfg, true), channelReady(c, cfg, false)
	feishuApp := c.Provider == "feishu" && cfg.AppID != ""
	return MessageChannelCapabilities{
		Receive:      receive,
		Send:         send,
		CardCallback: receive && feishuStreamConfigured(c, cfg) && channelCapabilityEnabled(c.capabilityPreferences.CardCallback),
		UpdateCard:   send && feishuApp && cfg.AppSecret != "" && cfg.BotWebhookURL == "" && channelCapabilityEnabled(c.capabilityPreferences.UpdateCard),
	}
}

type MessageChannel struct {
	CapabilityPreferences *channelCapabilityPreferences `json:"capabilityPreferences,omitempty"`
	ID                    string                        `json:"id"`
	Scope                 string                        `json:"scope"`
	ProjectID             string                        `json:"projectId,omitempty"`
	OwnerID               string                        `json:"ownerId"`
	Name                  string                        `json:"name"`
	Description           string                        `json:"description"`
	Provider              string                        `json:"provider"`
	Capabilities          MessageChannelCapabilities    `json:"capabilities"`
	ExclusiveInbound      bool                          `json:"exclusiveInbound"`
	InboundEnabled        bool                          `json:"inboundEnabled"`
	OutboundEnabled       bool                          `json:"outboundEnabled"`
	SourceID              string                        `json:"eventSourceId,omitempty"`
	WebhookPath           string                        `json:"webhookPath"`
	Config                channelConfig                 `json:"config"`
	Status                string                        `json:"status"`
	Connected             bool                          `json:"connected"`
	LastReceivedAt        *time.Time                    `json:"lastReceivedAt,omitempty"`
	LastSentAt            *time.Time                    `json:"lastSentAt,omitempty"`
	LastError             string                        `json:"lastError,omitempty"`
	Version               int64                         `json:"version"`
	CreatedAt             time.Time                     `json:"createdAt"`
	UpdatedAt             time.Time                     `json:"updatedAt"`
	Enabled               bool                          `json:"-"`
	tokenHash             string
	sealedConfig          []byte
	status                channelStatus
	capabilityPreferences channelCapabilityPreferences
}

const channelFields = "id,scope,project_id,owner_id,name,description,provider,inbound_enabled,outbound_enabled,source_id,webhook_token_hash,sealed_config,status_summary,enabled,version,created_at,updated_at,capability_preferences,exclusive_inbound"

func scanMessageChannel(row pgx.Row) (c MessageChannel, err error) {
	err = row.Scan(&c.ID, &c.Scope, &c.ProjectID, &c.OwnerID, &c.Name, &c.Description, &c.Provider, &c.InboundEnabled, &c.OutboundEnabled, &c.SourceID,
		&c.tokenHash, &c.sealedConfig, &c.status, &c.Enabled, &c.Version, &c.CreatedAt, &c.UpdatedAt, &c.capabilityPreferences, &c.ExclusiveInbound)
	return
}

func loadMessageChannel(ctx context.Context, db tableDB, id string, lock bool) (MessageChannel, error) {
	q := "SELECT " + channelFields + " FROM aib_channels WHERE id=$1 AND deleted_at IS NULL"
	if lock {
		q += " FOR UPDATE"
	}
	c, err := scanMessageChannel(db.QueryRow(ctx, q, id))
	if errors.Is(err, pgx.ErrNoRows) {
		err = missing()
	}
	return c, err
}

func (s *Server) channelConfiguration(c MessageChannel) (cfg channelConfig, err error) {
	if len(c.sealedConfig) == 0 {
		return
	}
	raw, err := s.store.unseal(c.sealedConfig)
	if err != nil {
		return cfg, err
	}
	err = json.Unmarshal(raw, &cfg)
	return
}

func (s *Server) channelWire(c MessageChannel) (MessageChannel, error) {
	cfg, err := s.channelConfiguration(c)
	if err != nil {
		return c, err
	}
	c.Capabilities = channelCapabilities(c, cfg)
	if c.capabilityPreferences != (channelCapabilityPreferences{}) {
		c.CapabilityPreferences = &c.capabilityPreferences
	}
	c.Config = cfg.masked()
	c.WebhookPath = "/api/v1/hooks/" + c.ID
	c.Status = c.status.Status
	if c.Status == "" {
		c.Status = "idle"
	}
	c.Connected, c.LastReceivedAt, c.LastSentAt, c.LastError = c.status.Connected, c.status.LastReceivedAt, c.status.LastSentAt, c.status.LastError
	return c, nil
}

type channelInput struct {
	Capabilities          json.RawMessage               `json:"capabilities"`
	CapabilityPreferences *channelCapabilityPreferences `json:"capabilityPreferences"`
	ExclusiveInbound      *bool                         `json:"exclusiveInbound"`
	Scope                 string                        `json:"scope"`
	ProjectID             string                        `json:"projectId"`
	Provider              string                        `json:"provider"`
	Name                  *string                       `json:"name"`
	Description           *string                       `json:"description"`
	InboundEnabled        *bool                         `json:"inboundEnabled"`
	OutboundEnabled       *bool                         `json:"outboundEnabled"`
	ExpectedVersion       *int64                        `json:"expectedVersion"`
	Config                json.RawMessage               `json:"config"`
}

type channelMessage struct {
	interactionID, sessionID, caseID, confirmOrigin string
	contentVersion                                  int64
	Text                                            string          `json:"text"`
	Subject                                         string          `json:"subject,omitempty"`
	Title                                           string          `json:"title,omitempty"`
	To                                              string          `json:"to,omitempty"`
	Payload                                         json.RawMessage `json:"payload,omitempty"`
}

func (s *Server) dispatchChannelAPI(r *http.Request, a moduleIdentity, pattern string, raw []byte) (int, any, error) {
	ctx, id := r.Context(), r.PathValue("id")
	db := s.messages.pg
	switch pattern {
	case "GET /api/v1/channels":
		project := r.URL.Query().Get("projectId")
		scope, err := messageScope(r.URL.Query().Get("scope"), project)
		if err != nil {
			return 0, nil, err
		}
		if err := s.authorizeMessageScope(a, scope, project); err != nil {
			return 0, nil, err
		}
		if s.messageRole(a, scope, a.userID, project) == "" {
			return 0, nil, messageForbidden()
		}
		rows, err := db.Query(ctx, "SELECT "+channelFields+" FROM aib_channels WHERE deleted_at IS NULL AND project_id=$1 AND scope=$3 AND ($3<>'personal' OR owner_id=$2) ORDER BY created_at DESC,id", project, a.userID, scope)
		if err != nil {
			return 0, nil, err
		}
		result, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (MessageChannel, error) {
			c, err := scanMessageChannel(row)
			if err != nil {
				return c, err
			}
			return s.channelWire(c)
		})
		return 200, map[string]any{"channels": result}, err
	case "POST /api/v1/channels":
		var in channelInput
		if err := decodeBody(raw, &in); err != nil {
			return 0, nil, err
		}
		scope, err := messageScope(in.Scope, in.ProjectID)
		if err != nil {
			return 0, nil, err
		}
		if err := s.authorizeMessageScope(a, scope, in.ProjectID); err != nil {
			return 0, nil, err
		}
		if !editable(s.messageRole(a, scope, a.userID, in.ProjectID)) {
			return 0, nil, messageForbidden()
		}
		id, err := newID("ch_")
		if err != nil {
			return 0, nil, err
		}
		now := s.now()
		c := MessageChannel{ID: id, Scope: scope, ProjectID: in.ProjectID, OwnerID: a.userID, Provider: in.Provider, Enabled: true, Version: 1, CreatedAt: now, UpdatedAt: now}
		c, err = s.saveChannel(ctx, c, in, true)
		return 201, map[string]any{"channel": c}, err
	case "GET /api/v1/channels/{id}/sends":
		var ownerID, projectID, scope string
		err := db.QueryRow(ctx, "SELECT owner_id,project_id,scope FROM aib_channels WHERE id=$1", id).Scan(&ownerID, &projectID, &scope)
		if err == nil {
			if err := s.authorizeMessageScope(a, scope, projectID); err != nil {
				return 0, nil, err
			}
		}
		if errors.Is(err, pgx.ErrNoRows) || err == nil && s.messageRole(a, scope, ownerID, projectID) == "" {
			return 0, nil, missing()
		}
		if err != nil {
			return 0, nil, err
		}
		sends, err := listChannelSends(ctx, db, id, messageLimit(r))
		return 200, map[string]any{"sends": sends}, err
	}
	c, err := loadMessageChannel(ctx, db, id, false)
	if err != nil {
		return 0, nil, err
	}
	if err := s.authorizeMessageScope(a, c.Scope, c.ProjectID); err != nil {
		return 0, nil, err
	}
	role := s.messageRole(a, c.Scope, c.OwnerID, c.ProjectID)
	if role == "" {
		return 0, nil, missing()
	}
	canEdit := a.canWrite() && (manageable(role) || editable(role) && c.OwnerID == a.userID)
	canSend := a.canWrite() && editable(role) && c.Enabled && c.OutboundEnabled
	switch pattern {
	case "GET /api/v1/channels/{id}":
		c, err = s.channelWire(c)
		return 200, map[string]any{"channel": c, "permissions": map[string]bool{"canEdit": canEdit, "canSend": canSend}}, err
	case "POST /api/v1/channels/{id}":
		if !canEdit {
			return 0, nil, messageForbidden()
		}
		var in channelInput
		if err := decodeBody(raw, &in); err != nil {
			return 0, nil, err
		}
		c, err = s.saveChannel(ctx, c, in, false)
		return 200, map[string]any{"channel": c}, err
	case "POST /api/v1/channels/{id}/delete":
		if !canEdit {
			return 0, nil, messageForbidden()
		}
		err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
			c, err := loadMessageChannel(ctx, tx, id, true)
			if err != nil {
				return err
			}
			now := s.now()
			if err := retireMessageAssets(ctx, tx, c.SourceID, id, now); err != nil {
				return err
			}
			if _, err = tx.Exec(ctx, `UPDATE aib_channels SET deleted_at=$2,updated_at=$2,enabled=false,
 inbound_enabled=false,outbound_enabled=false,version=version+1,webhook_token_hash='',sealed_config=NULL,status_summary='{}'
 WHERE id=$1`, id, now); err != nil {
				return err
			}
			if _, err = tx.Exec(ctx, "DELETE FROM aib_identity_challenges WHERE channel_id=$1", id); err != nil {
				return err
			}
			_, err = tx.Exec(ctx, "UPDATE aib_channel_sends SET card_retry_at=NULL WHERE channel_id=$1 AND card_retry_at IS NOT NULL", id)
			return err
		})
		if err == nil {
			s.messages.signalConnectors()
			s.messages.refreshConsumerIndexAfterWrite(ctx)
		}
		return 200, map[string]bool{"ok": true}, err
	case "POST /api/v1/channels/{id}/test", "POST /api/v1/channels/{id}/send":
		test := strings.HasSuffix(pattern, "/test")
		if !canSend && !(test && canEdit && c.InboundEnabled) {
			return 0, nil, messageForbidden()
		}
		var in channelMessage
		if err := decodeBody(raw, &in); err != nil {
			return 0, nil, err
		}
		if test && !canSend {
			wire, err := s.channelWire(c)
			if err != nil {
				return 0, nil, err
			}
			cfg, err := s.channelConfiguration(c)
			if err != nil {
				return 0, nil, err
			}
			if !channelReady(c, cfg, true) {
				return 200, map[string]any{"ok": false, "message": "Complete the inbound channel configuration."}, nil
			}
			if c.Provider == "webhook" || c.Provider != "email" && !wire.Config.StreamMode {
				return 200, map[string]any{"ok": true, "message": "The inbound hook is enabled."}, nil
			}
			return 200, map[string]any{"ok": wire.Connected, "message": wire.Status}, nil
		}
		if test && in.Text == "" {
			in.Text = "AI Builder channel test"
		}
		if !test && a.session != nil && a.session.Session.CaseID != "" {
			in.sessionID, in.caseID = a.session.Session.ID, a.session.Session.CaseID
		}
		messageID, err := s.sendChannel(ctx, c, in, "")
		if err != nil {
			return 0, nil, err
		}
		if test {
			return 200, map[string]any{"ok": true, "message": "The provider accepted the test message."}, nil
		}
		if a.session != nil {
			s.publishSessionResourceActivity(a.session.Session.ID, sessionResourceActivity{"channel_message", "sent", c.ID, c.Name, c.Scope, c.ProjectID,
				map[string]any{"channelId": c.ID, "summary": activityText(in.Text, 120)}})
		}
		return 200, map[string]any{"ok": true, "messageId": messageID}, nil
	}
	return 0, nil, missing()
}

func (s *Server) saveChannel(ctx context.Context, c MessageChannel, in channelInput, create bool) (MessageChannel, error) {
	err := pgx.BeginFunc(ctx, s.messages.pg, func(tx pgx.Tx) error {
		if c.Provider == "feishu" {
			// Also serializes against legacy configurations whose app id is sealed.
			if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(716405126)"); err != nil {
				return err
			}
		}
		if !create {
			var err error
			c, err = loadMessageChannel(ctx, tx, c.ID, true)
			if err != nil {
				return err
			}
			if in.ExpectedVersion != nil && *in.ExpectedVersion != c.Version {
				return problem(409, "CHANNEL_CHANGED", "Reload the channel and retry with its current version.")
			}
			c.Version++
		}
		cfg, err := s.channelConfiguration(c)
		if err != nil {
			return err
		}
		oldConfig := cfg
		if len(in.Config) > 0 && string(in.Config) != "null" {
			cfg, err = mergeChannelConfig(cfg, in.Config)
			if err != nil {
				return err
			}
		}
		assignScriptField(&c.Name, in.Name)
		assignScriptField(&c.Description, in.Description)
		assignScriptField(&c.OutboundEnabled, in.OutboundEnabled)
		assignScriptField(&c.InboundEnabled, in.InboundEnabled)
		assignScriptField(&c.ExclusiveInbound, in.ExclusiveInbound)
		if prefs := in.CapabilityPreferences; prefs != nil {
			c.capabilityPreferences = *prefs
		}
		c.Name = strings.TrimSpace(c.Name)
		if c.Name == "" || !label(c.Name, 200) || !bounded(c.Description, 4000) {
			return invalid("Provide a valid channel name and description.")
		}
		if c.Provider == "dingtalk" {
			if cfg.BotWebhookURL == "" {
				cfg.BotWebhookURL = cfg.WebhookURL
			}
			if cfg.BotSecret == "" {
				cfg.BotSecret = cfg.Secret
			}
		}
		if err = validateChannelConfig(c, cfg); err != nil {
			return err
		}
		if c.Provider == "feishu" && channelReady(c, cfg, true) && cfg.AppID != "" {
			rows, err := tx.Query(ctx, "SELECT "+channelFields+" FROM aib_channels WHERE deleted_at IS NULL AND id<>$1 AND provider='feishu' AND enabled AND inbound_enabled", c.ID)
			if err != nil {
				return err
			}
			others, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (MessageChannel, error) { return scanMessageChannel(row) })
			if err != nil {
				return err
			}
			for _, other := range others {
				if !c.ExclusiveInbound && !other.ExclusiveInbound {
					continue
				}
				otherConfig, err := s.channelConfiguration(other)
				if err != nil {
					return err
				}
				if cfg.AppID == otherConfig.AppID && channelReady(other, otherConfig, true) {
					return problem(409, "CHANNEL_INBOUND_CONFLICT", "This Feishu app already has a conflicting inbound channel.")
				}
			}
		}
		if c.InboundEnabled && c.SourceID == "" {
			c.SourceID, err = newID("evsrc_")
			if err != nil {
				return err
			}
			if err = insertEventSource(ctx, tx, EventSource{ID: c.SourceID, Kind: "channel", ChannelID: c.ID, Scope: c.Scope, ProjectID: c.ProjectID,
				OwnerID: c.OwnerID, Name: c.Name, Description: c.Description, CreatedAt: s.now()}); err != nil {
				return err
			}
		}
		encoded, err := json.Marshal(cfg)
		if err != nil {
			return err
		}
		c.sealedConfig, err = s.store.seal(encoded)
		if err != nil {
			return err
		}
		c.tokenHash = ""
		if cfg.Secret != "" {
			hash := sha256.Sum256([]byte(cfg.Secret))
			c.tokenHash = hex.EncodeToString(hash[:])
		}
		c.UpdatedAt = s.now()
		_, err = tx.Exec(ctx, `INSERT INTO aib_channels (id,scope,project_id,owner_id,name,description,provider,inbound_enabled,outbound_enabled,
  source_id,webhook_token_hash,sealed_config,created_at,updated_at,version,capability_preferences,exclusive_inbound) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$17,$18)
  ON CONFLICT(id) DO UPDATE SET name=excluded.name,description=excluded.description,inbound_enabled=excluded.inbound_enabled,
  outbound_enabled=excluded.outbound_enabled,source_id=excluded.source_id,webhook_token_hash=excluded.webhook_token_hash,sealed_config=excluded.sealed_config,
  updated_at=excluded.updated_at,version=excluded.version,capability_preferences=excluded.capability_preferences,exclusive_inbound=excluded.exclusive_inbound,
  status_summary=aib_channels.status_summary - 'connected' - 'status' - 'lastError'
   - CASE WHEN $16 THEN 'lastUid' ELSE '' END - CASE WHEN $16 THEN 'uidValidity' ELSE '' END`,
			c.ID, c.Scope, c.ProjectID, c.OwnerID, c.Name, c.Description, c.Provider, c.InboundEnabled, c.OutboundEnabled, c.SourceID, c.tokenHash, c.sealedConfig, c.CreatedAt, c.UpdatedAt, c.Version,
			channelMailboxChanged(oldConfig, cfg, in.Config), c.capabilityPreferences, c.ExclusiveInbound)
		return err
	})
	if err != nil {
		return c, err
	}
	c, err = loadMessageChannel(ctx, s.messages.pg, c.ID, false)
	if err != nil {
		return c, err
	}
	return s.channelWire(c)
}

func channelMailboxChanged(old, cfg channelConfig, raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	return old.IMAPHost != cfg.IMAPHost || old.IMAPPort != cfg.IMAPPort || old.IMAPUser != cfg.IMAPUser || old.IMAPFolder != cfg.IMAPFolder
}

func mergeChannelConfig(cfg channelConfig, raw json.RawMessage) (channelConfig, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return cfg, invalid("Channel config must be an object.")
	}
	for legacy, wire := range map[string]string{
		"outboundUrl": "webhookUrl", "outboundHeaders": "headers", "webhookSecret": "secret", "clientId": "appId", "clientSecret": "appSecret",
		"useLongConn": "streamMode", "useStream": "streamMode", "imapPass": "imapPassword", "smtpPass": "smtpPassword",
	} {
		if v, ok := fields[legacy]; ok && fields[wire] == nil {
			fields[wire] = v
		}
	}
	if cfg.WebhookURL != "" && string(fields["webhookUrl"]) == quoteChannelOrigin(cfg.WebhookURL) {
		delete(fields, "webhookUrl")
	}
	for _, key := range []string{"secret", "appSecret", "botSecret", "botWebhookUrl", "imapPassword", "smtpPassword", "verificationToken", "encryptKey"} {
		if string(fields[key]) == "\"\"" || string(fields[key]) == "null" {
			delete(fields, key)
		}
	}
	merged, err := json.Marshal(fields)
	if err != nil {
		return cfg, err
	}
	if err = json.Unmarshal(merged, &cfg); err != nil {
		return cfg, invalid("Channel config contains an invalid value.")
	}
	return cfg, nil
}

func quoteChannelOrigin(value string) string {
	u, err := url.Parse(value)
	if err != nil {
		return ""
	}
	raw, _ := json.Marshal(u.Scheme + "://" + u.Host)
	return string(raw)
}

func validateChannelConfig(c MessageChannel, cfg channelConfig) error {
	for _, value := range []string{cfg.WebhookURL, cfg.BotWebhookURL} {
		if value != "" {
			u, err := url.Parse(value)
			if err != nil || u.Hostname() == "" || u.User != nil || u.Scheme != "http" && u.Scheme != "https" {
				return invalid("Use an HTTP or HTTPS webhook URL.")
			}
		}
	}
	switch c.Provider {
	case "webhook", "feishu", "dingtalk", "email":
	default:
		return invalid("Choose webhook, feishu, dingtalk or email.")
	}
	if cfg.IMAPPort < 0 || cfg.IMAPPort > 65535 || cfg.SMTPPort < 0 || cfg.SMTPPort > 65535 {
		return invalid("Mail ports must be between 1 and 65535.")
	}
	return nil
}

func channelReady(c MessageChannel, cfg channelConfig, inbound bool) bool {
	if !c.Enabled {
		return false
	}
	if inbound && (!c.InboundEnabled || !channelCapabilityEnabled(c.capabilityPreferences.Receive)) ||
		!inbound && (!c.OutboundEnabled || !channelCapabilityEnabled(c.capabilityPreferences.Send)) {
		return false
	}
	switch c.Provider {
	case "webhook":
		if inbound {
			return cfg.Secret != ""
		}
		return cfg.WebhookURL != ""
	case "feishu", "dingtalk":
		appConfigured := cfg.AppID != "" && cfg.AppSecret != ""
		if !inbound {
			return cfg.BotWebhookURL != "" || appConfigured
		}
		if cfg.StreamMode {
			return appConfigured
		}
		if c.Provider == "feishu" {
			return cfg.Secret != "" || cfg.VerificationToken != "" || cfg.EncryptKey != ""
		}
		return cfg.Secret != "" || cfg.AppSecret != ""
	case "email":
		if inbound {
			return cfg.IMAPHost != "" && cfg.IMAPUser != "" && cfg.IMAPPassword != ""
		}
		return cfg.SMTPHost != "" && cfg.SMTPFrom != ""
	}
	return false
}

func (s *Server) channelStatus(ctx context.Context, c MessageChannel, patch map[string]any) error {
	_, err := s.messages.pg.Exec(ctx, "UPDATE aib_channels SET status_summary=status_summary || $3::jsonb WHERE id=$1 AND version=$2", c.ID, c.Version, patch)
	return err
}
