package messaging

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

type ChannelConfig struct {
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

func (c ChannelConfig) masked() ChannelConfig {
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

func ChannelCapabilities(c MessageChannel, cfg ChannelConfig) MessageChannelCapabilities {
	receive, send := ChannelReady(c, cfg, true), ChannelReady(c, cfg, false)
	feishuApp := c.Provider == "feishu" && cfg.AppID != ""
	return MessageChannelCapabilities{
		Receive:      receive,
		Send:         send,
		CardCallback: receive && FeishuStreamConfigured(c, cfg) && channelCapabilityEnabled(c.capabilityPreferences.CardCallback),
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
	Config                ChannelConfig                 `json:"config"`
	Status                string                        `json:"status"`
	Connected             bool                          `json:"connected"`
	LastReceivedAt        *time.Time                    `json:"lastReceivedAt,omitempty"`
	LastSentAt            *time.Time                    `json:"lastSentAt,omitempty"`
	LastError             string                        `json:"lastError,omitempty"`
	Version               int64                         `json:"version"`
	CreatedAt             time.Time                     `json:"createdAt"`
	UpdatedAt             time.Time                     `json:"updatedAt"`
	Enabled               bool                          `json:"-"`
	TokenHash             string                        `json:"-"`
	sealedConfig          []byte
	RuntimeStatus         channelStatus `json:"-"`
	capabilityPreferences channelCapabilityPreferences
}

const ChannelFields = "id,scope,project_id,owner_id,name,description,provider,inbound_enabled,outbound_enabled,source_id,webhook_token_hash,sealed_config,status_summary,enabled,version,created_at,updated_at,capability_preferences,exclusive_inbound"

func ScanMessageChannel(row pgx.Row) (c MessageChannel, err error) {
	err = row.Scan(&c.ID, &c.Scope, &c.ProjectID, &c.OwnerID, &c.Name, &c.Description, &c.Provider, &c.InboundEnabled, &c.OutboundEnabled, &c.SourceID,
		&c.TokenHash, &c.sealedConfig, &c.RuntimeStatus, &c.Enabled, &c.Version, &c.CreatedAt, &c.UpdatedAt, &c.capabilityPreferences, &c.ExclusiveInbound)
	return
}

func LoadChannel(ctx context.Context, db pgutil.DB, id string, lock bool) (MessageChannel, error) {
	q := "SELECT " + ChannelFields + " FROM aib_channels WHERE id=$1 AND deleted_at IS NULL"
	if lock {
		q += " FOR UPDATE"
	}
	c, err := ScanMessageChannel(db.QueryRow(ctx, q, id))
	if errors.Is(err, pgx.ErrNoRows) {
		err = missing()
	}
	return c, err
}

func (s *Store) ChannelConfiguration(c MessageChannel) (cfg ChannelConfig, err error) {
	if len(c.sealedConfig) == 0 {
		return
	}
	raw, err := s.control.Unseal(c.sealedConfig)
	if err != nil {
		return cfg, err
	}
	err = json.Unmarshal(raw, &cfg)
	return
}

func (s *Store) ChannelWire(c MessageChannel) (MessageChannel, error) {
	cfg, err := s.ChannelConfiguration(c)
	if err != nil {
		return c, err
	}
	c.Capabilities = ChannelCapabilities(c, cfg)
	if c.capabilityPreferences != (channelCapabilityPreferences{}) {
		c.CapabilityPreferences = &c.capabilityPreferences
	}
	c.Config = cfg.masked()
	c.WebhookPath = "/api/v1/hooks/" + c.ID
	c.Status = c.RuntimeStatus.Status
	if c.Status == "" {
		c.Status = "idle"
	}
	c.Connected, c.LastReceivedAt, c.LastSentAt, c.LastError = c.RuntimeStatus.Connected, c.RuntimeStatus.LastReceivedAt, c.RuntimeStatus.LastSentAt, c.RuntimeStatus.LastError
	return c, nil
}

type ChannelInput struct {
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

type ChannelMessage struct {
	InteractionID, SessionID, CaseID, ConfirmOrigin string
	ContentVersion                                  int64
	Text                                            string          `json:"text"`
	Subject                                         string          `json:"subject,omitempty"`
	Title                                           string          `json:"title,omitempty"`
	To                                              string          `json:"to,omitempty"`
	Payload                                         json.RawMessage `json:"payload,omitempty"`
}

func (s *Store) SaveChannel(ctx context.Context, c MessageChannel, in ChannelInput, create bool) (MessageChannel, error) {
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if c.Provider == "feishu" {
			// The store serializes changes while checking exclusive App ownership.
			if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(716405126)"); err != nil {
				return err
			}
		}
		if !create {
			var err error
			c, err = LoadChannel(ctx, tx, c.ID, true)
			if err != nil {
				return err
			}
			if in.ExpectedVersion != nil && *in.ExpectedVersion != c.Version {
				return problem(409, "CHANNEL_CHANGED", "Reload the channel and retry with its current version.")
			}
			c.Version++
		}
		cfg, err := s.ChannelConfiguration(c)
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
		assignField(&c.Name, in.Name)
		assignField(&c.Description, in.Description)
		assignField(&c.OutboundEnabled, in.OutboundEnabled)
		assignField(&c.InboundEnabled, in.InboundEnabled)
		assignField(&c.ExclusiveInbound, in.ExclusiveInbound)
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
		if c.Provider == "feishu" && ChannelReady(c, cfg, true) && cfg.AppID != "" {
			rows, err := tx.Query(ctx, "SELECT "+ChannelFields+" FROM aib_channels WHERE deleted_at IS NULL AND id<>$1 AND provider='feishu' AND enabled AND inbound_enabled", c.ID)
			if err != nil {
				return err
			}
			others, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (MessageChannel, error) { return ScanMessageChannel(row) })
			if err != nil {
				return err
			}
			for _, other := range others {
				if !c.ExclusiveInbound && !other.ExclusiveInbound {
					continue
				}
				otherConfig, err := s.ChannelConfiguration(other)
				if err != nil {
					return err
				}
				if cfg.AppID == otherConfig.AppID && ChannelReady(other, otherConfig, true) {
					return problem(409, "CHANNEL_INBOUND_CONFLICT", "This Feishu app already has a conflicting inbound channel.")
				}
			}
		}
		if c.InboundEnabled && c.SourceID == "" {
			c.SourceID, err = newID("evsrc_")
			if err != nil {
				return err
			}
			if err = InsertEventSource(ctx, tx, EventSource{ID: c.SourceID, Kind: "channel", ChannelID: c.ID, Scope: c.Scope, ProjectID: c.ProjectID,
				OwnerID: c.OwnerID, Name: c.Name, Description: c.Description, CreatedAt: s.now()}); err != nil {
				return err
			}
		}
		encoded, err := json.Marshal(cfg)
		if err != nil {
			return err
		}
		c.sealedConfig, err = s.control.Seal(encoded)
		if err != nil {
			return err
		}
		c.TokenHash = ""
		if cfg.Secret != "" {
			hash := sha256.Sum256([]byte(cfg.Secret))
			c.TokenHash = hex.EncodeToString(hash[:])
		}
		c.UpdatedAt = s.now()
		_, err = tx.Exec(ctx, `INSERT INTO aib_channels (id,scope,project_id,owner_id,name,description,provider,inbound_enabled,outbound_enabled,
  source_id,webhook_token_hash,sealed_config,created_at,updated_at,version,capability_preferences,exclusive_inbound) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$17,$18)
  ON CONFLICT(id) DO UPDATE SET name=excluded.name,description=excluded.description,inbound_enabled=excluded.inbound_enabled,
  outbound_enabled=excluded.outbound_enabled,source_id=excluded.source_id,webhook_token_hash=excluded.webhook_token_hash,sealed_config=excluded.sealed_config,
  updated_at=excluded.updated_at,version=excluded.version,capability_preferences=excluded.capability_preferences,exclusive_inbound=excluded.exclusive_inbound,
  status_summary=aib_channels.status_summary - 'connected' - 'status' - 'lastError'
   - CASE WHEN $16 THEN 'lastUid' ELSE '' END - CASE WHEN $16 THEN 'uidValidity' ELSE '' END`,
			c.ID, c.Scope, c.ProjectID, c.OwnerID, c.Name, c.Description, c.Provider, c.InboundEnabled, c.OutboundEnabled, c.SourceID, c.TokenHash, c.sealedConfig, c.CreatedAt, c.UpdatedAt, c.Version,
			channelMailboxChanged(oldConfig, cfg, in.Config), c.capabilityPreferences, c.ExclusiveInbound)
		return err
	})
	if err != nil {
		return c, err
	}
	c, err = LoadChannel(ctx, s.Pool, c.ID, false)
	if err != nil {
		return c, err
	}
	return s.ChannelWire(c)
}

func channelMailboxChanged(old, cfg ChannelConfig, raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	return old.IMAPHost != cfg.IMAPHost || old.IMAPPort != cfg.IMAPPort || old.IMAPUser != cfg.IMAPUser || old.IMAPFolder != cfg.IMAPFolder
}

func mergeChannelConfig(cfg ChannelConfig, raw json.RawMessage) (ChannelConfig, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return cfg, invalid("Channel config must be an object.")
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

func validateChannelConfig(c MessageChannel, cfg ChannelConfig) error {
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

func ChannelReady(c MessageChannel, cfg ChannelConfig, inbound bool) bool {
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

func (s *Store) ChannelStatus(ctx context.Context, c MessageChannel, patch map[string]any) error {
	_, err := s.Pool.Exec(ctx, "UPDATE aib_channels SET status_summary=status_summary || $3::jsonb WHERE id=$1 AND version=$2", c.ID, c.Version, patch)
	return err
}
