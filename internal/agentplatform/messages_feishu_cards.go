package agentplatform

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/larksuite/oapi-sdk-go/v3/event/dispatcher/callback"
)

var feishuMarkdownEscapes = strings.NewReplacer(
	"\\", "\\\\", "&", "&amp;", "<", "＜", ">", "＞", "@", "＠",
	"*", "\\*", "_", "\\_", "[", "\\[", "]", "\\]", "~", "\\~",
)

func feishuInteractionCard(item MessageInteraction, callbacks bool) map[string]any {
	plain := func(text string) map[string]string { return map[string]string{"tag": "plain_text", "content": text} }
	title, _ := truncateRunes(item.Title, 120)
	summary, _ := truncateUTF8Bytes(item.Summary, 3000)
	elements := []any{map[string]any{"tag": "div", "text": map[string]string{
		"tag": "lark_md", "content": feishuMarkdownEscapes.Replace(summary),
	}}}
	if item.Status == "open" {
		var actions []any
		webOnly := false
		for _, opt := range item.Options {
			if !callbacks || !opt.ExternalAllowed || !permissionOptionExternalAllowed(item.RequestRef, opt.ID, opt.Kind) {
				webOnly = true
				continue
			}
			name, _ := truncateRunes(opt.Name, 60)
			actions = append(actions, map[string]any{"tag": "button", "text": plain(name), "type": "default",
				"value": map[string]string{"interactionId": item.ID, "optionId": opt.ID}})
			if len(actions) == 5 {
				elements = append(elements, map[string]any{"tag": "action", "actions": actions})
				actions = nil
			}
		}
		if len(actions) > 0 {
			elements = append(elements, map[string]any{"tag": "action", "actions": actions})
		}
		if webOnly {
			elements = append(elements, map[string]any{"tag": "div", "text": plain("部分选项需要在 AI Builder 网页确认。")})
		}
	} else {
		status := map[string]string{"resolved": "已处理", "expired": "已过期", "canceled": "已取消", "superseded": "已替代"}[item.Status]
		if item.Resolution != nil {
			for _, opt := range item.Options {
				if opt.ID == item.Resolution.OptionID {
					status += " · " + opt.Name
					break
				}
			}
		}
		elements = append(elements, map[string]any{"tag": "div", "text": plain(status)})
	}
	return map[string]any{"config": map[string]bool{"update_multi": true}, "header": map[string]any{"title": plain(title)}, "elements": elements}
}

func messageInteractionOpen(rec *sessionRecord, item MessageInteraction, now time.Time) bool {
	if item.Status != "open" || item.ExpiresAt != nil && !now.Before(*item.ExpiresAt) ||
		rec == nil || terminal(rec.Session.Status) || rec.Session.Status == "closing" {
		return false
	}
	for _, pending := range rec.MessageOutbox {
		if pending.Kind == "session_cancel" && !item.CreatedAt.After(pending.CreatedAt) ||
			pending.RequestID == item.RequestRef && (pending.Kind == "permission_resolved" || pending.Kind == "permission_canceled") {
			return false
		}
	}
	return true
}

func feishuActionToast(text string) *callback.CardActionTriggerResponse {
	return &callback.CardActionTriggerResponse{Toast: &callback.Toast{Type: "info", Content: text}}
}

func (s *Server) handleFeishuStreamCardAction(ctx context.Context, c MessageChannel, cfg channelConfig, event *callback.CardActionTriggerEvent) (*callback.CardActionTriggerResponse, error) {
	if event == nil || event.EventV2Base == nil || event.EventV2Base.Header == nil || event.Event == nil ||
		event.Event.Operator == nil || event.Event.Action == nil || event.Event.Context == nil ||
		event.EventV2Base.Header.AppID != cfg.AppID || !channelCapabilities(c, cfg).CardCallback {
		return feishuActionToast("此卡片无法处理。请在 AI Builder 网页查看。"), nil
	}
	in := event.Event
	id, _ := in.Action.Value["interactionId"].(string)
	option, _ := in.Action.Value["optionId"].(string)
	messageID := in.Context.OpenMessageID
	if !safeID(id) || !safeID(option) || !safeID(messageID) || !safeID(in.Operator.OpenID) {
		return feishuActionToast("此卡片的操作无效。"), nil
	}
	db := s.messages.pg
	var sent bool
	err := db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_channel_sends s JOIN aib_channels c ON c.id=s.channel_id
 WHERE s.channel_id=$1 AND s.provider_app_id=$2 AND s.provider_message_id=$3 AND s.interaction_id=$4
 AND s.op IN ('send','reply') AND s.status='succeeded' AND c.version=$5 AND c.deleted_at IS NULL AND c.enabled AND c.inbound_enabled)`,
		c.ID, cfg.AppID, messageID, id, c.Version).Scan(&sent)
	if err != nil {
		return nil, err
	}
	if !sent {
		return feishuActionToast("卡片已变更。请在 AI Builder 网页查看。"), nil
	}
	s.store.mu.Lock()
	user, err := boundMessageUser(ctx, db, &s.store.state, "feishu", cfg.AppID, in.Operator.OpenID)
	s.store.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if user == "" {
		return feishuActionToast("请先在 AI Builder 网页绑定飞书身份。"), nil
	}
	key := event.EventV2Base.Header.EventID
	if key == "" {
		key = messageID + "/" + option
	}
	_, data, err := s.respondMessageInteraction(ctx, messageResponseIdentity{moduleIdentity: moduleIdentity{userID: user}, appID: cfg.AppID, openID: in.Operator.OpenID}, id, option, "", key, "feishu")
	if err != nil {
		var api *apiError
		if errors.As(err, &api) && api.status < 500 {
			return feishuActionToast("此操作需要在 AI Builder 网页确认，或当前账号没有权限。"), nil
		}
		return nil, err
	}
	item, ok := data.(map[string]any)["interaction"].(MessageInteraction)
	if ok && item.Status != "open" {
		return &callback.CardActionTriggerResponse{Card: &callback.Card{Type: "raw", Data: feishuInteractionCard(item, false)}}, nil
	}
	return feishuActionToast("请求状态已变化，请在 AI Builder 网页查看。"), nil
}

func (s *Server) runMessageCardUpdates(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for ctx.Err() == nil {
		worked, err := s.updateNextFeishuCard(ctx)
		if err == nil && !worked {
			worked, err = s.deliverFeishuIdentityReply(ctx)
		}
		if err != nil && ctx.Err() == nil {
			log.Print("could not process Feishu card or identity updates")
		}
		if worked && err == nil {
			continue
		}
		select {
		case <-ctx.Done():
		case <-tick.C:
		}
	}
}

func (s *Server) updateNextFeishuCard(ctx context.Context) (bool, error) {
	db, now := s.messages.pg, s.now()
	var id, channelID, interactionID, providerID, appID string
	var delivery *string
	var version int64
	lease := now.Add(time.Minute)
	err := db.QueryRow(ctx, `UPDATE aib_channel_sends SET card_retry_at=$2 WHERE id=(
 SELECT id FROM aib_channel_sends WHERE card_retry_at<=$1 ORDER BY card_retry_at,id LIMIT 1 FOR UPDATE SKIP LOCKED)
 RETURNING id,channel_id,delivery_id,interaction_id,provider_message_id,GREATEST(content_version,applied_content_version),provider_app_id`,
		now, lease).Scan(&id, &channelID, &delivery, &interactionID, &providerID, &version, &appID)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	item, err := loadMessageInteraction(ctx, db, interactionID)
	if err != nil {
		return true, err
	}
	if item.Status == "open" || item.Version <= version {
		_, err = db.Exec(ctx, "UPDATE aib_channel_sends SET card_retry_at=NULL WHERE id=$1 AND card_retry_at=$2", id, lease)
		return true, err
	}
	c, err := loadMessageChannel(ctx, db, channelID, false)
	if err != nil {
		return true, err
	}
	cfg, err := s.channelConfiguration(c)
	if err != nil {
		return true, err
	}
	var updateErr error
	if cfg.AppID != appID || !channelCapabilities(c, cfg).UpdateCard {
		updateErr = invalid("Feishu card updates require the original enabled app channel.")
	} else {
		call, cancel := context.WithTimeout(ctx, 20*time.Second)
		updateErr = s.patchFeishuCard(call, cfg, providerID, item)
		cancel()
	}
	updateID, err := newID("send_")
	if err != nil {
		return true, err
	}
	err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		status, lastError, next := "succeeded", "", any(nil)
		updatedVersion := item.Version
		if updateErr != nil {
			status, lastError, next, updatedVersion = "failed", updateErr.Error(), s.now().Add(time.Minute), version
		}
		tag, err := tx.Exec(ctx, `UPDATE aib_channel_sends SET applied_content_version=GREATEST(applied_content_version,$3),card_retry_at=$4
 WHERE id=$1 AND card_retry_at=$2`, id, lease, updatedVersion, next)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO aib_channel_sends
 (id,channel_id,delivery_id,status,last_error,created_at,provider_message_id,interaction_id,op,content_version,provider_app_id)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,'update',$9,$10)`, updateID, channelID, delivery, status, lastError,
			s.now(), providerID, interactionID, item.Version, appID)
		return err
	})
	return true, err
}

func (s *Server) patchFeishuCard(ctx context.Context, cfg channelConfig, providerID string, item MessageInteraction) error {
	token, err := s.feishuTenantToken(ctx, cfg)
	if err != nil {
		return err
	}
	card, err := json.Marshal(feishuInteractionCard(item, false))
	if err != nil {
		return err
	}
	raw, err := s.messages.channelJSON(ctx, http.MethodPatch, "https://open.feishu.cn/open-apis/im/v1/messages/"+url.PathEscape(providerID),
		map[string]string{"Authorization": "Bearer " + token}, map[string]string{"content": string(card)})
	var response struct{ Code *int }
	if json.Unmarshal(raw, &response) != nil || err != nil || response.Code == nil || *response.Code != 0 {
		var code int
		if response.Code != nil {
			code = *response.Code
		}
		return feishuSendError(code, err)
	}
	return nil
}
