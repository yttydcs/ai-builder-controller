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

var feishuCodeEscapes = strings.NewReplacer(
	"`", "'", "@", "＠", "<", "＜", ">", "＞", "\r", "", "\n", " ",
)

func feishuInteractionOptionTone(opt PermissionOptionMeta) string {
	kind := strings.ToLower(strings.TrimSpace(opt.Kind))
	id := strings.ToLower(strings.TrimSpace(opt.ID))
	name := strings.ToLower(strings.TrimSpace(opt.Name))
	if strings.Contains(kind, "reject") || strings.Contains(kind, "deny") ||
		id == "deny" || id == "reject" || id == "reject_once" || id == "no" || id == "cancel" ||
		name == "deny" || name == "reject" || name == "reject once" || name == "no" || strings.Contains(name, "拒绝") {
		return "reject"
	}
	if strings.Contains(kind, "allow") || strings.Contains(kind, "approve") ||
		id == "allow" || id == "allow_once" || id == "approve" || id == "yes" ||
		name == "allow" || name == "allow once" || name == "approve" || name == "yes" || strings.Contains(name, "允许") || strings.Contains(name, "同意") {
		return "allow"
	}
	return "default"
}

func feishuInteractionOptionLabel(opt PermissionOptionMeta, tone string) string {
	raw := strings.TrimSpace(opt.Name)
	lower := strings.ToLower(raw)
	switch tone {
	case "allow":
		switch lower {
		case "", "allow", "allow once", "allow_once":
			return "✅ 允许本次"
		case "approve":
			return "✅ 批准"
		case "yes":
			return "✅ 确认"
		default:
			label, _ := truncateRunes(raw, 56)
			return "✅ " + label
		}
	case "reject":
		switch lower {
		case "", "deny", "reject", "reject once", "reject_once":
			return "❌ 拒绝"
		case "no":
			return "❌ 否"
		default:
			label, _ := truncateRunes(raw, 56)
			return "❌ " + label
		}
	default:
		label, _ := truncateRunes(raw, 60)
		return label
	}
}

func feishuSplitSessionSummary(item MessageInteraction) (sessionName, bodyText string) {
	sessionName = strings.TrimSpace(item.SubjectName)
	summary := strings.TrimSpace(item.Summary)
	title := strings.TrimSpace(item.Title)
	if sessionName == "" && summary != "" && title != "" {
		suffix := " · " + title
		if strings.HasSuffix(summary, suffix) {
			sessionName = strings.TrimSpace(strings.TrimSuffix(summary, suffix))
			summary = ""
		}
	}
	if summary != "" && sessionName != "" {
		prefix := sessionName + " · "
		if strings.HasPrefix(summary, prefix) {
			summary = strings.TrimSpace(strings.TrimPrefix(summary, prefix))
		}
	}
	if summary == title {
		summary = ""
	}
	return sessionName, summary
}

func feishuInteractionViaLabel(via string) string {
	switch strings.ToLower(strings.TrimSpace(via)) {
	case "feishu":
		return "飞书卡片"
	case "email":
		return "邮件确认"
	case "web", "ui", "inbox":
		return "AI Builder 网页"
	case "session", "native":
		return "会话界面"
	case "":
		return ""
	default:
		return via
	}
}

func feishuInteractionCard(item MessageInteraction, callbacks bool) map[string]any {
	return feishuInteractionCardWithOrigin(item, callbacks, "")
}

func feishuInteractionCardWithOrigin(item MessageInteraction, callbacks bool, publicOrigin string) map[string]any {
	plain := func(text string) map[string]string { return map[string]string{"tag": "plain_text", "content": text} }
	md := func(text string) map[string]string { return map[string]string{"tag": "lark_md", "content": text} }

	isQuestion := strings.EqualFold(strings.TrimSpace(item.interactionKind), "question")
	sessionName, extraSummary := feishuSplitSessionSummary(item)
	title, _ := truncateRunes(strings.TrimSpace(item.Title), 240)
	if title == "" {
		title = "待确认操作"
	}

	// Determine header style, title, and status badge.
	headerTemplate := "orange"
	headerTitle := "🔐 权限审批请求"
	tagText := "待处理"
	tagColor := "orange"
	if isQuestion {
		headerTemplate = "wathet"
		headerTitle = "💬 Agent 提问确认"
		tagText = "待回复"
		tagColor = "blue"
	}

	var resolvedOption *PermissionOptionMeta
	if item.Resolution != nil && item.Resolution.OptionID != "" {
		for i := range item.Options {
			if item.Options[i].ID == item.Resolution.OptionID {
				resolvedOption = &item.Options[i]
				break
			}
		}
	}

	if item.Status != "open" {
		switch item.Status {
		case "resolved":
			tone := "allow"
			if resolvedOption != nil {
				tone = feishuInteractionOptionTone(*resolvedOption)
			}
			if tone == "reject" {
				headerTemplate = "red"
				headerTitle = "⛔ 审批已拒绝"
				tagText = "已拒绝"
				tagColor = "red"
			} else if isQuestion {
				headerTemplate = "green"
				headerTitle = "✅ 提问已处理"
				tagText = "已处理"
				tagColor = "green"
			} else {
				headerTemplate = "green"
				headerTitle = "✅ 审批已批准"
				tagText = "已批准"
				tagColor = "green"
			}
		case "expired":
			headerTemplate = "grey"
			headerTitle = "⏱️ 审批已过期"
			tagText = "已过期"
			tagColor = "neutral"
		case "canceled":
			headerTemplate = "grey"
			headerTitle = "🚫 请求已取消"
			tagText = "已取消"
			tagColor = "neutral"
		case "superseded":
			headerTemplate = "grey"
			headerTitle = "🔄 请求已替代"
			tagText = "已替代"
			tagColor = "neutral"
		default:
			headerTemplate = "grey"
			headerTitle = "✅ 请求已结束"
			tagText = "已处理"
			tagColor = "neutral"
		}
	}

	header := map[string]any{
		"template": headerTemplate,
		"title":    plain(headerTitle),
		"text_tag_list": []any{
			map[string]any{
				"tag":   "text_tag",
				"text":  plain(tagText),
				"color": tagColor,
			},
		},
	}
	if sessionName != "" {
		sub, _ := truncateRunes(sessionName, 80)
		header["subtitle"] = plain(sub)
	}

	// Build structured markdown body lines.
	var bodyLines []string
	if sessionName != "" {
		sn, _ := truncateRunes(sessionName, 160)
		bodyLines = append(bodyLines, "**会话**："+feishuMarkdownEscapes.Replace(sn))
	}
	if isQuestion {
		bodyLines = append(bodyLines, "**问题**："+feishuMarkdownEscapes.Replace(title))
	} else {
		codeTitle := feishuCodeEscapes.Replace(title)
		bodyLines = append(bodyLines, "**请求操作**：`"+codeTitle+"`")
	}
	if extraSummary != "" {
		es, _ := truncateUTF8Bytes(extraSummary, 2000)
		bodyLines = append(bodyLines, "**说明**："+feishuMarkdownEscapes.Replace(es))
	}
	if len(item.Details) > 0 {
		for _, pair := range [][2]string{
			{"tool", "工具"},
			{"reason", "原因"},
			{"cwd", "工作目录"},
			{"path", "目标路径"},
		} {
			if raw, ok := item.Details[pair[0]].(string); ok {
				val := strings.TrimSpace(raw)
				if val != "" && val != title {
					val, _ = truncateRunes(val, 240)
					if pair[0] == "cwd" || pair[0] == "path" || pair[0] == "tool" {
						bodyLines = append(bodyLines, "**"+pair[1]+"**：`"+feishuCodeEscapes.Replace(val)+"`")
					} else {
						bodyLines = append(bodyLines, "**"+pair[1]+"**："+feishuMarkdownEscapes.Replace(val))
					}
				}
			}
		}
	}

	elements := []any{
		map[string]any{"tag": "div", "text": md(strings.Join(bodyLines, "\n"))},
		map[string]any{"tag": "hr"},
	}

	originURL := ""
	if trimmed := strings.TrimRight(strings.TrimSpace(publicOrigin), "/"); strings.HasPrefix(trimmed, "http://") || strings.HasPrefix(trimmed, "https://") {
		originURL = trimmed
	}

	if item.Status == "open" {
		var actions []any
		webOnly := false
		for _, opt := range item.Options {
			if !callbacks || !opt.ExternalAllowed || !permissionOptionExternalAllowed(item.RequestRef, opt.ID, opt.Kind) {
				webOnly = true
				continue
			}
			tone := feishuInteractionOptionTone(opt)
			btnType := "default"
			switch tone {
			case "allow":
				btnType = "primary"
			case "reject":
				btnType = "danger"
			}
			actions = append(actions, map[string]any{
				"tag":   "button",
				"text":  plain(feishuInteractionOptionLabel(opt, tone)),
				"type":  btnType,
				"value": map[string]string{"interactionId": item.ID, "optionId": opt.ID},
			})
			if len(actions) == 5 {
				elements = append(elements, map[string]any{"tag": "action", "actions": actions})
				actions = nil
			}
		}
		if originURL != "" && len(actions) < 5 {
			actions = append(actions, map[string]any{
				"tag":  "button",
				"text": plain("↗️ 网页查看"),
				"type": "default",
				"url":  originURL,
			})
		}
		if len(actions) > 0 {
			elements = append(elements, map[string]any{"tag": "action", "actions": actions})
		}
		if webOnly {
			elements = append(elements, map[string]any{
				"tag":      "note",
				"elements": []any{plain("🔒 高风险选项（如“始终允许”或设备级授权）仅支持在 AI Builder 网页确认")},
			})
		}
	} else {
		statusLabel := map[string]string{"resolved": "已处理", "expired": "已过期", "canceled": "已取消", "superseded": "已替代"}[item.Status]
		if statusLabel == "" {
			statusLabel = "已处理"
		}
		resultText := "**处理结果**：" + statusLabel
		if resolvedOption != nil {
			resultText += " · `" + feishuCodeEscapes.Replace(resolvedOption.Name) + "`"
		} else if item.Resolution != nil && strings.TrimSpace(item.Resolution.AnswerText) != "" {
			ans, _ := truncateRunes(strings.TrimSpace(item.Resolution.AnswerText), 120)
			resultText += " · " + feishuMarkdownEscapes.Replace(ans)
		}
		var metaParts []string
		if item.Resolution != nil {
			if via := feishuInteractionViaLabel(item.Resolution.Via); via != "" {
				metaParts = append(metaParts, "渠道："+via)
			}
			if actor := strings.TrimSpace(item.Resolution.ActorName); actor != "" {
				metaParts = append(metaParts, "操作人："+feishuMarkdownEscapes.Replace(actor))
			}
		}
		if len(metaParts) > 0 {
			resultText += "\n" + strings.Join(metaParts, " · ")
		}
		elements = append(elements, map[string]any{"tag": "div", "text": md(resultText)})
	}

	// Footer note with timestamp and reply hint.
	footerParts := []string{"AI Builder"}
	if item.Status == "open" {
		if !item.CreatedAt.IsZero() {
			footerParts = append(footerParts, "发起于 "+item.CreatedAt.Local().Format("2006-01-02 15:04:05"))
		}
		footerParts = append(footerParts, "直接回复此消息可继续对话")
	} else {
		ts := item.UpdatedAt
		if item.Resolution != nil && !item.Resolution.ResolvedAt.IsZero() {
			ts = item.Resolution.ResolvedAt
		}
		if !ts.IsZero() {
			footerParts = append(footerParts, "更新于 "+ts.Local().Format("2006-01-02 15:04:05"))
		}
	}
	elements = append(elements, map[string]any{
		"tag":      "note",
		"elements": []any{plain(strings.Join(footerParts, " · "))},
	})

	return map[string]any{
		"config":   map[string]bool{"update_multi": true, "wide_screen_mode": true},
		"header":   header,
		"elements": elements,
	}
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
		if item.SubjectName == "" {
			s.store.mu.Lock()
			if rec := s.store.state.Sessions[item.SubjectID]; rec != nil {
				item.SubjectName = rec.Session.Title
			}
			s.store.mu.Unlock()
		}
		return &callback.CardActionTriggerResponse{Card: &callback.Card{Type: "raw", Data: feishuInteractionCardWithOrigin(item, false, s.auth.publicOrigin)}}, nil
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
	if item.SubjectName == "" {
		s.store.mu.Lock()
		if rec := s.store.state.Sessions[item.SubjectID]; rec != nil {
			item.SubjectName = rec.Session.Title
		}
		s.store.mu.Unlock()
	}
	card, err := json.Marshal(feishuInteractionCardWithOrigin(item, false, s.auth.publicOrigin))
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
