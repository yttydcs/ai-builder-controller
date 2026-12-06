package agentplatform

import (
	"encoding/json"
	"regexp"
	"strings"
)

type feishuMention struct {
	Key  string `json:"key"`
	Name string `json:"name"`
	ID   struct {
		OpenID string `json:"open_id"`
	} `json:"id"`
}

func decodeFeishuEvent(raw []byte, botUserID string) (eventEmitInput, string, error) {
	var in eventEmitInput
	var payload map[string]json.RawMessage
	if json.Unmarshal(raw, &payload) != nil || payload == nil {
		return in, "", invalid("Invalid bot event.")
	}
	var header map[string]json.RawMessage
	if rawHeader := payload["header"]; len(rawHeader) > 0 && json.Unmarshal(rawHeader, &header) != nil {
		return in, "", invalid("Invalid Feishu event header.")
	}
	_ = json.Unmarshal(header["event_type"], &in.EventType)
	if in.EventType != "im.message.receive_v1" {
		return in, "", nil
	}
	var event struct {
		Sender struct {
			Type string `json:"sender_type"`
			ID   struct {
				OpenID string `json:"open_id"`
			} `json:"sender_id"`
		}
		Message struct {
			ID       string `json:"message_id"`
			ParentID string `json:"parent_id"`
			RootID   string `json:"root_id"`
			ThreadID string `json:"thread_id"`
			ChatID   string `json:"chat_id"`
			ChatType string `json:"chat_type"`
			Type     string `json:"message_type"`
			Content  string
			Mentions []feishuMention
		}
	}
	if json.Unmarshal(payload["event"], &event) != nil {
		return in, "", invalid("Invalid Feishu message event.")
	}
	if event.Sender.Type == "app" {
		return in, "", nil
	}
	message := event.Message
	sender := event.Sender.ID.OpenID
	in.Sender, in.DedupKey = sender, message.ID
	in.conversationKeys = []string{message.ParentID, message.RootID, message.ThreadID}
	in.threadKey = message.ThreadID
	if event.Sender.Type == "user" {
		_ = json.Unmarshal(header["app_id"], &in.feishuAppID)
	}
	if in.DedupKey == "" {
		_ = json.Unmarshal(header["event_id"], &in.DedupKey)
	}
	if sender == "" && in.DedupKey == "" {
		return in, "", invalid("Bot events require a provider message ID or sender.")
	}
	in.Summary = feishuMessageSummary(message.Type, message.Content, message.Mentions, botUserID)
	if message.Type == "text" || message.Type == "" {
		in.feishuCode = feishuIdentityCode.FindString(in.Summary)
		in.feishuChatType = message.ChatType
	}
	replyTo := ""
	switch message.ChatType {
	case "p2p":
		replyTo = sender
	case "group":
		replyTo = message.ChatID
	}
	// Keep the event intact and continue stripping callback authentication data.
	delete(payload, "token")
	delete(header, "token")
	payload["header"], _ = json.Marshal(header)
	meta := map[string]string{
		"chatId": message.ChatID, "chatType": message.ChatType, "messageId": message.ID,
		"senderOpenId": sender, "replyTo": replyTo, "quoteReplyTo": message.ID,
	}
	for key, value := range map[string]string{"parentId": message.ParentID, "rootId": message.RootID, "threadId": message.ThreadID} {
		if value != "" {
			meta[key] = value
		}
	}
	payload["ai_builder"], _ = json.Marshal(meta)
	var err error
	in.Payload, err = json.Marshal(payload)
	return in, sender, err
}

var feishuIdentityCode = regexp.MustCompile(`\bAIB-[A-Z2-7]{16}\b`)

var feishuMentionPlaceholder = regexp.MustCompile(`[ \t]*@_user_[0-9]+[ \t]*`)

func feishuMessageSummary(msgType, raw string, mentions []feishuMention, botUserID string) string {
	var summary string
	switch msgType {
	case "", "text": // Older Feishu callback fixtures and events may omit message_type.
		var content struct{ Text string }
		if json.Unmarshal([]byte(raw), &content) == nil {
			summary = content.Text
		}
	case "post":
		summary = feishuPostSummary(raw, mentions, botUserID)
	case "image":
		return "[飞书图片]"
	case "file", "media":
		label := "飞书文件"
		if msgType == "media" {
			label = "飞书视频"
		}
		var content struct {
			FileName string `json:"file_name"`
		}
		if json.Unmarshal([]byte(raw), &content) == nil && strings.TrimSpace(content.FileName) != "" {
			return "[" + label + ": " + strings.TrimSpace(content.FileName) + "]"
		}
		return "[" + label + "]"
	case "audio":
		return "[飞书语音]"
	case "interactive":
		return "[飞书卡片]"
	}
	if len(mentions) > 0 {
		byKey := make(map[string]feishuMention, len(mentions))
		for _, mention := range mentions {
			byKey[mention.Key] = mention
		}
		var cleaned strings.Builder
		last := 0
		for _, span := range feishuMentionPlaceholder.FindAllStringIndex(summary, -1) {
			start, end := span[0], span[1]
			cleaned.WriteString(summary[last:start])
			match := summary[start:end]
			key := strings.TrimSpace(match)
			mention := byKey[key]
			if botUserID != "" && mention.ID.OpenID == botUserID {
				if len(key) != len(match) && start > 0 && summary[start-1] != '\n' &&
					end < len(summary) && summary[end] != '\n' {
					cleaned.WriteByte(' ')
				}
			} else {
				if name := strings.TrimSpace(mention.Name); name != "" {
					match = strings.Replace(match, key, "@"+name, 1)
				}
				cleaned.WriteString(match)
			}
			last = end
		}
		cleaned.WriteString(summary[last:])
		summary = cleaned.String()
	}
	if summary = strings.TrimSpace(summary); summary == "" {
		if msgType == "post" {
			return "[飞书富文本]"
		}
		return "[feishu message]"
	}
	return summary
}

type feishuPost struct {
	Title   string
	Content [][]struct {
		Tag      string
		Text     string
		UserID   string `json:"user_id"`
		UserName string `json:"user_name"`
	}
}

func feishuPostSummary(raw string, mentions []feishuMention, botUserID string) string {
	var post feishuPost
	if json.Unmarshal([]byte(raw), &post) != nil {
		return ""
	}
	if post.Title == "" && post.Content == nil {
		var localized map[string]json.RawMessage
		if json.Unmarshal([]byte(raw), &localized) != nil {
			return ""
		}
		_ = json.Unmarshal(localized["zh_cn"], &post)
		if post.Title == "" && post.Content == nil {
			// Choose a stable fallback when the message has multiple other locales.
			var locale string
			for key, body := range localized {
				var candidate feishuPost
				if (locale == "" || key < locale) && json.Unmarshal(body, &candidate) == nil &&
					(candidate.Title != "" || candidate.Content != nil) {
					locale, post = key, candidate
				}
			}
		}
	}
	lines := []string{post.Title}
	for _, paragraph := range post.Content {
		var line strings.Builder
		for _, node := range paragraph {
			switch node.Tag {
			case "text", "a", "code_block":
				line.WriteString(node.Text)
			case "at":
				line.WriteString(feishuPostMention(node.UserID, node.UserName, node.Text, mentions, botUserID))
			}
		}
		if line.Len() > 0 {
			lines = append(lines, line.String())
		}
	}
	return strings.Join(lines, "\n")
}

func feishuPostMention(userID, name, text string, mentions []feishuMention, botUserID string) string {
	if userID != "" {
		if userID == botUserID {
			return ""
		}
		if strings.HasPrefix(userID, "@_user_") {
			return userID
		}
		for _, mention := range mentions {
			if userID == mention.ID.OpenID && mention.Name != "" {
				name = mention.Name
				break
			}
		}
		if userID == "all" && name == "" {
			name = "all"
		}
	}
	if name == "" {
		name = text
	}
	if name == "" {
		return ""
	}
	return "@" + strings.TrimPrefix(name, "@")
}
