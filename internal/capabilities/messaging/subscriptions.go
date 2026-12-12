package messaging

import (
	"context"
	"encoding/json"
	"strings"
)

type EventSubscriptionInput struct {
	Name            *string                    `json:"name"`
	TargetKind      string                     `json:"targetKind"`
	TargetID        string                     `json:"targetId"`
	Enabled         *bool                      `json:"enabled"`
	Filter          *EventFilterConfig         `json:"filter"`
	TableMode       *string                    `json:"tableMode"`
	UpsertKeyColumn *string                    `json:"upsertKeyColumn"`
	ColumnMappings  *[]EventTableColumnMapping `json:"columnMappings"`
	MessageTemplate *string                    `json:"messageTemplate"`
	TargetConfig    *TargetSettings            `json:"targetConfig"`
}

type MessageTargetAsset struct {
	Name, Scope, Owner, Project, ScriptAuthor string
	Channel                                   MessageChannel
}

func (s *Store) SuspendMemberSubscriptions(ctx context.Context, project, user string) error {
	_, err := s.Pool.Exec(ctx, `WITH suspended AS (
 UPDATE aib_event_subscriptions SET enabled=false,paused_auth=true,updated_at=$3 WHERE project_id=$1 AND authorized_by=$2 RETURNING id
 ), route_targets AS (
 UPDATE aib_route_targets t SET paused_auth=true,updated_at=$3 FROM aib_message_routes r
 WHERE t.route_id=r.id AND r.project_id=$1 AND t.authorized_by=$2 RETURNING t.id
 ) UPDATE aib_event_deliveries SET status='paused_auth',last_error='Project authorization was removed.',updated_at=$3
 WHERE (subscription_id IN (SELECT id FROM suspended) OR route_target_id IN (SELECT id FROM route_targets))
 AND status IN ('pending','delivering')`, project, user, s.now())
	if err != nil {
		return err
	}
	s.RefreshConsumerIndexAfterWrite(ctx)
	return nil
}

var StandardEventColumns = []struct {
	Name, Kind, Path string
	Unique           bool
}{
	{"消息摘要", "primary_text", "summary", false},
	{"事件ID", "text", "eventId", true},
	{"来源", "single_select", "sourceName", false},
	{"发送方", "text", "sender", false},
	{"接收时间", "datetime", "createdAt", false},
	{"附件", "attachment", "attachments", false},
	{"原始报文", "json", "payload", false},
}

func RenderEventTemplate(template string, e PlatformEvent) string {
	if template == "" {
		return e.Summary
	}
	fields := EventFieldsMap(e)
	var result strings.Builder
	for {
		head, rest, ok := strings.Cut(template, "{{")
		result.WriteString(head)
		if !ok {
			break
		}
		path, tail, ok := strings.Cut(rest, "}}")
		if !ok {
			result.WriteString("{{" + rest)
			break
		}
		if value, found := EventPath(fields, strings.TrimSpace(path)); found {
			if text, ok := value.(string); ok {
				result.WriteString(text)
			} else {
				raw, _ := json.Marshal(value)
				result.Write(raw)
			}
		}
		template = tail
	}
	return result.String()
}
