package messaging

import (
	"context"
	"errors"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/jackc/pgx/v5"
	"strings"
)

func (s *Store) Channels(ctx context.Context, a Actor, r Request) (int, any, error) {
	id, pattern, raw := r.ID, r.Pattern, r.Body
	db := s.Pool
	switch pattern {
	case "GET /api/v1/channels":
		project := r.Query.Get("projectId")
		scope, err := MessageScope(r.Query.Get("scope"), project)
		if err != nil {
			return 0, nil, err
		}
		if err := a.CheckScope(scope, project); err != nil {
			return 0, nil, err
		}
		if a.Role(scope, a.UserID, project) == "" {
			return 0, nil, Forbidden()
		}
		rows, err := db.Query(ctx, "SELECT "+ChannelFields+" FROM aib_channels WHERE deleted_at IS NULL AND project_id=$1 AND scope=$3 AND ($3<>'personal' OR owner_id=$2) ORDER BY created_at DESC,id", project, a.UserID, scope)
		if err != nil {
			return 0, nil, err
		}
		result, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (MessageChannel, error) {
			c, err := ScanMessageChannel(row)
			if err != nil {
				return c, err
			}
			return s.ChannelWire(c)
		})
		return 200, map[string]any{"channels": result}, err
	case "POST /api/v1/channels":
		var in ChannelInput
		if err := s.control.Decode(raw, &in); err != nil {
			return 0, nil, err
		}
		scope, err := MessageScope(in.Scope, in.ProjectID)
		if err != nil {
			return 0, nil, err
		}
		if err := a.CheckScope(scope, in.ProjectID); err != nil {
			return 0, nil, err
		}
		if !editable(a.Role(scope, a.UserID, in.ProjectID)) {
			return 0, nil, Forbidden()
		}
		id, err := newID("ch_")
		if err != nil {
			return 0, nil, err
		}
		now := s.now()
		c := MessageChannel{ID: id, Scope: scope, ProjectID: in.ProjectID, OwnerID: a.UserID, Provider: in.Provider, Enabled: true, Version: 1, CreatedAt: now, UpdatedAt: now}
		c, err = s.SaveChannel(ctx, c, in, true)
		return 201, map[string]any{"channel": c}, err
	case "GET /api/v1/channels/{id}/sends":
		var ownerID, projectID, scope string
		err := db.QueryRow(ctx, "SELECT owner_id,project_id,scope FROM aib_channels WHERE id=$1", id).Scan(&ownerID, &projectID, &scope)
		if err == nil {
			if err := a.CheckScope(scope, projectID); err != nil {
				return 0, nil, err
			}
		}
		if errors.Is(err, pgx.ErrNoRows) || err == nil && a.Role(scope, ownerID, projectID) == "" {
			return 0, nil, missing()
		}
		if err != nil {
			return 0, nil, err
		}
		sends, err := ListChannelSends(ctx, db, id, messageLimit(r.Query.Get("limit")))
		return 200, map[string]any{"sends": sends}, err
	}
	c, err := LoadChannel(ctx, db, id, false)
	if err != nil {
		return 0, nil, err
	}
	if err := a.CheckScope(c.Scope, c.ProjectID); err != nil {
		return 0, nil, err
	}
	role := a.Role(c.Scope, c.OwnerID, c.ProjectID)
	if role == "" {
		return 0, nil, missing()
	}
	canEdit := a.Write && (manageable(role) || editable(role) && c.OwnerID == a.UserID)
	canSend := a.Write && editable(role) && c.Enabled && c.OutboundEnabled
	switch pattern {
	case "GET /api/v1/channels/{id}":
		c, err = s.ChannelWire(c)
		return 200, map[string]any{"channel": c, "permissions": map[string]bool{"canEdit": canEdit, "canSend": canSend}}, err
	case "POST /api/v1/channels/{id}":
		if !canEdit {
			return 0, nil, Forbidden()
		}
		var in ChannelInput
		if err := s.control.Decode(raw, &in); err != nil {
			return 0, nil, err
		}
		c, err = s.SaveChannel(ctx, c, in, false)
		return 200, map[string]any{"channel": c}, err
	case "POST /api/v1/channels/{id}/delete":
		if !canEdit {
			return 0, nil, Forbidden()
		}
		err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
			c, err := LoadChannel(ctx, tx, id, true)
			if err != nil {
				return err
			}
			now := s.now()
			if err := RetireMessageAssets(ctx, tx, c.SourceID, id, now); err != nil {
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
			s.SignalConnectors()
			s.RefreshConsumerIndexAfterWrite(ctx)
		}
		return 200, map[string]bool{"ok": true}, err
	case "POST /api/v1/channels/{id}/test", "POST /api/v1/channels/{id}/send":
		test := strings.HasSuffix(pattern, "/test")
		if !canSend && !(test && canEdit && c.InboundEnabled) {
			return 0, nil, Forbidden()
		}
		var in ChannelMessage
		if err := s.control.Decode(raw, &in); err != nil {
			return 0, nil, err
		}
		if test && !canSend {
			wire, err := s.ChannelWire(c)
			if err != nil {
				return 0, nil, err
			}
			cfg, err := s.ChannelConfiguration(c)
			if err != nil {
				return 0, nil, err
			}
			if !ChannelReady(c, cfg, true) {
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
		if !test && a.Session != nil && a.Session.CaseID != "" {
			in.SessionID, in.CaseID = a.Session.ID, a.Session.CaseID
		}
		messageID, err := s.SendChannel(ctx, c, in, "")
		if err != nil {
			return 0, nil, err
		}
		if test {
			return 200, map[string]any{"ok": true, "message": "The provider accepted the test message."}, nil
		}
		if a.Session != nil {
			a.Activity(contract.ResourceActivity{Kind: "channel_message", Action: "sent", ID: c.ID, Title: c.Name, Scope: c.Scope, ProjectID: c.ProjectID, Meta: map[string]any{"channelId": c.ID, "summary": activityText(in.Text, 120)}})
		}
		return 200, map[string]any{"ok": true, "messageId": messageID}, nil
	}
	return 0, nil, missing()
}
