package messaging

import (
	"context"
	"time"

	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

type messageSend struct {
	ID                string    `json:"id"`
	ChannelID         string    `json:"channelId"`
	DeliveryID        string    `json:"deliveryId"`
	InteractionID     string    `json:"interactionId"`
	Op                string    `json:"op"`
	ProviderMessageID string    `json:"providerMessageId"`
	ContentVersion    int64     `json:"contentVersion"`
	Status            string    `json:"status"`
	LastError         string    `json:"lastError"`
	CreatedAt         time.Time `json:"createdAt"`
}

type MessageTraceSend struct {
	messageSend
	ChannelName string `json:"channelName"`
}

type messageChannelSend struct {
	messageSend
	RecipientRef string `json:"recipientRef"`
}

func ListChannelSends(ctx context.Context, db pgutil.DB, channel string, limit int) ([]messageChannelSend, error) {
	rows, err := db.Query(ctx, `SELECT id,channel_id,coalesce(delivery_id,''),interaction_id,op,provider_message_id,
 content_version,recipient_ref,status,last_error,created_at FROM aib_channel_sends WHERE channel_id=$1
 ORDER BY created_at DESC,id DESC LIMIT $2`, channel, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (send messageChannelSend, err error) {
		err = row.Scan(&send.ID, &send.ChannelID, &send.DeliveryID, &send.InteractionID, &send.Op, &send.ProviderMessageID,
			&send.ContentVersion, &send.RecipientRef, &send.Status, &send.LastError, &send.CreatedAt)
		return
	})
}

func (s *Store) Trace(ctx context.Context, a Actor, id string, names func(context.Context, *EventDelivery) error) (int, any, error) {
	db := s.Pool
	start, err := LoadEvent(ctx, db, id)
	if err != nil {
		return 0, nil, err
	}
	if err := a.CheckScope(start.Scope, start.ProjectID); err != nil {
		return 0, nil, err
	}
	sources, err := s.VisibleSources(ctx, a, true, "", "")
	if err != nil {
		return 0, nil, err
	}
	var visible bool
	for _, source := range sources {
		if source == start.SourceID {
			visible = true
			break
		}
	}
	if !visible {
		return 0, nil, missing()
	}
	root := start.RootEventID
	if root == "" {
		root = start.ID
	}
	rows, err := db.Query(ctx, "SELECT "+EventFields+` FROM aib_events
 WHERE (root_event_id=$1 OR id=$1) AND source_id=ANY($2) ORDER BY created_at,id`, root, sources)
	if err != nil {
		return 0, nil, err
	}
	events, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (PlatformEvent, error) { return ScanPlatformEvent(row) })
	if err != nil {
		return 0, nil, err
	}
	eventIDs := make([]string, 0, len(events))
	for n := range events {
		eventIDs = append(eventIDs, events[n].ID)
	}
	rows, err = db.Query(ctx, "SELECT "+DeliveryFields+" FROM aib_event_deliveries WHERE event_id=ANY($1) ORDER BY created_at,id", eventIDs)
	if err != nil {
		return 0, nil, err
	}
	deliveries, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (EventDelivery, error) { return ScanDelivery(row) })
	if err != nil {
		return 0, nil, err
	}
	deliveryIDs := make([]string, 0, len(deliveries))
	for n, delivery := range deliveries {
		deliveryIDs = append(deliveryIDs, delivery.ID)
		deliveries[n] = delivery.Wire()
		err := names(ctx, &deliveries[n])
		if err != nil {
			return 0, nil, err
		}
	}
	rows, err = db.Query(ctx, "SELECT "+InteractionFields+` FROM aib_interactions
 WHERE id IN (SELECT interaction_id FROM aib_event_deliveries WHERE id=ANY($1)
 UNION SELECT payload->>'interactionId' FROM aib_events WHERE id=ANY($2))
 ORDER BY created_at,id`, deliveryIDs, eventIDs)
	if err != nil {
		return 0, nil, err
	}
	items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (MessageInteraction, error) {
		return ScanMessageInteraction(row)
	})
	if err != nil {
		return 0, nil, err
	}
	visibleItems := make([]MessageInteraction, 0, len(items))
	interactionIDs := make([]string, 0, len(items))
	for _, item := range items {
		if a.Role(item.Scope, item.OwnerID, item.ProjectID) != "" {
			visibleItems = append(visibleItems, item)
			interactionIDs = append(interactionIDs, item.ID)
		}
	}
	rows, err = db.Query(ctx, `SELECT s.id,s.channel_id,c.name,coalesce(s.delivery_id,''),s.interaction_id,
 s.op,s.provider_message_id,s.content_version,s.status,s.last_error,s.created_at,c.owner_id,c.project_id,c.scope
 FROM aib_channel_sends s JOIN aib_channels c ON c.id=s.channel_id
 WHERE s.delivery_id=ANY($1) OR s.interaction_id=ANY($2) ORDER BY s.created_at,s.id`, deliveryIDs, interactionIDs)
	if err != nil {
		return 0, nil, err
	}
	type scopedSend struct {
		MessageTraceSend
		owner, project, scope string
	}
	records, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (send scopedSend, err error) {
		err = row.Scan(&send.ID, &send.ChannelID, &send.ChannelName, &send.DeliveryID, &send.InteractionID, &send.Op,
			&send.ProviderMessageID, &send.ContentVersion, &send.Status, &send.LastError, &send.CreatedAt, &send.owner, &send.project, &send.scope)
		return
	})
	if err != nil {
		return 0, nil, err
	}
	sends := make([]MessageTraceSend, 0, len(records))
	for _, send := range records {
		if a.Role(send.scope, send.owner, send.project) != "" {
			sends = append(sends, send.MessageTraceSend)
		}
	}
	return 200, map[string]any{"rootEventId": root, "events": events, "deliveries": deliveries, "interactions": visibleItems, "sends": sends}, nil
}

func (s *Store) ChannelReference(ctx context.Context, id string) (MessageTargetAsset, error) {
	var a MessageTargetAsset
	err := s.Pool.QueryRow(ctx, "SELECT name,owner_id,project_id,scope FROM aib_channels WHERE id=$1", id).Scan(&a.Name, &a.Owner, &a.Project, &a.Scope)
	return a, err
}
