package messaging

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"log"
	"time"

	"github.com/jackc/pgx/v5"
)

var ErrInboxBackpressure = errors.New("session inbox is reserving room for human messages")

func (s *Store) Start() {
	d := s
	ctx, cancel := context.WithCancel(context.Background())
	d.Cancel = cancel
	d.wg.Add(6)
	go func() { defer d.wg.Done(); s.runMessageBatches(ctx) }()
	go func() { defer d.wg.Done(); s.runMessageCardUpdates(ctx) }()
	go func() { defer d.wg.Done(); s.runMessageDeliveriesInLane(ctx, "realtime", d.wake) }()
	go func() { defer d.wg.Done(); s.runMessageDeliveriesInLane(ctx, "bulk", d.bulkWake) }()
	go func() { defer d.wg.Done(); s.RunSessionOutbox(ctx) }()
	go func() { defer d.wg.Done(); s.superviseMessageConnectors(ctx) }()
}

func (s *Store) runMessageDeliveriesInLane(ctx context.Context, lane string, wake <-chan struct{}) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		if ctx.Err() != nil {
			return
		}
		worked, err := s.DeliverNextEventInLane(ctx, lane)
		if worked && err == nil {
			continue
		}
		if err != nil && ctx.Err() == nil {
			log.Print("message delivery worker could not process its queue")
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-wake:
		}
	}
}

func (s *Store) DeliverNextEvent(ctx context.Context) (bool, error) {
	return s.DeliverNextEventInLane(ctx, "realtime")
}

func (s *Store) DeliverNextEventInLane(ctx context.Context, lane string) (bool, error) {
	db, now := s.Pool, s.now()
	d, err := ScanDelivery(db.QueryRow(ctx, `UPDATE aib_event_deliveries SET status='delivering',attempts=attempts+1,next_retry_at=$2,updated_at=$1
 WHERE id=(SELECT id FROM aib_event_deliveries WHERE lane=$3 AND status IN ('pending','delivering') AND next_retry_at<=$1
 ORDER BY priority DESC,next_retry_at,id LIMIT 1 FOR UPDATE SKIP LOCKED) RETURNING `+DeliveryFields, now, now.Add(time.Minute), lane))
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	job, cancel := context.WithTimeout(ctx, 45*time.Second)
	result, finished, err := s.performEventDelivery(job, d)
	cancel()
	if finished && err == nil {
		return true, nil
	}
	now = s.now()
	if errors.Is(err, ErrInboxBackpressure) {
		// A saturated inbox delays pending deliveries in this lane.
		_, err = db.Exec(ctx, `UPDATE aib_event_deliveries SET status='pending',next_retry_at=$4,updated_at=$5,
			attempts=CASE WHEN id=$1 THEN attempts-1 ELSE attempts END
			WHERE target_kind=$7 AND target_id=$2 AND lane=$6 AND
			((id=$1 AND status='delivering' AND attempts=$3) OR (status='pending' AND id<>$1 AND next_retry_at<$4))`,
			d.ID, d.TargetID, d.Attempts, now.Add(time.Second), now, lane, d.TargetKind)
		return true, err
	}
	status, message, next := "succeeded", "", now
	if err != nil {
		var api *apiError
		switch {
		case errors.As(err, &api) && (api.Status == 403 || api.Status == 404):
			status, message = "paused_auth", "The subscription no longer has access to its target."
		case errors.As(err, &api) && api.Status < 500:
			status, message = "failed", api.Message
		default:
			status, message = "failed", "The delivery target could not process this event."
			if d.Attempts < 5 {
				status, next = "pending", now.Add(time.Duration(1<<d.Attempts)*time.Second)
			}
		}
	}
	tag, saveErr := db.Exec(ctx, `UPDATE aib_event_deliveries SET status=$2,last_error=$3,next_retry_at=$4,result_ref=$5,updated_at=$6
 WHERE id=$1 AND status='delivering' AND attempts=$7`, d.ID, status, message, next, result, now, d.Attempts)
	if saveErr == nil && status == "succeeded" && tag.RowsAffected() == 1 && result != "" &&
		(d.TargetKind == "session" || d.TargetKind == "resident_agent") {
		s.control.ReleaseInboxReceipt(d, result)
	}
	if saveErr == nil && status == "failed" && tag.RowsAffected() == 1 &&
		s.HasScopedConsumer("system", "system_health", "platform", "", "", "system.delivery.failed") {
		event, err := LoadEvent(ctx, db, d.EventID)
		if err != nil {
			return true, err
		}
		if event.EventType != "system.delivery.failed" {
			s.EmitHealth(HealthEvent{Scope: "system", Kind: "system_health", Ref: "platform", EventType: "system.delivery.failed",
				Severity: "error", SubjectKind: "delivery", SubjectID: d.ID, Dedup: "delivery-failed:" + d.ID,
				Root: event.RootEventID, Hop: event.HopCount + 1})
		}
	}
	return true, saveErr
}

func FinishDeliveryTx(ctx context.Context, tx pgx.Tx, d EventDelivery, result string, now time.Time) error {
	tag, err := tx.Exec(ctx, `UPDATE aib_event_deliveries SET status='succeeded',result_ref=$2,last_error='',updated_at=$3
 WHERE id=$1 AND status='delivering' AND attempts=$4`, d.ID, result, now, d.Attempts)
	if err == nil && tag.RowsAffected() != 1 {
		return Forbidden()
	}
	return err
}

func (s *Store) SkipEventDelivery(ctx context.Context, d EventDelivery, reason string) error {
	_, err := s.Pool.Exec(ctx, `UPDATE aib_event_deliveries SET status='skipped',last_error=$2,updated_at=$3
 WHERE id=$1 AND status='delivering' AND attempts=$4`, d.ID, reason, s.now(), d.Attempts)
	return err
}

func (s *Store) performEventDelivery(ctx context.Context, d EventDelivery) (result string, finished bool, err error) {
	s.control.AuthFence.RLock()
	fenced := true
	releaseAuthorization := func() {
		if fenced {
			s.control.AuthFence.RUnlock()
			fenced = false
		}
	}
	defer releaseAuthorization()
	db := s.Pool
	e, err := LoadEvent(ctx, db, d.EventID)
	if err != nil {
		return "", false, err
	}
	if e.CircuitBroken {
		return "", false, Forbidden()
	}
	src, err := LoadSource(ctx, db, e.SourceID)
	if err != nil {
		return "", false, err
	}
	if e.Scope != src.Scope || e.ProjectID != src.ProjectID {
		return "", false, Forbidden()
	}
	e.SourceName = src.Name
	var sub EventSubscription
	var route MessageRoute
	var asset MessageTargetAsset
	threadReply := d.IngressAppID != "" && d.RouteTargetID == "" && d.TargetKind == "session"
	if d.RouteTargetID != "" {
		var target RouteTargetBinding
		target, route, err = s.LoadRouteTarget(ctx, db, d.RouteTargetID)
		if err != nil {
			return "", false, err
		}
		d.RouteID = route.ID
		sub = target.AsSubscription(route, src.ID)
		if route.Scope != src.Scope || route.ProjectID != src.ProjectID {
			return "", false, Forbidden()
		}
	} else if !threadReply && d.TargetKind != "case" {
		sub, err = LoadSubscription(ctx, db, d.SubscriptionID)
		if err != nil {
			return "", false, err
		}
	}
	if !threadReply && d.TargetKind != "case" {
		if !sub.Enabled || sub.Status == "paused_auth" {
			return "", false, Forbidden()
		}
		if sub.TargetKind == "protocol" {
			return s.control.DeliverProtocol(ctx, DeliveryInput{Delivery: d, Event: e, Source: src, Subscription: sub, Route: route})
		}
		asset, err = s.deliveryAsset(ctx, db, sub)
		if err != nil {
			return "", false, err
		}
	}
	var boundUser, boundVia string
	if d.IngressAppID != "" {
		channel, err := LoadChannel(ctx, db, src.ChannelID, false)
		if err != nil {
			return "", false, err
		}
		cfg, err := s.ChannelConfiguration(channel)
		if err != nil {
			return "", false, err
		}
		if channel.Provider != "feishu" || !ChannelReady(channel, cfg, true) || cfg.AppID != d.IngressAppID {
			return "", false, Forbidden()
		}
		if (d.TargetKind == "session" || d.TargetKind == "resident_agent") && d.IngressWSVerified && FeishuStreamConfigured(channel, cfg) {
			boundUser, boundVia, err = LookupMessageBinding(ctx, db, channel.Provider, cfg.AppID, e.Sender)
			if err != nil {
				return "", false, err
			}
		}
	}
	if d.TargetKind == "case" {
		if d.IngressAppID == "" || src.ChannelID == "" {
			return "", false, Forbidden()
		}
		return s.control.DeliverCase(ctx, d, e, src)
	}
	var item MessageInteraction
	if sub.TargetKind == "channel" && d.InteractionID != "" {
		item, err = LoadMessageInteraction(ctx, db, d.InteractionID)
		if err != nil {
			return "", false, err
		}
	}
	input := DeliveryInput{Delivery: d, Event: e, Source: src, Subscription: sub, Route: route, Asset: asset, BoundUser: boundUser, BoundVia: boundVia, ThreadReply: threadReply}
	if threadReply || sub.TargetKind == "resident_agent" || sub.TargetKind == "session" {
		return s.control.DeliverSession(ctx, input, releaseAuthorization)
	}
	if err := s.control.AuthorizeDelivery(input); err != nil {
		return "", false, err
	}
	switch sub.TargetKind {
	case "script":
		releaseAuthorization()
		var committed func()
		err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
			sc, err := s.control.Script(ctx, tx, sub.TargetID, true)
			if err != nil {
				return err
			}
			raw, err := json.Marshal(e)
			if err != nil {
				return err
			}
			scopes := contract.IntersectModuleScopes(contract.IntersectModuleScopes(sub.AllowedScopes, e.AllowedScopes), d.AllowedScopes)
			if !contract.AllowsModule(scopes, "scripts") {
				return runtimeModuleDenied()
			}
			id, after, err := sc.Enqueue(ctx, tx, ScriptLaunch{User: sub.AuthorizedBy, Kind: "event", Trigger: e.ID, Root: e.RootEventID, Hop: e.HopCount, Scopes: scopes, Bulk: d.Lane == "bulk", Input: raw})
			if err != nil {
				return err
			}
			committed = after
			return FinishDeliveryTx(ctx, tx, d, id, s.now())
		})
		if err == nil {
			committed()
			s.control.WakeScripts()
		}
		return "", true, err
	case "table":
		releaseAuthorization()
		err := s.control.DeliverTable(ctx, input, func(tx pgx.Tx, id string) error { return FinishDeliveryTx(ctx, tx, d, id, s.now()) })
		return "", true, err
	case "channel":
		c := asset.Channel
		in := ChannelMessage{Text: RenderEventTemplate(sub.Template, e), To: sub.To, Payload: e.Payload}
		var subject string
		if e.SubjectKind == "session" {
			in.SessionID, subject = e.SubjectID, e.SubjectID
		}
		session := s.control.ChannelContext(subject, item)
		in.CaseID = session.CaseID
		if item.ID != "" {
			if !session.Open {
				releaseAuthorization()
				return "", true, s.SkipEventDelivery(ctx, d, "Interaction no longer open.")
			}
			in.InteractionID, in.ContentVersion = item.ID, item.Version
			cfg, err := s.ChannelConfiguration(c)
			if err != nil {
				return "", false, err
			}
			if c.Provider == "feishu" {
				if item.SubjectName == "" {
					item.SubjectName = session.Title
				}
				capability := ChannelCapabilities(c, cfg)
				in.Payload, err = json.Marshal(map[string]any{"msg_type": "interactive", "card": FeishuInteractionCardWithOrigin(item, capability.CardCallback && capability.UpdateCard, s.control.PublicOrigin)})
				if err != nil {
					return "", false, err
				}
			}
			if c.Provider == "email" {
				in.Payload = nil
				in.ConfirmOrigin = s.control.PublicOrigin
			}
		}
		releaseAuthorization()
		id, err := s.SendChannel(ctx, c, in, d.ID)
		return id, false, err
	}
	return "", false, invalid("Unsupported subscription target.")
}

func (s *Store) deliveryAsset(ctx context.Context, db pgutil.DB, sub EventSubscription) (MessageTargetAsset, error) {
	if sub.TargetKind == "channel" {
		c, err := LoadChannel(ctx, db, sub.TargetID, false)
		return MessageTargetAsset{Name: c.Name, Scope: c.Scope, Owner: c.OwnerID, Project: c.ProjectID, Channel: c}, err
	}
	return s.control.TargetAsset(ctx, db, sub)
}
