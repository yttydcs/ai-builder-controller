package agentplatform

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

var errEventBackpressure = errors.New("session inbox is reserving room for human messages")

func (s *Server) startMessageWorkers() {
	d := s.messages
	if d == nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	d.cancel = cancel
	d.wg.Add(6)
	go func() { defer d.wg.Done(); s.runMessageBatches(ctx) }()
	go func() { defer d.wg.Done(); s.runMessageCardUpdates(ctx) }()
	go func() { defer d.wg.Done(); s.runMessageDeliveriesInLane(ctx, "realtime", d.wake) }()
	go func() { defer d.wg.Done(); s.runMessageDeliveriesInLane(ctx, "bulk", d.bulkWake) }()
	go func() { defer d.wg.Done(); s.runSessionOutbox(ctx) }()
	go func() { defer d.wg.Done(); s.superviseMessageConnectors(ctx) }()
}

func (s *Server) runMessageDeliveriesInLane(ctx context.Context, lane string, wake <-chan struct{}) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		if ctx.Err() != nil {
			return
		}
		worked, err := s.deliverNextEventInLane(ctx, lane)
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

func (s *Server) deliverNextEvent(ctx context.Context) (bool, error) {
	return s.deliverNextEventInLane(ctx, "realtime")
}

func (s *Server) deliverNextEventInLane(ctx context.Context, lane string) (bool, error) {
	db, now := s.messages.pg, s.now()
	d, err := scanDelivery(db.QueryRow(ctx, `UPDATE aib_event_deliveries SET status='delivering',attempts=attempts+1,next_retry_at=$2,updated_at=$1
 WHERE id=(SELECT id FROM aib_event_deliveries WHERE lane=$3 AND status IN ('pending','delivering') AND next_retry_at<=$1
 ORDER BY priority DESC,next_retry_at,id LIMIT 1 FOR UPDATE SKIP LOCKED) RETURNING `+deliveryFields, now, now.Add(time.Minute), lane))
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
	if errors.Is(err, errEventBackpressure) {
		// A saturated inbox delays pending deliveries in this lane.
		_, err = db.Exec(ctx, `UPDATE aib_event_deliveries SET status='pending',next_retry_at=$4,updated_at=$5,
			attempts=CASE WHEN id=$1 THEN attempts-1 ELSE attempts END
			WHERE target_kind='session' AND target_id=$2 AND lane=$6 AND
			((id=$1 AND status='delivering' AND attempts=$3) OR (status='pending' AND id<>$1 AND next_retry_at<$4))`,
			d.ID, d.TargetID, d.Attempts, now.Add(time.Second), now, lane)
		return true, err
	}
	status, message, next := "succeeded", "", now
	if err != nil {
		var api *apiError
		switch {
		case errors.As(err, &api) && (api.status == 403 || api.status == 404):
			status, message = "paused_auth", "The subscription no longer has access to its target."
		case errors.As(err, &api) && api.status < 500:
			status, message = "failed", api.message
		default:
			status, message = "failed", "The delivery target could not process this event."
			if d.Attempts < 5 {
				status, next = "pending", now.Add(time.Duration(1<<d.Attempts)*time.Second)
			}
		}
	}
	_, saveErr := db.Exec(ctx, `UPDATE aib_event_deliveries SET status=$2,last_error=$3,next_retry_at=$4,result_ref=$5,updated_at=$6
 WHERE id=$1 AND status='delivering' AND attempts=$7`, d.ID, status, message, next, result, now, d.Attempts)
	return true, saveErr
}

func finishDeliveryTx(ctx context.Context, tx pgx.Tx, d EventDelivery, result string, now time.Time) error {
	tag, err := tx.Exec(ctx, `UPDATE aib_event_deliveries SET status='succeeded',result_ref=$2,last_error='',updated_at=$3
 WHERE id=$1 AND status='delivering' AND attempts=$4`, d.ID, result, now, d.Attempts)
	if err == nil && tag.RowsAffected() != 1 {
		return messageForbidden()
	}
	return err
}

func (s *Server) performEventDelivery(ctx context.Context, d EventDelivery) (result string, finished bool, err error) {
	db := s.messages.pg
	e, err := loadPlatformEvent(ctx, db, d.EventID)
	if err != nil {
		return "", false, err
	}
	if e.CircuitBroken {
		return "", false, messageForbidden()
	}
	src, err := loadEventSource(ctx, db, e.SourceID)
	if err != nil {
		return "", false, err
	}
	e.SourceName = src.Name
	locked := false
	defer func() {
		if locked {
			s.store.mu.Unlock()
		}
	}()
	if d.ingressAppID != "" {
		s.store.mu.Lock()
		locked = true
		id, err := s.deliverFeishuReply(ctx, &s.store.state, src, d, e)
		return id, false, err
	}
	var sub EventSubscription
	if d.RouteTargetID != "" {
		rtTarget, route, loadErr := s.loadRouteTarget(ctx, db, d.RouteTargetID)
		if loadErr != nil {
			return "", false, loadErr
		}
		sub = rtTarget.asSubscription(route, src.ID)
	} else {
		sub, err = loadSubscription(ctx, db, d.SubscriptionID)
		if err != nil {
			return "", false, err
		}
	}
	if !sub.Enabled || sub.Status == "paused_auth" {
		return "", false, messageForbidden()
	}
	s.store.mu.Lock()
	locked = true
	st := &s.store.state
	if _, err = s.subscriptionTarget(ctx, st, db, src, sub); err != nil {
		return "", false, err
	}
	switch sub.TargetKind {
	case "session":
		id, err := s.deliverEventToSession(ctx, st, sub, d, e)
		return id, false, err
	case "script":
		s.store.mu.Unlock()
		locked = false
		var canceled scriptCanceledRuns
		err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
			script, err := loadScript(ctx, tx, sub.TargetID, true)
			if err != nil {
				return err
			}
			raw, err := json.Marshal(e)
			if err != nil {
				return err
			}
			scopes := intersectModuleScopes(intersectModuleScopes(sub.allowedScopes, e.allowedScopes), d.allowedScopes)
			if !allowsModule(scopes, "scripts") {
				return runtimeModuleDenied()
			}
			origin := scriptRunOrigin{user: sub.authorizedBy, kind: "event", hop: e.HopCount,
				triggerEvent: e.ID, rootEvent: e.RootEventID, scopes: scopes, bulk: d.Lane == "bulk"}
			run, err := s.enqueueScript(ctx, tx, script, scriptRunInput{Input: raw}, origin, "", "", &canceled)
			if err != nil {
				return err
			}
			return finishDeliveryTx(ctx, tx, d, run.ID, s.now())
		})
		if err == nil {
			s.store.mu.Lock()
			canceled.emit(s)
			s.store.mu.Unlock()
			s.scripts.signal()
		}
		return "", true, err
	case "table":
		a := tableActor{userID: sub.authorizedBy, roles: tableProjectRoles(st, sub.authorizedBy), runtimeProject: &src.ProjectID, messageCause: e,
			messageScopes: intersectModuleScopes(intersectModuleScopes(e.allowedScopes, sub.allowedScopes), d.allowedScopes)}
		s.store.mu.Unlock()
		locked = false
		input := tableRowsInput{KeyColumn: sub.UniqueCol}
		input.beforeWrite = func(tx pgx.Tx, t *TableSummary, in *tableRowsInput) error {
			return eventRowInputs(ctx, tx, a, t, sub, e, in)
		}
		input.receipt = func(tx pgx.Tx, ids []string) error { return finishDeliveryTx(ctx, tx, d, ids[0], s.now()) }
		_, _, err := s.tables.writeRows(ctx, a, sub.TargetID, sub.WriteMode, input)
		return "", true, err
	case "channel":
		c, err := loadMessageChannel(ctx, db, sub.TargetID, false)
		if err != nil {
			return "", false, err
		}
		in := channelMessage{Text: renderEventTemplate(sub.Template, e), To: sub.To, Payload: e.Payload}
		if e.SubjectKind == "session" {
			in.sessionID = e.SubjectID
		}
		if d.InteractionID != "" {
			item, err := loadMessageInteraction(ctx, db, d.InteractionID)
			if err != nil {
				return "", false, err
			}
			if !messageInteractionOpen(st.Sessions[item.SubjectID], item, s.now()) {
				_, err := db.Exec(ctx, `UPDATE aib_event_deliveries SET status='skipped',last_error='Interaction no longer open.',updated_at=$2
 WHERE id=$1 AND status='delivering' AND attempts=$3`, d.ID, s.now(), d.Attempts)
				return "", true, err
			}
			in.interactionID, in.contentVersion = item.ID, item.Version
			cfg, err := s.channelConfiguration(c)
			if err != nil {
				return "", false, err
			}
			if c.Provider == "feishu" {
				if item.SubjectName == "" {
					if rec := st.Sessions[item.SubjectID]; rec != nil {
						item.SubjectName = rec.Session.Title
					}
				}
				callbacks := channelCapabilities(c, cfg).CardCallback && channelCapabilities(c, cfg).UpdateCard
				in.Payload, err = json.Marshal(map[string]any{"msg_type": "interactive", "card": feishuInteractionCardWithOrigin(item, callbacks, s.auth.publicOrigin)})
				if err != nil {
					return "", false, err
				}
			}
			if c.Provider == "email" {
				in.Payload = nil
				in.confirmOrigin = s.auth.publicOrigin
			}
		}
		// Network delivery cannot hold the Controller's state lock.
		s.store.mu.Unlock()
		locked = false
		id, err := s.sendChannel(ctx, c, in, d.ID)
		return id, false, err
	}
	return "", false, invalid("Unsupported subscription target.")
}

func (s *Server) deliverEventToSession(ctx context.Context, st *state, sub EventSubscription, d EventDelivery, e PlatformEvent) (string, error) {
	return s.deliverEventToInbox(ctx, st, d, e, "")
}

func (s *Server) deliverFeishuReply(ctx context.Context, st *state, src EventSource, d EventDelivery, event PlatformEvent) (string, error) {
	target := st.Sessions[d.TargetID]
	if target == nil || target.Session.ArchivedAt != nil || target.WorktreeCleaned || target.Session.ProjectID != src.ProjectID || target.Session.ProjectID == "" && target.Session.OwnerID != src.OwnerID {
		return "", messageForbidden()
	}
	c, err := loadMessageChannel(ctx, s.messages.pg, src.ChannelID, false)
	if err != nil {
		return "", err
	}
	cfg, err := s.channelConfiguration(c)
	if err != nil {
		return "", err
	}
	if c.Provider != "feishu" || !channelReady(c, cfg, true) || cfg.AppID != d.ingressAppID {
		return "", messageForbidden()
	}
	user := ""
	if d.ingressWSVerified && feishuStreamConfigured(c, cfg) {
		user, err = boundMessageUser(ctx, s.messages.pg, st, c.Provider, cfg.AppID, event.Sender)
		if err != nil {
			return "", err
		}
		if !s.boundUserMayWriteSession(st, target, user) {
			user = ""
		}
	}
	return s.deliverEventToInbox(ctx, st, d, event, user)
}

func (s *Server) boundUserMayWriteSession(st *state, target *sessionRecord, user string) bool {
	if target == nil || st.Users[user] == nil || target.Session.ArchivedAt != nil ||
		target.Session.ProjectID != "" && !editable(projectRole(st, user, target.Session.ProjectID)) {
		return false
	}
	if target.Session.OwnerID == user {
		return true
	}
	share, err := s.projectShareAccess(st, user, target.Session, "")
	return err == nil && share.Share.writable()
}

func (s *Server) deliverEventToInbox(ctx context.Context, st *state, d EventDelivery, e PlatformEvent, boundUser string) (string, error) {
	record := st.Sessions[d.TargetID]
	key := "delivery:" + d.ID
	if r, ok := record.IngestReceipts[key]; ok {
		return r.EnvelopeID, nil
	}
	if (record.CircuitBroken && e.HopCount > 0) || len(record.Inbox) >= 64 {
		return "", errEventBackpressure
	}
	summary, _ := truncateUTF8Bytes(e.Summary, 2048)
	envelope := InboxEnvelope{Kind: "connector", Source: "event:" + e.SourceID, AutoHop: e.HopCount,
		RootEventID: e.RootEventID, AutomationScopes: automationScopePointer(intersectModuleScopes(e.allowedScopes, d.allowedScopes)), Text: summary, References: []ResourceReference{{Kind: "event", ID: e.ID}}}
	if boundUser != "" {
		envelope.Kind, envelope.SenderUserID = "user", boundUser
		envelope.SenderName = st.Users[boundUser].User.Name
	}
	queued, err := json.Marshal(append(append([]InboxEnvelope(nil), record.Inbox...), envelope))
	if err != nil {
		return "", err
	}
	if len(queued) > maxInboxBytes/2 {
		return "", errEventBackpressure
	}
	next, err := cloneState(*st)
	if err != nil {
		return "", err
	}
	r := next.Sessions[d.TargetID]
	// Keep only receipts whose delivery has yet to record its terminal state.
	var keys []string
	for k := range r.IngestReceipts {
		if id, ok := strings.CutPrefix(k, "delivery:"); ok {
			keys = append(keys, id)
		}
	}
	if len(keys) > 0 {
		rows, err := s.messages.pg.Query(ctx, "SELECT id FROM aib_event_deliveries WHERE id=ANY($1) AND status IN ('delivering','pending','paused_auth')", keys)
		if err != nil {
			return "", err
		}
		pending, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return "", err
		}
		for _, id := range keys {
			delete(r.IngestReceipts, "delivery:"+id)
		}
		for _, id := range pending {
			k := "delivery:" + id
			r.IngestReceipts[k] = record.IngestReceipts[k]
		}
	}
	id, _, err := s.appendInbox(&next, r, envelope)
	if err != nil {
		var api *apiError
		if errors.As(err, &api) && api.code == "INBOX_FULL" {
			return "", errEventBackpressure
		}
		return "", err
	}
	if r.IngestReceipts == nil {
		r.IngestReceipts = map[string]ingestReceipt{}
	}
	r.IngestReceipts[key] = ingestReceipt{Hash: e.ID, EnvelopeID: id}
	return id, s.saveRuntimeState(next)
}

func (s *Server) emitScriptFailure(ctx context.Context, tx pgx.Tx, st *state, r ScriptRun, status, message string) error {
	if s.messages == nil || status != "failed" && status != "timed_out" || !scriptRunAuthority(st, r) || !allowsModule(r.allowedScopes, "messages") {
		return nil
	}
	var d ScriptDetail
	if err := json.Unmarshal(r.definition, &d); err != nil {
		return err
	}
	if d.OnFailureSourceID == "" {
		return nil
	}
	src, err := loadEventSource(ctx, tx, d.OnFailureSourceID)
	var api *apiError
	if errors.As(err, &api) && api.status == 404 {
		return nil
	}
	if err != nil {
		return err
	}
	a := moduleIdentity{userID: r.TriggeredByUser, project: &r.ProjectID}
	if !editable(a.scriptRole(st, src.OwnerID, src.ProjectID)) {
		return nil
	}
	root, err := s.scriptRunRoot(ctx, tx, r)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(map[string]any{"runId": r.ID, "scriptId": r.ScriptID, "status": status, "errorMessage": message})
	if err != nil {
		return err
	}
	_, _, err = emitEventTx(ctx, tx, src, eventEmitInput{Summary: d.Name + " " + status, EventType: "script." + status, Payload: payload, DedupKey: "script-failure:" + r.ID, allowedScopes: r.allowedScopes}, r.HopCount+1, root, s.now())
	return err
}
