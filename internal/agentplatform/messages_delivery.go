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
	d.wg.Add(2)
	go func() { defer d.wg.Done(); s.runMessageDeliveries(ctx) }()
	go func() { defer d.wg.Done(); s.superviseMessageConnectors(ctx) }()
}

func (s *Server) runMessageDeliveries(ctx context.Context) {
	d := s.messages
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		if ctx.Err() != nil {
			return
		}
		worked, err := s.deliverNextEvent(ctx)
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
		case <-d.wake:
		}
	}
}

func (s *Server) deliverNextEvent(ctx context.Context) (bool, error) {
	db, now := s.messages.pg, s.now()
	d, err := scanDelivery(db.QueryRow(ctx, `UPDATE aib_event_deliveries SET status='delivering',attempts=attempts+1,next_retry_at=$2,updated_at=$1
 WHERE id=(SELECT id FROM aib_event_deliveries WHERE status IN ('pending','delivering') AND next_retry_at<=$1
 ORDER BY next_retry_at,id LIMIT 1 FOR UPDATE SKIP LOCKED) RETURNING `+deliveryFields, now, now.Add(time.Minute)))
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
		// A saturated inbox delays its pending deliveries as a group.
		_, err = db.Exec(ctx, `UPDATE aib_event_deliveries SET status='pending',next_retry_at=$4,updated_at=$5,
			attempts=CASE WHEN id=$1 THEN attempts-1 ELSE attempts END
			WHERE target_kind='session' AND target_id=$2 AND
			((id=$1 AND status='delivering' AND attempts=$3) OR (status='pending' AND id<>$1 AND next_retry_at<$4))`,
			d.ID, d.TargetID, d.Attempts, now.Add(time.Second), now)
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
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	st := &s.store.state
	// Membership removal and non-network deliveries share this lock.
	sub, err := loadSubscription(ctx, db, d.SubscriptionID)
	if err != nil {
		return "", false, err
	}
	if !sub.Enabled {
		return "", false, messageForbidden()
	}
	if _, err = s.subscriptionTarget(ctx, st, db, src, sub); err != nil {
		return "", false, err
	}
	switch sub.TargetKind {
	case "session":
		id, err := s.deliverEventToSession(ctx, st, sub, d, e)
		return id, false, err
	case "script":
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
				triggerEvent: e.ID, rootEvent: e.RootEventID, scopes: scopes}
			run, err := s.enqueueScript(ctx, tx, script, scriptRunInput{Input: raw}, origin, "", "", &canceled)
			if err != nil {
				return err
			}
			return finishDeliveryTx(ctx, tx, d, run.ID, s.now())
		})
		if err == nil {
			canceled.emit(s)
			s.scripts.signal()
		}
		return "", true, err
	case "table":
		a := tableActor{userID: sub.authorizedBy, roles: tableProjectRoles(st, sub.authorizedBy), runtimeProject: &src.ProjectID}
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
		// Network delivery cannot hold the Controller's state lock.
		s.store.mu.Unlock()
		defer s.store.mu.Lock()
		id, err := s.sendChannel(ctx, c, channelMessage{Text: renderEventTemplate(sub.Template, e), To: sub.To, Payload: e.Payload}, d.ID)
		return id, false, err
	}
	return "", false, invalid("Unsupported subscription target.")
}

func (s *Server) deliverEventToSession(ctx context.Context, st *state, sub EventSubscription, d EventDelivery, e PlatformEvent) (string, error) {
	record := st.Sessions[sub.TargetID]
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
	r := next.Sessions[sub.TargetID]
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
