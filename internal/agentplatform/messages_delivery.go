package agentplatform

import (
	"context"
	"encoding/json"
	"errors"
	"log"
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
	d.wg.Add(8)
	go func() { defer d.wg.Done(); s.runCaseReconciler(ctx) }()
	go func() { defer d.wg.Done(); s.runCaseFallbacks(ctx) }()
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
			WHERE target_kind=$7 AND target_id=$2 AND lane=$6 AND
			((id=$1 AND status='delivering' AND attempts=$3) OR (status='pending' AND id<>$1 AND next_retry_at<$4))`,
			d.ID, d.TargetID, d.Attempts, now.Add(time.Second), now, lane, d.TargetKind)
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
	tag, saveErr := db.Exec(ctx, `UPDATE aib_event_deliveries SET status=$2,last_error=$3,next_retry_at=$4,result_ref=$5,updated_at=$6
 WHERE id=$1 AND status='delivering' AND attempts=$7`, d.ID, status, message, next, result, now, d.Attempts)
	if saveErr == nil && status == "succeeded" && tag.RowsAffected() == 1 && result != "" &&
		(d.TargetKind == "session" || d.TargetKind == "resident_agent") {
		s.removeEventInboxReceipt(d, result)
	}
	if saveErr == nil && status == "failed" && tag.RowsAffected() == 1 &&
		s.messages.hasScopedConsumer("system", "system_health", "platform", "", "", "system.delivery.failed") {
		event, err := loadPlatformEvent(ctx, db, d.EventID)
		if err != nil {
			return true, err
		}
		if event.EventType != "system.delivery.failed" {
			s.emitHealth(healthEvent{scope: "system", kind: "system_health", ref: "platform", eventType: "system.delivery.failed",
				severity: "error", subjectKind: "delivery", subjectID: d.ID, dedup: "delivery-failed:" + d.ID,
				root: event.RootEventID, hop: event.HopCount + 1})
		}
	}
	return true, saveErr
}

func (s *Server) removeEventInboxReceipt(d EventDelivery, envelope string) {
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	st := &s.store.state
	id := d.TargetID
	if a := st.ResidentAgents[id]; a != nil {
		id = a.ActiveSessionID
	}
	key := "delivery:" + d.ID
	record := st.Sessions[id]
	if record == nil || record.IngestReceipts[key].EnvelopeID != envelope {
		// Rollover may have moved the receipt after the delivery was queued.
		for _, candidate := range st.Sessions {
			if candidate.IngestReceipts[key].EnvelopeID == envelope {
				record = candidate
				break
			}
		}
	}
	if record != nil && record.IngestReceipts[key].EnvelopeID == envelope {
		// PostgreSQL now owns the success receipt. A restart before the next
		// state write may retain this harmless duplicate.
		delete(record.IngestReceipts, key)
	}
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
	s.authFence.RLock()
	fenced := true
	defer func() {
		if fenced {
			s.authFence.RUnlock()
		}
	}()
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
	if e.Scope != src.Scope || e.ProjectID != src.ProjectID {
		return "", false, messageForbidden()
	}
	e.SourceName = src.Name
	var sub EventSubscription
	var route MessageRoute
	var asset messageTargetAsset
	legacyReply := d.ingressAppID != "" && d.RouteTargetID == "" && d.TargetKind == "session"
	if d.RouteTargetID != "" {
		var target RouteTargetBinding
		target, route, err = s.loadRouteTarget(ctx, db, d.RouteTargetID)
		if err != nil {
			return "", false, err
		}
		d.RouteID = route.ID
		sub = target.asSubscription(route, src.ID)
		if route.Scope != src.Scope || route.ProjectID != src.ProjectID {
			return "", false, messageForbidden()
		}
	} else if !legacyReply && d.TargetKind != "case" {
		sub, err = loadSubscription(ctx, db, d.SubscriptionID)
		if err != nil {
			return "", false, err
		}
	}
	if !legacyReply && d.TargetKind != "case" {
		if !sub.Enabled || sub.Status == "paused_auth" {
			return "", false, messageForbidden()
		}
		asset, err = s.loadMessageTargetAsset(ctx, db, sub)
		if err != nil {
			return "", false, err
		}
	}
	var boundUser, boundVia string
	if d.ingressAppID != "" {
		channel, err := loadMessageChannel(ctx, db, src.ChannelID, false)
		if err != nil {
			return "", false, err
		}
		cfg, err := s.channelConfiguration(channel)
		if err != nil {
			return "", false, err
		}
		if channel.Provider != "feishu" || !channelReady(channel, cfg, true) || cfg.AppID != d.ingressAppID {
			return "", false, messageForbidden()
		}
		if (d.TargetKind == "session" || d.TargetKind == "resident_agent") && d.ingressWSVerified && feishuStreamConfigured(channel, cfg) {
			boundUser, boundVia, err = lookupMessageBinding(ctx, db, channel.Provider, cfg.AppID, e.Sender)
			if err != nil {
				return "", false, err
			}
		}
	}
	if d.TargetKind == "case" {
		if d.ingressAppID == "" || src.ChannelID == "" {
			return "", false, messageForbidden()
		}
		c, err := loadCase(ctx, db, d.TargetID, false)
		if err != nil {
			return "", false, err
		}
		if c.Scope != src.Scope || c.ProjectID != src.ProjectID || c.Scope == "personal" && c.OwnerID != src.OwnerID {
			return "", false, messageForbidden()
		}
		row, err := s.intakeCase(ctx, d, e, &ResidentAgentRecord{OwnerID: c.OwnerID}, caseJudgePin{}, c.ID, src.ChannelID, "")
		return row.ID, err == nil, err
	}
	var item MessageInteraction
	if sub.TargetKind == "channel" && d.InteractionID != "" {
		item, err = loadMessageInteraction(ctx, db, d.InteractionID)
		if err != nil {
			return "", false, err
		}
	}
	s.store.mu.Lock()
	locked := true
	unlockAll := func() {
		if locked {
			s.store.mu.Unlock()
			locked = false
		}
		if fenced {
			s.authFence.RUnlock()
			fenced = false
		}
	}
	defer unlockAll()
	st := &s.store.state
	if !legacyReply {
		if _, err := authorizeMessageTarget(st, src, sub, asset); err != nil {
			return "", false, err
		}
	}
	if legacyReply || sub.TargetKind == "resident_agent" || sub.TargetKind == "session" {
		var record *sessionRecord
		var agent *ResidentAgentRecord
		if sub.TargetKind == "resident_agent" {
			agent = st.ResidentAgents[sub.TargetID]
			if d.TargetKind == "session" && owningResidentAgent(st, st.Sessions[d.TargetID]) != agent {
				return "", false, messageForbidden()
			}
			if source := st.Sessions[e.SubjectID]; e.EventType == "session.failed" && source != nil && source.CaseAgentID == agent.ID {
				unlockAll()
				return "", true, s.skipEventDelivery(ctx, d, "Skipped failure from this duty's own attempt.")
			}
			if reason := residentDeliverySkip(agent, e); reason != "" {
				unlockAll()
				return "", true, s.skipEventDelivery(ctx, d, reason)
			}
			if route.ManagedByAgentID != "" && (agent.Mode == nil || !agent.Mode.Enabled || agent.ModeVersion != route.ManagedModeVersion && !dutyIntakeMatches(*agent.Mode, src, e)) {
				unlockAll()
				return "", true, s.skipEventDelivery(ctx, d, "Duty configuration changed.")
			}
			record = st.Sessions[agent.ActiveSessionID]
			if agent.Mode != nil && agent.Mode.Enabled {
				pin := caseTargetPin(st, agent, record)
				pin.Scopes = automationScopePointer(eventAutomationScopes(e.allowedScopes, intersectModuleScopes(d.allowedScopes, sub.allowedScopes)))
				pin.RootEvent, pin.Hop = e.RootEventID, e.HopCount
				copy := *agent
				s.store.mu.Unlock()
				locked = false
				c, err := s.intakeCase(ctx, d, e, &copy, pin, "", src.ChannelID, "")
				return c.ID, err == nil, err
			}
			if record == nil || record.Session.ArchivedAt != nil || record.Session.Status == "error" || record.WorktreeCleaned {
				next, err := cloneState(*st)
				if err != nil {
					return "", false, err
				}
				var seedScopes *[]string
				targetAgent := next.ResidentAgents[agent.ID]
				if !trustedMessageBinding(&next, boundUser, boundVia) || !boundUserMayWriteResident(&next, targetAgent, boundUser) {
					boundUser = ""
					seedScopes = automationScopePointer(eventAutomationScopes(e.allowedScopes, intersectModuleScopes(d.allowedScopes, sub.allowedScopes)))
				}
				record, err = s.ensureResidentSessionWithCause(&next, targetAgent, e.RootEventID, e.HopCount, seedScopes)
				if err != nil {
					return "", false, err
				}
				if err := s.saveRuntimeState(next); err != nil {
					return "", false, err
				}
			}
		} else {
			record = st.Sessions[d.TargetID]
			if legacyReply && record != nil {
				if sessionMessageScope(record) != src.Scope || record.Session.ProjectID != src.ProjectID ||
					src.Scope == "personal" && record.Session.OwnerID != src.OwnerID {
					return "", false, messageForbidden()
				}
				agent = owningResidentAgent(st, record)
				if agent != nil && (record.Session.ArchivedAt != nil || record.WorktreeCleaned || record.Session.Status == "error") {
					d.originalSessionID = record.Session.ID
					if agent.Enabled && agent.Mode != nil && agent.Mode.Enabled {
						pin := caseTargetPin(st, agent, st.Sessions[agent.ActiveSessionID])
						pin.Scopes = automationScopePointer(eventAutomationScopes(e.allowedScopes, d.allowedScopes))
						pin.RootEvent, pin.Hop = e.RootEventID, e.HopCount
						copy := *agent
						s.store.mu.Unlock()
						locked = false
						c, err := s.intakeCase(ctx, d, e, &copy, pin, "", src.ChannelID, d.originalSessionID)
						return c.ID, err == nil, err
					}
					record = st.Sessions[agent.ActiveSessionID]
				}
			}
		}
		if record != nil && record.WorktreeCleaned && agent != nil && agent.ActiveSessionID == record.Session.ID {
			return "", false, errEventBackpressure
		}
		if record == nil || record.Session.ArchivedAt != nil || record.WorktreeCleaned {
			return "", false, messageForbidden()
		}
		if residentInboxPaused(st, record) {
			unlockAll()
			return "", true, s.skipEventDelivery(ctx, d, "Resident agent is paused.")
		}
		d.TargetID = record.Session.ID
		d.allowedScopes = intersectModuleScopes(d.allowedScopes, sub.allowedScopes)
		if !trustedMessageBinding(st, boundUser, boundVia) ||
			!s.boundUserMayWriteSession(st, record, boundUser) {
			boundUser = ""
		}
		id, err := s.deliverEventToInbox(st, d, e, boundUser, sub.authorizedBy, legacyReply)
		unlockAll()
		if err == nil && route.DeliveryClass == "conversation" && src.ChannelID != "" && d.ingressWSVerified {
			err = s.linkResidentConversation(ctx, src.ChannelID, d.ingressAppID, d.TargetID, d.RouteTargetID, e)
		}
		if err == nil {
			err = s.flushEventInbox(ctx, d.TargetID)
		}
		return id, false, err
	}
	switch sub.TargetKind {
	case "script":
		unlockAll()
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
		a := tableActor{userID: sub.authorizedBy, roles: tableProjectRoles(st, sub.authorizedBy), messageCause: e,
			messageScopes: intersectModuleScopes(intersectModuleScopes(e.allowedScopes, sub.allowedScopes), d.allowedScopes)}
		if src.Scope == "system" {
			a.systemRouteTableID = sub.TargetID
		} else {
			a.runtimeProject = &src.ProjectID
		}
		unlockAll()
		input := tableRowsInput{KeyColumn: sub.UniqueCol}
		input.beforeWrite = func(tx pgx.Tx, t *TableSummary, in *tableRowsInput) error {
			return eventRowInputs(ctx, tx, a, t, sub, e, in)
		}
		input.receipt = func(tx pgx.Tx, ids []string) error { return finishDeliveryTx(ctx, tx, d, ids[0], s.now()) }
		_, _, err := s.tables.writeRows(ctx, a, sub.TargetID, sub.WriteMode, input)
		return "", true, err
	case "channel":
		c := asset.channel
		in := channelMessage{Text: renderEventTemplate(sub.Template, e), To: sub.To, Payload: e.Payload}
		if e.SubjectKind == "session" {
			in.sessionID = e.SubjectID
			if source := st.Sessions[e.SubjectID]; source != nil {
				in.caseID = source.Session.CaseID
			}
		}
		if item.ID != "" {
			if !messageInteractionOpen(st.Sessions[item.SubjectID], item, s.now()) {
				unlockAll()
				return "", true, s.skipEventDelivery(ctx, d, "Interaction no longer open.")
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
		unlockAll()
		id, err := s.sendChannel(ctx, c, in, d.ID)
		return id, false, err
	}
	return "", false, invalid("Unsupported subscription target.")
}

func (s *Server) skipEventDelivery(ctx context.Context, d EventDelivery, reason string) error {
	_, err := s.messages.pg.Exec(ctx, `UPDATE aib_event_deliveries SET status='skipped',last_error=$2,updated_at=$3
 WHERE id=$1 AND status='delivering' AND attempts=$4`, d.ID, reason, s.now(), d.Attempts)
	return err
}

func boundUserMayWriteResident(st *state, agent *ResidentAgentRecord, user string) bool {
	if agent == nil || st.Users[user] == nil {
		return false
	}
	switch agent.Scope {
	case "system":
		return isSiteAdmin(st, user) && agent.OwnerID == user
	case "project":
		return editable(projectRole(st, user, agent.ProjectID))
	default:
		return agent.OwnerID == user
	}
}

func (s *Server) boundUserMayWriteSession(st *state, target *sessionRecord, user string) bool {
	if target == nil || st.Users[user] == nil || target.Session.ArchivedAt != nil ||
		systemSession(st, target.Session) && !isSiteAdmin(st, user) ||
		target.Session.ProjectID != "" && !editable(projectRole(st, user, target.Session.ProjectID)) {
		return false
	}
	if target.Session.OwnerID == user {
		return true
	}
	if share := residentSessionShare(st, user, target.Session); share != nil {
		return share.Share.writable()
	}
	share, err := s.projectShareAccess(st, user, target.Session, "")
	return err == nil && share.Share.writable()
}

func (s *Server) deliverEventToInbox(st *state, d EventDelivery, e PlatformEvent, boundUser, authorizedBy string, directThreadReply bool) (string, error) {
	record := st.Sessions[d.TargetID]
	if record == nil || record.Session.ArchivedAt != nil {
		return "", missing()
	}
	key := "delivery:" + d.ID
	if r, ok := record.IngestReceipts[key]; ok {
		return r.EnvelopeID, nil
	}
	if (record.CircuitBroken && e.HopCount > 0) || len(record.Inbox) >= 64 {
		return "", errEventBackpressure
	}
	summary, _ := truncateUTF8Bytes(e.Summary, 2048)
	envelope := InboxEnvelope{Kind: "connector", EventID: e.ID, SourceScope: e.Scope, AuthorizedBy: authorizedBy, Source: "event:" + e.SourceID, AutoHop: e.HopCount,
		RouteID: d.RouteID, RouteTargetID: d.RouteTargetID, SubscriptionID: d.SubscriptionID, DirectThreadReply: directThreadReply,
		RootEventID: e.RootEventID, AutomationScopes: automationScopePointer(eventAutomationScopes(e.allowedScopes, d.allowedScopes)), Text: summary, References: []ResourceReference{{Kind: "event", ID: e.ID}}}
	if original := st.Sessions[d.originalSessionID]; original != nil && s.canReadSession(st, record.Session.OwnerID, original.Session) {
		envelope.References = append(envelope.References, ResourceReference{Kind: "session", ID: d.originalSessionID})
		envelope.Text += "\nOriginal session: " + d.originalSessionID
	}
	if agent := st.ResidentAgents[record.Session.ResidentAgentID]; agent != nil && agent.ActiveSessionID == record.Session.ID {
		envelope.ResidentAgentID = agent.ID
	}
	if e.Scope == "system" && sessionMessageScope(record) != "system" {
		// The route authorizes the payload in this inbox, while the source
		// remains restricted to site administrators.
		details, truncated := truncateUTF8Bytes(string(e.Payload), 4096)
		if !truncated && len(e.Payload) > 0 {
			envelope.Text += "\n" + details
		}
		envelope.References = nil
	}
	if boundUser != "" {
		envelope.AutomationScopes = nil
		envelope.ExternalProvider, envelope.ExternalAppID, envelope.ExternalSenderID = "feishu", d.ingressAppID, e.Sender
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
	if s.messages == nil || status != "failed" && status != "timed_out" || !scriptRunAuthority(st, r) {
		return nil
	}
	eventType := "script.run." + status
	scope := r.Scope
	if scope == "" {
		scope = defaultMessageScope(r.ProjectID)
	}
	kind, ref := "script", r.ScriptID
	// A project health route and a direct script route share one event.
	if r.ProjectID != "" && s.messages.hasScopedConsumer(scope, "project_health", r.ProjectID, r.ProjectID, r.ownerID, eventType) {
		kind, ref = "project_health", r.ProjectID
	}
	health := healthEvent{scope: scope, project: r.ProjectID, owner: r.ownerID, kind: kind, ref: ref,
		eventType: eventType, severity: "error", subjectKind: "script", subjectID: r.ScriptID,
		dedup: "script-run:" + r.ID, hop: r.HopCount, scopes: r.allowedScopes}
	if s.messages.observesHealth(health) {
		root, err := s.scriptRunRoot(ctx, tx, r)
		if err != nil {
			return err
		}
		health.root = root
		if root != "" {
			health.hop++
		}
		health.details = map[string]any{"runId": r.ID, "status": status}
		if err := s.emitHealthTx(ctx, tx, health); err != nil {
			return err
		}
		s.messages.signal()
		s.messages.signalBulk()
	}
	if !allowsModule(r.allowedScopes, "messages") {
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
	if src.Scope != scope || !editable(a.messageRole(st, src.Scope, src.OwnerID, src.ProjectID)) {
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
	_, _, err = s.emitEventTx(ctx, tx, src, eventEmitInput{Summary: d.Name + " " + status, EventType: "script." + status, Payload: payload, DedupKey: "script-failure:" + r.ID, allowedScopes: r.allowedScopes}, r.HopCount+1, root, s.now())
	return err
}
