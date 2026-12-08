package agentplatform

import (
	"context"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
)

type inboxEventSource struct {
	ref                             ResourceReference
	sourceID, scope, project, owner string
}

type inboxRouteBinding struct {
	id, routeID, sourceID, scope, project string
	authorizedBy, targetKind, targetID    string
}

type inboxBoundIdentity struct {
	user, via string
}

type inboxVerification struct {
	envelopes  map[string]bool
	events     map[string]inboxEventSource
	bindings   map[string]inboxRouteBinding
	identities map[[3]string]inboxBoundIdentity
}

func needsInboxVerification(env InboxEnvelope) bool {
	return isEventEnvelope(env) || len(inboxEventIDs(env)) != 0
}

func inboxExternalIdentity(env InboxEnvelope) [3]string {
	return [3]string{env.ExternalProvider, env.ExternalAppID, env.ExternalSenderID}
}

func (v *inboxVerification) authorized(st *state, record *sessionRecord, env InboxEnvelope, source inboxEventSource) bool {
	bindingID := env.RouteTargetID
	if bindingID == "" {
		bindingID = env.SubscriptionID
	}
	if bindingID != "" {
		binding := v.bindings[bindingID]
		if binding.id == "" || binding.routeID != env.RouteID || binding.authorizedBy == "" ||
			binding.authorizedBy != env.AuthorizedBy || binding.scope != source.scope || binding.project != source.project ||
			binding.sourceID != "" && binding.sourceID != source.sourceID {
			return false
		}
		switch binding.targetKind {
		case "session":
			if binding.targetID != record.Session.ID {
				return false
			}
		case "resident_agent":
			if env.ResidentAgentID == "" || binding.targetID != env.ResidentAgentID {
				return false
			}
		default:
			return false
		}
		_, err := authorizeMessageTarget(st, EventSource{Scope: source.scope, ProjectID: source.project, OwnerID: source.owner},
			EventSubscription{authorizedBy: binding.authorizedBy, TargetKind: binding.targetKind, TargetID: binding.targetID}, messageTargetAsset{})
		if err != nil {
			return false
		}
	} else if !env.DirectThreadReply || env.AuthorizedBy != "" || env.RouteID != "" {
		// Durable envelopes from before binding provenance cannot prove authorization.
		return false
	}
	if env.Kind == "user" {
		identity := v.identities[inboxExternalIdentity(env)]
		return identity.user != "" && identity.user == env.SenderUserID && trustedMessageBinding(st, identity.user, identity.via)
	}
	return true
}

func residentInboxPaused(st *state, record *sessionRecord) bool {
	agent := st.ResidentAgents[record.Session.ResidentAgentID]
	return agent != nil && !agent.Enabled
}

func inboxEventID(env InboxEnvelope) string {
	if env.EventID != "" {
		return env.EventID
	}
	for _, ref := range env.References {
		if ref.Kind == "event" {
			return ref.ID
		}
	}
	return ""
}

func inboxEventIDs(env InboxEnvelope) []string {
	var ids []string
	if env.EventID != "" {
		ids = append(ids, env.EventID)
	}
	for _, ref := range env.References {
		if ref.Kind == "event" && ref.ID != env.EventID {
			ids = append(ids, ref.ID)
		}
	}
	return ids
}

func (s *Server) inboxEnvelopeAuthorized(st *state, record *sessionRecord, env InboxEnvelope) bool {
	if env.ResidentAgentID != "" {
		a := st.ResidentAgents[env.ResidentAgentID]
		if a == nil || a.ActiveSessionID != record.Session.ID {
			return false
		}
	}
	if env.AuthorizedBy != "" {
		if st.Users[env.AuthorizedBy] == nil || env.SourceScope == "system" && !isSiteAdmin(st, env.AuthorizedBy) {
			return false
		}
		if project := record.Session.ProjectID; project != "" {
			if !editable(projectRole(st, env.AuthorizedBy, project)) {
				return false
			}
		} else if systemSession(st, record.Session) {
			if !isSiteAdmin(st, env.AuthorizedBy) {
				return false
			}
		} else if record.Session.OwnerID != env.AuthorizedBy {
			return false
		}
	}
	return !isEventEnvelope(env) || env.Kind != "user" || s.boundUserMayWriteSession(st, record, env.SenderUserID)
}

func (e inboxEventSource) allowed(st *state, record *sessionRecord, env InboxEnvelope) bool {
	if e.ref.ID == "" || env.SourceScope != "" && e.scope != env.SourceScope ||
		strings.HasPrefix(env.Source, "event:") && env.Source != "event:"+e.sourceID {
		return false
	}
	target := record.Session
	if e.scope == "system" && target.ProjectID != "" {
		return env.AuthorizedBy != "" && isSiteAdmin(st, env.AuthorizedBy) && editable(projectRole(st, env.AuthorizedBy, target.ProjectID))
	}
	if e.scope != sessionMessageScope(record) || e.project != target.ProjectID {
		return false
	}
	a := moduleIdentity{userID: target.OwnerID}
	return a.messageRole(st, e.scope, e.owner, e.project) != ""
}

func (s *Server) flushEventInboxes(ctx context.Context) error {
	s.store.mu.Lock()
	var sessions []string
	st := &s.store.state
	for id, rec := range st.Sessions {
		if rec.Session.ArchivedAt == nil && !sessionBusy(rec.Session.Status) && !residentInboxPaused(st, rec) &&
			slices.ContainsFunc(rec.Inbox, needsInboxVerification) {
			sessions = append(sessions, id)
		}
	}
	s.store.mu.Unlock()
	for _, id := range sessions {
		if err := s.flushEventInbox(ctx, id); err != nil {
			return err
		}
	}
	return nil
}

// Read PostgreSQL before taking the state transaction, then check the current
// slot, inbox and membership under the state lock just before dispatch.
func (s *Server) flushEventInbox(ctx context.Context, id string) error {
	s.authFence.RLock()
	defer s.authFence.RUnlock()
	s.store.mu.Lock()
	rec := s.store.state.Sessions[id]
	var inbox []InboxEnvelope
	if rec != nil && !sessionBusy(rec.Session.Status) && rec.Session.ArchivedAt == nil && !residentInboxPaused(&s.store.state, rec) {
		inbox = slices.Clone(rec.Inbox)
	}
	s.store.mu.Unlock()
	if len(inbox) == 0 {
		return nil
	}
	checked, err := s.verifyInboxEvents(ctx, inbox)
	if err != nil {
		return err
	}

	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	rec = s.store.state.Sessions[id]
	if rec == nil || len(rec.Inbox) == 0 || sessionBusy(rec.Session.Status) || rec.Session.ArchivedAt != nil || residentInboxPaused(&s.store.state, rec) {
		return nil
	}
	next, err := cloneState(s.store.state)
	if err != nil {
		return err
	}
	target := next.Sessions[id]
	dispatched, err := s.pumpSessionInboxWithEvents(&next, target, checked)
	if err != nil {
		return err
	}
	if !dispatched && len(target.Inbox) == len(rec.Inbox) && target.InboxError == rec.InboxError && target.CircuitBroken == rec.CircuitBroken {
		return nil
	}
	return s.saveRuntimeState(next)
}

func (s *Server) verifyInboxEvents(ctx context.Context, inbox []InboxEnvelope) (*inboxVerification, error) {
	v := &inboxVerification{
		envelopes:  make(map[string]bool, len(inbox)),
		events:     make(map[string]inboxEventSource),
		bindings:   make(map[string]inboxRouteBinding),
		identities: make(map[[3]string]inboxBoundIdentity),
	}
	var ids, routes, subscriptions []string
	for _, env := range inbox {
		v.envelopes[env.ID] = true
		ids = append(ids, inboxEventIDs(env)...)
		if env.RouteTargetID != "" {
			routes = append(routes, env.RouteTargetID)
		} else if env.SubscriptionID != "" {
			subscriptions = append(subscriptions, env.SubscriptionID)
		}
		if env.Kind == "user" && env.ExternalProvider == "feishu" && env.ExternalAppID != "" && env.ExternalSenderID != "" {
			key := inboxExternalIdentity(env)
			if _, exists := v.identities[key]; !exists {
				user, via, err := lookupMessageBinding(ctx, s.messages.pg, key[0], key[1], key[2])
				if err != nil {
					return nil, err
				}
				v.identities[key] = inboxBoundIdentity{user, via}
			}
		}
	}
	if len(ids) > 0 {
		rows, err := s.messages.pg.Query(ctx, `SELECT e.id,e.summary,s.id,s.name,s.scope,s.project_id,s.owner_id
 FROM aib_events e JOIN aib_event_sources s ON s.id=e.source_id AND s.scope=e.scope AND s.project_id=e.project_id
 WHERE e.id=ANY($1) AND s.deleted_at IS NULL`, ids)
		if err != nil {
			return nil, err
		}
		items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (item inboxEventSource, err error) {
			item.ref.Kind = "event"
			err = row.Scan(&item.ref.ID, &item.ref.Label, &item.sourceID, &item.ref.Sublabel, &item.scope, &item.project, &item.owner)
			item.ref.Label, _ = truncateUTF8Bytes(item.ref.Label, 2048)
			return
		})
		if err != nil {
			return nil, err
		}
		for _, item := range items {
			v.events[item.ref.ID] = item
		}
	}
	if len(routes) != 0 || len(subscriptions) != 0 {
		rows, err := s.messages.pg.Query(ctx, `SELECT t.id,r.id,'',r.scope,r.project_id,t.authorized_by,t.target_kind,t.target_id
   FROM aib_route_targets t JOIN aib_message_routes r ON r.id=t.route_id
   WHERE t.id=ANY($1) AND r.enabled AND t.enabled AND NOT t.paused_auth
   UNION ALL
   SELECT id,'',source_id,scope,project_id,authorized_by,target_kind,target_id
   FROM aib_event_subscriptions WHERE id=ANY($2) AND enabled AND NOT paused_auth`, routes, subscriptions)
		if err != nil {
			return nil, err
		}
		items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (b inboxRouteBinding, err error) {
			err = row.Scan(&b.id, &b.routeID, &b.sourceID, &b.scope, &b.project, &b.authorizedBy, &b.targetKind, &b.targetID)
			return
		})
		if err != nil {
			return nil, err
		}
		for _, binding := range items {
			v.bindings[binding.id] = binding
		}
	}
	return v, nil
}
