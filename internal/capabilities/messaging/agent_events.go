package messaging

import (
	"context"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/jackc/pgx/v5"
	"strings"
)

type AgentSession struct {
	Snapshot OutboxSnapshot
	Scopes   []string
	Hop      int
	Root     string
}

func (s *Store) EmitAgentMessage(ctx context.Context, a Actor, r Request, resolve func(string) (AgentSession, error)) (int, any, error) {
	var in AgentMessageInput
	if err := s.control.Decode(r.Body, &in); err != nil {
		return 0, nil, err
	}
	if in.EventType != "agent.question" && in.EventType != "agent.report" && in.EventType != "agent.notice" && in.EventType != "agent.route" {
		return 0, nil, invalid("Use agent.question, agent.report, agent.notice or agent.route as eventType.")
	}
	if !ValidEventSeverity(in.Severity) || in.RouteKey != "" && !RouteKeyPattern.MatchString(in.RouteKey) {
		return 0, nil, invalid("Invalid severity or routeKey.")
	}
	in.Title, in.Summary = strings.TrimSpace(in.Title), strings.TrimSpace(in.Summary)
	if !label(in.Title, 2048) || !label(in.Summary, 8192) || len(in.Options) > 32 {
		return 0, nil, invalid("Provide a bounded title and summary and at most 32 options.")
	}
	for i := range in.Options {
		opt := &in.Options[i]
		if !safeID(opt.ID) || !label(opt.Name, 256) || !bounded(opt.Kind, 128) {
			return 0, nil, invalid("Options require safe ids and bounded names.")
		}
		for _, earlier := range in.Options[:i] {
			if earlier.ID == opt.ID {
				return 0, nil, invalid("Option ids must be unique.")
			}
		}
	}
	s.control.AuthFence.RLock()
	defer s.control.AuthFence.RUnlock()
	session, err := resolve(r.ID)
	if err != nil {
		return 0, nil, err
	}
	snap := session.Snapshot
	scope, sessionID := snap.Scope, snap.SessionID
	observed := s.ObservesSession(scope, sessionID, snap.OwnerID, snap.ProjectID, snap.ResidentID, in.EventType)
	actionable := in.EventType == "agent.question" || len(in.Options) != 0
	if !observed && !actionable {
		return 201, map[string]any{}, nil
	}
	now := s.now().UTC()
	scopes, hop, root := session.Scopes, session.Hop, session.Root
	var item MessageInteraction
	result := map[string]any{}
	err = pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		ref, err := newID("agentmsg_")
		if err != nil {
			return err
		}
		id := ""
		options := make([]contract.PermissionOption, 0, len(in.Options))
		for _, opt := range in.Options {
			externalAllowed := PermissionOptionExternalAllowed("", opt.ID, opt.Kind) && (opt.ExternalAllowed == nil || *opt.ExternalAllowed)
			options = append(options, contract.PermissionOption{ID: opt.ID, Name: opt.Name, Kind: opt.Kind, ExternalAllowed: externalAllowed})
		}
		if actionable {
			id, err = newID("intr_")
			if err != nil {
				return err
			}
			item, err = ScanMessageInteraction(tx.QueryRow(ctx, `INSERT INTO aib_interactions
 (id,scope,project_id,owner_id,subject_kind,subject_id,request_ref,title,summary,details,options,created_at,updated_at,interaction_kind,event_type)
 VALUES($1,$2,$3,$4,'session',$5,$6,$7,$8,$9,$10,$11,$11,'agent',$12) RETURNING `+InteractionFields,
				id, scope, snap.ProjectID, snap.OwnerID, sessionID, ref, in.Title, in.Summary, JsonRawOrEmpty(in.Details), options, now, in.EventType))
			if err != nil {
				return err
			}
			item.SubjectName = snap.Title
			item.CanRespond = (len(options) != 0 || item.AllowsFreeText()) && a.Session == nil
			result["interaction"] = item
		}
		if observed {
			outbox := OutboxItem{Key: ref, RequestID: ref, Title: in.Title, Details: in.Details, Options: options,
				CreatedAt: now, Severity: in.Severity, RouteKey: in.RouteKey, AllowedScopes: scopes,
				HopCount: hop, RootEventID: root}
			e, err := s.EmitSessionMessage(ctx, tx, snap, scope, id, in.EventType, outbox, in.Summary)
			if err != nil {
				return err
			}
			result["event"] = e
		}
		return nil
	})
	if err == nil && observed {
		s.Signal()
		s.SignalBulk()
	}
	return 201, result, err
}
