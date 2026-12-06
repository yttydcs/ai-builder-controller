package agentplatform

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

func ensureAssetMessageSource(ctx context.Context, tx pgx.Tx, scope, project, owner, kind, ref, name, mode string, now time.Time) (EventSource, error) {
	id, err := newID("evsrc_")
	if err != nil {
		return EventSource{}, err
	}
	src := EventSource{Scope: scope, ProjectID: project, OwnerID: owner, Kind: "system", CreatedAt: now, UpdatedAt: now}
	err = tx.QueryRow(ctx, `INSERT INTO aib_event_sources
 (id,scope,project_id,owner_id,name,kind,origin_kind,origin_ref,emitter_mode,created_at,updated_at)
 VALUES($1,$2,$3,$4,$5,'system',$6,$7,$8,$9,$9)
 ON CONFLICT(origin_kind,origin_ref) WHERE kind='system' AND origin_kind IN ('session','table','run') AND deleted_at IS NULL
 DO UPDATE SET name=EXCLUDED.name RETURNING id,name`, id, scope, project, owner, name, kind, ref, mode, now).Scan(&src.ID, &src.Name)
	return src, err
}

func (s *Server) appendSessionLifecycle(rec *sessionRecord, cause, eventType, title string) {
	if !s.messages.hasActiveConsumer("session", rec.Session.ID, rec.Session.ProjectID, rec.Session.OwnerID, eventType) {
		return
	}
	details := map[string]any{"status": rec.Session.Status}
	if eventType == "session.failed" && rec.Session.Error != "" {
		details["error"], _ = truncateUTF8Bytes(rec.Session.Error, 4096)
	}
	s.appendSessionOutbox(rec, SessionMessageOutbox{
		Details: details,
		Key:     eventType + ":" + rec.Session.ID + ":" + cause, Kind: eventType, Title: title,
		CausationID: cause, AllowedScopes: sessionAutomationScopes(rec), CreatedAt: s.now().UTC(),
		HopCount: sessionMessageHop(rec), RootEventID: rec.AutoRootEventID,
	})
	s.markSessionOutboxDirty()
}

type agentMessageOptionInput struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Kind            string `json:"kind"`
	ExternalAllowed *bool  `json:"externalAllowed"`
}

type agentMessageInput struct {
	EventType string                    `json:"eventType"`
	Title     string                    `json:"title"`
	Summary   string                    `json:"summary"`
	Details   map[string]any            `json:"details"`
	Options   []agentMessageOptionInput `json:"options"`
}

func (s *Server) emitAgentMessage(r *http.Request, a moduleIdentity, raw []byte) (int, any, error) {
	var in agentMessageInput
	if err := decodeBody(raw, &in); err != nil {
		return 0, nil, err
	}
	if in.EventType != "agent.question" && in.EventType != "agent.report" && in.EventType != "agent.notice" {
		return 0, nil, invalid("Use agent.question, agent.report or agent.notice as eventType.")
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
	ctx := r.Context()
	sessionID := r.PathValue("id")
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	st := &s.store.state
	rec := st.Sessions[sessionID]
	if rec == nil || a.scriptRole(st, rec.Session.OwnerID, rec.Session.ProjectID) == "" {
		return 0, nil, missing()
	}
	if a.run != nil || a.userID != rec.Session.OwnerID || a.session != nil && a.session.Session.ID != sessionID ||
		rec.Session.ProjectID != "" && !editable(projectRole(st, a.userID, rec.Session.ProjectID)) {
		return 0, nil, messageForbidden()
	}
	if rec.Session.ArchivedAt != nil || terminal(rec.Session.Status) || rec.Session.Status == "closing" {
		return 0, nil, conflict("This session can no longer emit messages.")
	}
	observed := s.messages.hasActiveConsumer("session", sessionID, rec.Session.ProjectID, rec.Session.OwnerID, in.EventType)
	actionable := in.EventType == "agent.question" || len(in.Options) != 0
	if !observed && !actionable {
		return 201, map[string]any{}, nil
	}

	now := s.now().UTC()
	scope, err := messageScope("", rec.Session.ProjectID)
	if err != nil {
		return 0, nil, err
	}
	snap := pendingOutboxSnapshot{sessionID: sessionID, projectID: rec.Session.ProjectID, ownerID: rec.Session.OwnerID, title: rec.Session.Title}
	var item MessageInteraction
	result := map[string]any{}
	err = pgx.BeginFunc(ctx, s.messages.pg, func(tx pgx.Tx) error {
		ref, err := newID("agentmsg_")
		if err != nil {
			return err
		}
		id := ""
		options := make([]PermissionOptionMeta, 0, len(in.Options))
		for _, opt := range in.Options {
			externalAllowed := permissionOptionExternalAllowed("", opt.ID, opt.Kind) && (opt.ExternalAllowed == nil || *opt.ExternalAllowed)
			options = append(options, PermissionOptionMeta{ID: opt.ID, Name: opt.Name, Kind: opt.Kind, ExternalAllowed: externalAllowed})
		}
		if actionable {
			id, err = newID("intr_")
			if err != nil {
				return err
			}
			item, err = scanMessageInteraction(tx.QueryRow(ctx, `INSERT INTO aib_interactions
 (id,scope,project_id,owner_id,subject_kind,subject_id,request_ref,title,summary,details,options,created_at,updated_at,interaction_kind,event_type)
 VALUES($1,$2,$3,$4,'session',$5,$6,$7,$8,$9,$10,$11,$11,'agent',$12) RETURNING `+interactionFields,
				id, scope, snap.projectID, snap.ownerID, sessionID, ref, in.Title, in.Summary, jsonRawOrEmpty(in.Details), options, now, in.EventType))
			if err != nil {
				return err
			}
			item.SubjectName = snap.title
			item.CanRespond = (len(options) != 0 || item.allowsFreeText()) && a.session == nil
			result["interaction"] = item
		}
		if observed {
			outbox := SessionMessageOutbox{Key: ref, RequestID: ref, Title: in.Title, Details: in.Details, Options: options,
				CreatedAt: now, AllowedScopes: intersectModuleScopes(a.allowedScopes(), sessionAutomationScopes(rec)),
				HopCount: sessionMessageHop(rec), RootEventID: rec.AutoRootEventID}
			e, err := s.emitSessionMessage(ctx, tx, snap, scope, id, in.EventType, outbox, in.Summary)
			if err != nil {
				return err
			}
			result["event"] = e
		}
		return nil
	})
	if err == nil && observed {
		s.messages.signal()
		s.messages.signalBulk()
	}
	return 201, result, err
}

func sessionMessageHop(rec *sessionRecord) int {
	if rec.AutoRootEventID == "" {
		return 0
	}
	return rec.AutoHopCount + 1
}
