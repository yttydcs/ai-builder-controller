package messaging

import (
	"context"
	"errors"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/jackc/pgx/v5"
	"strings"
)

func (s *Store) Sources(ctx context.Context, a Actor, r Request, hooks SourceHooks) (int, any, error) {
	id, pattern, raw := r.ID, r.Pattern, r.Body
	db := s.Pool
	switch {
	case pattern == "GET /api/v1/event-deliveries":
		scope, project := r.Query.Get("scope"), r.Query.Get("projectId")
		if (scope != "" || project != "") && !(scope == "project" && project == "") {
			var err error
			scope, err = MessageScope(scope, project)
			if err != nil {
				return 0, nil, err
			}
			if a.Role(scope, a.UserID, project) == "" {
				return 0, nil, Forbidden()
			}
		}
		sources, err := s.VisibleSources(ctx, a, false, scope, project)
		if err != nil {
			return 0, nil, err
		}
		list, err := ListEventDeliveries(ctx, db, sources, r.Query.Get("eventId"), r.Query.Get("sourceId"), r.Query.Get("subscriptionId"), messageLimit(r.Query.Get("limit")))
		return 200, map[string]any{"deliveries": list}, err
	case pattern == "POST /api/v1/event-deliveries/{id}/replay":
		return s.replayDelivery(ctx, a, id)
	case strings.Contains(pattern, "/event-subscriptions/"):
		sub, err := LoadSubscription(ctx, db, id)
		if err != nil {
			return 0, nil, err
		}
		src, err := LoadSource(ctx, db, sub.SourceID)
		if err != nil {
			return 0, nil, err
		}
		if err = s.authorizeSubscriptionEdit(a, src, sub); err != nil {
			return 0, nil, err
		}
		return s.changeSubscription(ctx, a, src, sub, raw, strings.HasSuffix(pattern, "/delete"), hooks.Target)
	case pattern == "GET /api/v1/events/{id}":
		e, err := LoadEvent(ctx, db, id)
		if err != nil {
			return 0, nil, err
		}
		src, err := LoadSource(ctx, db, e.SourceID)
		if err != nil {
			return 0, nil, err
		}
		if a.Role(src.Scope, src.OwnerID, src.ProjectID) == "" {
			return 0, nil, missing()
		}
		e.SourceName = src.Name
		list, err := ListEventDeliveries(ctx, db, []string{src.ID}, e.ID, "", "", 200)
		return 200, map[string]any{"event": e, "deliveries": list}, err
	}
	if id == "" {
		if r.Method == "GET" {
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
			rows, err := db.Query(ctx, SourceSelect+" WHERE s.deleted_at IS NULL AND s.project_id=$1 AND s.scope=$3 AND ($3<>'personal' OR s.owner_id=$2) ORDER BY s.created_at DESC,s.id", project, a.UserID, scope)
			if err != nil {
				return 0, nil, err
			}
			sources, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (EventSource, error) { return ScanEventSource(r) })
			return 200, map[string]any{"sources": sources}, err
		}
		var in MessageSourceInput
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
		id, err := newID("evsrc_")
		if err != nil {
			return 0, nil, err
		}
		now := s.now()
		src := EventSource{ID: id, Scope: scope, ProjectID: in.ProjectID, OwnerID: a.UserID, Kind: "custom", CreatedAt: now, UpdatedAt: now}
		if err := ApplySourceInput(&src, in); err != nil {
			return 0, nil, err
		}
		err = InsertEventSource(ctx, db, src)
		return 201, map[string]any{"source": src}, err
	}
	src, err := LoadSource(ctx, db, id)
	if err != nil {
		return 0, nil, err
	}
	if err := a.CheckScope(src.Scope, src.ProjectID); err != nil {
		return 0, nil, err
	}
	role := a.Role(src.Scope, src.OwnerID, src.ProjectID)
	if role == "" {
		return 0, nil, missing()
	}
	canEdit := a.Write && (manageable(role) || editable(role) && src.OwnerID == a.UserID)
	canEmit := a.Write && editable(role)
	switch pattern {
	case "GET /api/v1/event-sources/{id}":
		src, err = ScanEventSource(db.QueryRow(ctx, SourceSelect+" WHERE s.id=$1 AND s.deleted_at IS NULL", id))
		if err != nil {
			return 0, nil, err
		}
		list, err := s.ListSubscriptions(ctx, src.ID)
		return 200, map[string]any{"source": src, "permissions": map[string]bool{"canEdit": canEdit, "canEmit": canEmit}, "subscriptions": list}, err
	case "POST /api/v1/event-sources/{id}":
		if !canEdit {
			return 0, nil, Forbidden()
		}
		var in MessageSourceInput
		if err := s.control.Decode(raw, &in); err != nil {
			return 0, nil, err
		}
		if err := ApplySourceInput(&src, in); err != nil {
			return 0, nil, err
		}
		if _, err = db.Exec(ctx, "UPDATE aib_event_sources SET name=$2,description=$3,updated_at=$4 WHERE id=$1", id, src.Name, src.Description, s.now()); err != nil {
			return 0, nil, err
		}
		src, err = ScanEventSource(db.QueryRow(ctx, SourceSelect+" WHERE s.id=$1 AND s.deleted_at IS NULL", id))
		return 200, map[string]any{"source": src}, err
	case "POST /api/v1/event-sources/{id}/delete":
		if !canEdit {
			return 0, nil, Forbidden()
		}
		if src.ChannelID != "" {
			return 0, nil, conflict("Remove the associated channel to delete this source.")
		}
		err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
			return RetireMessageAssets(ctx, tx, id, "", s.now())
		})
		if err == nil {
			s.RefreshConsumerIndexAfterWrite(ctx)
		}
		return 200, map[string]bool{"ok": true}, err
	case "POST /api/v1/event-sources/{id}/emit":
		if !canEmit {
			return 0, nil, Forbidden()
		}
		var in EventInput
		if err := s.control.Decode(raw, &in); err != nil {
			return 0, nil, err
		}
		in.Summary = strings.TrimSpace(in.Summary)
		if !ValidEventSeverity(in.Severity) {
			return 0, nil, invalid("Severity must be warning, error or critical.")
		}
		if in.Summary == "" || strings.ContainsRune(in.Summary, 0) || strings.ContainsRune(in.DedupKey, 0) {
			return 0, nil, invalid("Provide an event summary and a valid deduplication key.")
		}
		in.AllowedScopes = a.Scopes
		hop, root := 0, ""
		if a.Run != nil {
			hop = a.Run.Hop + 1
			root, err = s.ScriptRunRoot(ctx, db, a.Run.Root, a.Run.Trigger)
		} else if a.Session != nil {
			var session SessionOrigin
			session, err = a.CurrentSession()
			if err == nil {
				hop, root = session.Hop+1, session.Root
				in.AllowedScopes = session.Scopes
				if !contract.AllowsModule(in.AllowedScopes, "messages") {
					err = runtimeModuleDenied()
				}
			}
		}
		if err != nil {
			return 0, nil, err
		}
		e, dedup, err := s.PersistMessageEvent(ctx, src, in, hop, root)
		status := 201
		if dedup {
			status = 200
		} else if err == nil && a.Session != nil {
			a.Activity(contract.ResourceActivity{Kind: "event", Action: "sent", ID: e.ID, Title: src.Name, Scope: src.Scope, ProjectID: src.ProjectID, Meta: map[string]any{"sourceId": src.ID, "summary": activityText(e.Summary, 120)}})
		}
		return status, map[string]any{"event": e, "deduplicated": dedup}, err
	case "GET /api/v1/event-sources/{id}/events":
		rows, err := db.Query(ctx, "SELECT "+EventFields+" FROM aib_events WHERE source_id=$1 AND scope=$3 ORDER BY created_at DESC,id LIMIT $2", id, messageLimit(r.Query.Get("limit")), src.Scope)
		if err != nil {
			return 0, nil, err
		}
		list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (PlatformEvent, error) {
			e, err := ScanPlatformEvent(row)
			e.SourceName = src.Name
			return e, err
		})
		return 200, map[string]any{"events": list}, err
	case "GET /api/v1/event-sources/{id}/subscriptions":
		subs, err := s.ListSubscriptions(ctx, id)
		return 200, map[string]any{"subscriptions": subs}, err
	case "POST /api/v1/event-sources/{id}/subscriptions":
		if !canEmit {
			return 0, nil, Forbidden()
		}
		return s.changeSubscription(ctx, a, src, EventSubscription{}, raw, false, hooks.Target)
	case "POST /api/v1/event-sources/{id}/create-standard-table":
		if !canEmit {
			return 0, nil, Forbidden()
		}
		return hooks.StandardTable(ctx, src)
	}
	return 0, nil, missing()
}

func (s *Store) VisibleSources(ctx context.Context, a Actor, includeDeleted bool, scope, project string) ([]string, error) {
	access := a.Visible(scope, project)
	rows, err := s.Pool.Query(ctx, "SELECT id FROM aib_event_sources WHERE ($4 OR deleted_at IS NULL) AND (($1 AND scope='personal' AND project_id='' AND owner_id=$2) OR (scope='project' AND project_id=ANY($3)) OR ($5 AND scope='system' AND project_id=''))",
		access.Personal, a.UserID, access.Projects, includeDeleted, access.System)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

func (s *Store) authorizeSubscriptionEdit(a Actor, src EventSource, sub EventSubscription) error {
	if err := a.CheckScope(src.Scope, src.ProjectID); err != nil {
		return err
	}
	role := a.Role(src.Scope, src.OwnerID, src.ProjectID)
	if role == "" {
		return missing()
	}
	if !editable(role) || sub.AuthorizedBy != a.UserID && !manageable(role) {
		return Forbidden()
	}
	return nil
}

func (s *Store) replayDelivery(ctx context.Context, a Actor, id string) (int, any, error) {
	db := s.Pool
	d, err := ScanDelivery(db.QueryRow(ctx, "SELECT "+DeliveryFields+" FROM aib_event_deliveries WHERE id=$1", id))
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil, missing()
	}
	if err != nil {
		return 0, nil, err
	}
	src, err := LoadSource(ctx, db, d.SourceID)
	if err != nil {
		return 0, nil, err
	}
	var sub EventSubscription
	switch {
	case d.RouteTargetID != "":
		target, route, err := s.LoadRouteTarget(ctx, db, d.RouteTargetID)
		if err != nil {
			return 0, nil, err
		}
		if err := a.CheckScope(route.Scope, route.ProjectID); err != nil {
			return 0, nil, err
		}
		role := a.Role(route.Scope, route.OwnerID, route.ProjectID)
		if !manageable(role) && !(editable(role) && route.OwnerID == a.UserID) {
			return 0, nil, Forbidden()
		}
		sub = target.AsSubscription(route, src.ID)
	case d.IngressAppID != "":
		if !editable(a.Role(src.Scope, src.OwnerID, src.ProjectID)) {
			return 0, nil, Forbidden()
		}
		sub = EventSubscription{Enabled: true, TargetKind: "session"}
	default:
		sub, err = LoadSubscription(ctx, db, d.SubscriptionID)
		if err != nil {
			return 0, nil, err
		}
		if err = s.authorizeSubscriptionEdit(a, src, sub); err != nil {
			return 0, nil, err
		}
	}
	if err := a.authorizeSubscriptionModule(sub.TargetKind); err != nil {
		return 0, nil, err
	}
	if !sub.Enabled || sub.Status == "paused_auth" {
		return 0, nil, conflict("Enable and authorize the subscription before replaying the delivery.")
	}
	d, err = ScanDelivery(db.QueryRow(ctx, `UPDATE aib_event_deliveries SET status='pending',attempts=0,next_retry_at=$2,updated_at=$2,last_error='',allowed_scopes=$3
 WHERE id=$1 AND status IN ('failed','paused_auth') RETURNING `+DeliveryFields, id, s.now(), contract.IntersectModuleScopes(d.AllowedScopes, a.Scopes)))
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil, conflict("Only failed or authorization-paused deliveries can be replayed.")
	}
	if err == nil {
		s.Signal()
		s.SignalBulk()
	}
	return 200, map[string]any{"delivery": d.Wire()}, err
}

func (s *Store) changeSubscription(ctx context.Context, a Actor, src EventSource, sub EventSubscription, raw []byte, remove bool, target func(context.Context, EventSource, EventSubscription) (string, error)) (int, any, error) {
	db := s.Pool
	role := a.Role(src.Scope, src.OwnerID, src.ProjectID)

	if !editable(role) {
		return 0, nil, Forbidden()
	}
	if sub.ID != "" {
		current, err := LoadSubscription(ctx, db, sub.ID)
		if err != nil {
			return 0, nil, err
		}
		sub = current
		if sub.AuthorizedBy != a.UserID && !manageable(role) {
			return 0, nil, Forbidden()
		}
		if err := a.authorizeSubscriptionModule(sub.TargetKind); err != nil {
			return 0, nil, err
		}
	}
	if remove {
		_, err := db.Exec(ctx, "DELETE FROM aib_event_subscriptions WHERE id=$1", sub.ID)
		if err == nil {
			s.RefreshConsumerIndexAfterWrite(ctx)
		}
		return 200, map[string]bool{"ok": true}, err
	}
	var in EventSubscriptionInput
	if err := s.control.Decode(raw, &in); err != nil {
		return 0, nil, err
	}
	create := sub.ID == ""
	if create {
		id, err := newID("sub_")
		if err != nil {
			return 0, nil, err
		}
		sub = EventSubscription{ID: id, SourceID: src.ID, Enabled: true, Status: "active", TargetKind: in.TargetKind, TargetID: in.TargetID,
			CreatedAt: s.now(), Scope: src.Scope, Project: src.ProjectID, AuthorizedBy: a.UserID}
	} else if in.TargetKind != "" && in.TargetKind != sub.TargetKind || in.TargetID != "" && in.TargetID != sub.TargetID {
		return 0, nil, invalid("Create a new subscription to select a different target.")
	}
	if err := a.authorizeSubscriptionModule(sub.TargetKind); err != nil {
		return 0, nil, err
	}
	sub.AllowedScopes = contract.IntersectModuleScopes(sub.AllowedScopes, a.Scopes)
	if in.TargetConfig != nil {
		sub.TargetConfig = in.TargetConfig.Wire()
	}

	assignField(&sub.Name, in.Name)
	assignField(&sub.Enabled, in.Enabled)
	assignField(&sub.Filter, in.Filter)
	assignField(&sub.WriteMode, in.TableMode)
	assignField(&sub.UniqueCol, in.UpsertKeyColumn)
	assignField(&sub.Mappings, in.ColumnMappings)
	assignField(&sub.Template, in.MessageTemplate)
	if !bounded(sub.Name, 200) || !safeID(sub.TargetID) {
		return 0, nil, invalid("Use a valid subscription name and target ID.")
	}
	if sub.TargetKind == "table" {
		if sub.Mode == "" {
			sub.Mode = "mapped"
		}
		if sub.WriteMode == "" {
			sub.WriteMode = "append"
		}
		if sub.Mode != "mapped" && sub.Mode != "standard" || sub.WriteMode != "append" && sub.WriteMode != "upsert" {
			return 0, nil, invalid("Use mapped or standard table mode and append or upsert writes.")
		}
		for _, m := range sub.Mappings {
			if m.ColumnID == "" {
				return 0, nil, invalid("Each column mapping requires columnId.")
			}
		}
	}
	if sub.Enabled {
		if sub.Status == "paused_auth" && in.Enabled != nil && *in.Enabled {
			sub.AuthorizedBy = a.UserID
		}
		name, err := target(ctx, src, sub)
		if err != nil {
			return 0, nil, err
		}
		sub.TargetName, sub.Status = name, "active"
	} else if create {
		name, err := target(ctx, src, sub)
		if err != nil {
			return 0, nil, err
		}
		sub.TargetName = name
	}
	sub.UpdatedAt = s.now()
	if create {
		err := InsertSubscription(ctx, db, sub)
		if err == nil {
			s.RefreshConsumerIndexAfterWrite(ctx)
		}
		return 201, map[string]any{"subscription": sub}, err
	}
	_, err := db.Exec(ctx, `UPDATE aib_event_subscriptions SET name=$2,enabled=$3,filter=$4,target_config=$5,updated_at=$6,authorized_by=$7,paused_auth=$8,allowed_scopes=$9 WHERE id=$1`,
		sub.ID, sub.Name, sub.Enabled, sub.Filter, sub.TargetConfig.Stored(), sub.UpdatedAt, sub.AuthorizedBy, sub.Status == "paused_auth", sub.AllowedScopes)
	if err == nil {
		s.RefreshConsumerIndexAfterWrite(ctx)
	}
	return 200, map[string]any{"subscription": sub}, err
}
