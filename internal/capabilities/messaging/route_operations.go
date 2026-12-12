package messaging

import (
	"context"
	"github.com/jackc/pgx/v5"
	"slices"
	"strings"
)

func (s *Store) Routes(ctx context.Context, a Actor, r Request, hooks RouteHooks) (int, any, error) {
	id, pattern, raw := r.ID, r.Pattern, r.Body
	db := s.Pool
	switch pattern {
	case "GET /api/v1/messages/routes":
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
		rows, err := db.Query(ctx, `SELECT id,scope,project_id,owner_id,name,description,delivery_class,enabled,policy,version,created_at,updated_at,config_version
 FROM aib_message_routes WHERE project_id=$1 AND scope=$3 AND ($3<>'personal' OR owner_id=$2) ORDER BY created_at DESC,id`, project, a.UserID, scope)
		if err != nil {
			return 0, nil, err
		}
		routes, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (MessageRoute, error) {
			var rt MessageRoute
			err := row.Scan(&rt.ID, &rt.Scope, &rt.ProjectID, &rt.OwnerID, &rt.Name, &rt.Description, &rt.DeliveryClass, &rt.Enabled, &rt.Policy, &rt.Version, &rt.CreatedAt, &rt.UpdatedAt, &rt.ConfigVersion)
			return rt, err
		})
		if err != nil {
			return 0, nil, err
		}
		if routes == nil {
			routes = []MessageRoute{}
		}
		for i := range routes {
			routes[i].Sources, err = s.LoadRouteSources(ctx, db, routes[i].ID)
			if err != nil {
				return 0, nil, err
			}
			routes[i].Targets, err = s.LoadRouteTargets(ctx, db, routes[i].ID)
			if err != nil {
				return 0, nil, err
			}
			hooks.Names(ctx, &routes[i])
		}
		return 200, map[string]any{"routes": routes}, nil

	case "POST /api/v1/messages/routes":
		var in MessageRouteInput
		if err := s.control.Decode(raw, &in); err != nil {
			return 0, nil, err
		}
		if in.Targets != nil {
			for _, v := range *in.Targets {
				if v.TargetKind == "protocol" {
					return 0, nil, automationOnly()
				}
			}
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
		routeID, err := newID("route_")
		if err != nil {
			return 0, nil, err
		}
		now := s.now()
		rt := MessageRoute{
			ID:            routeID,
			Scope:         scope,
			ProjectID:     in.ProjectID,
			OwnerID:       a.UserID,
			DeliveryClass: "notification",
			Enabled:       true,
			Version:       1,
			CreatedAt:     now,
			UpdatedAt:     now,
		}
		if in.Name != nil {
			rt.Name = strings.TrimSpace(*in.Name)
		}
		if !label(rt.Name, 120) {
			return 0, nil, invalid("Route name must be 1..120 characters.")
		}
		if in.Description != nil {
			rt.Description = strings.TrimSpace(*in.Description)
			if !bounded(rt.Description, 400) {
				return 0, nil, invalid("Route description exceeds limit.")
			}
		}
		if in.DeliveryClass != nil && strings.TrimSpace(*in.DeliveryClass) != "" {
			rt.DeliveryClass = strings.TrimSpace(*in.DeliveryClass)
		}
		if !ValidDeliveryClass(rt.DeliveryClass) {
			return 0, nil, invalid("Unsupported deliveryClass.")
		}
		if in.Enabled != nil {
			rt.Enabled = *in.Enabled
		}
		if in.Policy != nil {
			rt.Policy = *in.Policy
		}
		rt.Policy, err = NormalizeRoutePolicy(rt.Policy)
		if err != nil {
			return 0, nil, err
		}
		rt.Sources, rt.Targets, err = s.routeBindings(ctx, a, rt, in, hooks)
		if err != nil {
			return 0, nil, err
		}
		if rt.Sources == nil {
			rt.Sources = []RouteSourceBinding{}
		}
		if rt.Targets == nil {
			rt.Targets = []RouteTargetBinding{}
		}
		err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
			if err := LockRouteMessageAssets(ctx, tx, rt.Sources, rt.Targets); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO aib_message_routes
 (id,scope,project_id,owner_id,name,description,delivery_class,enabled,policy,version,created_at,updated_at)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$11)`,
				rt.ID, rt.Scope, rt.ProjectID, rt.OwnerID, rt.Name, rt.Description, rt.DeliveryClass, rt.Enabled, rt.Policy, rt.Version, now); err != nil {
				return err
			}
			for _, b := range rt.Sources {
				if _, err := tx.Exec(ctx, `INSERT INTO aib_route_sources
 (id,route_id,source_kind,source_ref,emitter_mode,event_types,severities,filter,created_at)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
					b.ID, rt.ID, b.SourceKind, b.SourceRef, b.EmitterMode, b.EventTypes, b.Severities, b.Filter, b.CreatedAt); err != nil {
					return err
				}
			}
			for _, t := range rt.Targets {
				if _, err := tx.Exec(ctx, `INSERT INTO aib_route_targets
 (id,route_id,target_kind,target_id,target_config,authorized_by,enabled,paused_auth,allowed_scopes,created_at,updated_at)
 VALUES($1,$2,$3,$4,$5,$6,$7,false,$8,$9,$9)`,
					t.ID, rt.ID, t.TargetKind, t.TargetID, t.TargetConfig.Stored(), t.AuthorizedBy, t.Enabled, t.AllowedScopes, t.CreatedAt); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return 0, nil, err
		}
		s.RefreshConsumerIndexAfterWrite(ctx)
		hooks.Names(ctx, &rt)
		return 201, map[string]any{"route": rt}, nil

	case "GET /api/v1/messages/routes/{id}":
		rt, err := s.LoadRoute(ctx, db, id)
		if err != nil {
			return 0, nil, err
		}
		if err := a.CheckScope(rt.Scope, rt.ProjectID); err != nil {
			return 0, nil, err
		}
		role := a.Role(rt.Scope, rt.OwnerID, rt.ProjectID)
		if role == "" {
			return 0, nil, missing()
		}
		hooks.Names(ctx, &rt)
		canEdit := rt.ConfigVersion == 0 && a.Write && (manageable(role) || editable(role) && rt.OwnerID == a.UserID)
		return 200, map[string]any{"route": rt, "permissions": map[string]bool{"canEdit": canEdit}}, nil

	case "POST /api/v1/messages/routes/{id}", "PATCH /api/v1/messages/routes/{id}":
		rt, err := s.LoadRoute(ctx, db, id)
		if err != nil {
			return 0, nil, err
		}
		if err := a.CheckScope(rt.Scope, rt.ProjectID); err != nil {
			return 0, nil, err
		}
		role := a.Role(rt.Scope, rt.OwnerID, rt.ProjectID)
		if role == "" {
			return 0, nil, missing()
		}
		if rt.ConfigVersion != 0 {
			return 0, nil, automationOnly()
		}
		if !(manageable(role) || editable(role) && rt.OwnerID == a.UserID) {
			return 0, nil, Forbidden()
		}
		var in MessageRouteInput
		if err := s.control.Decode(raw, &in); err != nil {
			return 0, nil, err
		}
		if in.ExpectedVersion != nil && *in.ExpectedVersion != rt.Version {
			return 0, nil, conflict("The route version changed. Reload it before updating.")
		}
		if in.Name != nil {
			rt.Name = strings.TrimSpace(*in.Name)
		}
		if !label(rt.Name, 120) {
			return 0, nil, invalid("Route name must be 1..120 characters.")
		}
		if in.Description != nil {
			rt.Description = strings.TrimSpace(*in.Description)
			if !bounded(rt.Description, 400) {
				return 0, nil, invalid("Route description exceeds limit.")
			}
		}
		if in.DeliveryClass != nil && strings.TrimSpace(*in.DeliveryClass) != "" {
			rt.DeliveryClass = strings.TrimSpace(*in.DeliveryClass)
			if !ValidDeliveryClass(rt.DeliveryClass) {
				return 0, nil, invalid("Unsupported deliveryClass.")
			}
		}
		if in.Enabled != nil {
			rt.Enabled = *in.Enabled
		}
		if in.Policy != nil {
			rt.Policy, err = NormalizeRoutePolicy(*in.Policy)
			if err != nil {
				return 0, nil, err
			}
		}
		nextSources, nextTargets, err := s.routeBindings(ctx, a, rt, in, hooks)
		if err != nil {
			return 0, nil, err
		}
		if in.Targets != nil {
			if err := ReuseRouteTargets(rt.Targets, nextTargets, *in.Targets); err != nil {
				return 0, nil, err
			}
		}
		rt.Version++
		rt.UpdatedAt = s.now()
		err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
			if err := LockRouteMessageAssets(ctx, tx, nextSources, nextTargets); err != nil {
				return err
			}
			tag, err := tx.Exec(ctx, `UPDATE aib_message_routes SET name=$2,description=$3,delivery_class=$4,enabled=$5,policy=$6,
 version=$7,updated_at=$8 WHERE id=$1 AND version=$7::bigint-1`,
				rt.ID, rt.Name, rt.Description, rt.DeliveryClass, rt.Enabled, rt.Policy, rt.Version, rt.UpdatedAt)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return conflict("The route version changed. Reload it before updating.")
			}
			if in.Sources != nil {
				if _, err := tx.Exec(ctx, "DELETE FROM aib_route_sources WHERE route_id=$1", rt.ID); err != nil {
					return err
				}
				for _, b := range nextSources {
					if _, err := tx.Exec(ctx, `INSERT INTO aib_route_sources
 (id,route_id,source_kind,source_ref,emitter_mode,event_types,severities,filter,created_at)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
						b.ID, rt.ID, b.SourceKind, b.SourceRef, b.EmitterMode, b.EventTypes, b.Severities, b.Filter, b.CreatedAt); err != nil {
						return err
					}
				}
				rt.Sources = nextSources
			}
			if in.Targets != nil {
				ids := make([]string, 0, len(nextTargets))
				for _, target := range nextTargets {
					ids = append(ids, target.ID)
					if _, err := tx.Exec(ctx, `INSERT INTO aib_route_targets
 (id,route_id,target_kind,target_id,target_config,authorized_by,enabled,paused_auth,allowed_scopes,created_at,updated_at)
 VALUES($1,$2,$3,$4,$5,$6,$7,false,$8,$9,$10) ON CONFLICT(id) DO UPDATE SET
 target_config=EXCLUDED.target_config,authorized_by=EXCLUDED.authorized_by,enabled=EXCLUDED.enabled,
 paused_auth=false,allowed_scopes=EXCLUDED.allowed_scopes,updated_at=EXCLUDED.updated_at`,
						target.ID, rt.ID, target.TargetKind, target.TargetID, target.TargetConfig.Stored(),
						target.AuthorizedBy, target.Enabled, target.AllowedScopes, target.CreatedAt, target.UpdatedAt); err != nil {
						return err
					}
				}
				if _, err := tx.Exec(ctx, `WITH removed AS (
 DELETE FROM aib_route_targets WHERE route_id=$1 AND NOT(id=ANY($2)) RETURNING id
 ) UPDATE aib_event_deliveries SET status='failed',last_error='Route target removed.',updated_at=$3
 WHERE route_target_id IN (SELECT id FROM removed) AND status='pending'`, rt.ID, ids, rt.UpdatedAt); err != nil {
					return err
				}
				rt.Targets = nextTargets
			} else if in.Sources != nil || in.DeliveryClass != nil || in.Enabled != nil && *in.Enabled {
				// A route editor cannot widen or reactivate a previous approver grant
				// under another account's authority through a source-only edit.
				if _, err := tx.Exec(ctx, `UPDATE aib_route_targets SET authorized_by=$2,updated_at=$3
 WHERE route_id=$1 AND target_kind='in_app'`, rt.ID, a.UserID, rt.UpdatedAt); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return 0, nil, err
		}
		s.RefreshConsumerIndexAfterWrite(ctx)
		hooks.Names(ctx, &rt)
		return 200, map[string]any{"route": rt}, nil

	case "POST /api/v1/messages/routes/{id}/delete", "DELETE /api/v1/messages/routes/{id}":
		rt, err := s.LoadRoute(ctx, db, id)
		if err != nil {
			return 0, nil, err
		}
		if err := a.CheckScope(rt.Scope, rt.ProjectID); err != nil {
			return 0, nil, err
		}
		role := a.Role(rt.Scope, rt.OwnerID, rt.ProjectID)
		if role == "" {
			return 0, nil, missing()
		}
		if rt.ConfigVersion != 0 {
			return 0, nil, automationOnly()
		}
		if !(manageable(role) || editable(role) && rt.OwnerID == a.UserID) {
			return 0, nil, Forbidden()
		}
		if _, err := db.Exec(ctx, "DELETE FROM aib_message_routes WHERE id=$1", rt.ID); err != nil {
			return 0, nil, err
		}
		s.RefreshConsumerIndexAfterWrite(ctx)
		return 200, map[string]bool{"ok": true}, nil

	case "GET /api/v1/messages/topology":
		return s.topology(ctx, a, r.Query.Get("scope"), r.Query.Get("projectId"), hooks.Names)
	}
	return 0, nil, missing()
}

func (s *Store) topology(ctx context.Context, a Actor, scopeParam, projectID string, names func(context.Context, *MessageRoute)) (int, any, error) {
	db := s.Pool
	scope, err := MessageScope(scopeParam, projectID)
	if err != nil {
		return 0, nil, err
	}
	if err := a.CheckScope(scope, projectID); err != nil {
		return 0, nil, err
	}
	if a.Role(scope, a.UserID, projectID) == "" {
		return 0, nil, Forbidden()
	}
	rows, err := db.Query(ctx, `SELECT id,scope,project_id,owner_id,name,description,delivery_class,enabled,policy,version,created_at,updated_at
 FROM aib_message_routes WHERE project_id=$1 AND scope=$3 AND ($3<>'personal' OR owner_id=$2) ORDER BY created_at DESC,id`, projectID, a.UserID, scope)
	if err != nil {
		return 0, nil, err
	}
	routes, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (MessageRoute, error) {
		var rt MessageRoute
		err := row.Scan(&rt.ID, &rt.Scope, &rt.ProjectID, &rt.OwnerID, &rt.Name, &rt.Description, &rt.DeliveryClass, &rt.Enabled, &rt.Policy, &rt.Version, &rt.CreatedAt, &rt.UpdatedAt)
		return rt, err
	})
	if err != nil {
		return 0, nil, err
	}
	if routes == nil {
		routes = []MessageRoute{}
	}
	for i := range routes {
		routes[i].Sources, err = s.LoadRouteSources(ctx, db, routes[i].ID)
		if err != nil {
			return 0, nil, err
		}
		routes[i].Targets, err = s.LoadRouteTargets(ctx, db, routes[i].ID)
		if err != nil {
			return 0, nil, err
		}
		names(ctx, &routes[i])
	}

	// Show direct subscriptions alongside managed routes.
	subRows, err := db.Query(ctx, `SELECT b.id,b.source_id,s.name,b.target_kind,b.target_id,b.enabled,b.paused_auth
 FROM aib_event_subscriptions b
 JOIN aib_event_sources s ON s.id = b.source_id
 WHERE s.deleted_at IS NULL AND s.project_id=$1 AND s.scope=$3 AND ($3<>'personal' OR s.owner_id=$2)
 ORDER BY b.created_at DESC,b.id`, projectID, a.UserID, scope)
	if err != nil {
		return 0, nil, err
	}
	legacyEdges, err := pgx.CollectRows(subRows, func(row pgx.CollectableRow) (TopologyLegacyEdge, error) {
		var e TopologyLegacyEdge
		var paused bool
		err := row.Scan(&e.SubscriptionID, &e.SourceID, &e.SourceName, &e.TargetKind, &e.TargetID, &e.Enabled, &paused)
		e.Status = "active"
		if paused {
			e.Status = "paused_auth"
		}
		return e, err
	})
	if err != nil {
		return 0, nil, err
	}
	if legacyEdges == nil {
		legacyEdges = []TopologyLegacyEdge{}
	}
	if len(legacyEdges) > 0 {
		route := MessageRoute{Targets: make([]RouteTargetBinding, len(legacyEdges))}
		for i, edge := range legacyEdges {
			route.Targets[i] = RouteTargetBinding{TargetKind: edge.TargetKind, TargetID: edge.TargetID}
		}
		names(ctx, &route)
		for i, target := range route.Targets {
			legacyEdges[i].TargetName = target.TargetName
		}
	}

	return 200, map[string]any{
		"routes":      routes,
		"legacyEdges": legacyEdges,
	}, nil
}

func (s *Store) routeSource(ctx context.Context, a Actor, route MessageRoute, in RouteSourceInput, hooks RouteHooks) (RouteSourceBinding, error) {
	if !ValidRouteSourceKind(in.SourceKind) || !ValidEmitterMode(in.EmitterMode) {
		return RouteSourceBinding{}, invalid("Unsupported route sourceKind or emitterMode.")
	}
	mode := in.EmitterMode
	if mode == "" {
		switch in.SourceKind {
		case "session", "project_sessions":
			mode = "lifecycle"
		default:
			mode = "stream"
		}
	}
	ref := strings.TrimSpace(in.SourceRef)
	switch in.SourceKind {
	case "event_source":
		if !safeID(ref) {
			return RouteSourceBinding{}, invalid("event_source binding requires a valid sourceRef.")
		}
		src, err := LoadSource(ctx, s.Pool, ref)
		if err != nil {
			return RouteSourceBinding{}, err
		}
		if src.Scope != route.Scope || src.ProjectID != route.ProjectID || a.Role(src.Scope, src.OwnerID, src.ProjectID) == "" ||
			src.OriginKind == "session" && !hooks.CanBindSession(src.OriginRef, route.ProjectID, "") {
			return RouteSourceBinding{}, Forbidden()
		}
	case "session":
		if !safeID(ref) {
			return RouteSourceBinding{}, invalid("session binding requires a valid session id.")
		}
		if !hooks.CanBindSession(ref, route.ProjectID, route.Scope) {
			return RouteSourceBinding{}, Forbidden()
		}
	case "resident_agent":
		if !hooks.SourceVisible(in.SourceKind, ref, route) {
			return RouteSourceBinding{}, Forbidden()
		}
	case "system_health":
		if ref == "" {
			ref = "platform"
		}
		if route.Scope != "system" || ref != "platform" {
			return RouteSourceBinding{}, invalid("system_health requires system scope and platform sourceRef.")
		}
	case "project_health":
		if ref == "" {
			ref = route.ProjectID
		}
		if route.Scope != "project" || ref != route.ProjectID {
			return RouteSourceBinding{}, invalid("project_health requires the route's project.")
		}
	case "machine", "device":
		if !hooks.SourceVisible(in.SourceKind, ref, route) {
			return RouteSourceBinding{}, Forbidden()
		}
	case "project_sessions":
		if route.Scope == "system" {
			return RouteSourceBinding{}, invalid("Use a system session or resident agent source.")
		}
		if ref == "" {
			ref = route.ProjectID
		}
		if ref != route.ProjectID {
			return RouteSourceBinding{}, Forbidden()
		}
	case "table", "script":
		if !safeID(ref) {
			return RouteSourceBinding{}, invalid(in.SourceKind + " binding requires a valid " + in.SourceKind + " id.")
		}
		asset, err := hooks.SourceAsset(ctx, in.SourceKind, ref)
		if err != nil {
			return RouteSourceBinding{}, err
		}
		if route.Scope != asset.Scope || route.ProjectID != asset.Project || a.Role(asset.Scope, asset.Owner, asset.Project) == "" {
			return RouteSourceBinding{}, Forbidden()
		}
	}
	severities := []string{}
	for _, severity := range in.Severities {
		if severity == "" || !ValidEventSeverity(severity) {
			return RouteSourceBinding{}, invalid("Severity filters accept warning, error and critical.")
		}
		if !slices.Contains(severities, severity) {
			severities = append(severities, severity)
		}
	}
	var types []string
	for _, t := range in.EventTypes {
		t = strings.TrimSpace(t)
		if t != "" && bounded(t, 120) && !slices.Contains(types, t) {
			types = append(types, t)
		}
	}
	if types == nil {
		types = []string{}
	}
	id, err := newID("rsrc_")
	if err != nil {
		return RouteSourceBinding{}, err
	}
	return RouteSourceBinding{
		ID:          id,
		RouteID:     route.ID,
		SourceKind:  in.SourceKind,
		SourceRef:   ref,
		EmitterMode: mode,
		EventTypes:  types,
		Severities:  severities,
		Filter:      in.Filter,
		CreatedAt:   s.now(),
	}, nil
}

func (s *Store) routeTarget(ctx context.Context, a Actor, route MessageRoute, in RouteTargetInput, hooks RouteHooks) (RouteTargetBinding, error) {
	if !ValidRouteTargetKind(in.TargetKind) {
		return RouteTargetBinding{}, invalid("Unsupported route targetKind.")
	}
	targetID := strings.TrimSpace(in.TargetID)
	if in.TargetKind == "in_app" {
		if targetID == "" {
			targetID = a.UserID
		}
		if targetID != "project_editors" && !hooks.UserExists(targetID) {
			return RouteTargetBinding{}, invalid("Invalid in_app target user.")
		}
		if targetID == "project_editors" && route.ProjectID == "" {
			return RouteTargetBinding{}, invalid("project_editors target requires a project-scoped route.")
		}
		if targetID != a.UserID && targetID != "project_editors" {
			if route.ProjectID == "" || !hooks.ProjectMember(targetID, route.ProjectID) {
				return RouteTargetBinding{}, Forbidden()
			}
		}
	} else {
		if !safeID(targetID) {
			return RouteTargetBinding{}, invalid("Route target requires a valid targetId.")
		}
		if err := a.authorizeSubscriptionModule(in.TargetKind); err != nil {
			return RouteTargetBinding{}, err
		}
		syntheticSrc := EventSource{Scope: route.Scope, ProjectID: route.ProjectID, OwnerID: route.OwnerID}
		syntheticSub := EventSubscription{
			TargetKind:   in.TargetKind,
			TargetID:     targetID,
			AuthorizedBy: a.UserID,
		}
		if _, err := hooks.Target(ctx, syntheticSrc, syntheticSub); err != nil {
			return RouteTargetBinding{}, err
		}
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	var cfg TargetConfig
	if in.TargetConfig != nil {
		cfg = in.TargetConfig.Wire()
	}
	assignField(&cfg.WriteMode, in.TableMode)
	assignField(&cfg.UniqueCol, in.UpsertKeyColumn)
	assignField(&cfg.RawPayloadCol, in.RawPayloadCol)
	assignField(&cfg.Mappings, in.ColumnMappings)
	assignField(&cfg.Template, in.MessageTemplate)
	assignField(&cfg.To, in.To)
	id, err := newID("rtgt_")
	if err != nil {
		return RouteTargetBinding{}, err
	}
	now := s.now()
	return RouteTargetBinding{
		ID:            id,
		RouteID:       route.ID,
		TargetKind:    in.TargetKind,
		TargetID:      targetID,
		Enabled:       enabled,
		Status:        "active",
		TargetConfig:  cfg,
		AuthorizedBy:  a.UserID,
		AllowedScopes: a.Scopes,
		CreatedAt:     now,
		UpdatedAt:     now,
	}, nil
}

func (s *Store) routeBindings(ctx context.Context, a Actor, rt MessageRoute, in MessageRouteInput, hooks RouteHooks) ([]RouteSourceBinding, []RouteTargetBinding, error) {
	var sources []RouteSourceBinding
	var targets []RouteTargetBinding
	if in.Sources != nil {
		sources = make([]RouteSourceBinding, 0, len(*in.Sources))
		for _, input := range *in.Sources {
			binding, err := s.routeSource(ctx, a, rt, input, hooks)
			if err != nil {
				return nil, nil, err
			}
			sources = append(sources, binding)
		}
	}
	if in.Targets != nil {
		targets = make([]RouteTargetBinding, 0, len(*in.Targets))
		for _, input := range *in.Targets {
			if input.TargetKind == "protocol" {
				return nil, nil, automationOnly()
			}
			binding, err := s.routeTarget(ctx, a, rt, input, hooks)
			if err != nil {
				return nil, nil, err
			}
			targets = append(targets, binding)
		}
	}
	return sources, targets, nil
}
