package agentplatform

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
)

type eventSubscriptionInput struct {
	Name            *string                    `json:"name"`
	TargetKind      string                     `json:"targetKind"`
	TargetID        string                     `json:"targetId"`
	Enabled         *bool                      `json:"enabled"`
	Filter          *EventFilterConfig         `json:"filter"`
	TableMode       *string                    `json:"tableMode"`
	UpsertKeyColumn *string                    `json:"upsertKeyColumn"`
	ColumnMappings  *[]EventTableColumnMapping `json:"columnMappings"`
	MessageTemplate *string                    `json:"messageTemplate"`
	TargetConfig    *eventTargetSettings       `json:"targetConfig"`
}

func authorizeSubscriptionModule(a moduleIdentity, target string) error {
	switch target {
	case "session", "resident_agent":
		if a.token != nil || a.run != nil || a.allowedScopes() != nil {
			return problem(403, "SESSION_SUBSCRIPTION_OWNER_REQUIRED", "Authorize session subscriptions from a personal account or its session runtime.")
		}
	case "table":
		if !allowsModule(a.allowedScopes(), "tables") {
			return runtimeModuleDenied()
		}
	case "script":
		if !allowsModule(a.allowedScopes(), "scripts") {
			return runtimeModuleDenied()
		}
	case "channel":
		if !allowsModule(a.allowedScopes(), "messages") {
			return runtimeModuleDenied()
		}
	}
	return nil
}

func (s *Server) changeSubscription(ctx context.Context, a moduleIdentity, src EventSource, sub EventSubscription, raw []byte, remove bool) (int, any, error) {
	db := s.messages.pg
	s.store.mu.Lock()
	snapshot, err := cloneState(s.store.state)
	s.store.mu.Unlock()
	if err != nil {
		return 0, nil, err
	}
	st := &snapshot
	role := a.messageRole(st, src.Scope, src.OwnerID, src.ProjectID)
	if !editable(role) {
		return 0, nil, messageForbidden()
	}
	if sub.ID != "" {
		current, err := loadSubscription(ctx, db, sub.ID)
		if err != nil {
			return 0, nil, err
		}
		sub = current
		if sub.authorizedBy != a.userID && !manageable(role) {
			return 0, nil, messageForbidden()
		}
		if err := authorizeSubscriptionModule(a, sub.TargetKind); err != nil {
			return 0, nil, err
		}
	}
	if remove {
		_, err := db.Exec(ctx, "DELETE FROM aib_event_subscriptions WHERE id=$1", sub.ID)
		if err == nil {
			s.messages.refreshConsumerIndexAfterWrite(ctx)
		}
		return 200, map[string]bool{"ok": true}, err
	}
	var in eventSubscriptionInput
	if err := decodeBody(raw, &in); err != nil {
		return 0, nil, err
	}
	create := sub.ID == ""
	if create {
		id, err := newID("sub_")
		if err != nil {
			return 0, nil, err
		}
		sub = EventSubscription{ID: id, SourceID: src.ID, Enabled: true, Status: "active", TargetKind: in.TargetKind, TargetID: in.TargetID,
			CreatedAt: s.now(), scope: src.Scope, project: src.ProjectID, authorizedBy: a.userID}
	} else if in.TargetKind != "" && in.TargetKind != sub.TargetKind || in.TargetID != "" && in.TargetID != sub.TargetID {
		return 0, nil, invalid("Create a new subscription to select a different target.")
	}
	if err := authorizeSubscriptionModule(a, sub.TargetKind); err != nil {
		return 0, nil, err
	}
	sub.allowedScopes = intersectModuleScopes(sub.allowedScopes, a.allowedScopes())
	if in.TargetConfig != nil {
		sub.eventTargetConfig = in.TargetConfig.wire()
	}

	assignScriptField(&sub.Name, in.Name)
	assignScriptField(&sub.Enabled, in.Enabled)
	assignScriptField(&sub.Filter, in.Filter)
	assignScriptField(&sub.WriteMode, in.TableMode)
	assignScriptField(&sub.UniqueCol, in.UpsertKeyColumn)
	assignScriptField(&sub.Mappings, in.ColumnMappings)
	assignScriptField(&sub.Template, in.MessageTemplate)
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
			sub.authorizedBy = a.userID
		}
		name, err := s.subscriptionTarget(ctx, st, db, src, sub)
		if err != nil {
			return 0, nil, err
		}
		sub.TargetName, sub.Status = name, "active"
	} else if create {
		name, err := s.subscriptionTarget(ctx, st, db, src, sub)
		if err != nil {
			return 0, nil, err
		}
		sub.TargetName = name
	}
	sub.UpdatedAt = s.now()
	if create {
		err := insertSubscription(ctx, db, sub)
		if err == nil {
			s.messages.refreshConsumerIndexAfterWrite(ctx)
		}
		return 201, map[string]any{"subscription": sub}, err
	}
	_, err = db.Exec(ctx, `UPDATE aib_event_subscriptions SET name=$2,enabled=$3,filter=$4,target_config=$5,updated_at=$6,authorized_by=$7,paused_auth=$8,allowed_scopes=$9 WHERE id=$1`,
		sub.ID, sub.Name, sub.Enabled, sub.Filter, sub.eventTargetConfig.stored(), sub.UpdatedAt, sub.authorizedBy, sub.Status == "paused_auth", sub.allowedScopes)
	if err == nil {
		s.messages.refreshConsumerIndexAfterWrite(ctx)
	}
	return 200, map[string]any{"subscription": sub}, err
}

type messageTargetAsset struct {
	name, scope, owner, project, scriptAuthor string
	channel                                   MessageChannel
}

func (s *Server) loadMessageTargetAsset(ctx context.Context, db tableDB, sub EventSubscription) (messageTargetAsset, error) {
	switch sub.TargetKind {
	case "script":
		d, err := loadScript(ctx, db, sub.TargetID, false)
		return messageTargetAsset{name: d.Name, scope: d.Scope, owner: d.OwnerID, project: d.ProjectID, scriptAuthor: d.AuthorizedBy}, err
	case "table":
		if s.tables == nil {
			return messageTargetAsset{}, tablesUnconfigured()
		}
		t, err := loadTable(ctx, db, sub.TargetID, false)
		return messageTargetAsset{name: t.Name, scope: t.Scope, owner: t.OwnerID, project: t.ProjectID}, err
	case "channel":
		c, err := loadMessageChannel(ctx, db, sub.TargetID, false)
		return messageTargetAsset{name: c.Name, scope: c.Scope, owner: c.OwnerID, project: c.ProjectID, channel: c}, err
	case "session", "resident_agent":
		return messageTargetAsset{}, nil
	default:
		return messageTargetAsset{}, invalid("Choose session, resident agent, script, table or channel as the target.")
	}
}

func (s *Server) subscriptionTarget(ctx context.Context, st *state, db tableDB, src EventSource, sub EventSubscription) (string, error) {
	asset, err := s.loadMessageTargetAsset(ctx, db, sub)
	if err != nil {
		return "", err
	}
	return authorizeMessageTarget(st, src, sub, asset)
}

func authorizeMessageTarget(st *state, src EventSource, sub EventSubscription, asset messageTargetAsset) (string, error) {
	user := sub.authorizedBy
	a := moduleIdentity{userID: user, project: &src.ProjectID}
	if st.Users[user] == nil || !editable(a.messageRole(st, src.Scope, src.OwnerID, src.ProjectID)) {
		return "", messageForbidden()
	}
	canTarget := func(scope, owner, project string) bool {
		if src.Scope == "system" && scope == "project" {
			return editable(projectRole(st, user, project))
		}
		return scope == src.Scope && project == src.ProjectID && editable(a.messageRole(st, scope, owner, project))
	}
	switch sub.TargetKind {
	case "resident_agent":
		resident := st.ResidentAgents[sub.TargetID]
		if resident == nil {
			return "", missing()
		}
		if !canTarget(resident.Scope, resident.OwnerID, resident.ProjectID) {
			return "", messageForbidden()
		}
		return resident.Name, nil
	case "session":
		r := st.Sessions[sub.TargetID]
		if r == nil || !canTarget(sessionMessageScope(r), r.Session.OwnerID, r.Session.ProjectID) ||
			src.Scope != "system" && r.Session.OwnerID != user || r.Session.ArchivedAt != nil || r.WorktreeCleaned {
			return "", messageForbidden()
		}
		return r.Session.Title, nil
	case "script":
		if !canTarget(asset.scope, asset.owner, asset.project) ||
			asset.scope == "system" && !isSiteAdmin(st, asset.scriptAuthor) ||
			asset.project != "" && !editable(projectRole(st, asset.scriptAuthor, asset.project)) {
			return "", messageForbidden()
		}
	case "table":
		if !canTarget(asset.scope, asset.owner, asset.project) {
			return "", messageForbidden()
		}
	case "channel":
		if !asset.channel.Enabled || !asset.channel.OutboundEnabled || !canTarget(asset.scope, asset.owner, asset.project) {
			return "", messageForbidden()
		}
	}
	return asset.name, nil
}

func (s *Server) suspendMemberSubscriptions(ctx context.Context, project, user string) error {
	if s.messages == nil {
		return nil
	}
	_, err := s.messages.pg.Exec(ctx, `WITH suspended AS (
 UPDATE aib_event_subscriptions SET enabled=false,paused_auth=true,updated_at=$3 WHERE project_id=$1 AND authorized_by=$2 RETURNING id
 ), route_targets AS (
 UPDATE aib_route_targets t SET paused_auth=true,updated_at=$3 FROM aib_message_routes r
 WHERE t.route_id=r.id AND r.project_id=$1 AND t.authorized_by=$2 RETURNING t.id
 ) UPDATE aib_event_deliveries SET status='paused_auth',last_error='Project authorization was removed.',updated_at=$3
 WHERE (subscription_id IN (SELECT id FROM suspended) OR route_target_id IN (SELECT id FROM route_targets))
 AND status IN ('pending','delivering')`, project, user, s.now())
	if err != nil {
		return err
	}
	s.messages.refreshConsumerIndexAfterWrite(ctx)
	return nil
}

var standardEventColumns = []struct {
	name, kind, path string
	unique           bool
}{
	{"消息摘要", "primary_text", "summary", false},
	{"事件ID", "text", "eventId", true},
	{"来源", "single_select", "sourceName", false},
	{"发送方", "text", "sender", false},
	{"接收时间", "datetime", "createdAt", false},
	{"附件", "attachment", "attachments", false},
	{"原始报文", "json", "payload", false},
}

func (s *Server) createStandardMessageTable(ctx context.Context, a moduleIdentity, src EventSource) (int, any, error) {
	if err := authorizeSubscriptionModule(a, "table"); err != nil {
		return 0, nil, err
	}
	if s.tables == nil {
		return 0, nil, tablesUnconfigured()
	}
	id, err := newID("tbl_")
	if err != nil {
		return 0, nil, err
	}
	subID, err := newID("sub_")
	if err != nil {
		return 0, nil, err
	}
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	st := &s.store.state
	if !editable(a.messageRole(st, src.Scope, src.OwnerID, src.ProjectID)) {
		return 0, nil, messageForbidden()
	}
	actor := tableActor{userID: a.userID, roles: tableProjectRoles(st, a.userID), runtimeProject: a.project}
	name, _ := truncateRunes(src.Name, 160)
	input := tableCreateInput{Scope: src.Scope, ProjectID: src.ProjectID, Name: name}
	for _, c := range standardEventColumns {
		column := tableColumnInput{Name: &c.name, Type: &c.kind, Unique: &c.unique}
		if c.kind == "single_select" {
			column.Config = &tableColumnConfig{AllowAutoCreate: true}
		}
		input.Columns = append(input.Columns, column)
	}
	now := s.now()
	sub := EventSubscription{ID: subID, SourceID: src.ID, Name: "标准消息表", Enabled: true, Status: "active", TargetKind: "table", TargetID: id,
		CreatedAt: now, UpdatedAt: now, scope: src.Scope, project: src.ProjectID, authorizedBy: a.userID, allowedScopes: a.allowedScopes()}
	var table TableSummary
	err = pgx.BeginFunc(ctx, s.messages.pg, func(tx pgx.Tx) error {
		var err error
		table, err = s.tables.createTableTx(ctx, tx, actor, id, input)
		if err != nil {
			return err
		}
		sub.TargetName = table.Name
		sub.Mode, sub.WriteMode = "standard", "upsert"
		for i, c := range standardEventColumns {
			column := table.Columns[i]
			sub.Mappings = append(sub.Mappings, EventTableColumnMapping{ColumnID: column.ID, JSONPath: c.path})
			if c.unique {
				sub.UniqueCol = column.ID
			}
		}
		return insertSubscription(ctx, tx, sub)
	})
	if err == nil {
		s.messages.refreshConsumerIndexAfterWrite(ctx)
	}
	return 201, map[string]any{"table": table, "subscription": sub}, err
}

func eventRowInputs(ctx context.Context, tx pgx.Tx, a tableActor, t *TableSummary, sub EventSubscription, e PlatformEvent, in *tableRowsInput) error {
	fields := eventFieldsMap(e)
	cells := map[string]any{}
	for _, m := range sub.Mappings {
		i, err := t.column(m.ColumnID)
		if err != nil {
			return err
		}
		col := t.Columns[i]
		value, ok := eventPath(fields, m.JSONPath)
		if !ok && len(m.DefaultValue) != 0 {
			if err = json.Unmarshal(m.DefaultValue, &value); err != nil {
				return err
			}
			ok = true
		}
		if !ok {
			continue
		}
		if m.RelationKeyColumn != "" && value != nil {
			value, err = eventRelationIDs(ctx, tx, a, col, m.RelationKeyColumn, value)
			if err != nil {
				return err
			}
		}
		cells[col.ID] = value
	}
	if sub.RawPayloadCol != "" {
		cells[sub.RawPayloadCol] = fields["payload"]
	}
	if len(sub.Mappings) == 0 {
		cells[t.PrimaryColID] = e.Summary
	}
	in.Rows = []map[string]any{{"cells": cells}}
	return nil
}

func eventRelationIDs(ctx context.Context, tx pgx.Tx, a tableActor, col TableColumn, key string, value any) ([]string, error) {
	if col.Type != "relation" {
		return nil, invalid("Relation key mapping requires a relation column.")
	}
	target, err := loadTable(ctx, tx, col.Config.TargetTableID, false)
	if err != nil {
		return nil, err
	}
	if err = a.authorize(target, "read"); err != nil {
		return nil, err
	}
	target.Columns, err = loadTableColumns(ctx, tx, target.ID)
	if err != nil {
		return nil, err
	}
	i, err := target.column(key)
	if err != nil {
		return nil, err
	}
	match := target.Columns[i]
	vals, ok := value.([]any)
	if !ok {
		vals = []any{value}
	}
	ids := make([]string, 0, len(vals))
	for _, v := range vals {
		normalized, err := normalizeTableCell(&match, v, false)
		if err != nil {
			return nil, err
		}
		var id string
		if match.Unique {
			unique, err := matchesTableUnique(match, normalized)
			if err != nil {
				return nil, err
			}
			err = tx.QueryRow(ctx, "SELECT row_id FROM aib_data_unique_keys WHERE table_id=$1 AND col_id=$2 AND key_value=$3", target.ID, match.ID, unique).Scan(&id)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, invalid("A mapped relation key did not match a row.")
			}
			if err != nil {
				return nil, err
			}
		} else {
			raw, err := json.Marshal(normalized)
			if err != nil {
				return nil, err
			}
			rows, err := tx.Query(ctx, "SELECT row_id FROM aib_data_rows WHERE table_id=$1 AND cells->$2::text=$3::jsonb LIMIT 2", target.ID, match.ID, raw)
			if err != nil {
				return nil, err
			}
			matches, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				return nil, err
			}
			if len(matches) != 1 {
				return nil, invalid("A mapped relation key must match exactly one row.")
			}
			id = matches[0]
		}
		ids = append(ids, id)
	}
	return ids, nil
}

func renderEventTemplate(template string, e PlatformEvent) string {
	if template == "" {
		return e.Summary
	}
	fields := eventFieldsMap(e)
	var result strings.Builder
	for {
		head, rest, ok := strings.Cut(template, "{{")
		result.WriteString(head)
		if !ok {
			break
		}
		path, tail, ok := strings.Cut(rest, "}}")
		if !ok {
			result.WriteString("{{" + rest)
			break
		}
		if value, found := eventPath(fields, strings.TrimSpace(path)); found {
			if text, ok := value.(string); ok {
				result.WriteString(text)
			} else {
				raw, _ := json.Marshal(value)
				result.Write(raw)
			}
		}
		template = tail
	}
	return result.String()
}
