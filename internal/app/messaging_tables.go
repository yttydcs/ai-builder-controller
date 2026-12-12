package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/ai-builder/controller/internal/api/controlhttp"
	"github.com/ai-builder/controller/internal/capabilities/messaging"
	"github.com/ai-builder/controller/internal/capabilities/tables"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control/identity"
	"github.com/jackc/pgx/v5"
)

func (a *App) messageTableActor(ctx context.Context, user, scope, project, id string) (tables.Actor, error) {
	roles, err := a.roles(ctx, user)
	if err != nil {
		return tables.Actor{}, err
	}
	result := tables.Actor{UserID: user, Roles: roles, RuntimeProject: &project}
	if scope == "system" {
		account, err := a.control.Identity.User(ctx, user)
		if err != nil {
			return tables.Actor{}, err
		}
		if !account.IsSiteAdmin {
			return tables.Actor{}, messagingDenied()
		}
		result.SystemRouteTableID = id
	}
	return result, nil
}

func (m *messagePorts) deliverTable(ctx context.Context, in messaging.DeliveryInput, complete func(pgx.Tx, string) error) error {
	db := m.app.tableStore
	if db == nil {
		return unavailable()
	}
	e, sub := in.Event, in.Subscription
	actor, err := m.app.messageTableActor(ctx, sub.AuthorizedBy, in.Source.Scope, in.Source.ProjectID, sub.TargetID)
	if err != nil {
		return err
	}
	actor.MessageCause = tables.EventCause{ID: e.ID, RootEventID: e.RootEventID, HopCount: e.HopCount}
	actor.MessageScopes = contract.IntersectModuleScopes(contract.IntersectModuleScopes(e.AllowedScopes, sub.AllowedScopes), in.Delivery.AllowedScopes)
	rows := tables.TableRowsInput{KeyColumn: sub.UniqueCol}
	rows.BeforeWrite = func(tx pgx.Tx, t *tables.TableSummary, rows *tables.TableRowsInput) error {
		if err := lockMessageTableAccess(ctx, tx, actor.UserID, t); err != nil {
			return err
		}
		return eventRowInputs(ctx, tx, actor, t, sub, e, rows)
	}
	rows.Receipt = func(tx pgx.Tx, ids []string) error {
		if len(ids) != 1 {
			return errors.New("expected one row for the event receipt")
		}
		return complete(tx, ids[0])
	}
	_, _, err = db.WriteRows(ctx, actor, sub.TargetID, sub.WriteMode, rows)
	return err
}

func (m *messagePorts) snapshotTable(req *http.Request, actor controlhttp.Actor, pat identity.PAT, in messaging.MessageBatchInput) (string, []messaging.MessageWorkItem, error) {
	db := m.app.tableStore
	if db == nil {
		return "", nil, unavailable()
	}
	cfg := in.SourceConfig
	if cfg.Limit == 0 {
		cfg.Limit = messaging.MessageRunItemLimit
	}
	if !contract.EntityID(in.SourceRef).Valid() || cfg.ViewID != "" && cfg.ViewID != "default" || cfg.Limit < 1 || cfg.Limit > messaging.MessageRunItemLimit || len(cfg.RowIDs) > cfg.Limit {
		return "", nil, contract.NewProblem(400, "INVALID_ARGUMENT", "Choose a bounded table row snapshot.")
	}
	ctx := req.Context()
	a, err := m.app.messageTableActor(ctx, actor.Principal.UserID, in.Scope, in.ProjectID, in.SourceRef)
	if err != nil {
		return "", nil, err
	}
	if !tokenScope(actor, pat, in.Scope, in.ProjectID) {
		return "", nil, messagingDenied()
	}
	if actor.PAT {
		a.Token = &tables.TokenScope{Mode: pat.Mode, AllScopes: pat.AllScopes, ProjectIDs: pat.ProjectIDs, IncludeGlobal: pat.IncludeGlobal, AllowDelete: pat.AllowDelete}
	}
	items := []messaging.MessageWorkItem{}
	table, err := db.ReadSnapshotRows(ctx, in.SourceRef, cfg.RowIDs, cfg.Limit, func(t tables.TableSummary) error {
		if t.Scope != in.Scope || t.ProjectID != in.ProjectID {
			return messagingDenied()
		}
		level := "read"
		if in.WritebackConfig.Enabled {
			level = "rows"
		}
		if err := a.Authorize(t, level); err != nil {
			return err
		}
		return validateMessageWriteback(t, in.WritebackConfig)
	}, func(row tables.SnapshotRow) error {
		raw, err := json.Marshal(map[string]any{"rowId": row.ID, "version": row.Version, "cells": row.Cells})
		if err != nil {
			return err
		}
		if len(raw) > 256<<10 {
			return contract.NewProblem(413, "BODY_TOO_LARGE", "A row snapshot must fit within 256 KiB.")
		}
		items = append(items, messaging.MessageWorkItem{ItemKey: row.ID, InputVersion: row.Version, InputSnapshot: raw})
		return nil
	})
	if err != nil {
		return "", nil, err
	}
	if len(cfg.RowIDs) > 0 && len(items) != len(cfg.RowIDs) {
		return "", nil, contract.NewProblem(404, "NOT_FOUND", "A selected table row no longer exists.")
	}
	return table.Name, items, nil
}

func validateMessageWriteback(t tables.TableSummary, config messaging.MessageWritebackConfig) error {
	if !config.Enabled {
		return nil
	}
	seen := map[string]bool{}
	for _, id := range []string{config.StatusColumnID, config.OutputColumnID, config.ErrorColumnID} {
		if id == "" {
			continue
		}
		i := slices.IndexFunc(t.Columns, func(c tables.TableColumn) bool { return c.ID == id })
		if i < 0 || seen[id] {
			return tableMappingInvalid("Writeback requires distinct column IDs from the source table.")
		}
		col := t.Columns[i]
		switch col.Type {
		case "primary_text", "text", "long_text", "single_select", "json":
		default:
			return tableMappingInvalid("Writeback columns must accept text, JSON or a single select value.")
		}
		seen[id] = true
	}
	if len(seen) == 0 {
		return tableMappingInvalid("Specify at least one writeback column.")
	}
	return nil
}

func eventRowInputs(ctx context.Context, tx pgx.Tx, a tables.Actor, t *tables.TableSummary, sub messaging.EventSubscription, e messaging.PlatformEvent, in *tables.TableRowsInput) error {
	fields := messaging.EventFieldsMap(e)
	cells := map[string]any{}
	for _, m := range sub.Mappings {
		i, err := t.Column(m.ColumnID)
		if err != nil {
			return err
		}
		col := t.Columns[i]
		value, ok := messaging.EventPath(fields, m.JSONPath)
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

func eventRelationIDs(ctx context.Context, tx pgx.Tx, a tables.Actor, col tables.TableColumn, key string, value any) ([]string, error) {
	if col.Type != "relation" {
		return nil, tableMappingInvalid("Relation key mapping requires a relation column.")
	}
	target, err := tables.LoadTable(ctx, tx, col.Config.TargetTableID, false)
	if err != nil {
		return nil, err
	}
	if err = a.Authorize(target, "read"); err != nil {
		return nil, err
	}
	target.Columns, err = tables.LoadTableColumns(ctx, tx, target.ID)
	if err != nil {
		return nil, err
	}
	i, err := target.Column(key)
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
		normalized, err := tables.NormalizeTableCell(&match, v, false)
		if err != nil {
			return nil, err
		}
		var id string
		if match.Unique {
			unique, err := tables.MatchesTableUnique(match, normalized)
			if err != nil {
				return nil, err
			}
			id, err = tables.FindUniqueRow(ctx, tx, target.ID, match.ID, unique)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, tableMappingInvalid("A mapped relation key did not match a row.")
			}
			if err != nil {
				return nil, err
			}
		} else {
			raw, err := json.Marshal(normalized)
			if err != nil {
				return nil, err
			}
			matches, err := tables.FindRelationRows(ctx, tx, target.ID, match.ID, raw)
			if err != nil {
				return nil, err
			}
			if len(matches) != 1 {
				return nil, tableMappingInvalid("A mapped relation key must match exactly one row.")
			}
			id = matches[0]
		}
		ids = append(ids, id)
	}
	return ids, nil
}
func tableMappingInvalid(message string) error {
	return contract.NewProblem(400, "INVALID_ARGUMENT", message)
}

func (m *messagePorts) writeBackItem(ctx context.Context, run messaging.MessageBatchRun, item messaging.MessageWorkItem) error {
	db := m.app.tableStore
	if db == nil {
		return unavailable()
	}
	cfg := run.WritebackConfig
	actor, err := m.app.messageTableActor(ctx, run.OwnerID, run.Scope, run.ProjectID, run.SourceRef)
	if err != nil {
		return err
	}
	actor.MessageScopes = run.AllowedScopes
	cells := map[string]any{}
	for col, value := range map[string]string{
		cfg.StatusColumnID: item.Status, cfg.OutputColumnID: item.OutputSummary, cfg.ErrorColumnID: item.LastError,
	} {
		if col != "" {
			cells[col] = value
		}
	}
	input := tables.TableRowsInput{Patches: []map[string]any{{"rowId": item.ItemKey, "expectedVersion": json.Number(fmt.Sprint(item.InputVersion)), "cells": cells}}}
	input.BeforeWrite = func(tx pgx.Tx, t *tables.TableSummary, _ *tables.TableRowsInput) error {
		if t.Scope != run.Scope || t.ProjectID != run.ProjectID {
			return messagingDenied()
		}
		if err := lockMessageTableAccess(ctx, tx, actor.UserID, t); err != nil {
			return err
		}
		if err := messaging.LockRunningItem(ctx, tx, run.ID, item); err != nil {
			return err
		}
		if err := validateMessageWriteback(*t, cfg); err != nil {
			return err
		}
		version, err := tables.ReadRowVersion(ctx, tx, t.ID, item.ItemKey)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && version != item.InputVersion {
			return contract.NewProblem(409, "ROW_CHANGED", "The source row changed after the batch snapshot.")
		}
		return err
	}
	item.WritebackStatus = "succeeded"
	input.Receipt = func(tx pgx.Tx, _ []string) error { return m.store.FinishMessageItem(ctx, tx, item) }
	_, _, err = db.WriteRows(ctx, actor, run.SourceRef, "patch", input)
	return err
}

func (a *App) emitTableMessageChange(ctx context.Context, tx pgx.Tx, t tables.TableSummary, actor tables.Actor, writers []tables.Actor) error {
	if a.messageStore == nil || !a.messageStore.HasScopedConsumer(t.Scope, "table", t.ID, t.ProjectID, t.OwnerID, "table.rows.changed") {
		return nil
	}
	if t.CollabNotice == nil || !strings.HasPrefix(t.CollabNotice.Kind, "rows_") || len(t.CollabNotice.RowIDs) == 0 {
		return nil
	}
	scopes := tableMessageScopes(actor)
	origin := actor
	// Coalesced PATCH requests share a revision. Use the intersection of all
	// successful writers' automation scopes and retain the greatest hop count.
	for _, writer := range writers {
		scopes = contract.IntersectModuleScopes(scopes, tableMessageScopes(writer))
		if writer.SessionID != "" && (origin.SessionID == "" || writer.SessionHop > origin.SessionHop) {
			origin = writer
		}
	}
	if !contract.AllowsModule(scopes, "messages") {
		return nil
	}
	root, cause, hop := "", "", 0
	if actor.MessageCause.ID != "" {
		root, cause, hop = actor.MessageCause.RootEventID, actor.MessageCause.ID, actor.MessageCause.HopCount+1
	} else if origin.SessionID != "" {
		root, hop = origin.SessionRoot, origin.SessionHop
	}
	now := t.UpdatedAt
	src, err := messaging.EnsureAssetMessageSource(ctx, tx, t.Scope, t.ProjectID, t.OwnerID, "table", t.ID, t.Name, "change", now)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(map[string]any{"tableId": t.ID, "revision": t.Revision,
		"operation": strings.TrimPrefix(t.CollabNotice.Kind, "rows_"), "rowIds": t.CollabNotice.RowIDs, "columnIds": t.CollabNotice.ColIDs})
	if err != nil {
		return err
	}
	_, _, err = a.messageStore.EmitEventTx(ctx, tx, src, messaging.EventInput{Summary: t.Name + " rows changed", EventType: "table.rows.changed",
		DedupKey: fmt.Sprintf("table:%s:%d", t.ID, t.Revision), Payload: payload, SubjectKind: "table", SubjectID: t.ID,
		CausationID: cause, AllowedScopes: scopes}, hop, root, now)
	return err
}

func tableMessageScopes(actor tables.Actor) []string {
	scopes := contract.IntersectModuleScopes(actor.MessageScopes, actor.SessionScopes)
	if actor.Token != nil {
		scopes = contract.IntersectModuleScopes(scopes, actor.Token.Scopes)
	}
	return scopes
}

func lockMessageTableAccess(ctx context.Context, tx pgx.Tx, user string, t *tables.TableSummary) error {
	if t.Scope != "project" {
		return nil
	}
	var role string
	err := tx.QueryRow(ctx, `SELECT role FROM aib_cp_project_members WHERE project_id=$1 AND user_id=$2 FOR SHARE`, t.ProjectID, user).Scan(&role)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && role == "viewer" {
		return messagingDenied()
	}
	return err
}
