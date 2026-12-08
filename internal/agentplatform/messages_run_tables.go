package agentplatform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
)

func (s *Server) snapshotMessageTable(ctx context.Context, a moduleIdentity, in messageBatchInput) (string, []MessageWorkItem, error) {
	if s.tables == nil {
		return "", nil, tablesUnconfigured()
	}
	if !safeID(in.SourceRef) {
		return "", nil, invalid("table_view requires a valid table sourceRef.")
	}
	if in.SourceConfig.ViewID != "" && in.SourceConfig.ViewID != "default" {
		return "", nil, invalid("This table has no saved view with that viewId. Use the default view or provide rowIds.")
	}
	c := in.SourceConfig
	if c.Limit == 0 {
		c.Limit = messageRunItemLimit
	}
	if c.Limit < 1 || c.Limit > messageRunItemLimit || len(c.RowIDs) > c.Limit {
		return "", nil, invalid("A table snapshot supports at most 500 rows. limit must cover the supplied rowIds.")
	}
	keys := map[string]bool{}
	for _, row := range c.RowIDs {
		if !safeID(row) || keys[row] {
			return "", nil, invalid("rowIds must contain distinct valid table row ids.")
		}
		keys[row] = true
	}
	actor := s.messageTableActor(a.userID, in.Scope, in.ProjectID, in.SourceRef)
	actor.token = a.token
	var name string
	items := []MessageWorkItem{}
	err := pgx.BeginTxFunc(ctx, s.tables.pg, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		t, err := loadTableWithColumns(ctx, tx, in.SourceRef, false)
		if err != nil {
			return err
		}
		if t.Scope != in.Scope {
			return messageForbidden()
		}
		level := "read"
		if in.WritebackConfig.Enabled {
			level = "rows"
		}
		if err := actor.authorize(t, level); err != nil {
			return err
		}
		if err := validateMessageWriteback(t, in.WritebackConfig); err != nil {
			return err
		}
		name = t.Name
		rows, err := tx.Query(ctx, `SELECT row_id,version,cells FROM aib_data_rows
 WHERE table_id=$1 AND (NOT $2 OR row_id=ANY($3)) ORDER BY row_seq LIMIT $4`, t.ID, len(c.RowIDs) > 0, c.RowIDs, c.Limit)
		if err != nil {
			return err
		}
		items, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (MessageWorkItem, error) {
			var item MessageWorkItem
			var cells json.RawMessage
			if err := row.Scan(&item.ItemKey, &item.inputVersion, &cells); err != nil {
				return item, err
			}
			item.InputSnapshot, err = json.Marshal(map[string]any{"rowId": item.ItemKey, "version": item.inputVersion, "cells": cells})
			if len(item.InputSnapshot) > 256<<10 {
				return item, invalid("Each table row snapshot sent to a script must fit within 256 KiB.")
			}
			return item, err
		})
		if err == nil && len(c.RowIDs) > 0 && len(items) != len(c.RowIDs) {
			return invalid("One or more selected rows no longer exist in the table.")
		}
		return err
	})
	return name, items, err
}

func (s *Server) messageTableActor(user, scope, project, tableID string) tableActor {
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	st := &s.store.state
	a := tableActor{userID: user, roles: tableProjectRoles(st, user), runtimeProject: &project}
	if scope == "system" && isSiteAdmin(st, user) {
		a.systemRouteTableID = tableID
	}
	return a
}

func validateMessageWriteback(t TableSummary, config MessageWritebackConfig) error {
	if !config.Enabled {
		return nil
	}
	seen := map[string]bool{}
	for _, id := range []string{config.StatusColumnID, config.OutputColumnID, config.ErrorColumnID} {
		if id == "" {
			continue
		}
		i := slices.IndexFunc(t.Columns, func(c TableColumn) bool { return c.ID == id })
		if i < 0 || seen[id] {
			return invalid("Writeback requires distinct column IDs from the source table.")
		}
		col := t.Columns[i]
		switch col.Type {
		case "primary_text", "text", "long_text", "single_select", "json":
		default:
			return invalid("Writeback columns must accept text, JSON or a single select value.")
		}
		seen[id] = true
	}
	if len(seen) == 0 {
		return invalid("Specify at least one writeback column.")
	}
	return nil
}

func (s *Server) writeBackMessageItem(ctx context.Context, run MessageBatchRun, item MessageWorkItem) error {
	if s.tables == nil {
		return tablesUnconfigured()
	}
	cfg := run.WritebackConfig
	actor := s.messageTableActor(run.OwnerID, run.Scope, run.ProjectID, run.SourceRef)
	actor.messageScopes = run.allowedScopes
	cells := map[string]any{}
	for col, value := range map[string]string{
		cfg.StatusColumnID: item.Status, cfg.OutputColumnID: item.OutputSummary, cfg.ErrorColumnID: item.LastError,
	} {
		if col != "" {
			cells[col] = value
		}
	}
	input := tableRowsInput{Patches: []map[string]any{{"rowId": item.ItemKey, "expectedVersion": json.Number(fmt.Sprint(item.inputVersion)), "cells": cells}}}
	input.beforeWrite = func(tx pgx.Tx, t *TableSummary, _ *tableRowsInput) error {
		if t.Scope != run.Scope {
			return messageForbidden()
		}
		var status string
		err := tx.QueryRow(ctx, `SELECT w.status FROM aib_runs r JOIN aib_work_items w ON w.run_id=r.id
 WHERE r.id=$1 AND w.id=$2 AND w.script_run_id=$3 FOR UPDATE OF r,w`, run.ID, item.ID, item.scriptRunID).Scan(&status)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && status != "running" {
			return errMessageItemChanged
		}
		if err != nil {
			return err
		}
		if err := validateMessageWriteback(*t, cfg); err != nil {
			return err
		}
		var version int64
		err = tx.QueryRow(ctx, "SELECT version FROM aib_data_rows WHERE table_id=$1 AND row_id=$2", t.ID, item.ItemKey).Scan(&version)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && version != item.inputVersion {
			return problem(409, "ROW_CHANGED", "The source row changed after the batch snapshot.")
		}
		return err
	}
	item.WritebackStatus = "succeeded"
	input.receipt = func(tx pgx.Tx, _ []string) error { return s.finishMessageItem(ctx, tx, item) }
	_, _, err := s.tables.writeRows(ctx, actor, run.SourceRef, "patch", input)
	return err
}

func (s *Server) emitTableMessageChange(ctx context.Context, tx pgx.Tx, t TableSummary, actor tableActor, patches []preparedTablePatch) error {
	if !s.messages.hasScopedConsumer(t.Scope, "table", t.ID, t.ProjectID, t.OwnerID, "table.rows.changed") {
		return nil
	}
	if t.collabNotice == nil || !strings.HasPrefix(t.collabNotice.Kind, "rows_") || len(t.collabNotice.RowIDs) == 0 {
		return nil
	}
	scopes := tableMessageScopes(actor)
	origin := actor.session
	// Coalesced PATCH requests share a revision. Use the intersection of all
	// successful writers' automation scopes and retain the greatest hop count.
	for _, patch := range patches {
		if patch.updated == 0 {
			continue
		}
		writer := patch.waiter.actor
		scopes = intersectModuleScopes(scopes, tableMessageScopes(writer))
		if writer.session != nil && (origin == nil || sessionMessageHop(writer.session) > sessionMessageHop(origin)) {
			origin = writer.session
		}
	}
	if !allowsModule(scopes, "messages") {
		return nil
	}
	root, cause, hop := "", "", 0
	if actor.messageCause.ID != "" {
		root, cause, hop = actor.messageCause.RootEventID, actor.messageCause.ID, actor.messageCause.HopCount+1
	} else if origin != nil {
		root, hop = origin.AutoRootEventID, sessionMessageHop(origin)
	}
	now := s.now()
	src, err := ensureAssetMessageSource(ctx, tx, t.Scope, t.ProjectID, t.OwnerID, "table", t.ID, t.Name, "change", now)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(map[string]any{"tableId": t.ID, "revision": t.Revision,
		"operation": strings.TrimPrefix(t.collabNotice.Kind, "rows_"), "rowIds": t.collabNotice.RowIDs, "columnIds": t.collabNotice.ColIDs})
	if err != nil {
		return err
	}
	_, _, err = s.emitEventTx(ctx, tx, src, eventEmitInput{Summary: t.Name + " rows changed", EventType: "table.rows.changed",
		DedupKey: fmt.Sprintf("table:%s:%d", t.ID, t.Revision), Payload: payload, subjectKind: "table", subjectID: t.ID,
		causationID: cause, allowedScopes: scopes}, hop, root, now)
	return err
}

func tableMessageScopes(actor tableActor) []string {
	scopes := intersectModuleScopes(actor.messageScopes, sessionAutomationScopes(actor.session))
	if actor.token != nil {
		scopes = intersectModuleScopes(scopes, actor.token.Scopes)
	}
	return scopes
}
