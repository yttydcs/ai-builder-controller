package agentplatform

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/mail"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type tableColumnInput struct {
	Name   *string            `json:"name,omitempty"`
	Type   *string            `json:"type,omitempty"`
	Ord    *int               `json:"ord,omitempty"`
	Unique *bool              `json:"unique,omitempty"`
	Config *tableColumnConfig `json:"config,omitempty"`
}

func tableSlotPrefix(kind string) (string, bool) {
	switch kind {
	case "primary_text", "text", "long_text", "url", "email":
		return "txt", true
	case "number":
		return "num", true
	case "boolean":
		return "bool", true
	case "single_select", "multi_select":
		return "kw", true
	case "date", "datetime":
		return "ts", true
	case "relation":
		return "rel", true
	case "json", "attachment", "image":
		return "has", true
	case "lookup":
		return "", true
	default:
		return "", false
	}
}

func updateTableColumn(t *TableSummary, c *TableColumn, input tableColumnInput) error {
	previous := c.Type
	previousWidth := c.Config.Width
	if input.Name != nil {
		c.Name = strings.TrimSpace(*input.Name)
	}
	if input.Type != nil {
		c.Type = *input.Type
	}
	if input.Ord != nil {
		c.Ord = *input.Ord
	}
	if input.Unique != nil {
		c.Unique = *input.Unique
	}
	if input.Config != nil {
		c.Config = *input.Config
		if c.Config.Width == 0 && previousWidth > 0 {
			c.Config.Width = previousWidth
		}
	}
	if c.Config.Width != 0 && (c.Config.Width < 60 || c.Config.Width > 1000) {
		return invalid("Column width must be between 60 and 1000 pixels.")
	}
	if !label(c.Name, 160) || c.Ord < 0 {
		return invalid("A column needs a name and a nonnegative ord.")
	}
	for _, other := range t.Columns {
		if other.ID != c.ID && (other.Name == c.Name || other.ID == c.Name || other.Name == c.ID) {
			return invalid("Column names must be distinct and cannot be another column ID.")
		}
	}
	prefix, ok := tableSlotPrefix(c.Type)
	if !ok || (c.ID == t.PrimaryColID) != (c.Type == "primary_text") {
		return invalid("Use a supported column type and preserve the primary text column.")
	}
	if c.Unique {
		switch c.Type {
		case "multi_select", "lookup", "relation", "attachment", "image", "json":
			return invalid("Unique constraints require a scalar column.")
		}
	}
	if previous != "" && previous != c.Type && input.Config == nil {
		c.Config = tableColumnConfig{}
	}
	if c.Type == "single_select" || c.Type == "multi_select" {
		ids, labels := map[string]bool{}, map[string]bool{}
		for i, option := range c.Config.Options {
			if !label(option.Label, 160) || labels[option.Label] {
				return invalid("Select option labels must be nonempty and unique.")
			}
			if option.ID == "" {
				id, err := newID("opt_")
				if err != nil {
					return err
				}
				option.ID = id
				c.Config.Options[i] = option
			}
			if !safeID(option.ID) || ids[option.ID] {
				return invalid("Select option IDs must be safe and unique.")
			}
			ids[option.ID], labels[option.Label] = true, true
		}
	}
	switch c.Type {
	case "relation":
		if c.Config.TargetTableID == "" || !tableIDs([]string{c.Config.TargetTableID}, "tbl_") {
			return invalid("A relation requires config.targetTableId.")
		}
	case "lookup":
		index, err := t.column(c.Config.RelationColID)
		if err != nil || t.Columns[index].Type != "relation" || c.Config.TargetColumnID == "" {
			return invalid("A lookup requires config.relationColId and config.targetColumnId.")
		}
		c.Config.RelationColID = t.Columns[index].ID
	}
	if c.Type == "primary_text" {
		c.ESSlot = "txt_0"
	} else if c.Type != previous {
		c.ESSlot = ""
		if prefix != "" {
			t.slots[prefix]++
			c.ESSlot = prefix + "_" + strconv.Itoa(t.slots[prefix])
		}
	}
	return nil
}

func checkTableColumnTarget(ctx context.Context, db tableDB, actor tableActor, t TableSummary, c *TableColumn) error {
	targetID := c.Config.TargetTableID
	if c.Type == "lookup" {
		i, _ := t.column(c.Config.RelationColID)
		targetID = t.Columns[i].Config.TargetTableID
	}
	if c.Type != "relation" && c.Type != "lookup" {
		return nil
	}
	target, err := loadTable(ctx, db, targetID, false)
	if err != nil {
		var api *apiError
		if !errors.As(err, &api) {
			return err
		}
	}
	if err != nil || !actor.canRead(target) {
		return tableTargetForbidden()
	}
	if c.Type == "lookup" {
		target.Columns, err = loadTableColumns(ctx, db, targetID)
		if err != nil {
			return err
		}
		i, err := target.column(c.Config.TargetColumnID)
		if err != nil {
			return err
		}
		if target.Columns[i].Type == "lookup" || target.Columns[i].Type == "relation" {
			return invalid("A one-hop lookup must target a stored non-relation column.")
		}
		c.Config.TargetColumnID = target.Columns[i].ID
	}
	return nil
}

func writeTableColumn(ctx context.Context, db tableDB, t string, c TableColumn) error {
	_, err := db.Exec(ctx, `INSERT INTO aib_data_columns(table_id,id,name,type,ord,unique_flag,es_slot,config)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT(table_id,id) DO UPDATE SET
		name=excluded.name,type=excluded.type,ord=excluded.ord,unique_flag=excluded.unique_flag,es_slot=excluded.es_slot,config=excluded.config`,
		t, c.ID, c.Name, c.Type, c.Ord, c.Unique, c.ESSlot, c.Config)
	return err
}

func tableTargetForbidden() error {
	return problem(403, "TARGET_TABLE_FORBIDDEN", "You cannot read the target table.")
}

func tableEmpty(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case string:
		return x == ""
	case []any:
		return len(x) == 0
	case []string:
		return len(x) == 0
	case map[string]any:
		return len(x) == 0
	default:
		return false
	}
}

func tableDate(kind string, value any) (time.Time, bool) {
	x, ok := value.(string)
	if !ok {
		return time.Time{}, false
	}
	layout := time.RFC3339Nano
	if kind == "date" {
		layout = time.DateOnly
	}
	stamp, err := time.Parse(layout, x)
	return stamp, err == nil
}

func tableStrings(value any) ([]string, bool) {
	switch values := value.(type) {
	case string:
		return []string{values}, true
	case []string:
		return values, true
	case []any:
		out := make([]string, 0, len(values))
		for _, item := range values {
			id, ok := item.(string)
			if ref, object := item.(map[string]any); object {
				id, ok = ref["id"].(string)
				if !ok || id == "" {
					id, ok = ref["url"].(string)
				}
			}
			if !ok {
				return nil, false
			}
			out = append(out, id)
		}
		return out, true
	default:
		return nil, false
	}
}

func tableSelection(c *TableColumn, value string, auto bool) (string, error) {
	for _, o := range c.Config.Options {
		if o.ID == value {
			return o.ID, nil
		}
	}
	for _, o := range c.Config.Options {
		if o.Label == value {
			return o.ID, nil
		}
	}
	if auto && c.Config.AllowAutoCreate && label(value, 160) {
		id, err := newID("opt_")
		if err != nil {
			return "", err
		}
		c.Config.Options = append(c.Config.Options, tableOption{ID: id, Label: value})
		return id, nil
	}
	return "", invalid("Unknown select option for column " + c.Name + ".")
}

func normalizeTableCell(c *TableColumn, value any, auto bool) (any, error) {
	if c.Type == "lookup" {
		return nil, invalid("Lookup cells are computed and cannot be written.")
	}
	if tableEmpty(value) {
		return nil, nil
	}
	switch c.Type {
	case "primary_text", "text", "long_text", "url", "email":
		s, ok := value.(string)
		if !ok || strings.ContainsRune(s, 0) {
			break
		}
		if c.Type == "url" {
			u, err := url.Parse(s)
			if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
				break
			}
		}
		if c.Type == "email" {
			addr, err := mail.ParseAddress(s)
			if err != nil || addr.Address != s {
				break
			}
		}
		return s, nil
	case "number":
		n, ok := value.(float64)
		if !ok {
			if nJSON, number := value.(json.Number); number {
				var err error
				n, err = nJSON.Float64()
				ok = err == nil
			}
		}
		if ok && !math.IsNaN(n) && !math.IsInf(n, 0) {
			if n == 0 {
				n = 0
			}
			return n, nil
		}
	case "boolean":
		if b, ok := value.(bool); ok {
			return b, nil
		}
	case "date", "datetime":
		if dt, ok := tableDate(c.Type, value); ok {
			if c.Type == "date" {
				return dt.Format(time.DateOnly), nil
			}
			return dt.UTC().Format(time.RFC3339Nano), nil
		}
	case "single_select":
		if s, ok := value.(string); ok {
			return tableSelection(c, s, auto)
		}
	case "multi_select", "relation", "attachment", "image":
		values, ok := tableStrings(value)
		if !ok {
			break
		}
		if c.Type == "image" && len(values) > 20 {
			return nil, invalid("Image cells accept at most 20 images.")
		}
		out := make([]string, 0, len(values))
		seen := make(map[string]bool, len(values))
		for _, id := range values {
			switch c.Type {
			case "multi_select":
				var err error
				id, err = tableSelection(c, id, auto)
				if err != nil {
					return nil, err
				}
			case "relation":
				if !tableIDs([]string{id}, "row_") {
					return nil, invalid("Relation cells require row IDs.")
				}
			case "attachment":
				if !safeID(id) || !(strings.HasPrefix(id, "asset_") || strings.HasPrefix(id, "resource_")) {
					return nil, invalid("Attachment cells require file IDs.")
				}
			case "image":
				isAsset := safeID(id) && (strings.HasPrefix(id, "asset_") || strings.HasPrefix(id, "resource_"))
				if !isAsset {
					if len(id) > 2048 || strings.ContainsRune(id, 0) {
						return nil, invalid("Image cells require file IDs or valid HTTP(S) image URLs.")
					}
					u, err := url.Parse(id)
					if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
						return nil, invalid("Image cells require file IDs or valid HTTP(S) image URLs.")
					}
				}
			}
			if !seen[id] {
				out = append(out, id)
				seen[id] = true
			}
		}
		return out, nil
	case "json":
		// PostgreSQL JSONB is the canonical representation of opaque JSON.
		return value, nil
	}
	return nil, invalid("Invalid " + c.Type + " value for column " + c.Name + ".")
}

func convertTableCell(old TableColumn, next *TableColumn, value any) (any, error) {
	if tableEmpty(value) {
		return nil, nil
	}
	if next.Type != old.Type {
		switch next.Type {
		case "text", "long_text", "email", "url":
			switch old.Type {
			case "single_select":
				for _, o := range old.Config.Options {
					if o.ID == value {
						value = o.Label
						break
					}
				}
			case "number", "boolean":
				raw, err := json.Marshal(value)
				if err != nil {
					return nil, err
				}
				value = string(raw)
			default:
				if _, ok := value.(string); !ok {
					raw, err := json.Marshal(value)
					if err != nil {
						return nil, err
					}
					value = string(raw)
				}
			}
		case "number":
			if s, ok := value.(string); ok {
				if n, err := strconv.ParseFloat(strings.TrimSpace(s), 64); err == nil {
					value = n
				}
			}
		case "boolean":
			if s, ok := value.(string); ok {
				if b, err := strconv.ParseBool(strings.TrimSpace(s)); err == nil {
					value = b
				}
			}
		case "datetime":
			if tm, ok := tableDate("date", value); ok {
				value = tm.Format(time.RFC3339Nano)
			}
		case "date":
			if tm, ok := tableDate("datetime", value); ok {
				value = tm.UTC().Format(time.DateOnly)
			}
		}
	}
	return normalizeTableCell(next, value, false)
}

func matchesTableUnique(c TableColumn, v any) (string, error) {
	if tableEmpty(v) {
		return "", nil
	}
	if c.Type == "number" {
		value, err := normalizeTableCell(&c, v, false)
		if err != nil {
			return "", err
		}
		v = value
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return digest(raw), nil
}

func schemaConflict(c TableColumn, rowID string) *apiError {
	return &apiError{status: 422, code: "COLUMN_TYPE_CONFLICT", message: "One or more cells are incompatible with the new column definition.", details: map[string]any{"columnId": c.ID, "rowId": rowID}}
}

func sortTableColumns(t *TableSummary) {
	slices.SortFunc(t.Columns, func(a, b TableColumn) int {
		if a.Ord != b.Ord {
			if a.Ord < b.Ord {
				return -1
			}
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
}

func (d *tableStore) modifyColumn(ctx context.Context, actor tableActor, id, colID string, input tableColumnInput, remove bool) (int, any, error) {
	return d.mutate(ctx, id, actor, "schema", func(tx pgx.Tx, t *TableSummary) (int, any, error) {
		var old, c TableColumn
		var i int
		if colID == "" {
			newCol, err := newID("col_")
			if err != nil {
				return 0, nil, err
			}
			c = TableColumn{ID: newCol}
			if len(t.Columns) > 0 {
				c.Ord = t.Columns[len(t.Columns)-1].Ord + 1
			}
		} else {
			var err error
			i, err = t.column(colID)
			if err != nil {
				return 0, nil, err
			}
			c = t.Columns[i]
			old = c
		}
		t.SchemaVersion++
		if remove {
			if c.ID == t.PrimaryColID {
				return 0, nil, invalid("The primary column cannot be dropped.")
			}
			for _, other := range t.Columns {
				if other.Type == "lookup" && other.Config.RelationColID == c.ID {
					return 0, nil, conflict("Drop dependent lookup columns first.")
				}
			}
			_, err := tx.Exec(ctx, `WITH changed AS (
				UPDATE aib_data_rows SET cells=cells-$2::text,version=version+1,updated_at=now(),updated_by=$4
				WHERE table_id=$1 AND cells ? $2 RETURNING row_id)
				INSERT INTO aib_data_outbox(table_id,row_id,revision,op) SELECT $1,row_id,$3,'upsert' FROM changed`, t.ID, c.ID, t.Revision, actor.userID)
			if err != nil {
				return 0, nil, err
			}
			if err = deleteTableColumn(ctx, tx, t.ID, c.ID); err != nil {
				return 0, nil, err
			}
			t.Columns = slices.Delete(t.Columns, i, i+1)
			return 200, tableResult(*t), nil
		}
		if err := updateTableColumn(t, &c, input); err != nil {
			return 0, nil, err
		}
		if err := checkTableColumnTarget(ctx, tx, actor, *t, &c); err != nil {
			return 0, nil, err
		}
		if colID == "" {
			t.Columns = append(t.Columns, c)
		} else {
			for _, other := range t.Columns {
				if other.Type == "lookup" && other.Config.RelationColID == c.ID && (c.Type != "relation" || c.Config.TargetTableID != old.Config.TargetTableID) {
					return 0, nil, conflict("Drop dependent lookup columns before changing the relation.")
				}
			}
			if columnDataRewriteNeeded(old, c) {
				if err := d.rewriteTableColumn(ctx, tx, actor, t, old, c); err != nil {
					return 0, nil, err
				}
			}
			t.Columns[i] = c
		}
		if err := writeTableColumn(ctx, tx, t.ID, c); err != nil {
			return 0, nil, err
		}
		sortTableColumns(t)
		status := 200
		if colID == "" {
			status = 201
		}
		return status, map[string]any{"table": *t, "column": c, "revision": t.Revision}, nil
	})
}

func columnDataRewriteNeeded(old, next TableColumn) bool {
	if old.Type != next.Type || old.Unique != next.Unique {
		return true
	}
	switch next.Type {
	case "relation":
		return old.Config.TargetTableID != next.Config.TargetTableID
	case "single_select", "multi_select":
		return !slices.Equal(old.Config.Options, next.Config.Options)
	default:
		return false
	}
}

func deleteTableColumn(ctx context.Context, tx pgx.Tx, t, c string) error {
	for _, q := range []string{
		"DELETE FROM aib_data_unique_keys WHERE table_id=$1 AND col_id=$2",
		"DELETE FROM aib_data_relations WHERE src_table=$1 AND col_id=$2",
		"DELETE FROM aib_data_columns WHERE table_id=$1 AND id=$2",
	} {
		if _, err := tx.Exec(ctx, q, t, c); err != nil {
			return err
		}
	}
	return nil
}
