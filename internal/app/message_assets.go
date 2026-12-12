package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/ai-builder/controller/internal/capabilities/messaging"
	"github.com/ai-builder/controller/internal/capabilities/resources"
	"github.com/ai-builder/controller/internal/capabilities/tables"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

func (m *messagePorts) saveMailAssets(channel messaging.MessageChannel, key string, assets []messaging.MailAsset) ([]messaging.Attachment, error) {
	ctx := context.Background()
	a := m.app
	items := make([]resources.IncomingAsset, 0, len(assets))
	for i, x := range assets {
		content := sha256.Sum256(x.Content)
		identity := sha256.Sum256(fmt.Appendf(nil, "%s\x00%s\x00%d\x00%x", channel.ID, key, i, content))
		items = append(items, resources.IncomingAsset{ID: "asset_" + hex.EncodeToString(identity[:16]), Name: x.Name, Content: x.Content})
	}
	a.resources.Lock()
	defer a.resources.Unlock()
	var result []resources.Record
	err := pgutil.WithTransaction(ctx, a.state, func(ctx context.Context, tx pgx.Tx) error {
		if err := lockMessagingScope(ctx, tx, channel.OwnerID, channel.Scope, channel.ProjectID); err != nil {
			return err
		}
		var err error
		result, err = a.resources.SaveIncomingAssets(ctx, tx, channel.OwnerID, channel.ProjectID, items, m.config.Now())
		return err
	})
	out := make([]messaging.Attachment, 0, len(result))
	for _, x := range result {
		out = append(out, messaging.Attachment{ID: x.ID, Name: x.Name, MediaType: x.MediaType, Size: x.Size})
	}
	return out, err
}

func lockMessagingScope(ctx context.Context, tx pgx.Tx, user, scope, project string) error {
	var admin bool
	err := tx.QueryRow(ctx, `SELECT is_site_admin FROM aib_cp_users WHERE id=$1 FOR SHARE`, user).Scan(&admin)
	if errors.Is(err, pgx.ErrNoRows) {
		return messagingDenied()
	}
	if err != nil {
		return err
	}
	switch scope {
	case "personal":
		return nil
	case "system":
		if admin {
			return nil
		}
	case "project":
		var role string
		err := tx.QueryRow(ctx, `SELECT role FROM aib_cp_project_members WHERE project_id=$1 AND user_id=$2 FOR SHARE`, project, user).Scan(&role)
		if err == nil && role != "viewer" {
			return nil
		}
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
	}
	return messagingDenied()
}

func (m *messagePorts) standardMessageTable(ctx context.Context, actor messaging.Actor, roles map[string]string, src messaging.EventSource) (int, any, error) {
	db := m.app.tableStore
	if db == nil {
		return 0, nil, unavailable()
	}
	if !contract.AllowsModule(actor.Scopes, "tables") {
		return 0, nil, messagingDenied()
	}
	role := actor.Role(src.Scope, src.OwnerID, src.ProjectID)
	if role == "" || role == "viewer" {
		return 0, nil, messagingDenied()
	}
	name := []rune(src.Name)
	in := tables.TableCreateInput{Scope: src.Scope, ProjectID: src.ProjectID, Name: string(name[:min(160, len(name))])}
	for _, c := range messaging.StandardEventColumns {
		input := tables.TableColumnInput{Name: &c.Name, Type: &c.Kind, Unique: &c.Unique}
		if c.Kind == "single_select" {
			input.Config = &tables.TableColumnConfig{AllowAutoCreate: true}
		}
		in.Columns = append(in.Columns, input)
	}
	now := m.config.Now()
	sub := messaging.EventSubscription{ID: "sub_" + rand.Text(), SourceID: src.ID, Name: "标准消息表", Enabled: true, Status: "active",
		TargetKind: "table", TargetID: "tbl_" + rand.Text(), CreatedAt: now, UpdatedAt: now, Scope: src.Scope, Project: src.ProjectID,
		AuthorizedBy: actor.UserID, AllowedScopes: actor.Scopes}
	sub.Mode, sub.WriteMode = "standard", "upsert"
	var table tables.TableSummary
	err := pgutil.WithTransaction(ctx, m.app.data, func(ctx context.Context, tx pgx.Tx) error {
		if err := lockMessagingScope(ctx, tx, actor.UserID, src.Scope, src.ProjectID); err != nil {
			return err
		}
		var err error
		table, err = db.CreateTableTx(ctx, tx, tables.Actor{UserID: actor.UserID, Roles: roles, SystemAccess: src.Scope == "system"}, sub.TargetID, in)
		if err != nil {
			return err
		}
		sub.TargetName = table.Name
		for i, c := range messaging.StandardEventColumns {
			column := table.Columns[i]
			sub.Mappings = append(sub.Mappings, messaging.EventTableColumnMapping{ColumnID: column.ID, JSONPath: c.Path})
			if c.Unique {
				sub.UniqueCol = column.ID
			}
		}
		return messaging.InsertSubscription(ctx, tx, sub)
	})
	if err == nil {
		m.store.RefreshConsumerIndexAfterWrite(ctx)
	}
	return 201, map[string]any{"table": table, "subscription": sub}, err
}
