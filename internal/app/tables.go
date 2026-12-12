package app

import (
	"context"
	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/api/controlhttp"
	"github.com/ai-builder/controller/internal/api/tableshttp"
	"github.com/ai-builder/controller/internal/capabilities/tables"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/crypto"
	"net/http"
)

func (a *App) tables(c Config, keyring *crypto.MasterKeyring, h *controlhttp.Handler, r api.Registrar) error {
	cipher, err := keyring.DomainAEAD("ai-builder-idempotency-v1:")
	if err != nil {
		return err
	}
	sign := signWith(c.AdminToken, "table-share-view")
	viewerName := func(id string) string {
		user, err := a.control.Identity.User(context.Background(), id)
		if err != nil {
			return ""
		}
		return user.Name
	}
	shares := tables.ShareServices{Seal: sealWith(cipher), Open: openWith(cipher), Sign: sign, Signature: sign, ViewerName: viewerName,
		Membership: func(user, project string, members []string) (map[string]string, map[string]bool) {
			roles, _ := a.roles(context.Background(), user)
			allowed := map[string]bool{}
			for _, id := range members {
				if role, err := a.control.Identity.Role(context.Background(), id, project); err == nil && role != "" {
					allowed[id] = true
				}
			}
			return roles, allowed
		},
	}
	db, err := tables.Open(tables.Config{PostgresDSN: c.PostgresDSN, ElasticsearchURL: c.ElasticsearchURL, ElasticsearchUser: c.ElasticsearchUser, ElasticsearchPassword: c.ElasticsearchPassword, DisableTables: c.DisableTables, Now: c.Now, Shares: shares, Ledger: tableshttp.Ledger{}}, c.ElasticsearchIndex)
	if err != nil {
		return err
	}
	a.tableStore = db
	if db != nil {
		a.shutdown = append(a.shutdown, db.Close)
		db.MessageRowsChanged = a.emitTableMessageChange
	}
	table := tableshttp.NewHandler(db, tableshttp.Control{
		Actor: func(r *http.Request) (tables.Actor, error) {
			actor, token, err := modulePAT(r, h, "tables")
			if err != nil {
				return tables.Actor{}, err
			}
			roles, err := a.roles(r.Context(), actor.Principal.UserID)
			out := tables.Actor{UserID: actor.Principal.UserID, Roles: roles, SystemAccess: actor.SiteAdmin}
			if actor.PAT {
				out.Token = &tables.TokenScope{Mode: token.Mode, AllScopes: token.AllScopes, IncludeGlobal: token.IncludeGlobal, AllowDelete: token.AllowDelete, ProjectIDs: token.ProjectIDs}
			}
			return out, err
		},
		Browser: func(r *http.Request) error { return h.BrowserRequest(r, false, false) },
		Origin:  func(r *http.Request) bool { return h.AllowsOrigin(r, r.Header.Get("Origin")) },
		Attachment: func(w http.ResponseWriter, _ string, _ bool) {
			api.WriteError(w, contract.NewProblem(404, "NOT_FOUND", "Attachment was not found."))
		},
		Sign: sign, ViewerName: viewerName, Activity: func(context.Context, tables.Actor, tables.TableSummary, string, string, any, error) {},
	}, c.Now)
	tableshttp.Register(r, tableshttp.Routes{Table: table.Table, PublicTable: table.PublicTable, Collaboration: table.Collaboration, PublicCollaboration: table.PublicCollaboration, PublicAsset: table.PublicAsset})
	return nil
}
