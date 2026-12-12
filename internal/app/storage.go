package app

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/api/controlhttp"
	"github.com/ai-builder/controller/internal/api/storagehttp"
	"github.com/ai-builder/controller/internal/capabilities/resources"
	"github.com/ai-builder/controller/internal/capabilities/storage"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/crypto"
	"golang.org/x/net/webdav"
)

func (a *App) storage(c Config, keyring *crypto.MasterKeyring, h *controlhttp.Handler, r api.Registrar) error {
	resourceKey, err := keyring.DomainAEAD("ai-builder-personal-resources-v1:")
	if err != nil {
		return err
	}
	inventory, err := a.openResources(resourceKey, c)
	if err != nil {
		return err
	}
	if c.DisableStorage {
		storagehttp.Register(r, storagehttp.Routes{Management: reject, Explorer: reject, NodeRelay: reject, Transfer: reject, Mirror: reject, WebDAV: func(w http.ResponseWriter, r *http.Request, _ webdav.LockSystem) { reject(w, r) }})
		return a.mountResources(c, h, r, inventory, nil)
	}
	storageKey, err := keyring.DomainAEAD("ai-builder-storage-v1:")
	if err != nil {
		return err
	}
	ctx := context.Background()
	view := storage.View{
		Users: func() map[string]string {
			return a.names(ctx, `SELECT id,coalesce(record->>'name','') FROM aib_cp_users`)
		},
		Projects: func() map[string]string {
			return a.names(ctx, `SELECT id,coalesce(record->>'name','') FROM aib_cp_projects`)
		},
		HasUser:     func(id string) bool { _, err := a.control.Identity.User(ctx, id); return err == nil },
		IsAdmin:     func(id string) bool { u, err := a.control.Identity.User(ctx, id); return err == nil && u.IsSiteAdmin },
		ProjectRole: func(u, p string) string { role, _ := a.control.Identity.Role(ctx, u, p); return string(role) },
		Machine: func(id string) storage.NodeIdentity {
			var n storage.NodeIdentity
			err := a.state.QueryRow(ctx, `SELECT instance_id,owner_id,coalesce(token_hash,''),cluster_id IS NOT NULL,revoked FROM aib_cp_machines WHERE id=$1`, id).Scan(&n.InstanceID, &n.OwnerID, &n.TokenHash, &n.Hidden, &n.Revoked)
			if err != nil {
				return storage.NodeIdentity{Revoked: true}
			}
			return n
		},
	}
	st, err := storage.OpenStore(storage.Config{Pool: a.state, Cipher: storageKey, StorageDirectory: c.StorageDirectory, AllowPrivateStorageEndpoints: c.AllowPrivateStorageEndpoints}, view, c.Now, func(policy string) { slog.Warn("storage replica needs repair", "policy", policy) })
	if err != nil {
		return err
	}
	a.shutdown = append(a.shutdown, func() {
		if err := st.Close(); err != nil {
			slog.Error("close storage", "error", err)
		}
	})
	pat := func(r *http.Request) (*storage.PAT, bool, error) {
		if r.Header.Get("Authorization") == "" {
			return nil, false, nil
		}
		actor, t, err := modulePAT(r, h, "files")
		return &storage.PAT{OwnerID: actor.Principal.UserID, Mode: t.Mode, AllowDelete: t.AllowDelete, AllScopes: t.AllScopes, IncludeGlobal: t.IncludeGlobal, ProjectIDs: t.ProjectIDs}, true, err
	}
	var inventoryHTTP resourceSkills
	a.driveReference = func(ctx context.Context, user, volume string) (storage.StorageVolume, error) {
		return st.AuthorizeVolume(view, a.storageAccess(ctx, user, nil), volume, false)
	}
	a.readDrive = func(ctx context.Context, volume storage.StorageVolume, file string, budget int) (map[string]any, error) {
		return readDriveReference(ctx, st, volume, file, budget)
	}
	handler := storagehttp.NewHandler(st, inventory, storagehttp.Control{
		Lock: func() {}, Unlock: func() {}, View: func() storage.View { return view },
		Access: func(r *http.Request, write, delete bool) (storage.Access, error) {
			actor, t, err := modulePAT(r, h, "files")
			if err != nil {
				return storage.Access{}, err
			}
			result := a.storageAccess(r.Context(), actor.Principal.UserID, nil)
			if actor.PAT {
				p := &storage.PAT{OwnerID: actor.Principal.UserID, Mode: t.Mode, AllowDelete: t.AllowDelete, AllScopes: t.AllScopes, IncludeGlobal: t.IncludeGlobal, ProjectIDs: t.ProjectIDs}
				if write && p.Mode != "write" || delete && !p.AllowDelete {
					return storage.Access{}, contract.NewProblem(403, "FORBIDDEN", "This token does not permit the storage operation.")
				}
				result = a.storageAccess(r.Context(), p.OwnerID, p)
			}
			return result, nil
		},
		PAT: pat, PATAccess: func(p *storage.PAT) storage.Access { return a.storageAccess(ctx, p.OwnerID, p) },
		Node: func(r *http.Request) (storage.NodeIdentity, error) {
			node, err := h.Node(r)
			if err != nil {
				return storage.NodeIdentity{}, err
			}
			return view.Machine(node.MachineID), nil
		},
		Report: func(id string, report *storage.NodeStorageReport) {
			_, err := a.state.Exec(ctx, `UPDATE aib_cp_machines SET record=jsonb_set(record,'{machine,storage}',$2) WHERE id=$1`, id, report)
			if err != nil {
				slog.Error("persist Node storage report", "machine", id, "error", err)
			}
		},
		Activity: func(string, storage.StorageVolume, string, string, storage.StorageEntry) {},
		SkillMeta: func(item resources.Record) (string, string, []resources.SkillFileSummary) {
			return inventoryHTTP.SkillRecordMeta(item)
		},
		SkillSummary: func(user string, item resources.Record, files []resources.SkillFileEntry) map[string]any {
			return inventoryHTTP.SkillSummaryWithEntries(user, item, files)
		},
	}, c.Now, c.PublicOrigin)
	inventoryHTTP, err = a.registerResources(c, h, r, inventory, handler)
	if err != nil {
		return err
	}
	storagehttp.Register(r, storagehttp.Routes{Management: handler.Management, Explorer: handler.Explorer, NodeRelay: handler.NodeRelay, Transfer: handler.Transfer, WebDAV: handler.WebDAV, Mirror: handler.Mirror})
	return nil
}

func (a *App) names(ctx context.Context, sql string) map[string]string {
	rows, err := a.state.Query(ctx, sql)
	result := map[string]string{}
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var id, name string
			if err = rows.Scan(&id, &name); err != nil {
				break
			}
			result[id] = name
		}
		if err == nil {
			err = rows.Err()
		}
	}
	if err != nil {
		slog.Error("read storage scope names", "error", err)
	}
	return result
}

func (a *App) storageAccess(ctx context.Context, user string, pat *storage.PAT) storage.Access {
	return storage.Access{UserID: user, PAT: pat, Authorize: func(project string, write bool) error { return a.scopeAccess(ctx, user, project, write) }}
}

func (a *App) scopeAccess(ctx context.Context, user, project string, write bool) error {
	if project == "" {
		return nil
	}
	role, err := a.control.Identity.Role(ctx, user, project)
	if err != nil {
		return err
	}
	if role == "" || write && role == "viewer" {
		return contract.NewProblem(403, "PROJECT_FORBIDDEN", "The current project role does not permit this operation.")
	}
	return nil
}
