package app

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/api/controlhttp"
	"github.com/ai-builder/controller/internal/api/resourceshttp"
	"github.com/ai-builder/controller/internal/capabilities/resources"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control/fleet"
	"github.com/ai-builder/controller/internal/control/sessions"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

type skillPreparationKey struct{}

type boundSkills interface {
	ReadSkillEntries(resources.Record) ([]resources.SkillFileEntry, error)
	WriteSkillEntries(context.Context, resources.Record, []resources.SkillFileEntry) error
}
type resourceSkills interface {
	SkillRecordMeta(resources.Record) (string, string, []resources.SkillFileSummary)
	SkillSummaryWithEntries(string, resources.Record, []resources.SkillFileEntry) map[string]any
}

func (a *App) openResources(key cipher.AEAD, c Config) (*resources.Store, error) {
	limits, err := resources.ConfigureLimits(c.MaxAssetBytes, c.MaxConfigurationBytes, c.MaxAccountResourceBytes)
	if err != nil {
		return nil, err
	}
	return resources.OpenStore(a.state, key, limits, func(p string) bool { return filepath.IsAbs(p) || len(p) > 2 && p[1] == ':' }, resourceshttp.Ledger{Pool: a.state})
}

func (a *App) mountResources(c Config, h *controlhttp.Handler, r api.Registrar, db *resources.Store, st boundSkills) error {
	_, err := a.registerResources(c, h, r, db, st)
	return err
}

func (a *App) registerResources(c Config, h *controlhttp.Handler, r api.Registrar, db *resources.Store, st boundSkills) (*resourceshttp.Handler, error) {
	a.resources = db
	h.Assets = func(ctx context.Context, id string, withBody bool) (controlhttp.Asset, []byte, error) {
		var record resources.Record
		q := `SELECT record FROM aib_res_records WHERE id=$1 AND record->>'kind'='asset'`
		if pgutil.CurrentTransaction(ctx, a.state) != nil {
			q += " FOR SHARE"
		}
		err := pgutil.Executor(ctx, a.state).QueryRow(ctx, q, id).Scan(&record)
		if errors.Is(err, pgx.ErrNoRows) {
			return controlhttp.Asset{}, nil, contract.NewProblem(404, "NOT_FOUND", "The attachment was not found.")
		}
		if err != nil {
			return controlhttp.Asset{}, nil, err
		}
		asset := controlhttp.Asset{Attachment: sessions.Attachment{AssetID: record.ID, Name: record.Name, MediaType: record.MediaType, Size: record.Size, Previewable: resources.Previewable(record.MediaType)}, OwnerID: record.OwnerID, ProjectID: record.ProjectID, SessionID: record.SessionID}
		if !withBody {
			return asset, nil, nil
		}
		raw, err := db.ReadBlob(record)
		return asset, raw, err
	}
	h.AccountResource = func(ctx context.Context, owner, id string, version int64) (fleet.AccountSelection, error) {
		var record resources.Record
		q := `SELECT record FROM aib_res_records WHERE id=$1 AND record->>'ownerId'=$2 AND record->>'kind'='subscription_account'`
		if pgutil.CurrentTransaction(ctx, a.state) != nil {
			q += " FOR SHARE"
		}
		err := pgutil.Executor(ctx, a.state).QueryRow(ctx, q, id, owner).Scan(&record)
		if errors.Is(err, pgx.ErrNoRows) {
			return fleet.AccountSelection{}, contract.NewProblem(404, "NOT_FOUND", "The account was not found.")
		}
		if err != nil {
			return fleet.AccountSelection{}, err
		}
		if int64(record.Version) != version {
			return fleet.AccountSelection{}, contract.NewProblem(409, "RESOURCE_CHANGED", "The account changed. Reload it before synchronizing.")
		}
		content, err := db.ReadInventoryContent(record)
		if err != nil {
			return fleet.AccountSelection{}, err
		}
		if content.AccountPayload == nil {
			return fleet.AccountSelection{}, contract.NewProblem(409, "ACCOUNT_UNAVAILABLE", "This account has no captured credentials.")
		}
		raw, err := json.Marshal(content.AccountPayload)
		digest := sha256.Sum256(raw)
		return fleet.AccountSelection{AccountID: id, AccountVersion: version, Vendor: record.Subscription.Provider, PayloadHash: hex.EncodeToString(digest[:]), Secret: raw}, err
	}
	h.AccountBindingMeta = func(ctx context.Context, owner, id string) (*resources.SubscriptionAccount, error) {
		if id == "" {
			return nil, nil
		}
		var meta resources.SubscriptionAccount
		err := pgutil.Executor(ctx, a.state).QueryRow(ctx, `SELECT record->'subscription' FROM aib_res_records
			WHERE id=$1 AND record->>'ownerId'=$2 AND record->>'kind'='subscription_account'`, id, owner).Scan(&meta)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return &meta, err
	}
	h.ReportAccountQuota = func(ctx context.Context, node fleet.Node, q fleet.QuotaObservation, plan string, quotas []resources.AccountQuota) (contract.CommittedChanges, error) {
		db.Lock()
		defer db.Unlock()
		q.Apply = func(ctx context.Context, tx pgx.Tx, owner string) (bool, error) {
			return db.SaveAccountQuotaTx(ctx, tx, owner, q.AccountID, q.PayloadHash, plan, resources.AccountQuotaSummary{QuotaStatus: "available",
				Quotas: quotas, CheckedAt: q.ObservedAt.Format(time.RFC3339Nano), MachineID: node.MachineID}, q.ObservedAt, c.Now())
		}
		var changes contract.CommittedChanges
		err := pgutil.WithTransaction(ctx, a.state, func(ctx context.Context, _ pgx.Tx) error {
			var err error
			changes, err = a.control.Fleet.RecordQuota(ctx, node, q, c.Now())
			return err
		})
		return changes, err
	}
	h.ConfigurationResource = func(ctx context.Context, owner, id string, lock bool) (resources.Record, error) {
		var record resources.Record
		query := `SELECT record FROM aib_res_records WHERE id=$1 AND record->>'ownerId'=$2 AND coalesce(record->>'projectId','')=''`
		if lock {
			query += " FOR SHARE"
		}
		err := pgutil.Executor(ctx, a.state).QueryRow(ctx, query, id, owner).Scan(&record)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && !resources.ValidConfigurationKind(record.Kind) {
			return resources.Record{}, contract.NewProblem(404, "NOT_FOUND", "Configuration was not found.")
		}
		return record, err
	}
	h.ResourceSnapshot = func(ctx context.Context, owner, id string, m fleet.Machine, origin string) (controlhttp.ResourceSnapshot, error) {
		var rec resources.Record
		sql := `SELECT record FROM aib_res_records WHERE id=$1 AND record->>'ownerId'=$2`
		if pgutil.CurrentTransaction(ctx, a.state) != nil {
			sql += " FOR SHARE"
		}
		q := pgutil.Executor(ctx, a.state)
		err := q.QueryRow(ctx, sql, id, owner).Scan(&rec)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && !resources.ValidConfigurationKind(rec.Kind) {
			return controlhttp.ResourceSnapshot{}, contract.NewProblem(404, "NOT_FOUND", "Configuration was not found.")
		}
		if err != nil {
			return controlhttp.ResourceSnapshot{}, err
		}
		content, err := db.ReadBlob(rec)
		if err != nil {
			return controlhttp.ResourceSnapshot{}, err
		}
		if bytes.Contains(content, []byte("{{")) {
			var vars resources.VariableSet
			sql := `SELECT record FROM aib_res_config_variables WHERE id=$1`
			if pgutil.CurrentTransaction(ctx, a.state) != nil {
				sql += " FOR SHARE"
			}
			if err := q.QueryRow(ctx, sql, owner).Scan(&vars); err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return controlhttp.ResourceSnapshot{}, err
			}
			secrets, err := db.ReadConfigurationSecrets(vars)
			if err != nil {
				return controlhttp.ResourceSnapshot{}, err
			}
			if m.ControllerURL != "" {
				origin = m.ControllerURL
			}
			content, err = resources.RenderTemplate(rec.Kind, content, vars, secrets, m.ID, origin)
			if err != nil {
				return controlhttp.ResourceSnapshot{}, contract.NewProblem(422, "UNRESOLVED_CONFIGURATION_VARIABLE", err.Error())
			}
		}
		return controlhttp.ResourceSnapshot{Name: rec.Name, Kind: rec.Kind, Filename: rec.Filename, Category: resources.Category(rec), Version: int64(rec.Version), Content: content}, nil
	}
	h.CaptureAccount = func(ctx context.Context, node fleet.Node, id string, payload *resources.AccountPayloadEnvelope, state *resources.CapturedAccountState) (fleet.AccountSelection, error) {
		hash, err := resources.NormalizeAccountPayload(payload)
		if err != nil {
			return fleet.AccountSelection{}, err
		}
		if err := resources.ValidateCapturedAccountState(state); err != nil {
			return fleet.AccountSelection{}, err
		}
		snapshot, err := json.Marshal(payload)
		if err != nil {
			return fleet.AccountSelection{}, err
		}

		db.Lock()
		defer db.Unlock()
		var selection fleet.AccountSelection
		err = pgutil.WithTransaction(ctx, a.state, func(ctx context.Context, _ pgx.Tx) error {
			selection, err = a.control.Fleet.CaptureAccount(ctx, node, id, snapshot, func(ctx context.Context, tx pgx.Tx, m fleet.Machine, harness, vendor string, target fleet.CaptureTarget) (fleet.AccountSelection, error) {
				if payload.Vendor != vendor || state.Vendor != vendor {
					return fleet.AccountSelection{}, contract.NewProblem(400, "INVALID_ARGUMENT", "Captured vendor does not match the requested harness.")
				}
				rec, err := db.SaveAccountCapture(ctx, tx, m.OwnerID, resources.AccountCapture{ID: target.AccountID, Version: target.Version, Name: target.Name, Plan: target.Plan, Notes: target.Notes, Pool: target.Pool, Tags: target.Tags, MachineID: m.ID, HarnessID: harness, Payload: payload, Hash: hash, State: state}, c.Now())
				return fleet.AccountSelection{AccountID: rec.ID, AccountVersion: int64(rec.Version), Vendor: vendor, PayloadHash: hash}, err
			}, c.Now())
			return err
		})
		return selection, err
	}
	h.Remote.Inventory = func(_ context.Context, user, id string, includeSecret bool) (controlhttp.RemoteProfile, error) {
		db.Lock()
		defer db.Unlock()
		records := db.Current().Records
		device, ok := records[id]
		if !ok || device.Kind != "device_resource" || device.OwnerID != user || device.Connection == nil {
			return controlhttp.RemoteProfile{}, contract.NewProblem(404, "NOT_FOUND", "The device does not exist.")
		}
		con := device.Connection
		profile := controlhttp.RemoteProfile{Type: con.Type, Name: device.Name, Endpoint: con.Endpoint, Username: con.Username, Namespace: con.Namespace, Context: con.Context, DeviceVersion: device.Version, CredentialID: con.CredentialID}
		credential, ok := records[con.CredentialID]
		if !ok || credential.Kind != "credential" || credential.OwnerID != user {
			if !includeSecret {
				return profile, nil
			}
			return profile, contract.NewProblem(400, "INVALID_CREDENTIAL", "Choose a private credential for the device.")
		}
		profile.CredentialVersion, profile.CredentialType = credential.Version, credential.CredentialType
		if profile.Username == "" {
			profile.Username = credential.Username
		}
		if !includeSecret {
			return profile, nil
		}
		allowed := profile.Type == "ssh" && (profile.CredentialType == "password" || profile.CredentialType == "ssh_key") ||
			profile.Type == "kubernetes" && (profile.CredentialType == "kubeconfig" || profile.CredentialType == "api_key") ||
			profile.Type == "http" && (profile.CredentialType == "api_key" || profile.CredentialType == "password")
		if !allowed {
			return profile, contract.NewProblem(400, "INVALID_CREDENTIAL", "Choose a credential matching the connection type.")
		}
		content, err := db.ReadInventoryContent(credential)
		profile.Secret = content.Secret
		return profile, err
	}
	personal := func(r *http.Request) (string, error) {
		actor, err := h.Actor(r, "")
		return actor.Principal.UserID, err
	}
	ctx := context.Background()
	handler := resourceshttp.NewHandler(db, resourceshttp.Control{
		Lock: func() {}, Unlock: func() {},
		PersonalAccount: personal, CloudAccountLocked: personal, KnowledgeEnabled: !c.DisableKnowledge,
		AssetsLocked: func(r *http.Request) (resourceshttp.AssetAccess, error) {
			actor, err := h.Actor(r, "")
			if err != nil {
				return resourceshttp.AssetAccess{}, err
			}
			user := actor.Principal.UserID
			authorize := func(project string, write bool) error { return a.scopeAccess(r.Context(), user, project, write) }
			return resourceshttp.AssetAccess{UserID: user, CredentialKey: actor.Principal.CredentialID(), AuthorizeScope: authorize,
				AuthorizeRecord: func(v resources.Record, write bool) error {
					if v.ProjectID == "" && v.OwnerID != user {
						return contract.NewProblem(404, "NOT_FOUND", "Asset was not found.")
					}
					return authorize(v.ProjectID, write)
				},
				CheckSourceSession: func(id string) error { _, err := a.canReadSession(r.Context(), user, id, c.Now()); return err },
				PublishActivity:    func(contract.ResourceActivity) {},
			}, nil
		},
		ProjectRole: func(user, project string) string {
			role, _ := a.control.Identity.Role(ctx, user, project)
			return string(role)
		},
		ProjectName: func(project string) string {
			var name string
			_ = a.state.QueryRow(ctx, `SELECT record->>'name' FROM aib_cp_projects WHERE id=$1`, project).Scan(&name)
			return name
		},
		PendingApply:    func(id string) bool { return a.pendingResource(id, "configuration") },
		HasResourceSync: func(id string) bool { return a.pendingResource(id, "resource") },
		CleanupAccountBindings: func(id string) error {
			_, err := a.state.Exec(ctx, `DELETE FROM aib_cp_account_bindings WHERE account_id=$1`, id)
			return err
		},
		ReadStorageSkill: func(rec resources.Record) ([]resources.SkillFileEntry, error) {
			if st == nil {
				return nil, unavailable()
			}
			return st.ReadSkillEntries(rec)
		},
		WriteStorageSkill: func(ctx context.Context, rec resources.Record, entries []resources.SkillFileEntry) error {
			if st == nil {
				return unavailable()
			}
			return st.WriteSkillEntries(ctx, rec, entries)
		},
		SkillStorageProject: func(user, volume string) (string, error) {
			if st == nil {
				return "", unavailable()
			}
			return "", contract.NewProblem(403, "STORAGE_SCOPE_DENIED", "Register storage-bound skills from the volume.")
		},
		CommandSkillLocked: func(r *http.Request) (resources.CloudSkillCommandItem, error) {
			return a.commandSkill(h, r)
		},
		SkillEnabledForMachine: func(rec resources.Record, machine string) bool {
			if rec.OfficialSkill == nil {
				return true
			}
			if !rec.OfficialSkill.SyncToNode {
				return false
			}
			p, err := a.control.Fleet.ConfigurationPolicy(ctx, rec.OwnerID, rec.ID)
			if err != nil || p.Version != 0 && !p.AutoSync {
				return false
			}
			switch p.Scope {
			case "all":
				return true
			case "machines":
				for _, id := range p.MachineIDs {
					if id == machine {
						return true
					}
				}
			case "harnesses":
				for _, v := range p.Harnesses {
					if v.MachineID == machine {
						return true
					}
				}
			}
			return false
		},
		RuntimeSkillSessionLocked: func(req *http.Request) (resourceshttp.SkillSession, error) {
			token, _ := strings.CutPrefix(req.Header.Get("Authorization"), "Bearer ")
			s, err := a.control.Sessions.Runtime(req.Context(), token)
			if s.CaseExecution != nil {
				return resourceshttp.SkillSession{}, messagingDenied()
			}
			return resourceshttp.SkillSession{OwnerID: s.OwnerID, ProjectID: s.ProjectID, MachineID: s.MachineID}, err
		},
		SupportsConfigurationSync: func(v resources.Record) bool {
			return resources.ValidConfigurationKind(v.Kind) || v.OfficialSkill != nil
		},
		HasConfigurationPolicy: func(id string) bool {
			var exists bool
			_ = a.state.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_configuration_sync WHERE id=$1)`, id).Scan(&exists)
			return exists
		},
		InitConfigurationPolicies:    func(string, []resources.Record, time.Time) error { return nil },
		ReconcileConfigurationOwners: func(map[string]bool) error { return nil },
		UpdateOfficialPolicy:         func(resources.Record, time.Time) error { return nil },
		ProvisionKnowledgeToken:      func(string) (string, string, error) { return "", "", unavailable() },
		DiscardKnowledgeToken:        func(string) error { return unavailable() },
		InvalidateRemote:             func() {},
		CredentialPayload:            resources.ManualAccountPayload,
		SetPayloadMetadata:           resources.SetAccountPayloadMetadata,
		ClearPayloadMetadata:         resources.ClearAccountPayloadMetadata,
	}, c.Now, c.PublicOrigin)
	if err := handler.InitOfficialSkills(c.OfficialSkillsRepo, c.OfficialSkillsBranch, c.OfficialSkillsRawBase, c.OfficialSkillsCheckInterval); err != nil {
		return nil, err
	}
	handler.StartOfficialChecker()
	a.shutdown = append(a.shutdown, handler.StopOfficialChecker)
	h.MessageSkillsLock = func() func() { db.Lock(); return db.Unlock }
	type preparedSkills struct {
		records []resources.Record
		items   []resources.CloudSkillCommandItem
		inline  map[string]string
	}
	selectRecords := func(v sessions.Session, sender string, ids []string, text string) ([]resources.Record, error) {
		return handler.SelectMessageSkillsLocked(resourceshttp.SkillSession{OwnerID: v.OwnerID, ProjectID: v.ProjectID, MachineID: v.MachineID},
			[]resources.SkillSource{{UserID: sender, IDs: ids, Text: text}})
	}
	h.PrefetchSkills = func(ctx context.Context, owner, id string, ids []string, text string) (context.Context, error) {
		var v sessions.Session
		if err := a.state.QueryRow(ctx, `SELECT owner_id,project_id,machine_id FROM aib_cp_sessions WHERE id=$1`, id).
			Scan(&v.OwnerID, &v.ProjectID, &v.MachineID); err != nil {
			return ctx, err
		}
		records, err := func() ([]resources.Record, error) {
			defer h.MessageSkillsLock()()
			return selectRecords(v, owner, ids, text)
		}()
		if err != nil {
			return ctx, err
		}
		items, inline, err := handler.BuildMessageSkills(records)
		if err != nil {
			return ctx, err
		}
		return context.WithValue(ctx, skillPreparationKey{}, preparedSkills{records, items, inline}), nil
	}
	h.MessageSkills = func(ctx context.Context, v sessions.Session, sender string, ids []string, text string) ([]resources.CloudSkillCommandItem, map[string]string, error) {
		records, err := selectRecords(v, sender, ids, text)
		if err != nil || len(records) == 0 {
			return nil, nil, err
		}
		staged, _ := ctx.Value(skillPreparationKey{}).(preparedSkills)
		if len(records) != len(staged.records) {
			return nil, nil, contract.NewProblem(409, "CLOUD_SKILL_CHANGED", "The selected Cloud Skills changed. Retry the message.")
		}
		for i, r := range records {
			if r.ID != staged.records[i].ID || r.Version != staged.records[i].Version || r.BlobID != staged.records[i].BlobID {
				return nil, nil, contract.NewProblem(409, "CLOUD_SKILL_CHANGED", "The selected Cloud Skills changed. Retry the message.")
			}
		}
		return staged.items, staged.inline, nil
	}
	resourceshttp.Register(r, resourceshttp.Routes{Personal: handler.Personal, CloudSkills: handler.CloudSkills, ParseSkillZip: handler.ParseSkillZip, CheckOfficial: handler.CheckOfficialHTTP, ManageOfficial: handler.ManageOfficialHTTP, CommandSkill: handler.CommandSkillHTTP, RefreshQuota: a.cloudQuotaHandler(c, h, db)})
	r.HandleHTTP("GET /api/v1/runtime/skills", handler.RuntimeSkills)
	r.HandleHTTP("GET /api/v1/runtime/skills/{slugOrId}/archive", handler.RuntimeSkills)
	h.RegisterConfigurationVariables(r, func() func() { db.Lock(); return db.Unlock }, func(req *http.Request, actor controlhttp.Actor, raw []byte) (int, any, error) {
		ctx, user := req.Context(), actor.Principal.UserID
		list, err := a.control.Fleet.List(ctx, user, c.Now())
		if err != nil {
			return 0, nil, err
		}
		origin := c.PublicOrigin
		if origin == "" {
			origin = "http://" + req.Host
			if req.TLS != nil {
				origin = "https://" + req.Host
			}
		}
		origins := make(map[string]string)
		for _, m := range list {
			if m.OwnerID != user || m.Revoked {
				continue
			}
			value := m.ControllerURL
			if value == "" {
				value = origin
			}
			origins[m.ID] = value
		}
		value, err := handler.ConfigurationVariables(req, raw, resourceshttp.VariableScope{Owner: user, Origin: origin, MachineOrigins: origins,
			Save: func(owner string, in resources.VariableUpdate, now time.Time, owns func(string) bool) (resources.VariableSet, error) {
				return db.SaveVariablesTx(ctx, pgutil.CurrentTransaction(ctx, a.state), owner, in, now, owns)
			}})
		return 200, value, err
	})
	a.registerPools(c, h, r, db, handler)
	return handler, nil
}

func (a *App) pendingResource(id, domain string) bool {
	var exists bool
	_ = a.state.QueryRow(context.Background(), `SELECT EXISTS(SELECT 1 FROM aib_cp_fleet_sync_intents WHERE resource_id=$1 AND domain=$2 AND status='pending')`, id, domain).Scan(&exists)
	return exists
}
