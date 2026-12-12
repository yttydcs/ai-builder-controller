package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"sync"

	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/api/controlhttp"
	"github.com/ai-builder/controller/internal/api/knowledgehttp"
	"github.com/ai-builder/controller/internal/capabilities/knowledge"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/crypto"
)

func (a *App) knowledge(c Config, keyring *crypto.MasterKeyring, h *controlhttp.Handler, r api.Registrar) error {
	if c.DisableKnowledge {
		knowledgehttp.Register(r, knowledgehttp.Routes{ExternalTokens: true, REST: func(*http.Request, bool) (knowledgehttp.RESTSession, error) {
			return knowledgehttp.RESTSession{}, unavailable()
		}, MCP: func(*http.Request) (knowledgehttp.MCPCall, error) { return nil, unavailable() }, MCPGet: func(*http.Request) error { return unavailable() }})
		return nil
	}
	cipher, err := keyring.DomainAEAD("ai-builder-memories-v1:")
	if err != nil {
		return err
	}
	var svc *knowledge.Service
	snapshot := func(ctx context.Context, user string, token *knowledge.TokenRecord) (*knowledge.Access, error) {
		projects, err := a.control.Identity.Projects(ctx, user)
		if err != nil {
			return nil, err
		}
		out := &knowledge.Access{UserID: user, Cookie: token == nil, Token: token, Roles: map[string]string{}, Names: map[string]string{}, ProjectLibraries: map[string][]string{}}
		for _, p := range projects {
			out.Roles[p.ID], out.Names[p.ID], out.ProjectLibraries[p.ID] = string(p.MyRole), p.Name, p.MemoryLibraryIDs
		}
		svc.RefreshRoles(out)
		return out, nil
	}
	svc, err = knowledge.Open(a.state, cipher, c.Now, knowledge.DefaultLimits(), knowledge.Control{
		Fence: &sync.RWMutex{}, Generation: func() uint64 { return 0 },
		Refresh: func(v *knowledge.Access) (*knowledge.Access, error) {
			next, err := snapshot(context.Background(), v.UserID, v.Token)
			if err != nil {
				return nil, err
			}
			next.Verify, next.RuntimeSessionID = v.Verify, v.RuntimeSessionID
			return next, nil
		},
		ReadableSession: func(user, id string) (string, string, bool) {
			v, err := a.canReadSession(context.Background(), user, id, c.Now())
			return v.OwnerID, v.ProjectID, err == nil
		},
		UnbindLibrary: func(id string) error {
			_, err := a.state.Exec(context.Background(), `UPDATE aib_cp_projects SET record=jsonb_set(record,'{memoryLibraryIds}',(record->'memoryLibraryIds')-$1),updated_at=now() WHERE record->'memoryLibraryIds' ? $1`, id)
			return err
		},
		PublishActivity: func(session string, event contract.ResourceActivity) {},
	}, knowledgehttp.Ledger{Pool: a.state})
	if err != nil {
		return err
	}
	a.memoryReference = func(ctx context.Context, user, id string) (knowledge.MemoryItemSummary, string, error) {
		access, err := snapshot(ctx, user, nil)
		if err != nil {
			return knowledge.MemoryItemSummary{}, "", err
		}
		return svc.ReferenceItem(access, id)
	}
	handler := knowledgehttp.NewHandler(svc)
	access := func(r *http.Request, tokenForbidden bool) (*knowledge.Access, error) {
		if token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer asess_"); ok {
			if tokenForbidden {
				return nil, knowledge.AccountRequired("This action requires an account session.")
			}
			secret := "asess_" + token
			source, err := a.control.Sessions.Runtime(r.Context(), secret)
			if err != nil {
				return nil, err
			}
			write := r.Method != http.MethodGet && r.Method != http.MethodHead
			if err = a.caseModule(r.Context(), source, "memory", write); err != nil {
				return nil, err
			}
			sum := sha256.Sum256([]byte(secret))
			hash := hex.EncodeToString(sum[:])
			allowed := []string{}
			if source.ProjectID != "" {
				allowed = append(allowed, source.ProjectID)
			}
			record := &knowledge.TokenRecord{OwnerID: source.OwnerID, Hash: hash, Token: knowledge.MemoryToken{ID: source.ID + "_" + hash, Mode: "write", Scopes: []string{"memory"}, ProjectIDs: allowed, IncludeGlobal: true}}
			if source.CaseExecution != nil {
				record.Token.IncludeGlobal = source.ProjectID == ""
				if !write {
					record.Token.Mode = "read"
				}
			}
			acc, err := snapshot(r.Context(), source.OwnerID, record)
			if err != nil {
				return nil, err
			}
			acc.RuntimeSessionID = source.ID
			acc.Verify = func() error { _, err := a.control.Sessions.Runtime(r.Context(), secret); return err }
			return acc, nil
		}
		actor, token, err := modulePAT(r, h, "memory")
		if err != nil {
			return nil, err
		}
		var record *knowledge.TokenRecord
		if actor.PAT {
			if tokenForbidden {
				return nil, knowledge.AccountRequired("This action requires the account session.")
			}
			record = &knowledge.TokenRecord{OwnerID: actor.Principal.UserID, Hash: actor.Principal.CredentialID(), Token: knowledge.MemoryToken{ID: token.ID, Name: token.Name, Mode: token.Mode, Scopes: token.Scopes, AllowDelete: token.AllowDelete, AllScopes: token.AllScopes, IncludeGlobal: token.IncludeGlobal, ProjectIDs: token.ProjectIDs}}
		}
		acc, err := snapshot(r.Context(), actor.Principal.UserID, record)
		if err != nil {
			return nil, err
		}
		if actor.PAT {
			acc.Verify = func() error {
				_, err := a.control.Identity.Token(r.Context(), actor.Principal, "memory", c.Now())
				return err
			}
		}
		return acc, nil
	}
	mcp := func(req *http.Request) (knowledgehttp.MCPCall, error) {
		if req.Header.Get("Authorization") == "" {
			return nil, knowledge.Unauthorized()
		}
		acc, err := access(req, false)
		if err != nil {
			return nil, err
		}
		return func(r knowledgehttp.MCPRequest) knowledgehttp.MCPResponse { return handler.MCPResponse(acc, r) }, nil
	}
	knowledgehttp.Register(r, knowledgehttp.Routes{
		ExternalTokens: true,
		REST: func(req *http.Request, tokensOnly bool) (knowledgehttp.RESTSession, error) {
			acc, err := access(req, tokensOnly)
			if err != nil {
				return knowledgehttp.RESTSession{}, err
			}
			return knowledgehttp.RESTSession{Subject: contract.Subject{ID: contract.EntityID(acc.UserID), BrowserSession: acc.Cookie}, Dispatch: func(raw []byte) (int, []byte, error) { return handler.Dispatch(acc, req, raw) }}, nil
		},
		MCP:    mcp,
		MCPGet: func(r *http.Request) error { _, err := mcp(r); return err },
	})
	return nil
}
