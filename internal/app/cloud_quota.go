package app

import (
	"context"
	"net/http"

	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/api/controlhttp"
	"github.com/ai-builder/controller/internal/capabilities/resources"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/netpolicy"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

func (a *App) cloudQuotaHandler(c Config, h *controlhttp.Handler, db *resources.Store) http.HandlerFunc {
	client := c.quotaHTTP
	if client == nil {
		client = netpolicy.StorageHTTPClient(false)
	}
	provider := resources.CloudQuotaClient{HTTP: client, Now: c.Now, ClientID: c.AntigravityOAuthClientID, ClientSecret: c.AntigravityOAuthClientSecret}
	return func(w http.ResponseWriter, r *http.Request) {
		if _, err := api.ReadJSON(w, r, api.BodyPolicy{Limit: 8 << 10}); err != nil {
			api.WriteError(w, err)
			return
		}
		account, err := a.refreshCloudQuota(r, c, h, db, provider)
		if err != nil {
			api.WriteError(w, err)
			return
		}
		api.WriteJSON(w, 200, map[string]any{"account": account, "source": "cloud"})
	}
}

func (a *App) refreshCloudQuota(r *http.Request, c Config, h *controlhttp.Handler, db *resources.Store, provider resources.CloudQuotaClient) (map[string]any, error) {
	actor, err := h.Actor(r, "")
	if err != nil {
		return nil, err
	}
	ctx, owner, id := r.Context(), actor.Principal.UserID, r.PathValue("id")
	var record resources.Record
	var clientID, clientSecret string
	content, err := func() (resources.InventoryContent, error) {
		db.Lock()
		defer db.Unlock()
		current := db.Current()
		record = current.Records[id]
		if record.OwnerID != owner || record.Subscription == nil {
			return resources.InventoryContent{}, contract.NewProblem(404, "NOT_FOUND", "The account was not found.")
		}
		if !record.Subscription.HasPayload {
			return resources.InventoryContent{}, contract.NewProblem(400, "QUOTA_NOT_SUPPORTED", "The account has no stored credential.")
		}
		content, err := db.ReadInventoryContent(record)
		if err != nil || content.AccountPayload.Format != "antigravity_oauth_token_v1" {
			return content, err
		}
		set := current.ConfigVariables[owner]
		secrets, err := db.ReadConfigurationSecrets(set)
		if err != nil {
			return resources.InventoryContent{}, err
		}
		for _, v := range set.Variables {
			value := v.Value
			if v.Secret {
				value = secrets.Values[v.Name]
			}
			switch v.Name {
			case "antigravity_oauth_client_id":
				clientID = value
			case "antigravity_oauth_client_secret":
				clientSecret = value
			}
		}
		return content, nil
	}()
	if err != nil {
		return nil, err
	}
	plan, quota, token, err := provider.Fetch(ctx, *content.AccountPayload, clientID, clientSecret)
	if err != nil {
		return nil, err
	}
	observed := c.Now()
	db.Lock()
	defer db.Unlock()
	err = pgutil.WithTransaction(ctx, a.state, func(ctx context.Context, tx pgx.Tx) error {
		if err := a.control.Identity.RequireTx(ctx, tx, actor.Principal, actor.Module, observed); err != nil {
			return err
		}
		record, content, err = db.SaveCloudQuotaTx(ctx, tx, record, plan, quota, token, observed, c.Now())
		return err
	})
	if err != nil {
		return nil, err
	}
	return resources.InventoryDTO(record, &content), nil
}
