package agentplatform

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"mime"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
)

const (
	defaultCloudAntigravityQuotaURL = "https://daily-cloudcode-pa.googleapis.com"
	defaultCloudAntigravityTokenURL = "https://oauth2.googleapis.com/token"
	defaultCloudCodexUsageURL       = "https://chatgpt.com/backend-api/wham/usage"
	cloudAntigravityUserAgent       = "antigravity/hub/2.24.0"
	cloudQuotaMaxRespBytes          = 2 << 20
)

// Optional build-time fallback Antigravity desktop OAuth client credentials.
// Left empty in source control; release builds may inject them via Go -ldflags:
//
//	-X github.com/ai-builder/controller/internal/agentplatform.defaultAntigravityOAuthClientID=...
//	-X github.com/ai-builder/controller/internal/agentplatform.defaultAntigravityOAuthClientSecret=...
//
// Runtime configuration always takes precedence in order:
// account JSON > user "配置 -> 变量" > environment variables > build-time defaults.
var (
	defaultAntigravityOAuthClientID     = ""
	defaultAntigravityOAuthClientSecret = ""
)

func resolveAntigravityOAuthClient(jsonID, jsonSecret, varID, varSecret string) (clientID, clientSecret string) {
	tiers := [][2]string{
		{strings.TrimSpace(jsonID), strings.TrimSpace(jsonSecret)},
		{strings.TrimSpace(varID), strings.TrimSpace(varSecret)},
		{strings.TrimSpace(os.Getenv("AI_BUILDER_ANTIGRAVITY_OAUTH_CLIENT_ID")), strings.TrimSpace(os.Getenv("AI_BUILDER_ANTIGRAVITY_OAUTH_CLIENT_SECRET"))},
		{strings.TrimSpace(defaultAntigravityOAuthClientID), strings.TrimSpace(defaultAntigravityOAuthClientSecret)},
	}
	for i, tier := range tiers {
		if tier[0] == "" {
			continue
		}
		clientID = tier[0]
		clientSecret = tier[1]
		if clientSecret == "" {
			for _, lower := range tiers[i+1:] {
				if lower[0] == clientID && lower[1] != "" {
					clientSecret = lower[1]
					break
				}
			}
		}
		return clientID, clientSecret
	}
	return "", ""
}

type cloudQuotaFetchResult struct {
	Plan              string
	Quotas            []NativeAccountQuota
	UpdatedTokenJSON  string
}

func (s *Server) cloudQuotaHTTPClient() *http.Client {
	if s.quotaHTTP != nil {
		return s.quotaHTTP
	}
	return &http.Client{Timeout: 12 * time.Second}
}

func (s *Server) cloudAntigravityQuotaEndpoint() string {
	if s.antigravityQuotaURL != "" {
		return strings.TrimRight(s.antigravityQuotaURL, "/")
	}
	return defaultCloudAntigravityQuotaURL
}

func (s *Server) cloudAntigravityTokenEndpoint() string {
	if s.antigravityTokenURL != "" {
		return s.antigravityTokenURL
	}
	return defaultCloudAntigravityTokenURL
}

func (s *Server) cloudCodexUsageEndpoint() string {
	if s.codexUsageURL != "" {
		return s.codexUsageURL
	}
	return defaultCloudCodexUsageURL
}

// refreshSubscriptionAccountQuotaHandler handles POST /api/v1/subscription-accounts/{id}/refresh-quota.
// It queries provider quota directly from Controller using the account's stored
// encrypted OAuth credentials without requiring any bound online machine.
func (s *Server) refreshSubscriptionAccountQuotaHandler(w http.ResponseWriter, r *http.Request) {
	p, err := s.personalPrincipal(r)
	if err != nil {
		writeError(w, err)
		return
	}
	if mediaType, _, parseErr := mime.ParseMediaType(r.Header.Get("Content-Type")); parseErr != nil || mediaType != "application/json" {
		writeError(w, problem(415, "UNSUPPORTED_MEDIA_TYPE", "Send an application/json request body."))
		return
	}
	_, _ = io.ReadAll(io.LimitReader(r.Body, 8192))
	id := r.PathValue("id")
	if !safeID(id) {
		writeError(w, missing())
		return
	}

	// Read account + decrypt payload under lock, then immediately release lock before network I/O.
	s.resources.mu.Lock()
	record, exists := s.resources.state.Records[id]
	if !exists || record.Kind != "subscription_account" || record.OwnerID != p.UserID || record.Subscription == nil {
		s.resources.mu.Unlock()
		writeError(w, missing())
		return
	}
	content, err := s.readInventoryContent(record)
	metaCopy := *record.Subscription
	versionBefore := record.Version
	payloadHashBefore := metaCopy.PayloadHash
	cfgClientID, cfgClientSecret := s.readOwnerAntigravityOAuthVars(p.UserID)
	s.resources.mu.Unlock()
	if err != nil {
		writeError(w, err)
		return
	}
	if !metaCopy.HasPayload || content.AccountPayload == nil {
		writeError(w, problem(400, "QUOTA_NOT_SUPPORTED", "该云端账号尚未托管凭据，无法查询额度。"))
		return
	}

	var fetched cloudQuotaFetchResult
	switch content.AccountPayload.Format {
	case "antigravity_oauth_token_v1":
		fetched, err = s.fetchCloudAntigravityQuota(r.Context(), content.AccountPayload.Token, cfgClientID, cfgClientSecret)
	case "codex_auth_json_v1":
		if content.AccountPayload.AuthKind != "oauth_session" {
			writeError(w, problem(400, "QUOTA_NOT_SUPPORTED", "API Key 账号不支持订阅额度查询。"))
			return
		}
		fetched, err = s.fetchCloudCodexQuota(r.Context(), content.AccountPayload.RawJSON)
	default:
		writeError(w, problem(400, "QUOTA_NOT_SUPPORTED", "当前账号类型暂不支持云端实时额度查询。"))
		return
	}
	if err != nil {
		writeError(w, err)
		return
	}
	if len(fetched.Quotas) == 0 {
		writeError(w, problem(502, "QUOTA_UNAVAILABLE", "上游未返回有效额度窗口，请稍后重试。"))
		return
	}

	// Re-acquire lock to persist quota + plan (and refreshed access_token if minted).
	s.resources.mu.Lock()
	defer s.resources.mu.Unlock()
	current, exists := s.resources.state.Records[id]
	if !exists || current.Kind != "subscription_account" || current.OwnerID != p.UserID || current.Subscription == nil {
		writeError(w, missing())
		return
	}
	if current.Subscription.PayloadHash != payloadHashBefore {
		writeError(w, conflict("该云端账号凭据刚刚已更新，请重新刷新额度。"))
		return
	}
	now := s.now().UTC()
	next := cloneAccountResources(s.resources.state)
	meta := *current.Subscription
	meta.LastQuota = &AccountQuotaSummary{
		QuotaStatus: "available",
		Quotas:      fetched.Quotas,
		CheckedAt:   now.Format(time.RFC3339Nano),
		MachineID:   "cloud",
	}
	if fetched.Plan != "" && (meta.Plan == "" || strings.HasPrefix(meta.Plan, "OAuth (")) {
		meta.Plan = fetched.Plan
	}

	currentContent, readErr := s.readInventoryContent(current)
	if readErr != nil {
		writeError(w, readErr)
		return
	}
	var newBlobID, retiredBlobID string
	if fetched.UpdatedTokenJSON != "" && current.Version == versionBefore && currentContent.AccountPayload != nil && currentContent.AccountPayload.Format == "antigravity_oauth_token_v1" {
		updatedPayload := *currentContent.AccountPayload
		updatedPayload.Token = fetched.UpdatedTokenJSON
		if newHash, hErr := normalizeAccountPayload(&updatedPayload); hErr == nil {
			currentContent.AccountPayload = &updatedPayload
			if raw, mErr := json.Marshal(currentContent); mErr == nil {
				if candidate, idErr := newID("blob_"); idErr == nil {
					if wErr := s.resources.writeBlob(candidate, raw); wErr == nil {
						newBlobID = candidate
						retiredBlobID = current.BlobID
						current.BlobID, current.Size, current.Hash = candidate, int64(len(raw)), digest(raw)
						meta.PayloadHash = newHash
					}
				}
			}
		}
	}
	current.Subscription = &meta
	next.Records[current.ID] = current
	if err := s.resources.save(next); err != nil {
		if newBlobID != "" {
			s.resources.removeUnreferenced(newBlobID)
		}
		writeError(w, err)
		return
	}
	if retiredBlobID != "" && retiredBlobID != current.BlobID {
		s.resources.removeUnreferenced(retiredBlobID)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"account": inventoryDTO(current, &currentContent),
		"source":  "cloud",
	})
}

func cloudExtractAntigravityTokenFields(raw string) (accessToken, refreshToken, expiry, clientID, clientSecret string) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
	if !strings.HasPrefix(trimmed, "{") {
		return "", "", "", "", ""
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal([]byte(trimmed), &obj) != nil {
		return "", "", "", "", ""
	}
	readStr := func(m map[string]json.RawMessage, key string) string {
		var v string
		if m != nil && len(m[key]) > 0 {
			_ = json.Unmarshal(m[key], &v)
		}
		return strings.TrimSpace(v)
	}
	clientID = readStr(obj, "client_id")
	clientSecret = readStr(obj, "client_secret")
	var tok map[string]json.RawMessage
	if len(obj["token"]) > 0 && json.Unmarshal(obj["token"], &tok) == nil && tok != nil {
		accessToken = readStr(tok, "access_token")
		refreshToken = readStr(tok, "refresh_token")
		expiry = readStr(tok, "expiry")
		if clientID == "" {
			clientID = readStr(tok, "client_id")
		}
		if clientSecret == "" {
			clientSecret = readStr(tok, "client_secret")
		}
		return
	}
	accessToken = readStr(obj, "access_token")
	refreshToken = readStr(obj, "refresh_token")
	expiry = readStr(obj, "expiry")
	return
}

func cloudMergeRefreshedAntigravityToken(originalJSON, newAccessToken string, expiresIn int, now time.Time) string {
	var obj map[string]any
	if json.Unmarshal([]byte(originalJSON), &obj) != nil || obj == nil {
		return ""
	}
	tok, _ := obj["token"].(map[string]any)
	if tok == nil {
		tok = map[string]any{}
		obj["token"] = tok
	}
	tok["access_token"] = newAccessToken
	if tok["token_type"] == nil || tok["token_type"] == "" {
		tok["token_type"] = "Bearer"
	}
	if expiresIn > 0 {
		tok["expires_in"] = expiresIn
		tok["expiry"] = now.UTC().Add(time.Duration(expiresIn) * time.Second).Format(time.RFC3339)
	}
	encoded, err := json.Marshal(obj)
	if err != nil {
		return ""
	}
	return string(encoded)
}

func (s *Server) cloudRefreshGoogleOAuth(ctx context.Context, refreshToken, clientID, clientSecret string) (string, int, error) {
	clientID, clientSecret = resolveAntigravityOAuthClient(clientID, clientSecret, "", "")
	if refreshToken == "" || clientID == "" {
		return "", 0, errors.New("oauth client not configured")
	}
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", refreshToken)
	form.Set("client_id", clientID)
	if clientSecret != "" {
		form.Set("client_secret", clientSecret)
	}
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, s.cloudAntigravityTokenEndpoint(), strings.NewReader(form.Encode()))
	if err != nil {
		return "", 0, errors.New("invalid token endpoint")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := s.cloudQuotaHTTPClient().Do(req)
	if err != nil {
		return "", 0, errors.New("Google OAuth 令牌刷新服务不可达")
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil || resp.StatusCode != http.StatusOK {
		return "", 0, errors.New("Google OAuth 令牌刷新失败")
	}
	var parsed struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if json.Unmarshal(raw, &parsed) != nil || strings.TrimSpace(parsed.AccessToken) == "" {
		return "", 0, errors.New("Google OAuth 返回无效令牌")
	}
	return strings.TrimSpace(parsed.AccessToken), parsed.ExpiresIn, nil
}

func (s *Server) cloudPostAntigravity(ctx context.Context, endpoint, accessToken string, payload any) (int, []byte, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return 0, nil, errors.New("cannot encode quota request")
	}
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, nil, errors.New("invalid quota endpoint")
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", cloudAntigravityUserAgent)
	resp, err := s.cloudQuotaHTTPClient().Do(req)
	if err != nil {
		return 0, nil, problem(502, "QUOTA_UPSTREAM_UNREACHABLE", "无法连接 Antigravity 额度服务，请检查当前网络环境。")
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, cloudQuotaMaxRespBytes+1))
	if err != nil || len(raw) > cloudQuotaMaxRespBytes {
		return resp.StatusCode, nil, problem(502, "QUOTA_UPSTREAM_INVALID", "Antigravity 额度服务响应无效。")
	}
	return resp.StatusCode, raw, nil
}

func cloudClampUsedPercent(remaining float64) float64 {
	if math.IsNaN(remaining) || math.IsInf(remaining, 0) {
		return 0
	}
	if remaining < 0 {
		remaining = 0
	} else if remaining > 1 {
		remaining = 1
	}
	used := math.Round((1-remaining)*1000) / 10
	if used <= 0 {
		return 0
	}
	if used >= 100 {
		return 100
	}
	return used
}

func cloudNormalizeAntigravityGroup(groupName, bucketID string) string {
	lg := strings.ToLower(strings.TrimSpace(groupName))
	li := strings.ToLower(strings.TrimSpace(bucketID))
	switch {
	case strings.Contains(li, "gemini") || strings.Contains(lg, "gemini"):
		if strings.Contains(li, "flash") || strings.Contains(lg, "flash") {
			return "Gemini Flash"
		}
		if strings.Contains(li, "pro") || strings.Contains(lg, "pro") {
			return "Gemini Pro"
		}
		return "Gemini"
	case strings.HasPrefix(li, "3p") || strings.Contains(lg, "claude") || strings.Contains(lg, "gpt"):
		return "Claude / GPT"
	default:
		if strings.TrimSpace(groupName) != "" {
			return strings.TrimSpace(groupName)
		}
		return "Antigravity"
	}
}

func cloudParseAntigravityQuotaSummary(raw []byte, now time.Time) []NativeAccountQuota {
	var resp struct {
		Groups []struct {
			DisplayName string `json:"displayName"`
			Buckets     []struct {
				BucketID          string   `json:"bucketId"`
				ID                string   `json:"id"`
				Window            string   `json:"window"`
				RemainingFraction *float64 `json:"remainingFraction"`
				ResetTime         string   `json:"resetTime"`
			} `json:"buckets"`
		} `json:"groups"`
	}
	if json.Unmarshal(raw, &resp) != nil || len(resp.Groups) == 0 {
		return nil
	}
	type ranked struct {
		order int
		quota NativeAccountQuota
	}
	var items []ranked
	seen := map[string]bool{}
	for _, g := range resp.Groups {
		for _, b := range g.Buckets {
			if b.RemainingFraction == nil {
				continue
			}
			bid := strings.TrimSpace(b.BucketID)
			if bid == "" {
				bid = strings.TrimSpace(b.ID)
			}
			if bid == "" {
				bid = strings.ToLower(strings.TrimSpace(b.Window))
			}
			if bid == "" {
				continue
			}
			id := "antigravity:" + bid
			if seen[id] {
				continue
			}
			seen[id] = true

			var parsedReset time.Time
			hasReset := false
			if rt := strings.TrimSpace(b.ResetTime); rt != "" {
				if parsed, err := time.Parse(time.RFC3339Nano, rt); err == nil {
					parsedReset = parsed.UTC()
					hasReset = true
				}
			}
			w := strings.ToLower(strings.TrimSpace(b.Window))
			li := strings.ToLower(bid)
			windowMinutes := 300
			switch {
			case w == "5h" || w == "session" || strings.Contains(w, "5") || strings.HasSuffix(li, "-5h"):
				windowMinutes = 300
			case w == "daily" || w == "1d" || w == "24h" || strings.HasSuffix(li, "-daily"):
				windowMinutes = 1440
			case w == "weekly" || w == "7d" || strings.Contains(w, "week") || strings.HasSuffix(li, "-weekly"):
				windowMinutes = 10080
			case hasReset:
				delta := parsedReset.Sub(now)
				if delta > 26*time.Hour {
					windowMinutes = 10080
				} else if delta > 6*time.Hour {
					windowMinutes = 1440
				}
			}
			resetsAt := now.UTC().Add(time.Duration(windowMinutes) * time.Minute).Format(time.RFC3339)
			if hasReset {
				resetsAt = parsedReset.Format(time.RFC3339)
			}
			groupRank := 30
			lg := strings.ToLower(g.DisplayName)
			if strings.Contains(li, "gemini") || strings.Contains(lg, "gemini") {
				groupRank = 10
			} else if strings.HasPrefix(li, "3p") || strings.Contains(lg, "claude") || strings.Contains(lg, "gpt") {
				groupRank = 20
			}
			winRank := 0
			if windowMinutes >= 10080 {
				winRank = 2
			} else if windowMinutes >= 1440 {
				winRank = 1
			}
			items = append(items, ranked{
				order: groupRank + winRank,
				quota: NativeAccountQuota{
					ID:            id,
					Name:          cloudNormalizeAntigravityGroup(g.DisplayName, bid),
					UsedPercent:   cloudClampUsedPercent(*b.RemainingFraction),
					WindowMinutes: windowMinutes,
					ResetsAt:      resetsAt,
				},
			})
		}
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].order < items[j].order })
	out := make([]NativeAccountQuota, 0, len(items))
	for _, item := range items {
		out = append(out, item.quota)
	}
	return out
}

// Called with s.resources.mu held. Reads optional owner configuration variables
// (plain or secret) so users can configure Antigravity OAuth client credentials
// in the UI ("配置 -> 变量") without restarting Controller or committing secrets.
func (s *Server) readOwnerAntigravityOAuthVars(ownerID string) (clientID, clientSecret string) {
	set, ok := s.resources.state.ConfigVariables[ownerID]
	if !ok || len(set.Variables) == 0 {
		return "", ""
	}
	secrets, err := s.resources.readConfigurationSecrets(set)
	if err != nil {
		secrets = configurationSecretPayload{}
	}
	for _, v := range set.Variables {
		val := strings.TrimSpace(v.Value)
		if v.Secret {
			val = strings.TrimSpace(secrets.Values[v.Name])
		}
		if val == "" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(v.Name)) {
		case "antigravity_oauth_client_id":
			clientID = val
		case "antigravity_oauth_client_secret":
			clientSecret = val
		}
	}
	return clientID, clientSecret
}

func (s *Server) fetchCloudAntigravityQuota(ctx context.Context, tokenJSON, cfgClientID, cfgClientSecret string) (cloudQuotaFetchResult, error) {
	accessToken, refreshToken, expiry, jsonClientID, jsonClientSecret := cloudExtractAntigravityTokenFields(tokenJSON)
	clientID, clientSecret := resolveAntigravityOAuthClient(jsonClientID, jsonClientSecret, cfgClientID, cfgClientSecret)
	now := s.now().UTC()
	var updatedToken string
	expired := false
	if expiry != "" {
		if parsed, err := time.Parse(time.RFC3339Nano, expiry); err == nil && !parsed.After(now.Add(30*time.Second)) {
			expired = true
		}
	}
	refreshed := false
	tryRefresh := func() bool {
		if refreshed || refreshToken == "" {
			return false
		}
		refreshed = true
		nextAccess, expiresIn, err := s.cloudRefreshGoogleOAuth(ctx, refreshToken, clientID, clientSecret)
		if err != nil {
			return false
		}
		accessToken = nextAccess
		updatedToken = cloudMergeRefreshedAntigravityToken(tokenJSON, nextAccess, expiresIn, now)
		return true
	}
	if accessToken == "" || expired {
		tryRefresh()
	}
	if accessToken == "" {
		return cloudQuotaFetchResult{}, problem(422, "QUOTA_TOKEN_REFRESH_REQUIRED", "该账号仅含 refresh_token，缺少可用 access_token。可先下发到在线设备由 agy 自动换取，或在「配置 → 变量」中填写 antigravity_oauth_client_id 与 antigravity_oauth_client_secret 后直接云端刷新。")
	}

	base := s.cloudAntigravityQuotaEndpoint()
	loadBody := map[string]any{"metadata": map[string]string{"ideType": "ANTIGRAVITY"}}
	status, raw, err := s.cloudPostAntigravity(ctx, base+"/v1internal:loadCodeAssist", accessToken, loadBody)
	if err != nil {
		return cloudQuotaFetchResult{}, err
	}
	if status == http.StatusUnauthorized && tryRefresh() {
		status, raw, err = s.cloudPostAntigravity(ctx, base+"/v1internal:loadCodeAssist", accessToken, loadBody)
		if err != nil {
			return cloudQuotaFetchResult{}, err
		}
	}
	if status == http.StatusUnauthorized {
		return cloudQuotaFetchResult{}, problem(422, "QUOTA_TOKEN_REFRESH_REQUIRED", "云端缓存的 access_token 已过期。请通过已关联在线设备刷新、重新拉取，或在服务端配置 Antigravity OAuth 客户端参数。")
	}
	if status != http.StatusOK {
		return cloudQuotaFetchResult{}, problem(502, "QUOTA_UPSTREAM_ERROR", "Antigravity 额度接口返回异常状态，请确认账号登录状态有效。")
	}

	var loadResp struct {
		CurrentTier struct {
			Name string `json:"name"`
		} `json:"currentTier"`
		PaidTier struct {
			Name string `json:"name"`
		} `json:"paidTier"`
		Project json.RawMessage `json:"cloudaicompanionProject"`
	}
	_ = json.Unmarshal(raw, &loadResp)
	plan := strings.TrimSpace(loadResp.PaidTier.Name)
	if plan == "" {
		plan = strings.TrimSpace(loadResp.CurrentTier.Name)
	}
	var project string
	if json.Unmarshal(loadResp.Project, &project) != nil {
		var projObj struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(loadResp.Project, &projObj) == nil {
			project = projObj.ID
		}
	}
	project = strings.TrimSpace(project)

	quotaBody := map[string]any{}
	if project != "" {
		quotaBody["project"] = project
	}
	sStatus, sRaw, sErr := s.cloudPostAntigravity(ctx, base+"/v1internal:retrieveUserQuotaSummary", accessToken, quotaBody)
	var quotas []NativeAccountQuota
	if sErr == nil && sStatus == http.StatusOK {
		quotas = cloudParseAntigravityQuotaSummary(sRaw, now)
	}
	return cloudQuotaFetchResult{
		Plan:             plan,
		Quotas:           quotas,
		UpdatedTokenJSON: updatedToken,
	}, nil
}

func (s *Server) fetchCloudCodexQuota(ctx context.Context, rawAuth json.RawMessage) (cloudQuotaFetchResult, error) {
	var auth struct {
		Tokens struct {
			AccessToken string `json:"access_token"`
			AccountID   string `json:"account_id"`
		} `json:"tokens"`
	}
	if json.Unmarshal(rawAuth, &auth) != nil || strings.TrimSpace(auth.Tokens.AccessToken) == "" {
		return cloudQuotaFetchResult{}, problem(422, "QUOTA_TOKEN_REFRESH_REQUIRED", "该 Codex 云端账号缺少可用 access_token，请从已登录设备重新拉取或通过在线设备刷新。")
	}
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, s.cloudCodexUsageEndpoint(), nil)
	if err != nil {
		return cloudQuotaFetchResult{}, errors.New("invalid codex usage endpoint")
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(auth.Tokens.AccessToken))
	req.Header.Set("Accept", "application/json")
	if acctID := strings.TrimSpace(auth.Tokens.AccountID); acctID != "" {
		req.Header.Set("ChatGPT-Account-Id", acctID)
	}
	resp, err := s.cloudQuotaHTTPClient().Do(req)
	if err != nil {
		return cloudQuotaFetchResult{}, problem(502, "QUOTA_UPSTREAM_UNREACHABLE", "无法连接 Codex 额度服务，请检查当前网络环境。")
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, cloudQuotaMaxRespBytes+1))
	if err != nil || len(raw) > cloudQuotaMaxRespBytes {
		return cloudQuotaFetchResult{}, problem(502, "QUOTA_UPSTREAM_INVALID", "Codex 额度服务响应无效。")
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return cloudQuotaFetchResult{}, problem(422, "QUOTA_TOKEN_REFRESH_REQUIRED", "云端缓存的 Codex 令牌已过期，请通过已关联在线设备刷新或重新拉取。")
	}
	if resp.StatusCode != http.StatusOK {
		return cloudQuotaFetchResult{}, problem(502, "QUOTA_UPSTREAM_ERROR", "Codex 额度接口返回异常状态。")
	}
	var usage struct {
		PlanType  string `json:"plan_type"`
		RateLimit *struct {
			PrimaryWindow *struct {
				UsedPercent        float64 `json:"used_percent"`
				LimitWindowSeconds int     `json:"limit_window_seconds"`
				ResetAt            int64   `json:"reset_at"`
			} `json:"primary_window"`
			SecondaryWindow *struct {
				UsedPercent        float64 `json:"used_percent"`
				LimitWindowSeconds int     `json:"limit_window_seconds"`
				ResetAt            int64   `json:"reset_at"`
			} `json:"secondary_window"`
		} `json:"rate_limit"`
	}
	if json.Unmarshal(raw, &usage) != nil || usage.RateLimit == nil {
		return cloudQuotaFetchResult{}, problem(502, "QUOTA_UPSTREAM_INVALID", "Codex 额度响应格式无法解析。")
	}
	var quotas []NativeAccountQuota
	appendWindow := func(id, name string, used float64, secs int, resetUnix int64) {
		mins := secs / 60
		if mins < 1 {
			mins = 300
		}
		if mins > 525600 {
			mins = 525600
		}
		if used < 0 {
			used = 0
		} else if used > 100 {
			used = 100
		}
		resetAt := s.now().UTC().Add(time.Duration(mins) * time.Minute)
		if resetUnix > 0 {
			resetAt = time.Unix(resetUnix, 0).UTC()
		}
		quotas = append(quotas, NativeAccountQuota{
			ID:            id,
			Name:          name,
			UsedPercent:   math.Round(used*10) / 10,
			WindowMinutes: mins,
			ResetsAt:      resetAt.Format(time.RFC3339),
		})
	}
	if pw := usage.RateLimit.PrimaryWindow; pw != nil {
		appendWindow("codex:primary", "Codex", pw.UsedPercent, pw.LimitWindowSeconds, pw.ResetAt)
	}
	if sw := usage.RateLimit.SecondaryWindow; sw != nil {
		appendWindow("codex:secondary", "Codex", sw.UsedPercent, sw.LimitWindowSeconds, sw.ResetAt)
	}
	return cloudQuotaFetchResult{
		Plan:   strings.TrimSpace(usage.PlanType),
		Quotas: quotas,
	}, nil
}
