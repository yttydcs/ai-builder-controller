package resources

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/ai-builder/controller/internal/contract"
)

const (
	cloudAntigravityQuotaURL  = "https://daily-cloudcode-pa.googleapis.com"
	cloudAntigravityTokenURL  = "https://oauth2.googleapis.com/token"
	cloudCodexUsageURL        = "https://chatgpt.com/backend-api/wham/usage"
	cloudAntigravityUserAgent = "antigravity/hub/2.24.0"
	cloudQuotaMaxRespBytes    = 2 << 20
)

type CloudQuotaClient struct {
	HTTP                   *http.Client
	Now                    func() time.Time
	ClientID, ClientSecret string
}

type cloudQuotaFetchResult struct {
	Plan             string
	Quotas           []AccountQuota
	UpdatedTokenJSON string
}

func (s CloudQuotaClient) oauthCredentials(jsonID, jsonSecret, userID, userSecret string) (string, string) {
	tiers := [][2]string{{jsonID, jsonSecret}, {userID, userSecret}, {s.ClientID, s.ClientSecret}}
	for i, tier := range tiers {
		id, secret := strings.TrimSpace(tier[0]), strings.TrimSpace(tier[1])
		if id == "" {
			continue
		}
		if secret == "" {
			for _, other := range tiers[i+1:] {
				if strings.TrimSpace(other[0]) == id && strings.TrimSpace(other[1]) != "" {
					secret = strings.TrimSpace(other[1])
					break
				}
			}
		}
		return id, secret
	}
	return "", ""
}

func (s CloudQuotaClient) Fetch(ctx context.Context, account AccountPayloadEnvelope, clientID, clientSecret string) (string, []AccountQuota, string, error) {
	var result cloudQuotaFetchResult
	var err error
	switch {
	case account.Format == "antigravity_oauth_token_v1":
		result, err = s.fetchCloudAntigravityQuota(ctx, account.Token, clientID, clientSecret)
	case account.Format == "codex_auth_json_v1" && account.AuthKind == "oauth_session":
		result, err = s.fetchCloudCodexQuota(ctx, account.RawJSON)
	default:
		err = contract.NewProblem(400, "QUOTA_NOT_SUPPORTED", "This account does not support cloud quota checks.")
	}
	if err == nil && len(result.Quotas) == 0 {
		err = contract.NewProblem(502, "QUOTA_UNAVAILABLE", "The provider did not return an available quota window.")
	}
	return result.Plan, result.Quotas, result.UpdatedTokenJSON, err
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

func (s CloudQuotaClient) cloudRefreshGoogleOAuth(ctx context.Context, refreshToken, clientID, clientSecret string) (string, int, error) {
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
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, cloudAntigravityTokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", 0, errors.New("invalid token endpoint")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := s.HTTP.Do(req)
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

func (s CloudQuotaClient) cloudPostAntigravity(ctx context.Context, endpoint, accessToken string, payload any) (int, []byte, error) {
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
	resp, err := s.HTTP.Do(req)
	if err != nil {
		return 0, nil, contract.NewProblem(502, "QUOTA_UPSTREAM_UNREACHABLE", "无法连接 Antigravity 额度服务，请检查当前网络环境。")
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, cloudQuotaMaxRespBytes+1))
	if err != nil || len(raw) > cloudQuotaMaxRespBytes {
		return resp.StatusCode, nil, contract.NewProblem(502, "QUOTA_UPSTREAM_INVALID", "Antigravity 额度服务响应无效。")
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

func cloudParseAntigravityQuotaSummary(raw []byte, now time.Time) []AccountQuota {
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
		quota AccountQuota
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
				quota: AccountQuota{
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
	out := make([]AccountQuota, 0, len(items))
	for _, item := range items {
		out = append(out, item.quota)
	}
	return out
}

func (s CloudQuotaClient) fetchCloudAntigravityQuota(ctx context.Context, tokenJSON, cfgClientID, cfgClientSecret string) (cloudQuotaFetchResult, error) {
	accessToken, refreshToken, expiry, jsonClientID, jsonClientSecret := cloudExtractAntigravityTokenFields(tokenJSON)
	clientID, clientSecret := s.oauthCredentials(jsonClientID, jsonClientSecret, cfgClientID, cfgClientSecret)
	now := s.Now().UTC()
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
		return cloudQuotaFetchResult{}, contract.NewProblem(422, "QUOTA_TOKEN_REFRESH_REQUIRED", "该账号仅含 refresh_token，缺少可用 access_token。可先下发到在线设备由 agy 自动换取，或在「配置 → 变量」中填写 antigravity_oauth_client_id 与 antigravity_oauth_client_secret 后直接云端刷新。")
	}

	base := cloudAntigravityQuotaURL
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
		return cloudQuotaFetchResult{}, contract.NewProblem(422, "QUOTA_TOKEN_REFRESH_REQUIRED", "云端缓存的 access_token 已过期。请通过已关联在线设备刷新、重新拉取，或在服务端配置 Antigravity OAuth 客户端参数。")
	}
	if status != http.StatusOK {
		return cloudQuotaFetchResult{}, contract.NewProblem(502, "QUOTA_UPSTREAM_ERROR", "Antigravity 额度接口返回异常状态，请确认账号登录状态有效。")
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
	var quotas []AccountQuota
	if sErr == nil && sStatus == http.StatusOK {
		quotas = cloudParseAntigravityQuotaSummary(sRaw, now)
	}
	return cloudQuotaFetchResult{
		Plan:             plan,
		Quotas:           quotas,
		UpdatedTokenJSON: updatedToken,
	}, nil
}

func (s CloudQuotaClient) fetchCloudCodexQuota(ctx context.Context, rawAuth json.RawMessage) (cloudQuotaFetchResult, error) {
	var auth struct {
		Tokens struct {
			AccessToken string `json:"access_token"`
			AccountID   string `json:"account_id"`
		} `json:"tokens"`
	}
	if json.Unmarshal(rawAuth, &auth) != nil || strings.TrimSpace(auth.Tokens.AccessToken) == "" {
		return cloudQuotaFetchResult{}, contract.NewProblem(422, "QUOTA_TOKEN_REFRESH_REQUIRED", "该 Codex 云端账号缺少可用 access_token，请从已登录设备重新拉取或通过在线设备刷新。")
	}
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, cloudCodexUsageURL, nil)
	if err != nil {
		return cloudQuotaFetchResult{}, errors.New("invalid codex usage endpoint")
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(auth.Tokens.AccessToken))
	req.Header.Set("Accept", "application/json")
	if acctID := strings.TrimSpace(auth.Tokens.AccountID); acctID != "" {
		req.Header.Set("ChatGPT-Account-Id", acctID)
	}
	resp, err := s.HTTP.Do(req)
	if err != nil {
		return cloudQuotaFetchResult{}, contract.NewProblem(502, "QUOTA_UPSTREAM_UNREACHABLE", "无法连接 Codex 额度服务，请检查当前网络环境。")
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, cloudQuotaMaxRespBytes+1))
	if err != nil || len(raw) > cloudQuotaMaxRespBytes {
		return cloudQuotaFetchResult{}, contract.NewProblem(502, "QUOTA_UPSTREAM_INVALID", "Codex 额度服务响应无效。")
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return cloudQuotaFetchResult{}, contract.NewProblem(422, "QUOTA_TOKEN_REFRESH_REQUIRED", "云端缓存的 Codex 令牌已过期，请通过已关联在线设备刷新或重新拉取。")
	}
	if resp.StatusCode != http.StatusOK {
		return cloudQuotaFetchResult{}, contract.NewProblem(502, "QUOTA_UPSTREAM_ERROR", "Codex 额度接口返回异常状态。")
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
		return cloudQuotaFetchResult{}, contract.NewProblem(502, "QUOTA_UPSTREAM_INVALID", "Codex 额度响应格式无法解析。")
	}
	var quotas []AccountQuota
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
		resetAt := s.Now().UTC().Add(time.Duration(mins) * time.Minute)
		if resetUnix > 0 {
			resetAt = time.Unix(resetUnix, 0).UTC()
		}
		quotas = append(quotas, AccountQuota{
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
