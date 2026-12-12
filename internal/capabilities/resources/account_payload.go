package resources

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/ai-builder/controller/internal/contract"
)

const maximumAccountPayload = 128 << 10

func invalidPayload(message string) error {
	return contract.NewProblem(400, "INVALID_ARGUMENT", message)
}

func accountPayloadStrategy(v string) string {
	switch v {
	case "codex":
		return "file_replace"
	case "pi", "opencode":
		return "json_provider_merge"
	case "qwen":
		return "file_plus_config"
	case "claude", "copilot":
		return "env_or_file"
	case "antigravity":
		return "adc_or_file"
	}
	return "none"
}

// UseNumber preserves provider-specific numbers while remarshal sorts nested keys.
func canonicalAccountJSON(raw json.RawMessage, object bool) (json.RawMessage, error) {
	var v any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if !json.Valid(raw) || d.Decode(&v) != nil {
		return nil, invalidPayload("Credential content must contain valid JSON.")
	}
	if _, ok := v.(map[string]any); object && !ok {
		return nil, invalidPayload("Credential content must be a JSON object.")
	}
	return json.Marshal(v)
}
func hasAccountCommand(raw json.RawMessage) bool {
	var entry any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if decoder.Decode(&entry) != nil {
		return true
	}
	executable := func(value any) bool {
		text, ok := value.(string)
		return ok && strings.HasPrefix(strings.TrimSpace(text), "!")
	}
	if fields, ok := entry.(map[string]any); ok {
		return executable(fields["key"]) || executable(fields["apiKey"])
	}
	return executable(entry)
}
func NormalizeAccountPayload(p *AccountPayloadEnvelope) (string, error) {
	if p == nil {
		return "", invalidPayload("An account payload is required.")
	}
	original, err := json.Marshal(p)
	if err != nil {
		return "", invalidPayload("Invalid account payload.")
	}
	if len(original) > maximumAccountPayload {
		return "", contract.NewProblem(413, "ACCOUNT_PAYLOAD_TOO_LARGE", "Account payload exceeds 128 KiB.")
	}
	if p.Version != 1 || !ValidAccountAuthKind(p.AuthKind) || p.AuthKind == "metadata_only" {
		return "", invalidPayload("Unsupported account payload version or authKind.")
	}
	vendor, kind, form := "", "", ""
	switch p.Format {
	case "codex_auth_json_v1":
		vendor, form = "codex", "json"
		if p.AuthKind != "api_key" && p.AuthKind != "oauth_session" {
			return "", invalidPayload("Invalid Codex authKind.")
		}
	case "codex_api_key_v1":
		vendor, kind, form = "codex", "api_key", "token"
	case "pi_auth_providers_v1":
		vendor, kind, form = "pi", "provider_bundle", "providers"
	case "opencode_auth_providers_v1":
		vendor, kind, form = "opencode", "provider_bundle", "providers"
	case "claude_credentials_v1":
		vendor, kind, form = "claude", "oauth_session", "json"
	case "claude_api_key_v1":
		vendor, kind, form = "claude", "api_key", "token"
	case "qwen_oauth_v1":
		vendor, kind, form = "qwen", "oauth_session", "json"
	case "qwen_api_key_v1":
		vendor, kind, form = "qwen", "api_key", "token"
	case "copilot_token_v1":
		vendor, kind, form = "copilot", "api_key", "token"
	case "antigravity_adc_v1":
		vendor, kind, form = "antigravity", "service_credentials", "json"
	case "antigravity_oauth_token_v1":
		vendor, kind, form = "antigravity", "oauth_session", "token"
	default:
		return "", invalidPayload("Unsupported account payload format.")
	}
	if vendor != p.Vendor || kind != "" && kind != p.AuthKind {
		return "", invalidPayload("Account payload vendor and authKind must match its format.")
	}
	if form == "token" && (strings.TrimSpace(p.Token) == "" || len(p.RawJSON) != 0 || len(p.Providers) != 0) || form != "token" && p.Token != "" {
		return "", invalidPayload("Invalid credential fields for this format.")
	}
	if form == "json" {
		if len(p.Providers) != 0 {
			return "", invalidPayload("This format requires rawJson.")
		}
		p.RawJSON, err = canonicalAccountJSON(p.RawJSON, true)
		if err != nil {
			return "", err
		}
	}
	if form == "providers" {
		if len(p.Providers) == 0 || len(p.RawJSON) != 0 {
			return "", invalidPayload("Provide nonempty provider credentials.")
		}
		for id, raw := range p.Providers {
			if strings.TrimSpace(id) == "" {
				return "", invalidPayload("Provider IDs must be nonempty.")
			}
			normalized, err := canonicalAccountJSON(raw, false)
			if err != nil {
				return "", err
			}
			if p.Vendor == "pi" && hasAccountCommand(normalized) {
				return "", invalidPayload("Pi executable credential entries are not portable.")
			}
			p.Providers[id] = normalized
		}
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	if len(raw) > maximumAccountPayload {
		return "", contract.NewProblem(413, "ACCOUNT_PAYLOAD_TOO_LARGE", "Account payload exceeds 128 KiB.")
	}
	return digest(raw), nil
}
func ManualAccountPayload(vendor string, input AccountCredentialInput) (*AccountPayloadEnvelope, error) {
	count := 0
	for _, present := range []bool{input.APIKey != "", len(input.ProviderKeys) > 0, input.ADCJSON != "", input.HeadlessToken != ""} {
		if present {
			count++
		}
	}
	if count != 1 {
		return nil, invalidPayload("Provide exactly one supported credential input.")
	}
	p := &AccountPayloadEnvelope{Version: 1, Vendor: vendor}
	if input.APIKey != "" {
		p.Token, p.AuthKind = input.APIKey, "api_key"
		switch vendor {
		case "codex":
			p.Format = "codex_api_key_v1"
		case "claude":
			p.Format = "claude_api_key_v1"
		case "qwen":
			p.Format = "qwen_api_key_v1"
		case "copilot":
			p.Format = "copilot_token_v1"
		}
	} else if len(input.ProviderKeys) > 0 && (vendor == "pi" || vendor == "opencode") {
		p.AuthKind, p.Format = "provider_bundle", vendor+"_auth_providers_v1"
		p.Providers = map[string]json.RawMessage{}
		for id, key := range input.ProviderKeys {
			if strings.TrimSpace(id) == "" || strings.TrimSpace(key) == "" {
				return nil, invalidPayload("Provider IDs and keys must be nonempty.")
			}
			entry := map[string]string{"type": "api_key", "key": key}
			if vendor == "opencode" {
				entry["type"] = "api"
			}
			p.Providers[id], _ = json.Marshal(entry)
		}
	} else if vendor == "antigravity" && input.ADCJSON != "" {
		p.AuthKind, p.Format, p.RawJSON = "service_credentials", "antigravity_adc_v1", json.RawMessage(input.ADCJSON)
	} else if vendor == "antigravity" && input.HeadlessToken != "" {
		normalized := normalizeAntigravityTokenInput(input.HeadlessToken)
		if normalized == "" {
			return nil, invalidPayload("Provide a valid Antigravity OAuth token or JSON.")
		}
		p.AuthKind, p.Format, p.Token = "oauth_session", "antigravity_oauth_token_v1", normalized
	}
	if _, err := NormalizeAccountPayload(p); err != nil {
		return nil, err
	}
	return p, nil
}

func normalizeAntigravityTokenInput(raw string) string {
	trimmed := strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
	if trimmed == "" {
		return ""
	}
	if strings.HasPrefix(trimmed, "[") {
		var list []map[string]json.RawMessage
		if json.Unmarshal([]byte(trimmed), &list) == nil && len(list) == 1 && list[0] != nil {
			if encoded, err := json.Marshal(list[0]); err == nil {
				trimmed = string(encoded)
			}
		}
	}
	if strings.HasPrefix(trimmed, "{") {
		var obj map[string]json.RawMessage
		if json.Unmarshal([]byte(trimmed), &obj) == nil && obj != nil {
			if _, hasToken := obj["token"]; !hasToken {
				var refresh, access, expiry, email, idEmail, method string
				_ = json.Unmarshal(obj["refresh_token"], &refresh)
				_ = json.Unmarshal(obj["access_token"], &access)
				_ = json.Unmarshal(obj["expiry"], &expiry)
				_ = json.Unmarshal(obj["email"], &email)
				_ = json.Unmarshal(obj["id_token_email"], &idEmail)
				_ = json.Unmarshal(obj["auth_method"], &method)
				if strings.TrimSpace(refresh) != "" {
					tok := map[string]any{"refresh_token": strings.TrimSpace(refresh), "token_type": "Bearer"}
					if strings.TrimSpace(access) != "" {
						tok["access_token"] = strings.TrimSpace(access)
					}
					if strings.TrimSpace(expiry) != "" {
						tok["expiry"] = strings.TrimSpace(expiry)
					}
					out := map[string]any{"token": tok}
					if strings.TrimSpace(idEmail) != "" {
						out["id_token_email"] = strings.TrimSpace(idEmail)
					} else if strings.TrimSpace(email) != "" {
						out["id_token_email"] = strings.TrimSpace(email)
					}
					if strings.TrimSpace(method) != "" {
						out["auth_method"] = strings.TrimSpace(method)
					} else {
						out["auth_method"] = "consumer"
					}
					if encoded, err := json.Marshal(out); err == nil {
						return string(encoded)
					}
				}
			} else {
				var tok map[string]json.RawMessage
				var refresh, method string
				if json.Unmarshal(obj["token"], &tok) == nil && tok != nil {
					_ = json.Unmarshal(tok["refresh_token"], &refresh)
				}
				_ = json.Unmarshal(obj["auth_method"], &method)
				if strings.TrimSpace(refresh) != "" && strings.TrimSpace(method) == "" {
					obj["auth_method"] = json.RawMessage(`"consumer"`)
					if encoded, err := json.Marshal(obj); err == nil {
						if canonical, err := canonicalAccountJSON(encoded, true); err == nil {
							return string(canonical)
						}
						return string(encoded)
					}
				}
			}
			if canonical, err := canonicalAccountJSON(json.RawMessage(trimmed), true); err == nil {
				return string(canonical)
			}
		}
	}
	if strings.HasPrefix(trimmed, "1//") && !strings.ContainsAny(trimmed, "\r\n\x00 \t") {
		if encoded, err := json.Marshal(map[string]any{"auth_method": "consumer", "token": map[string]any{"refresh_token": trimmed, "token_type": "Bearer"}}); err == nil {
			return string(encoded)
		}
	}
	if strings.ContainsAny(trimmed, "\r\n\x00") {
		return ""
	}
	return trimmed
}
func SetAccountPayloadMetadata(a *SubscriptionAccount, p *AccountPayloadEnvelope) error {
	hash, err := NormalizeAccountPayload(p)
	if err != nil {
		return err
	}
	applyAccountPayloadMetadata(a, p, hash)
	return nil
}

func applyAccountPayloadMetadata(a *SubscriptionAccount, p *AccountPayloadEnvelope, hash string) {
	nextVersion := a.PayloadVersion
	if nextVersion < 1 {
		nextVersion = 1
	} else if a.PayloadHash != hash {
		nextVersion++
	}
	a.AuthKind, a.HasPayload, a.PayloadHash, a.PayloadVersion, a.SyncStrategy = p.AuthKind, true, hash, nextVersion, accountPayloadStrategy(p.Vendor)
	a.SubProviders = sortedKeys(p.Providers)
}
func ClearAccountPayloadMetadata(a *SubscriptionAccount) {
	a.AuthKind, a.HasPayload, a.PayloadHash, a.PayloadVersion, a.SyncStrategy = "metadata_only", false, "", 0, "none"
	a.SubProviders = nil
}
