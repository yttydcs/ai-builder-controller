package agentplatform

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"time"
)

const maximumAccountPayload = 128 << 10
const maximumAccountSyncOperations = 10000

// AccountPayloadEnvelope is accepted and returned only at the Node vault boundary.
// It must never be added to an operation, command, binding or browser DTO.
type AccountPayloadEnvelope struct {
	Version      int                        `json:"version"`
	Vendor       string                     `json:"vendor"`
	AuthKind     string                     `json:"authKind"`
	Format       string                     `json:"format"`
	Providers    map[string]json.RawMessage `json:"providers,omitempty"`
	RawJSON      json.RawMessage            `json:"rawJson,omitempty"`
	Token        string                     `json:"token,omitempty"`
	ConfigFields map[string]string          `json:"configFields,omitempty"`
}

type AccountProvider struct {
	ID       string `json:"id"`
	AuthKind string `json:"authKind"`
	Portable bool   `json:"portable"`
	Note     string `json:"note,omitempty"`
}

type AccountSyncCapabilities struct {
	Vendor            string   `json:"vendor"`
	Strategy          string   `json:"strategy"`
	CanInspect        bool     `json:"canInspect"`
	CanInspectQuota   bool     `json:"canInspectQuota"`
	CanPull           bool     `json:"canPull"`
	CanPush           bool     `json:"canPush"`
	PushModes         []string `json:"pushModes,omitempty"`
	PullBlockedReason string   `json:"pullBlockedReason,omitempty"`
	PushBlockedReason string   `json:"pushBlockedReason,omitempty"`
}

type MachineAccountState struct {
	Vendor           string                  `json:"vendor"`
	Status           string                  `json:"status"`
	AuthKind         string                  `json:"authKind,omitempty"`
	AuthType         string                  `json:"authType,omitempty"`
	StorageMode      string                  `json:"storageMode"`
	PathLabel        string                  `json:"pathLabel,omitempty"`
	Email            string                  `json:"email,omitempty"`
	AccountID        string                  `json:"accountId,omitempty"`
	Plan             string                  `json:"plan,omitempty"`
	Providers        []AccountProvider       `json:"providers,omitempty"`
	EnvOverrides     []string                `json:"envOverrides,omitempty"`
	LocalPayloadHash string                  `json:"localPayloadHash,omitempty"`
	QuotaStatus      string                  `json:"quotaStatus"`
	Quotas           []NativeAccountQuota    `json:"quotas"`
	Capabilities     AccountSyncCapabilities `json:"capabilities"`
	Warnings         []string                `json:"warnings,omitempty"`
	CheckedAt        string                  `json:"checkedAt"`
}

type AccountQuotaSummary struct {
	QuotaStatus string               `json:"quotaStatus"`
	Quotas      []NativeAccountQuota `json:"quotas"`
	CheckedAt   string               `json:"checkedAt"`
	MachineID   string               `json:"machineId"`
}

type MachineAccountBinding struct {
	BindingGeneration   string               `json:"bindingGeneration,omitempty"`
	PoolID              string               `json:"poolId,omitempty"`
	MachineID           string               `json:"machineId"`
	HarnessID           string               `json:"harnessId"`
	Vendor              string               `json:"vendor"`
	CloudAccountID      string               `json:"cloudAccountId,omitempty"`
	CloudAccountVersion int                  `json:"cloudAccountVersion,omitempty"`
	SyncedPayloadHash   string               `json:"syncedPayloadHash,omitempty"`
	LastObserved        *MachineAccountState `json:"lastObserved,omitempty"`
	LastOperationID     string               `json:"lastOperationId,omitempty"`
	LastBackupID        string               `json:"lastBackupId,omitempty"`
	LastAction          string               `json:"lastAction,omitempty"`
	LastSyncedAt        *time.Time           `json:"lastSyncedAt,omitempty"`
	UpdatedAt           time.Time            `json:"updatedAt"`
}

type AccountSyncResult struct {
	Action         string               `json:"action"`
	Vendor         string               `json:"vendor"`
	Supported      bool                 `json:"supported"`
	Applied        bool                 `json:"applied"`
	RolledBack     bool                 `json:"rolledBack"`
	Cleared        bool                 `json:"cleared"`
	AccountID      string               `json:"accountId,omitempty"`
	AccountVersion int                  `json:"accountVersion,omitempty"`
	BackupID       string               `json:"backupId,omitempty"`
	PathLabel      string               `json:"pathLabel,omitempty"`
	PushMode       string               `json:"pushMode,omitempty"`
	Summary        string               `json:"summary,omitempty"`
	Warnings       []string             `json:"warnings,omitempty"`
	State          *MachineAccountState `json:"state,omitempty"`
}

type AccountSyncOperation struct {
	ID             string             `json:"id"`
	Action         string             `json:"action"`
	Status         string             `json:"status"`
	MachineID      string             `json:"machineId"`
	HarnessID      string             `json:"harnessId"`
	AccountID      string             `json:"accountId,omitempty"`
	AccountVersion int                `json:"accountVersion,omitempty"`
	CreatedAt      time.Time          `json:"createdAt"`
	ExpiresAt      time.Time          `json:"expiresAt"`
	Result         *AccountSyncResult `json:"result,omitempty"`
	Error          string             `json:"error,omitempty"`
}

type accountSyncRecord struct {
	PoolID            string               `json:"poolId,omitempty"`
	Operation         AccountSyncOperation `json:"operation"`
	OwnerID           string               `json:"ownerId"`
	InstanceID        string               `json:"instanceId"`
	Vendor            string               `json:"vendor"`
	PayloadHash       string               `json:"payloadHash,omitempty"`
	SelectedProviders []string             `json:"selectedProviders,omitempty"`
	CapturedProviders []string             `json:"capturedProviders,omitempty"`
	BackupID          string               `json:"backupId,omitempty"`
	Name              string               `json:"name,omitempty"`
	Plan              string               `json:"plan,omitempty"`
	Notes             string               `json:"notes,omitempty"`
	Pool              string               `json:"pool,omitempty"`
	Tags              []string             `json:"tags,omitempty"`
	PayloadReceived   bool                 `json:"payloadReceived,omitempty"`
}

type accountCredentialInput struct {
	APIKey        string            `json:"apiKey,omitempty"`
	ProviderKeys  map[string]string `json:"providerKeys,omitempty"`
	ADCJSON       string            `json:"adcJson,omitempty"`
	HeadlessToken string            `json:"headlessToken,omitempty"`
}

func accountAuthKind(v string) bool {
	switch v {
	case "metadata_only", "oauth_session", "api_key", "provider_bundle", "service_credentials":
		return true
	}
	return false
}
func accountStrategy(v string) bool {
	switch v {
	case "file_replace", "json_provider_merge", "file_plus_config", "env_or_file", "adc_or_file", "none":
		return true
	}
	return false
}
func accountAction(v string) bool {
	switch v {
	case "inspect", "pull", "push", "rollback", "clear":
		return true
	}
	return false
}
func accountVendor(h Harness) string {
	switch h.Protocol {
	case "codex-app-server":
		return "codex"
	case "pi-rpc":
		return "pi"
	}
	switch strings.ToLower(h.ID) {
	case "codex", "pi", "opencode", "claude", "qwen", "copilot", "antigravity":
		return strings.ToLower(h.ID)
	}
	name := strings.ToLower(strings.TrimSpace(h.Name))
	switch {
	case strings.Contains(name, "codex"):
		return "codex"
	case strings.Contains(name, "antigravity"):
		return "antigravity"
	case strings.Contains(name, "claude"):
		return "claude"
	case strings.Contains(name, "opencode"):
		return "opencode"
	case strings.Contains(name, "copilot"):
		return "copilot"
	case strings.Contains(name, "qwen"):
		return "qwen"
	case name == "pi" || strings.HasPrefix(name, "pi "):
		return "pi"
	}
	return ""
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
		return nil, invalid("Credential content must contain valid JSON.")
	}
	if _, ok := v.(map[string]any); object && !ok {
		return nil, invalid("Credential content must be a JSON object.")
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
func normalizeAccountPayload(p *AccountPayloadEnvelope) (string, error) {
	if p == nil {
		return "", invalid("An account payload is required.")
	}
	original, err := json.Marshal(p)
	if err != nil {
		return "", invalid("Invalid account payload.")
	}
	if len(original) > maximumAccountPayload {
		return "", problem(413, "ACCOUNT_PAYLOAD_TOO_LARGE", "Account payload exceeds 128 KiB.")
	}
	if p.Version != 1 || !accountAuthKind(p.AuthKind) || p.AuthKind == "metadata_only" {
		return "", invalid("Unsupported account payload version or authKind.")
	}
	vendor, kind, form := "", "", ""
	switch p.Format {
	case "codex_auth_json_v1":
		vendor, form = "codex", "json"
		if p.AuthKind != "api_key" && p.AuthKind != "oauth_session" {
			return "", invalid("Invalid Codex authKind.")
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
		return "", invalid("Unsupported account payload format.")
	}
	if vendor != p.Vendor || kind != "" && kind != p.AuthKind {
		return "", invalid("Account payload vendor and authKind must match its format.")
	}
	if form == "token" && (strings.TrimSpace(p.Token) == "" || len(p.RawJSON) != 0 || len(p.Providers) != 0) || form != "token" && p.Token != "" {
		return "", invalid("Invalid credential fields for this format.")
	}
	if form == "json" {
		if len(p.Providers) != 0 {
			return "", invalid("This format requires rawJson.")
		}
		p.RawJSON, err = canonicalAccountJSON(p.RawJSON, true)
		if err != nil {
			return "", err
		}
	}
	if form == "providers" {
		if len(p.Providers) == 0 || len(p.RawJSON) != 0 {
			return "", invalid("Provide nonempty provider credentials.")
		}
		for id, raw := range p.Providers {
			if strings.TrimSpace(id) == "" {
				return "", invalid("Provider IDs must be nonempty.")
			}
			normalized, err := canonicalAccountJSON(raw, false)
			if err != nil {
				return "", err
			}
			if p.Vendor == "pi" && hasAccountCommand(normalized) {
				return "", invalid("Pi executable credential entries are not portable.")
			}
			p.Providers[id] = normalized
		}
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	if len(raw) > maximumAccountPayload {
		return "", problem(413, "ACCOUNT_PAYLOAD_TOO_LARGE", "Account payload exceeds 128 KiB.")
	}
	return digest(raw), nil
}
func manualAccountPayload(vendor string, input accountCredentialInput) (*AccountPayloadEnvelope, error) {
	count := 0
	for _, present := range []bool{input.APIKey != "", len(input.ProviderKeys) > 0, input.ADCJSON != "", input.HeadlessToken != ""} {
		if present {
			count++
		}
	}
	if count != 1 {
		return nil, invalid("Provide exactly one supported credential input.")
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
				return nil, invalid("Provider IDs and keys must be nonempty.")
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
			return nil, invalid("Provide a valid Antigravity OAuth token or JSON.")
		}
		p.AuthKind, p.Format, p.Token = "oauth_session", "antigravity_oauth_token_v1", normalized
	}
	if _, err := normalizeAccountPayload(p); err != nil {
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
func setAccountPayloadMetadata(a *subscriptionAccount, p *AccountPayloadEnvelope) error {
	hash, err := normalizeAccountPayload(p)
	if err != nil {
		return err
	}
	nextVersion := a.PayloadVersion
	if nextVersion < 1 {
		nextVersion = 1
	} else if a.PayloadHash != hash {
		nextVersion++
	}
	a.AuthKind, a.HasPayload, a.PayloadHash, a.PayloadVersion, a.SyncStrategy = p.AuthKind, true, hash, nextVersion, accountPayloadStrategy(p.Vendor)
	a.SubProviders = sortedKeys(p.Providers)
	return nil
}
func clearAccountPayloadMetadata(a *subscriptionAccount) {
	a.AuthKind, a.HasPayload, a.PayloadHash, a.PayloadVersion, a.SyncStrategy = "metadata_only", false, "", 0, "none"
	a.SubProviders = nil
}
func validateMachineAccountState(a *MachineAccountState) error {
	if a == nil {
		return invalid("An account state is required.")
	}
	if a.Quotas == nil {
		a.Quotas = []NativeAccountQuota{}
	}
	switch a.Status {
	case "authenticated", "signed_out", "not_required", "unavailable":
	default:
		return invalid("Invalid account status.")
	}
	switch a.StorageMode {
	case "file", "keyring", "env", "managed_env", "none", "unknown":
	default:
		return invalid("Invalid account storageMode.")
	}
	switch a.QuotaStatus {
	case "available", "unavailable", "not_applicable":
	default:
		return invalid("Invalid quotaStatus.")
	}
	if (a.AuthKind != "" && !accountAuthKind(a.AuthKind)) || a.LocalPayloadHash != "" && !validHash(a.LocalPayloadHash) {
		return invalid("Invalid account authKind or payload hash.")
	}
	if _, err := time.Parse(time.RFC3339Nano, a.CheckedAt); err != nil {
		return invalid("Invalid account checkedAt.")
	}
	if len(a.Providers) > 256 || len(a.EnvOverrides) > 128 || len(a.Warnings) > 128 || len(a.Quotas) > 32 {
		return invalid("Account metadata exceeds its limits.")
	}
	for _, v := range []string{a.AuthType, a.PathLabel, a.Email, a.AccountID, a.Plan, a.Capabilities.PullBlockedReason, a.Capabilities.PushBlockedReason} {
		if !bounded(v, 4096) {
			return invalid("Account metadata exceeds its limits.")
		}
	}
	for _, q := range a.Quotas {
		if !label(q.ID, 256) || !bounded(q.Name, 256) || math.IsNaN(q.UsedPercent) || math.IsInf(q.UsedPercent, 0) || q.UsedPercent < 0 || q.UsedPercent > 100 || q.WindowMinutes < 0 {
			return invalid("Invalid account quota.")
		}
		if _, err := time.Parse(time.RFC3339Nano, q.ResetsAt); err != nil {
			return invalid("Invalid quota resetsAt.")
		}
	}
	raw, _ := json.Marshal(a)
	if len(raw) > 64<<10 {
		return invalid("Account metadata exceeds 64 KiB.")
	}
	return nil
}
func validateAccountSyncState(st state) error {
	if len(st.AccountSync) > maximumAccountSyncOperations || len(st.AccountBindings) > 100000 {
		return errors.New("too many account synchronization records")
	}
	for key, b := range st.AccountBindings {
		if b == nil || key != b.MachineID+":"+b.HarnessID || !safeID(b.HarnessID) || b.PoolID != "" && !safeID(b.PoolID) || st.Machines[b.MachineID] == nil || b.CloudAccountID != "" && !safeID(b.CloudAccountID) || b.SyncedPayloadHash != "" && !validHash(b.SyncedPayloadHash) || b.UpdatedAt.IsZero() || b.CloudAccountID != "" && b.CloudAccountVersion < 1 || b.CloudAccountID == "" && (b.CloudAccountVersion != 0 || b.SyncedPayloadHash != "") || b.LastBackupID != "" && !safeID(b.LastBackupID) || b.LastOperationID != "" && !safeID(b.LastOperationID) || b.LastAction != "" && !accountAction(b.LastAction) {
			return errors.New("invalid machine account binding")
		}
		if b.BindingGeneration != "" && (!safeID(b.BindingGeneration) || b.CloudAccountID == "" || !validHash(b.SyncedPayloadHash)) {
			return errors.New("invalid account binding generation")
		}
		if b.LastObserved != nil && validateMachineAccountState(b.LastObserved) != nil {
			return errors.New("invalid observed account state")
		}
	}
	for id, record := range st.AccountSync {
		if record == nil {
			return errors.New("invalid account sync operation")
		}
		op := record.Operation
		m := st.Machines[op.MachineID]
		if id != op.ID || !safeID(id) || !safeID(record.OwnerID) || !safeID(record.InstanceID) || m == nil || m.Machine.OwnerID != record.OwnerID || !safeID(op.HarnessID) || !accountAction(op.Action) || op.CreatedAt.IsZero() || !op.ExpiresAt.After(op.CreatedAt) || op.AccountID != "" && (!safeID(op.AccountID) || op.AccountVersion < 1) || record.PayloadHash != "" && !validHash(record.PayloadHash) {
			return errors.New("invalid account sync operation")
		}
		switch op.Status {
		case "pending", "succeeded", "failed", "expired", "cancelled":
		default:
			return errors.New("invalid account sync status")
		}
		if op.AccountID == "" && op.AccountVersion != 0 || validateSelectedProviders(record.SelectedProviders) != nil || validateSelectedProviders(record.CapturedProviders) != nil || record.BackupID != "" && !safeID(record.BackupID) || record.PayloadReceived && (op.Action != "pull" || op.AccountID == "" || !validHash(record.PayloadHash)) {
			return errors.New("invalid account sync transfer metadata")
		}
		if op.Result != nil && (op.Result.Action != op.Action || op.Result.Vendor != record.Vendor || !bounded(op.Result.Summary, 4096) || op.Result.BackupID != "" && !safeID(op.Result.BackupID) || op.Result.State != nil && validateMachineAccountState(op.Result.State) != nil) {
			return errors.New("invalid account sync result")
		}
	}
	return nil
}

func accountBindingSyncState(b *MachineAccountBinding, a *subscriptionAccount) string {
	if b.CloudAccountID == "" || a == nil {
		return "unlinked"
	}
	observed := b.LastObserved
	if observed != nil && len(observed.EnvOverrides) > 0 && a.AuthKind == "oauth_session" {
		return "env_overridden"
	}
	if observed != nil && observed.LocalPayloadHash != "" && observed.LocalPayloadHash != a.PayloadHash {
		if b.SyncedPayloadHash == a.PayloadHash {
			return "local_drifted"
		}
		return "cloud_outdated"
	}
	if b.SyncedPayloadHash != "" && b.SyncedPayloadHash != a.PayloadHash {
		return "cloud_outdated"
	}
	return "synced"
}
