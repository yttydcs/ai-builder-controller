package resources

import (
	"encoding/json"
	"log/slog"
	"net/mail"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// These are connection profiles, not Node registrations. They never advertise

// presence or execution capacity and are not eligible for opening sessions.

type DeviceConnection struct {
	Type string `json:"type"`

	Endpoint string `json:"endpoint"`

	Username string `json:"username,omitempty"`

	Context string `json:"context,omitempty"`

	Namespace string `json:"namespace,omitempty"`

	CredentialID string `json:"credentialId,omitempty"`
}

// Subscription metadata is public to its owner; credential envelopes live only in encrypted blobs.

type SubscriptionAccount struct {
	Provider string `json:"provider"`

	Email string `json:"email,omitempty"`

	Plan string `json:"plan,omitempty"`

	AuthKind string `json:"authKind,omitempty"`

	AccountID string `json:"accountId,omitempty"`

	SubProviders []string `json:"subProviders,omitempty"`

	SyncStrategy string `json:"syncStrategy,omitempty"`

	HasPayload bool `json:"hasPayload,omitempty"`

	PayloadHash string `json:"payloadHash,omitempty"`

	PayloadVersion int `json:"payloadVersion,omitempty"`

	SourceKind string `json:"sourceKind,omitempty"`

	SourceMachineID string `json:"sourceMachineId,omitempty"`

	SourceHarnessID string `json:"sourceHarnessId,omitempty"`

	PulledAt *time.Time `json:"pulledAt,omitempty"`

	Pool string `json:"pool,omitempty"`

	Tags []string `json:"tags,omitempty"`

	QuotaCheckedAt *time.Time `json:"quotaCheckedAt,omitempty"`

	LastQuota *AccountQuotaSummary `json:"lastQuota,omitempty"`
}

type InventoryContent struct {
	Notes string `json:"notes,omitempty"`

	Secret string `json:"secret,omitempty"`

	AccountPayload *AccountPayloadEnvelope `json:"accountPayload,omitempty"`
}

func validSubscriptionAccount(value *SubscriptionAccount) bool {

	if value == nil || !bounded(value.Plan, 4096) || !bounded(value.Pool, 128) || len(value.Tags) > 128 {

		return false

	}

	for _, tag := range value.Tags {

		if !label(tag, 256) {

			return false

		}

	}

	if value.HasPayload && (!validHash(value.PayloadHash) || value.PayloadVersion < 1 || !ValidAccountAuthKind(value.AuthKind) || value.AuthKind == "metadata_only" || !ValidAccountStrategy(value.SyncStrategy)) {

		return false

	}

	switch value.Provider {

	case "codex", "antigravity", "gemini", "claude", "pi", "opencode", "copilot", "qwen", "other":

	default:

		return false

	}

	if value.Email != "" {

		parsed, err := mail.ParseAddress(value.Email)

		if err != nil || parsed.Address != value.Email || parsed.Name != "" || len(value.Email) > 254 {

			return false

		}

	}

	return true

}

func Category(record Record) string {

	if record.Category != "" {

		return record.Category

	}

	if record.Kind == "skill" {

		return "skill"

	}

	return "general"

}

func ValidCategory(category, kind string) bool {

	if kind == "skill" {

		return category == "skill"

	}

	switch category {

	case "instructions", "mcp", "harness", "command", "general":

		return true

	}

	return false

}

func InventoryPathKind(value string) string {

	if strings.HasPrefix(value, "/api/v1/device-resources") {

		return "device_resource"

	}

	if strings.HasPrefix(value, "/api/v1/credentials") {

		return "credential"

	}

	if strings.HasPrefix(value, "/api/v1/subscription-accounts") {

		return "subscription_account"

	}

	return ""

}

func OptionalInventoryLabel(value string, maximum int) bool {

	return value == "" || label(value, maximum)

}

func validCredentialType(value string) bool {

	return value == "api_key" || value == "password" || value == "ssh_key" || value == "kubeconfig"

}

func validDeviceEndpoint(kind, endpoint string) bool {

	if endpoint == "" || len(endpoint) > 2048 || !utf8.ValidString(endpoint) || strings.IndexFunc(endpoint, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) >= 0 {

		return false

	}

	u, err := url.Parse(endpoint)

	if err != nil || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(endpoint, "#") {

		return false

	}

	if port := u.Port(); port != "" {

		value, err := strconv.Atoi(port)

		if err != nil || value < 1 || value > 65535 {

			return false

		}

	}

	network := u.Hostname() != "" && !strings.ContainsAny(u.Hostname(), "/\\")

	switch kind {

	case "ssh":

		return u.Scheme == "ssh" && network && (u.Path == "" || u.Path == "/")

	case "kubernetes", "http":

		return (u.Scheme == "https" || u.Scheme == "http") && network

	case "docker":

		if u.Scheme == "unix" {

			return u.Host == "" && strings.HasPrefix(u.Path, "/") && path.Clean(u.Path) == u.Path && u.Path != "/"

		}

		if u.Scheme == "npipe" {

			return u.Host == "" && strings.HasPrefix(u.Path, "//./pipe/") && len(u.Path) > len("//./pipe/") && !strings.Contains(u.Path, "..")

		}

		return (u.Scheme == "https" || u.Scheme == "http" || u.Scheme == "tcp") && network

	case "other":

		return (u.Scheme == "https" || u.Scheme == "http" || u.Scheme == "ssh" || u.Scheme == "tcp") && network

	}

	return false

}

func ValidateDeviceConnection(connection *DeviceConnection) error {

	if connection == nil || !validDeviceEndpoint(connection.Type, connection.Endpoint) || !OptionalInventoryLabel(connection.Username, 128) || !OptionalInventoryLabel(connection.Context, 256) || !OptionalInventoryLabel(connection.Namespace, 253) || connection.CredentialID != "" && !safeID(connection.CredentialID) {

		return invalid("Use a supported device type and an explicit connection URL without embedded credentials, query parameters, fragments or control characters.")

	}

	if connection.Type != "kubernetes" && (connection.Context != "" || connection.Namespace != "") {

		return invalid("Context and namespace apply only to Kubernetes ")

	}

	return nil

}

func ValidateInventoryMetadata(record Record) error {

	if !label(record.Name, 128) || record.Size > 1<<20 || record.Filename != "" || record.MediaType != "" || record.SessionID != "" || record.Category != "" {

		return invalid("Invalid private resource metadata.")

	}

	if record.Kind == "device_resource" {

		if record.CredentialType != "" || record.Username != "" || record.Subscription != nil {

			return invalid("Invalid device profile metadata.")

		}

		return ValidateDeviceConnection(record.Connection)

	}

	if record.Kind == "subscription_account" {

		if record.CredentialType != "" || record.Username != "" || record.Connection != nil || !validSubscriptionAccount(record.Subscription) {

			return invalid("Use a supported Harness provider, an optional valid email and a bounded plan label.")

		}

		return nil

	}

	if record.Kind != "credential" || !validCredentialType(record.CredentialType) || record.Connection != nil || record.Subscription != nil || !OptionalInventoryLabel(record.Username, 128) {

		return invalid("Use a supported credential type and a bounded username.")

	}

	return nil

}

func ValidateInventoryContent(content InventoryContent, credential bool, maximum int64) error {

	if !utf8.ValidString(content.Notes) || len(content.Notes) > 16384 || strings.ContainsRune(content.Notes, 0) {

		return invalid("Notes must contain at most 16KiB of UTF-8 text without NUL characters.")

	}

	if credential && (!utf8.ValidString(content.Secret) || strings.TrimSpace(content.Secret) == "" || strings.ContainsRune(content.Secret, 0)) {

		return invalid("Provide a nonempty UTF-8 credential secret without NUL characters.")

	}

	raw, err := json.Marshal(content)

	if err != nil {

		return err

	}

	if int64(len(raw)) > maximum {

		return problem(413, "RESOURCE_TOO_LARGE", "The private connection profile or credential exceeds the configured configuration byte limit.")

	}

	return nil

}

func InventoryDTO(record Record, content *InventoryContent) map[string]any {

	result := map[string]any{"id": record.ID, "name": record.Name, "createdAt": record.CreatedAt, "updatedAt": record.UpdatedAt, "version": record.Version}

	if record.Kind == "device_resource" {

		connection := record.Connection

		result["type"], result["endpoint"] = connection.Type, connection.Endpoint

		if connection.Username != "" {

			result["username"] = connection.Username

		}

		if connection.Context != "" {

			result["context"] = connection.Context

		}

		if connection.Namespace != "" {

			result["namespace"] = connection.Namespace

		}

		if connection.CredentialID != "" {

			result["credentialId"] = connection.CredentialID

		}

	} else if record.Kind == "subscription_account" {

		a := record.Subscription

		result["provider"], result["status"], result["authKind"], result["hasPayload"] = a.Provider, "unverified", "metadata_only", a.HasPayload

		if a.HasPayload {

			result["status"], result["authKind"] = "managed", a.AuthKind

		}

		put := func(key string, value any, present bool) {

			if present {

				result[key] = value

			}

		}

		put("email", a.Email, a.Email != "")

		put("plan", a.Plan, a.Plan != "")

		put("accountId", a.AccountID, a.AccountID != "")

		put("subProviders", a.SubProviders, len(a.SubProviders) > 0)

		put("syncStrategy", a.SyncStrategy, a.SyncStrategy != "")

		put("payloadHash", a.PayloadHash, a.PayloadHash != "")

		put("payloadVersion", a.PayloadVersion, a.PayloadVersion > 0)

		put("sourceKind", a.SourceKind, a.SourceKind != "")

		put("sourceMachineId", a.SourceMachineID, a.SourceMachineID != "")

		put("sourceHarnessId", a.SourceHarnessID, a.SourceHarnessID != "")

		put("pulledAt", a.PulledAt, a.PulledAt != nil)

		put("pool", a.Pool, a.Pool != "")

		put("tags", a.Tags, len(a.Tags) > 0)

		put("lastQuota", a.LastQuota, a.LastQuota != nil)

		put("quotaCheckedAt", a.QuotaCheckedAt, a.QuotaCheckedAt != nil)

	} else {

		result["type"], result["hasSecret"] = record.CredentialType, true

		if record.Username != "" {

			result["username"] = record.Username

		}

	}

	if content != nil {

		result["notes"] = content.Notes

	}

	return result

}

func InventoryResponseKey(kind string, plural bool) string {

	if kind == "subscription_account" {

		if plural {

			return "accounts"

		}

		return "account"

	}

	if kind == "device_resource" {

		if plural {

			return "devices"

		}

		return "device"

	}

	if plural {

		return "credentials"

	}

	return "credential"

}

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

func ValidAccountAuthKind(v string) bool {
	switch v {
	case "metadata_only", "oauth_session", "api_key", "provider_bundle", "service_credentials":
		return true
	}
	return false
}

func ValidAccountStrategy(v string) bool {
	switch v {
	case "file_replace", "json_provider_merge", "file_plus_config", "env_or_file", "adc_or_file", "none":
		return true
	}
	return false
}

func (s *Store) ReadInventoryContent(record Record) (InventoryContent, error) {

	var result InventoryContent

	raw, err := s.ReadBlob(record)

	if err == nil {

		err = decodeStoredJSON(raw, &result)

	}

	if err == nil {

		err = ValidateInventoryContent(result, record.Kind == "credential", 1<<20)

	}

	if err != nil {

		slog.Error("read private connection resource", "resourceId", record.ID)

		return InventoryContent{}, problem(500, "RESOURCE_CONTENT_UNAVAILABLE", "Private resource content is unavailable; restore the original owner secret and a matching private backup.")

	}

	return result, nil

}

type AccountCredentialInput struct {
	APIKey        string            `json:"apiKey,omitempty"`
	ProviderKeys  map[string]string `json:"providerKeys,omitempty"`
	ADCJSON       string            `json:"adcJson,omitempty"`
	HeadlessToken string            `json:"headlessToken,omitempty"`
}
