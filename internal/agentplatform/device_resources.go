package agentplatform

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/mail"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// These are connection profiles, not Node registrations. They never advertise
// presence or execution capacity and are not eligible for opening sessions.
type deviceConnection struct {
	Type         string `json:"type"`
	Endpoint     string `json:"endpoint"`
	Username     string `json:"username,omitempty"`
	Context      string `json:"context,omitempty"`
	Namespace    string `json:"namespace,omitempty"`
	CredentialID string `json:"credentialId,omitempty"`
}

type inventoryContent struct {
	Notes          string                  `json:"notes,omitempty"`
	Secret         string                  `json:"secret,omitempty"`
	AccountPayload *AccountPayloadEnvelope `json:"accountPayload,omitempty"`
}

// Subscription metadata is public to its owner; credential envelopes live only in encrypted blobs.
type subscriptionAccount struct {
	Provider        string               `json:"provider"`
	Email           string               `json:"email,omitempty"`
	Plan            string               `json:"plan,omitempty"`
	AuthKind        string               `json:"authKind,omitempty"`
	AccountID       string               `json:"accountId,omitempty"`
	SubProviders    []string             `json:"subProviders,omitempty"`
	SyncStrategy    string               `json:"syncStrategy,omitempty"`
	HasPayload      bool                 `json:"hasPayload,omitempty"`
	PayloadHash     string               `json:"payloadHash,omitempty"`
	PayloadVersion  int                  `json:"payloadVersion,omitempty"`
	SourceKind      string               `json:"sourceKind,omitempty"`
	SourceMachineID string               `json:"sourceMachineId,omitempty"`
	SourceHarnessID string               `json:"sourceHarnessId,omitempty"`
	PulledAt        *time.Time           `json:"pulledAt,omitempty"`
	Pool            string               `json:"pool,omitempty"`
	Tags            []string             `json:"tags,omitempty"`
	LastQuota       *AccountQuotaSummary `json:"lastQuota,omitempty"`
}

func validSubscriptionAccount(value *subscriptionAccount) bool {
	if value == nil || !bounded(value.Plan, 4096) || !bounded(value.Pool, 128) || len(value.Tags) > 128 {
		return false
	}
	for _, tag := range value.Tags {
		if !label(tag, 256) {
			return false
		}
	}
	if value.HasPayload && (!validHash(value.PayloadHash) || value.PayloadVersion < 1 || !accountAuthKind(value.AuthKind) || value.AuthKind == "metadata_only" || !accountStrategy(value.SyncStrategy)) {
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

func configurationCategory(record personalResource) string {
	if record.Category != "" {
		return record.Category
	}
	if record.Kind == "skill" {
		return "skill"
	}
	return "general"
}

func validConfigurationCategory(category, kind string) bool {
	if kind == "skill" {
		return category == "skill"
	}
	switch category {
	case "instructions", "mcp", "harness", "command", "general":
		return true
	}
	return false
}

func inventoryPathKind(value string) string {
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

func optionalInventoryLabel(value string, maximum int) bool {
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

func validateDeviceConnection(connection *deviceConnection) error {
	if connection == nil || !validDeviceEndpoint(connection.Type, connection.Endpoint) || !optionalInventoryLabel(connection.Username, 128) || !optionalInventoryLabel(connection.Context, 256) || !optionalInventoryLabel(connection.Namespace, 253) || connection.CredentialID != "" && !safeID(connection.CredentialID) {
		return invalid("Use a supported device type and an explicit connection URL without embedded credentials, query parameters, fragments or control characters.")
	}
	if connection.Type != "kubernetes" && (connection.Context != "" || connection.Namespace != "") {
		return invalid("Context and namespace apply only to Kubernetes resources.")
	}
	return nil
}

func validateInventoryMetadata(record personalResource) error {
	if !label(record.Name, 128) || record.Size > 1<<20 || record.Filename != "" || record.MediaType != "" || record.SessionID != "" || record.Category != "" {
		return invalid("Invalid private resource metadata.")
	}
	if record.Kind == "device_resource" {
		if record.CredentialType != "" || record.Username != "" || record.Subscription != nil {
			return invalid("Invalid device profile metadata.")
		}
		return validateDeviceConnection(record.Connection)
	}
	if record.Kind == "subscription_account" {
		if record.CredentialType != "" || record.Username != "" || record.Connection != nil || !validSubscriptionAccount(record.Subscription) {
			return invalid("Use a supported Harness provider, an optional valid email and a bounded plan label.")
		}
		return nil
	}
	if record.Kind != "credential" || !validCredentialType(record.CredentialType) || record.Connection != nil || record.Subscription != nil || !optionalInventoryLabel(record.Username, 128) {
		return invalid("Use a supported credential type and a bounded username.")
	}
	return nil
}

func validateInventoryContent(content inventoryContent, credential bool, maximum int64) error {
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

func inventoryDTO(record personalResource, content *inventoryContent) map[string]any {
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

func inventoryResponseKey(kind string, plural bool) string {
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

func (s *Server) readInventoryContent(record personalResource) (inventoryContent, error) {
	var result inventoryContent
	raw, err := s.resources.readBlob(record)
	if err == nil {
		err = strictDecode(raw, &result)
	}
	if err == nil {
		err = validateInventoryContent(result, record.Kind == "credential", 1<<20)
	}
	if err != nil {
		slog.Error("read private connection resource", "resourceId", record.ID)
		return inventoryContent{}, problem(500, "RESOURCE_CONTENT_UNAVAILABLE", "Private resource content is unavailable; restore the original owner secret and a matching private backup.")
	}
	return result, nil
}

func (s *Server) readInventoryResource(w http.ResponseWriter, r *http.Request, owner, kind string) {
	id := r.PathValue("id")
	if id == "" {
		items := []personalResource{}
		for _, record := range s.resources.state.Records {
			if record.OwnerID == owner && record.Kind == kind {
				items = append(items, record)
			}
		}
		sort.Slice(items, func(i, j int) bool {
			if items[i].UpdatedAt.Equal(items[j].UpdatedAt) {
				return items[i].ID < items[j].ID
			}
			return items[i].UpdatedAt.After(items[j].UpdatedAt)
		})
		result := make([]map[string]any, 0, len(items))
		for _, record := range items {
			result = append(result, inventoryDTO(record, nil))
		}
		writeJSON(w, 200, map[string]any{inventoryResponseKey(kind, true): result, "limits": s.resources.limits})
		return
	}
	record, ok := s.resources.state.Records[id]
	if !safeID(id) || !ok || record.Kind != kind || record.OwnerID != owner {
		writeError(w, missing())
		return
	}
	content, err := s.readInventoryContent(record)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{inventoryResponseKey(kind, false): inventoryDTO(record, &content)})
}

func (s *Server) revealCredential(w http.ResponseWriter, r *http.Request, raw []byte, owner string) {
	var input struct {
		ExpectedVersion int `json:"expectedVersion"`
	}
	if err := decodeBody(raw, &input); err != nil {
		writeError(w, err)
		return
	}
	record, ok := s.resources.state.Records[r.PathValue("id")]
	if !safeID(record.ID) || !ok || record.Kind != "credential" || record.OwnerID != owner {
		writeError(w, missing())
		return
	}
	if err := versionMatches(record, input.ExpectedVersion); err != nil {
		writeError(w, err)
		return
	}
	content, err := s.readInventoryContent(record)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, 200, map[string]string{"secret": content.Secret})
}

func (s *Server) mutateInventoryResource(next *resourceState, r *http.Request, raw []byte, owner, kind string) (status int, response any, newBlob, retiredBlob string, err error) {
	id := r.PathValue("id")
	record := next.Records[id]
	if id != "" {
		if !safeID(id) || record.ID == "" || record.OwnerID != owner || record.Kind != kind {
			err = missing()
			return
		}
		if strings.HasSuffix(r.URL.Path, "/delete") {
			var input struct {
				ExpectedVersion int `json:"expectedVersion"`
			}
			if err = decodeBody(raw, &input); err != nil {
				return
			}
			if err = versionMatches(record, input.ExpectedVersion); err != nil {
				return
			}
			if kind == "credential" {
				for _, device := range next.Records {
					if device.Kind == "device_resource" && device.OwnerID == owner && device.Connection.CredentialID == id {
						err = problem(409, "CREDENTIAL_IN_USE", "This credential is referenced by a device resource; unlink it before deleting.")
						return
					}
				}
			}
			if kind == "subscription_account" {
				removePoolAccount(next, owner, id, s.now())
			}
			delete(next.Records, id)
			return 200, map[string]bool{"ok": true}, "", record.BlobID, nil
		}
		retiredBlob = record.BlobID
	} else {
		id, err = newID("resource_")
		if err != nil {
			return
		}
		record = personalResource{ID: id, OwnerID: owner, Kind: kind, CreatedAt: s.now().UTC()}
	}
	content := inventoryContent{}
	var expectedVersion int
	if kind == "device_resource" {
		var input struct {
			deviceConnection
			Name            string `json:"name"`
			Notes           string `json:"notes,omitempty"`
			ExpectedVersion int    `json:"expectedVersion,omitempty"`
		}
		if err = decodeBody(raw, &input); err != nil {
			return
		}
		record.Name, record.Connection = input.Name, &input.deviceConnection
		content.Notes, expectedVersion = input.Notes, input.ExpectedVersion
		if input.CredentialID != "" {
			credential := next.Records[input.CredentialID]
			if credential.ID == "" || credential.OwnerID != owner || credential.Kind != "credential" {
				err = missing()
				return
			}
		}
	} else if kind == "subscription_account" {
		var input struct {
			Name            string                  `json:"name"`
			Provider        string                  `json:"provider"`
			Email           string                  `json:"email,omitempty"`
			Plan            string                  `json:"plan,omitempty"`
			AuthKind        string                  `json:"authKind,omitempty"`
			Pool            string                  `json:"pool,omitempty"`
			Tags            []string                `json:"tags,omitempty"`
			Notes           string                  `json:"notes,omitempty"`
			AccountPayload  *AccountPayloadEnvelope `json:"accountPayload,omitempty"`
			CredentialInput *accountCredentialInput `json:"credentialInput,omitempty"`
			ClearCredential bool                    `json:"clearCredential,omitempty"`
			ExpectedVersion int                     `json:"expectedVersion,omitempty"`
		}
		if strictDecode(raw, &input) != nil {
			err = invalid("Invalid cloud account JSON.")
			return
		}
		if input.AuthKind != "" && !accountAuthKind(input.AuthKind) {
			err = invalid("Unsupported authKind.")
			return
		}
		if input.ClearCredential && (input.CredentialInput != nil || input.AccountPayload != nil) || input.CredentialInput != nil && input.AccountPayload != nil {
			err = invalid("Choose credentialInput or clearCredential.")
			return
		}
		meta := subscriptionAccount{Provider: input.Provider, Email: input.Email, Plan: input.Plan, Pool: input.Pool, Tags: input.Tags}
		if record.Version > 0 {
			if err = versionMatches(record, input.ExpectedVersion); err != nil {
				return
			}
			content, err = s.readInventoryContent(record)
			if err != nil {
				return
			}
			previous := *record.Subscription
			previous.Provider, previous.Email, previous.Plan, previous.Pool, previous.Tags = input.Provider, input.Email, input.Plan, input.Pool, input.Tags
			meta = previous
			if content.AccountPayload != nil && input.Provider != content.AccountPayload.Vendor && !input.ClearCredential && input.CredentialInput == nil && input.AccountPayload == nil {
				err = invalid("Changing provider requires replacement credentials or clearCredential.")
				return
			}
		}
		if input.ClearCredential {
			content.AccountPayload = nil
			clearAccountPayloadMetadata(&meta)
		}
		if input.CredentialInput != nil {
			content.AccountPayload, err = manualAccountPayload(input.Provider, *input.CredentialInput)
			if err != nil {
				return
			}
			if err = setAccountPayloadMetadata(&meta, content.AccountPayload); err != nil {
				return
			}
			delete(next.AccountHealth, id)
			meta.SourceKind = "manual"
			meta.SourceMachineID, meta.SourceHarnessID, meta.PulledAt = "", "", nil
		}
		if input.AccountPayload != nil {
			if input.AccountPayload.Vendor != input.Provider {
				err = invalid("Account payload vendor must match provider.")
				return
			}
			content.AccountPayload = input.AccountPayload
			if err = setAccountPayloadMetadata(&meta, content.AccountPayload); err != nil {
				return
			}
			delete(next.AccountHealth, id)
			meta.SourceKind = "manual"
			meta.SourceMachineID, meta.SourceHarnessID, meta.PulledAt = "", "", nil
		}
		if !meta.HasPayload || record.Subscription != nil && record.Subscription.Provider != input.Provider {
			removePoolAccount(next, owner, id, s.now())
		}
		if content.AccountPayload == nil {
			clearAccountPayloadMetadata(&meta)
		}
		record.Name, record.Subscription = input.Name, &meta
		content.Notes, expectedVersion = input.Notes, input.ExpectedVersion
	} else {
		var input struct {
			Name            string  `json:"name"`
			Type            string  `json:"type"`
			Username        string  `json:"username,omitempty"`
			Notes           string  `json:"notes,omitempty"`
			Secret          *string `json:"secret,omitempty"`
			ExpectedVersion int     `json:"expectedVersion,omitempty"`
		}
		if err = decodeBody(raw, &input); err != nil {
			return
		}
		if record.Version > 0 && record.CredentialType != input.Type && input.Secret == nil {
			err = invalid("Changing credential type requires a replacement secret.")
			return
		}
		record.Name, record.CredentialType, record.Username = input.Name, input.Type, input.Username
		expectedVersion = input.ExpectedVersion
		if input.Secret == nil && record.Version > 0 {
			content, err = s.readInventoryContent(next.Records[id])
			if err != nil {
				return
			}
		} else if input.Secret != nil {
			content.Secret = *input.Secret
		}
		content.Notes = input.Notes
	}
	if record.Version > 0 {
		if err = versionMatches(record, expectedVersion); err != nil {
			return
		}
	} else if expectedVersion != 0 {
		err = invalid("New private resources must not specify expectedVersion.")
		return
	}
	if err = validateInventoryMetadata(record); err != nil {
		return
	}
	if err = validateInventoryContent(content, kind == "credential", s.resources.limits.MaxConfigurationBytes); err != nil {
		return
	}
	var bytes []byte
	bytes, err = json.Marshal(content)
	if err != nil {
		return
	}
	record.Size, record.Hash = int64(len(bytes)), digest(bytes)
	if err = s.checkResourceQuota(*next, record); err != nil {
		return
	}
	if record.Version >= 1<<53-1 {
		err = conflict("This resource version cannot be incremented; recreate it before editing.")
		return
	}
	newBlob, err = newID("blob_")
	if err != nil {
		return
	}
	record.BlobID = newBlob
	if err = s.resources.writeBlob(newBlob, bytes); err != nil {
		return
	}
	record.Version++
	record.UpdatedAt = s.now().UTC()
	next.Records[id] = record
	status = 200
	if record.Version == 1 {
		status = 201
	}
	return status, map[string]any{inventoryResponseKey(kind, false): inventoryDTO(record, nil)}, newBlob, retiredBlob, nil
}
