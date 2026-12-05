package agentplatform

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const maxResourceManifest = 16 << 20
const maximumAssets = 1000
const maximumConfigurations = 1000
const maximumResources = 10000
const maximumResourceReplays = 20000

type resourceLimits struct {
	MaxAssetBytes         int64 `json:"maxAssetBytes"`
	MaxConfigurationBytes int64 `json:"maxConfigurationBytes"`
	MaxAccountBytes       int64 `json:"maxAccountBytes"`
	MaxAssets             int   `json:"maxAssets"`
	MaxConfigurations     int   `json:"maxConfigurations"`
}

type personalResource struct {
	ID             string                    `json:"id"`
	OwnerID        string                    `json:"ownerId"`
	ProjectID      string                    `json:"projectId,omitempty"`
	Name           string                    `json:"name"`
	Kind           string                    `json:"kind"`
	Category       string                    `json:"category,omitempty"`
	IntegrationKey string                    `json:"integrationKey,omitempty"`
	Connection     *deviceConnection         `json:"connection,omitempty"`
	CredentialType string                    `json:"credentialType,omitempty"`
	Username       string                    `json:"username,omitempty"`
	Subscription   *subscriptionAccount      `json:"subscription,omitempty"`
	Filename       string                    `json:"filename,omitempty"`
	SkillSlug      string                    `json:"skillSlug,omitempty"`
	Description    string                    `json:"description,omitempty"`
	SkillBundle    bool                      `json:"skillBundle,omitempty"`
	SkillFiles     []SkillFileSummary        `json:"skillFiles,omitempty"`
	StorageBinding *CloudSkillStorageBinding `json:"storageBinding,omitempty"`
	MediaType      string                    `json:"mediaType,omitempty"`
	Size           int64                     `json:"size"`
	SessionID      string                    `json:"sessionId,omitempty"`
	CreatedAt      time.Time                 `json:"createdAt"`
	UpdatedAt      time.Time                 `json:"updatedAt"`
	Version        int                       `json:"version"`
	BlobID         string                    `json:"blobId"`
	Hash           string                    `json:"hash"`
}

type resourceReplay struct {
	ProjectID    string    `json:"projectId,omitempty"`
	AssetOwnerID string    `json:"assetOwnerId,omitempty"`
	OwnerID      string    `json:"ownerId"`
	Hash         string    `json:"hash"`
	Status       int       `json:"status"`
	Body         []byte    `json:"body"`
	Expires      time.Time `json:"expires"`
}

type resourceState struct {
	AccountPools       map[string]AccountPool              `json:"accountPools,omitempty"`
	AccountHealth      map[string]AccountHealthState       `json:"accountHealth,omitempty"`
	ConfigVariables    map[string]configurationVariableSet `json:"configurationVariables,omitempty"`
	Version            int                                 `json:"version"`
	Records            map[string]personalResource         `json:"records"`
	Replays            map[string]resourceReplay           `json:"replays"`
	ModelPins          map[string]modelPinPreferences      `json:"modelPins,omitempty"`
	SeededIntegrations map[string][]string                 `json:"seededIntegrations,omitempty"`
}

func cloneSeededIntegrations(seeded map[string][]string) map[string][]string {
	result := make(map[string][]string, len(seeded))
	for owner, keys := range seeded {
		result[owner] = slices.Clone(keys)
	}
	return result
}

func (st *resourceState) markIntegrationSeeded(owner, key string) {
	if st.SeededIntegrations == nil {
		st.SeededIntegrations = map[string][]string{}
	}
	if !slices.Contains(st.SeededIntegrations[owner], key) {
		st.SeededIntegrations[owner] = append(st.SeededIntegrations[owner], key)
	}
}

type modelPinPreferences struct {
	Version   int                 `json:"version"`
	ModelPins map[string][]string `json:"modelPins"`
	UpdatedAt *time.Time          `json:"updatedAt,omitempty"`
}

func validateModelPins(preferences modelPinPreferences) error {
	if preferences.Version < 0 || preferences.Version > 1<<53-1 || len(preferences.ModelPins) > 32 {
		return invalid("Model pins require a safe version and at most 32 native Harness identities.")
	}
	for harnessKey, models := range preferences.ModelPins {
		if len(harnessKey) == 0 || len(harnessKey) > 128 || !label(harnessKey, 128) || strings.ContainsAny(harnessKey, " \t\r\n") || len(models) > 64 {
			return invalid("Use a native harnessKey and at most 64 pinned models per Harness.")
		}
		seen := map[string]bool{}
		for _, model := range models {
			if len(model) == 0 || len(model) > 256 || !label(model, 256) || seen[model] {
				return invalid("Pinned model IDs must be unique bounded native IDs.")
			}
			seen[model] = true
		}
	}
	return nil
}

func resourceSettings(cfg Config) (resourceLimits, error) {
	limits := resourceLimits{16 << 20, 256 << 10, 256 << 20, maximumAssets, maximumConfigurations}
	if cfg.MaxAssetBytes != 0 {
		limits.MaxAssetBytes = cfg.MaxAssetBytes
	}
	if cfg.MaxConfigurationBytes != 0 {
		limits.MaxConfigurationBytes = cfg.MaxConfigurationBytes
	}
	if cfg.MaxAccountResourceBytes != 0 {
		limits.MaxAccountBytes = cfg.MaxAccountResourceBytes
	}
	if limits.MaxAssetBytes < 1 || limits.MaxAssetBytes > 64<<20 || limits.MaxConfigurationBytes < 1 || limits.MaxConfigurationBytes > 1<<20 || limits.MaxAccountBytes < 1 || limits.MaxAccountBytes > 1<<40 {
		return limits, errors.New("resource limits require asset bytes 1..64MiB, configuration bytes 1..1MiB and account bytes 1..1TiB")
	}
	return limits, nil
}

func resourceFilename(name string) bool {
	if !utf8.ValidString(name) || strings.TrimSpace(name) != name || len(name) == 0 || len(name) > 180 || name == "." || name == ".." || strings.HasSuffix(name, ".") || strings.ContainsAny(name, `/\<>:"|?*`) {
		return false
	}
	for _, character := range name {
		if unicode.IsControl(character) {
			return false
		}
	}
	base := strings.ToUpper(strings.SplitN(name, ".", 2)[0])
	if base == "CON" || base == "PRN" || base == "AUX" || base == "NUL" {
		return false
	}
	return !(len(base) == 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) && base[3] >= '1' && base[3] <= '9')
}

func previewable(mediaType string) bool {
	return mediaType == "image/png" || mediaType == "image/jpeg" || mediaType == "image/gif" || mediaType == "image/webp"
}

func resourceDTO(record personalResource, content *string) map[string]any {
	result := map[string]any{"id": record.ID, "name": record.Name, "size": record.Size, "createdAt": record.CreatedAt, "updatedAt": record.UpdatedAt, "version": record.Version}
	if record.Kind == "asset" {
		result["mediaType"], result["previewable"] = record.MediaType, previewable(record.MediaType)
		result["ownerId"] = record.OwnerID
		if record.ProjectID != "" {
			result["projectId"] = record.ProjectID
		}
		if record.SessionID != "" {
			result["sessionId"] = record.SessionID
		}
	} else {
		result["kind"], result["filename"] = record.Kind, record.Filename
		result["category"] = configurationCategory(record)
		if record.Kind == "skill" {
			if record.SkillSlug != "" {
				result["skillSlug"] = record.SkillSlug
			}
			if record.Description != "" {
				result["description"] = record.Description
			}
			if record.SkillBundle {
				result["skillBundle"] = true
			}
			if len(record.SkillFiles) > 0 {
				result["fileCount"] = len(record.SkillFiles)
			}
		}
		if record.IntegrationKey != "" {
			result["integrationKey"] = record.IntegrationKey
		}
		if content != nil {
			result["content"] = *content
		}
	}
	return result
}

func validConfigurationIntegration(record personalResource) bool {
	switch record.IntegrationKey {
	case "":
		return true
	case "ai-builder-memory-skill", "ai-builder-skill":
		return record.Kind == "skill" && configurationCategory(record) == "skill"
	case "ai-builder-memory-mcp":
		return record.Kind == "json" && configurationCategory(record) == "mcp"
	default:
		return false
	}
}

func versionMatches(record personalResource, version int) error {
	if version < 1 {
		return invalid("expectedVersion must be a positive integer from the current resource.")
	}
	if record.Version != version {
		return problem(http.StatusConflict, "RESOURCE_CHANGED", "This resource changed in another client; reload it before editing or deleting.")
	}
	return nil
}
