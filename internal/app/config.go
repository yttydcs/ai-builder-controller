// Package app assembles the Controller HTTP application and manages its lifetime.
package app

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	GitHubToken                  string
	PostgresDSN                  string
	ElasticsearchURL             string
	ElasticsearchUser            string
	ElasticsearchPassword        string
	ElasticsearchIndex           string
	AdminToken                   string
	PreviousAdminToken           string
	PublicOrigin                 string
	AllowedOrigins               []string
	AllowInsecureHTTP            bool
	AllowPrivateMessageEndpoints bool
	AllowPrivateStorageEndpoints bool
	DisableMessaging             bool
	DisableKnowledge             bool
	DisableStorage               bool
	DisableTables                bool
	StorageDirectory             string
	OfficialSkillsRepo           string
	OfficialSkillsBranch         string
	OfficialSkillsRawBase        string
	OfficialSkillsCheckInterval  time.Duration
	MaxAssetBytes                int64
	MaxConfigurationBytes        int64
	MaxAccountResourceBytes      int64
	AntigravityOAuthClientID     string
	AntigravityOAuthClientSecret string
	quotaHTTP                    *http.Client
	Now                          func() time.Time
}

func ConfigureEnvironment() (Config, error) {
	return readEnvironment(os.Getenv)
}

func readEnvironment(get func(string) string) (Config, error) {
	c := Config{
		AntigravityOAuthClientID:     get("AI_BUILDER_ANTIGRAVITY_OAUTH_CLIENT_ID"),
		AntigravityOAuthClientSecret: get("AI_BUILDER_ANTIGRAVITY_OAUTH_CLIENT_SECRET"),
		PostgresDSN:                  get("AI_BUILDER_POSTGRES_DSN"),
		ElasticsearchURL:             get("AI_BUILDER_ELASTICSEARCH_URL"),
		ElasticsearchUser:            get("AI_BUILDER_ELASTICSEARCH_USER"),
		ElasticsearchPassword:        get("AI_BUILDER_ELASTICSEARCH_PASSWORD"),
		AdminToken:                   get("AI_BUILDER_ADMIN_TOKEN"), PreviousAdminToken: get("AI_BUILDER_PREVIOUS_ADMIN_TOKEN"),
		PublicOrigin: get("AI_BUILDER_PUBLIC_ORIGIN"), StorageDirectory: get("AI_BUILDER_STORAGE_DIR"),
		OfficialSkillsRepo: get("AI_BUILDER_OFFICIAL_SKILLS_REPO"), OfficialSkillsBranch: get("AI_BUILDER_OFFICIAL_SKILLS_BRANCH"),
		OfficialSkillsRawBase: get("AI_BUILDER_OFFICIAL_SKILLS_RAW_BASE"), OfficialSkillsCheckInterval: 6 * time.Hour,
	}
	c.GitHubToken = strings.TrimSpace(get("AI_BUILDER_GITHUB_TOKEN"))
	if c.GitHubToken == "" {
		c.GitHubToken = strings.TrimSpace(get("GITHUB_TOKEN"))
	}
	if raw := get("AI_BUILDER_ALLOWED_ORIGINS"); raw != "" {
		for _, origin := range strings.Split(raw, ",") {
			c.AllowedOrigins = append(c.AllowedOrigins, strings.TrimSpace(origin))
		}
	}
	for _, flag := range []struct {
		name        string
		def, invert bool
		target      *bool
	}{
		{"AI_BUILDER_CAP_MESSAGING", true, true, &c.DisableMessaging},
		{"AI_BUILDER_CAP_KNOWLEDGE", true, true, &c.DisableKnowledge},
		{"AI_BUILDER_CAP_STORAGE", true, true, &c.DisableStorage},
		{"AI_BUILDER_CAP_TABLES", c.ElasticsearchURL != "", true, &c.DisableTables},
		{"AI_BUILDER_ALLOW_INSECURE_HTTP", false, false, &c.AllowInsecureHTTP},
		{"AI_BUILDER_ALLOW_PRIVATE_MESSAGE_ENDPOINTS", false, false, &c.AllowPrivateMessageEndpoints},
		{"AI_BUILDER_ALLOW_PRIVATE_STORAGE_ENDPOINTS", false, false, &c.AllowPrivateStorageEndpoints},
	} {
		value := flag.def
		if raw := get(flag.name); raw != "" {
			var err error
			value, err = strconv.ParseBool(raw)
			if err != nil {
				return Config{}, fmt.Errorf("%s must be a boolean", flag.name)
			}
		}
		*flag.target = value != flag.invert
	}
	if !c.DisableTables && c.ElasticsearchURL == "" {
		return Config{}, errors.New("AI_BUILDER_CAP_TABLES=true requires AI_BUILDER_ELASTICSEARCH_URL")
	}
	for name, target := range map[string]*int64{"AI_BUILDER_MAX_ASSET_BYTES": &c.MaxAssetBytes, "AI_BUILDER_MAX_CONFIGURATION_BYTES": &c.MaxConfigurationBytes, "AI_BUILDER_MAX_ACCOUNT_RESOURCE_BYTES": &c.MaxAccountResourceBytes} {
		if raw := get(name); raw != "" {
			value, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || value < 1 {
				return Config{}, fmt.Errorf("%s must be a positive byte count", name)
			}
			*target = value
		}
	}
	if raw := get("AI_BUILDER_OFFICIAL_SKILLS_CHECK_INTERVAL"); raw != "" {
		value, err := time.ParseDuration(raw)
		if err != nil || value < 0 {
			return Config{}, errors.New("AI_BUILDER_OFFICIAL_SKILLS_CHECK_INTERVAL must be 0 or a positive duration")
		}
		c.OfficialSkillsCheckInterval = value
	}
	return c, c.validate()
}

func (c Config) validate() error {
	if strings.TrimSpace(c.PostgresDSN) == "" {
		return errors.New("AI_BUILDER_POSTGRES_DSN is required")
	}
	if len(c.AdminToken) < 32 {
		return errors.New("AI_BUILDER_ADMIN_TOKEN must contain at least 32 characters")
	}
	if c.PreviousAdminToken != "" && len(c.PreviousAdminToken) < 32 {
		return errors.New("AI_BUILDER_PREVIOUS_ADMIN_TOKEN must contain at least 32 characters")
	}
	origins := append([]string{}, c.AllowedOrigins...)
	if c.PublicOrigin != "" {
		origins = append(origins, c.PublicOrigin)
	}
	for _, origin := range origins {
		u, err := url.Parse(origin)
		if err != nil || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Scheme != "http" && u.Scheme != "https" {
			return errors.New("AI_BUILDER_PUBLIC_ORIGIN and AI_BUILDER_ALLOWED_ORIGINS require exact HTTP(S) origins")
		}
	}
	return nil
}
