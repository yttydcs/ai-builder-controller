package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ai-builder/controller/internal/agentplatform"
)

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "--version" || os.Args[1] == "-v") {
		fmt.Printf("ai-builder-controller %s (channel=%s commit=%s built=%s)\n",
			agentplatform.BuildVersion, agentplatform.BuildChannel, agentplatform.BuildCommit, agentplatform.BuildTime)
		return
	}
	if err := run(); err != nil {
		slog.Error("controller stopped", "error", err)
		os.Exit(1)
	}
}

func run() error {
	certFile, keyFile := os.Getenv("AI_BUILDER_TLS_CERT_FILE"), os.Getenv("AI_BUILDER_TLS_KEY_FILE")
	if err := validateTLSFiles(certFile, keyFile); err != nil {
		return err
	}
	var origins []string
	if value := os.Getenv("AI_BUILDER_ALLOWED_ORIGINS"); value != "" {
		for _, origin := range strings.Split(value, ",") {
			origins = append(origins, strings.TrimSpace(origin))
		}
	}
	allowInsecure := false
	if value := os.Getenv("AI_BUILDER_ALLOW_INSECURE_HTTP"); value != "" {
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return errors.New("AI_BUILDER_ALLOW_INSECURE_HTTP must be a boolean")
		}
		allowInsecure = parsed
	}
	resourceBytes := map[string]int64{}
	for _, name := range []string{"AI_BUILDER_MAX_ASSET_BYTES", "AI_BUILDER_MAX_CONFIGURATION_BYTES", "AI_BUILDER_MAX_ACCOUNT_RESOURCE_BYTES"} {
		if raw := os.Getenv(name); raw != "" {
			value, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || value < 1 {
				return fmt.Errorf("%s must be a positive byte count", name)
			}
			resourceBytes[name] = value
		}
	}
	config := agentplatform.Config{StateFile: os.Getenv("AI_BUILDER_STATE_FILE"), AdminToken: os.Getenv("AI_BUILDER_ADMIN_TOKEN"), PreviousAdminToken: os.Getenv("AI_BUILDER_PREVIOUS_ADMIN_TOKEN"), AllowedOrigins: origins, PublicOrigin: os.Getenv("AI_BUILDER_PUBLIC_ORIGIN"), AllowInsecureHTTP: allowInsecure, ResourceDirectory: os.Getenv("AI_BUILDER_RESOURCE_DIR"), MemoryDirectory: os.Getenv("AI_BUILDER_MEMORY_DIR"), MaxAssetBytes: resourceBytes["AI_BUILDER_MAX_ASSET_BYTES"], MaxConfigurationBytes: resourceBytes["AI_BUILDER_MAX_CONFIGURATION_BYTES"], MaxAccountResourceBytes: resourceBytes["AI_BUILDER_MAX_ACCOUNT_RESOURCE_BYTES"]}
	config.StorageDirectory = os.Getenv("AI_BUILDER_STORAGE_DIR")
	officialRepo := strings.TrimSpace(os.Getenv("AI_BUILDER_OFFICIAL_SKILLS_REPO"))
	if officialRepo == "" {
		officialRepo = agentplatform.DefaultOfficialSkillsRepo
	}
	config.OfficialSkillsRepo = officialRepo
	config.OfficialSkillsBranch = strings.TrimSpace(os.Getenv("AI_BUILDER_OFFICIAL_SKILLS_BRANCH"))
	config.OfficialSkillsRawBase = strings.TrimSpace(os.Getenv("AI_BUILDER_OFFICIAL_SKILLS_RAW_BASE"))
	config.OfficialSkillsCheckInterval = agentplatform.DefaultOfficialSkillsCheckInterval
	if rawInterval := strings.TrimSpace(os.Getenv("AI_BUILDER_OFFICIAL_SKILLS_CHECK_INTERVAL")); rawInterval != "" {
		if rawInterval == "0" {
			config.OfficialSkillsCheckInterval = 0
		} else {
			parsed, err := time.ParseDuration(rawInterval)
			if err != nil || parsed < 0 {
				return errors.New("AI_BUILDER_OFFICIAL_SKILLS_CHECK_INTERVAL must be 0 or a valid positive duration")
			}
			config.OfficialSkillsCheckInterval = parsed
		}
	}
	if err := configureDataPlane(&config); err != nil {
		return err
	}
	platform, err := agentplatform.NewServer(config)
	if err != nil {
		return err
	}
	defer platform.Close()
	address := os.Getenv("AI_BUILDER_HTTP_ADDR")
	if address == "" {
		address = "127.0.0.1:24000"
	}
	server := &http.Server{Addr: address, Handler: platform, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	failures := make(chan error, 1)
	go func() {
		slog.Info("starting agent platform controller", "address", address, "version", agentplatform.BuildVersion, "channel", agentplatform.BuildChannel)
		if certFile != "" {
			failures <- server.ListenAndServeTLS(certFile, keyFile)
		} else {
			failures <- server.ListenAndServe()
		}
	}()
	var fatalErr error
	select {
	case err := <-failures:
		if !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("serve HTTP: %w", err)
		}
	case err := <-platform.Fatal():
		slog.Error("controller fatal condition; initiating fail-fast graceful shutdown", "error", err)
		fatalErr = err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := server.Shutdown(shutdown); err != nil {
		return fmt.Errorf("shutdown HTTP: %w", err)
	}
	return fatalErr
}

func validateTLSFiles(certFile, keyFile string) error {
	if (certFile == "") != (keyFile == "") {
		return errors.New("AI_BUILDER_TLS_CERT_FILE and AI_BUILDER_TLS_KEY_FILE must be provided together")
	}
	if certFile != "" {
		if _, err := tls.LoadX509KeyPair(certFile, keyFile); err != nil {
			return errors.New("Controller TLS certificate/key pair could not be loaded")
		}
	}
	return nil
}

func configureDataPlane(cfg *agentplatform.Config) error {
	cfg.PostgresDSN = os.Getenv("AI_BUILDER_POSTGRES_DSN")
	cfg.ElasticsearchURL = os.Getenv("AI_BUILDER_ELASTICSEARCH_URL")
	cfg.ElasticsearchUser = os.Getenv("AI_BUILDER_ELASTICSEARCH_USER")
	cfg.ElasticsearchPassword = os.Getenv("AI_BUILDER_ELASTICSEARCH_PASSWORD")
	cfg.AllowPrivateMessageEndpoints = os.Getenv("AI_BUILDER_ALLOW_PRIVATE_MESSAGE_ENDPOINTS") == "true"
	local := os.Getenv("LOCALAPPDATA")
	if cfg.PostgresDSN != "" || local == "" {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(local, "AIBuilder", "local", "data-plane-env.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errors.New("could not read the private table data-plane configuration")
	}
	var values struct {
		PostgresDSN string `json:"postgresDsn"`
		ESURL       string `json:"esUrl"`
		ESUser      string `json:"esUser"`
		ESPassword  string `json:"esPassword"`
	}
	if json.Unmarshal(raw, &values) != nil {
		return errors.New("invalid private table data-plane configuration")
	}
	cfg.PostgresDSN = values.PostgresDSN
	if cfg.ElasticsearchURL == "" {
		cfg.ElasticsearchURL = values.ESURL
	}
	if cfg.ElasticsearchUser == "" {
		cfg.ElasticsearchUser = values.ESUser
	}
	if cfg.ElasticsearchPassword == "" {
		cfg.ElasticsearchPassword = values.ESPassword
	}
	return nil
}
