package main

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ai-builder/controller/internal/app"
	"github.com/ai-builder/controller/internal/buildinfo"
)

func TestControllerTLSFilesAreExplicitAndPaired(t *testing.T) {
	if validateTLSFiles("", "") != nil {
		t.Fatal("default HTTP configuration changed")
	}
	for _, pair := range [][2]string{{"certificate.pem", ""}, {"", "key.pem"}, {"missing-cert.pem", "missing-key.pem"}} {
		if validateTLSFiles(pair[0], pair[1]) == nil {
			t.Fatal("invalid or incomplete TLS configuration accepted")
		}
	}
}
func TestControllerTLSAcceptsValidExplicitPair(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	pair := server.TLS.Certificates[0]
	key, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal("test key serialization failed")
	}
	directory := t.TempDir()
	certPath, keyPath := filepath.Join(directory, "cert.pem"), filepath.Join(directory, "key.pem")
	if os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}), 0600) != nil || os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600) != nil {
		t.Fatal("test certificate fixture failed")
	}
	if validateTLSFiles(certPath, keyPath) != nil {
		t.Fatal("valid explicit TLS pair was rejected")
	}
}

func TestControllerEnvironment(t *testing.T) {
	for _, item := range os.Environ() {
		key, _, _ := strings.Cut(item, "=")
		if strings.HasPrefix(key, "AI_BUILDER_") {
			t.Setenv(key, "")
		}
	}
	t.Setenv("AI_BUILDER_ADMIN_TOKEN", "fixture-controller-admin-token-at-least-32")
	if err := run(t.Context()); err == nil || err.Error() != "AI_BUILDER_POSTGRES_DSN is required" {
		t.Fatalf("missing DSN: %v", err)
	}
	t.Setenv("AI_BUILDER_POSTGRES_DSN", "postgres://fixture/controller")
	cfg, err := app.ConfigureEnvironment()
	if err != nil || !cfg.DisableTables || cfg.DisableMessaging || cfg.DisableKnowledge || cfg.DisableStorage || cfg.AllowPrivateStorageEndpoints {
		t.Fatalf("invalid PG-only defaults: %v", err)
	}
	t.Setenv("AI_BUILDER_ALLOW_PRIVATE_STORAGE_ENDPOINTS", "true")
	t.Setenv("AI_BUILDER_CAP_TABLES", "true")
	if _, err := app.ConfigureEnvironment(); err == nil || err.Error() != "AI_BUILDER_CAP_TABLES=true requires AI_BUILDER_ELASTICSEARCH_URL" {
		t.Fatalf("explicit Tables without ES: %v", err)
	}
	t.Setenv("AI_BUILDER_ELASTICSEARCH_URL", "http://fixture:9200")
	for _, key := range []string{"AI_BUILDER_CAP_MESSAGING", "AI_BUILDER_CAP_KNOWLEDGE", "AI_BUILDER_CAP_STORAGE"} {
		t.Setenv(key, "false")
	}
	cfg, err = app.ConfigureEnvironment()
	if err != nil || cfg.DisableTables || !cfg.DisableMessaging || !cfg.DisableKnowledge || !cfg.DisableStorage || !cfg.AllowPrivateStorageEndpoints {
		t.Fatalf("explicit capability flags were not applied: %v", err)
	}
}

func TestControllerVersion(t *testing.T) {
	for _, flag := range []string{"--version", "-v"} {
		t.Run(flag, func(t *testing.T) {
			t.Setenv("AI_BUILDER_POSTGRES_DSN", "")
			reader, writer, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close()
			args, stdout := os.Args, os.Stdout
			t.Cleanup(func() { os.Args, os.Stdout = args, stdout })
			os.Args, os.Stdout = []string{"controller", flag}, writer
			main()
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			out, err := io.ReadAll(reader)
			want := fmt.Sprintf("ai-builder-controller %s (channel=%s commit=%s built=%s)\n", buildinfo.BuildVersion, buildinfo.BuildChannel, buildinfo.BuildCommit, buildinfo.BuildTime)
			if err != nil || string(out) != want {
				t.Fatalf("version = %q (%v), want %q", out, err, want)
			}
		})
	}
}
