// Package testkit provides isolated service fixtures for Controller tests.
package testkit

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const postgresEnv = "AIB_TEST_POSTGRES_DSN"
const elasticsearchEnv = "AIB_TEST_ES_URL"
const serviceTimeout = 15 * time.Second

type Elasticsearch struct {
	URL, User, Password string
	Index               string
}

// Postgres returns a DSN whose search path is restricted to a new test schema.
func Postgres(t *testing.T) string {
	t.Helper()
	return postgres(t, serviceEnv(t, postgresEnv))
}

// PostgresAndElasticsearch reserves a schema and an index name for one test.
// The table store creates the index with its production mappings.
func PostgresAndElasticsearch(t *testing.T) (string, Elasticsearch) {
	t.Helper()
	dsn := serviceEnv(t, postgresEnv)
	endpoint := serviceEnv(t, elasticsearchEnv)
	return postgres(t, dsn), elasticsearch(t, endpoint)
}

func serviceEnv(t *testing.T, key string) string {
	t.Helper()
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		if os.Getenv("AIB_TEST_REQUIRE_SERVICES") == "1" {
			t.Fatalf("%s is required for service integration tests", key)
		}
		t.Skipf("set %s to run this service integration test", key)
	}
	return value
}

func fixtureName(prefix string) string {
	var suffix [16]byte
	rand.Read(suffix[:])
	return prefix + hex.EncodeToString(suffix[:])
}

func postgres(t *testing.T, dsn string) string {
	t.Helper()
	schema := fixtureName("aib_test_")
	isolated, err := schemaDSN(dsn, schema)
	if err != nil {
		t.Fatal("invalid " + postgresEnv)
	}
	cfg, err := pgxpool.ParseConfig(isolated)
	if err != nil {
		t.Fatal("invalid " + postgresEnv)
	}
	cfg.MinConns, cfg.MinIdleConns, cfg.MaxConns = 0, 0, 1
	ctx, cancel := context.WithTimeout(t.Context(), serviceTimeout)
	defer cancel()
	admin, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("open PostgreSQL fixture pool configured by %s (%T)", postgresEnv, err)
	}
	identifier := pgx.Identifier{schema}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+identifier); err != nil {
		admin.Close()
		t.Fatalf("create PostgreSQL test schema %s: %v", schema, err)
	}
	t.Cleanup(func() {
		defer admin.Close()
		ctx, cancel := context.WithTimeout(context.Background(), serviceTimeout)
		defer cancel()
		if _, err := admin.Exec(ctx, "DROP SCHEMA IF EXISTS "+identifier+" CASCADE"); err != nil {
			t.Errorf("drop PostgreSQL test schema %s: %v", schema, err)
		}
	})
	var path []string
	if err := admin.QueryRow(ctx, "SELECT current_schemas(false)").Scan(&path); err != nil {
		t.Fatalf("verify PostgreSQL test search_path: %v", err)
	}
	if len(path) != 1 || path[0] != schema {
		t.Fatal("PostgreSQL fixture search_path must contain only its test schema; check DSN options")
	}
	t.Log("testkit: PostgreSQL schema ready")
	return isolated
}

func schemaDSN(dsn, schema string) (string, error) {
	if !strings.HasPrefix(dsn, "postgres://") && !strings.HasPrefix(dsn, "postgresql://") {
		return dsn + " search_path=" + schema, nil
	}
	u, err := url.Parse(dsn)
	if err != nil {
		return "", err
	}
	query := u.Query()
	query.Set("search_path", schema)
	u.RawQuery = query.Encode()
	return u.String(), nil
}

func elasticsearch(t *testing.T, endpoint string) Elasticsearch {
	t.Helper()
	u, err := url.Parse(endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		t.Fatalf("%s must be an HTTP(S) URL without credentials, query or fragment", elasticsearchEnv)
	}
	es := Elasticsearch{
		URL: strings.TrimRight(u.String(), "/"), User: os.Getenv("AIB_TEST_ES_USER"),
		Password: os.Getenv("AIB_TEST_ES_PASSWORD"), Index: fixtureName("aib_test_rows_"),
	}
	client := &http.Client{
		Timeout: serviceTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	request := func(ctx context.Context, method, path string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, method, es.URL+path, nil)
		if err != nil {
			return nil, err
		}
		if es.User != "" || es.Password != "" {
			req.SetBasicAuth(es.User, es.Password)
		}
		return client.Do(req)
	}
	res, err := request(t.Context(), http.MethodHead, "/")
	if err != nil {
		t.Fatalf("connect to Elasticsearch configured by %s (%T)", elasticsearchEnv, err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("Elasticsearch fixture returned HTTP %d; check endpoint and credentials", res.StatusCode)
	}
	t.Cleanup(func() {
		res, err := request(context.Background(), http.MethodDelete, "/"+es.Index)
		if err != nil {
			t.Errorf("delete Elasticsearch test index %s (%T)", es.Index, err)
			return
		}
		defer res.Body.Close()
		if res.StatusCode == http.StatusNotFound {
			return
		}
		var result struct {
			Acknowledged bool `json:"acknowledged"`
		}
		if res.StatusCode != http.StatusOK || json.NewDecoder(res.Body).Decode(&result) != nil || !result.Acknowledged {
			t.Errorf("deletion of Elasticsearch test index %s was not acknowledged (HTTP %d)", es.Index, res.StatusCode)
		}
	})
	t.Log("testkit: Elasticsearch endpoint ready")
	return es
}
