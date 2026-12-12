package testkit

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestSchemaDSN(t *testing.T) {
	for _, dsn := range []string{
		"postgres://fixture@localhost/db?search_path=public&pool_max_conns=6",
		"user=fixture host=localhost dbname=db search_path=public pool_max_conns=6",
	} {
		scoped, err := schemaDSN(dsn, "aib_test_scope")
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := pgxpool.ParseConfig(scoped)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.ConnConfig.RuntimeParams["search_path"] != "aib_test_scope" || cfg.MaxConns != 6 {
			t.Fatal("fixture must replace only the connection's search path")
		}
	}
}

func TestPostgresFixtureIsolation(t *testing.T) {
	firstDSN := Postgres(t)
	first, err := pgxpool.New(t.Context(), firstDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if _, err := first.Exec(t.Context(), "CREATE TABLE fixture_probe (id int)"); err != nil {
		t.Fatal(err)
	}
	var schema string
	if !t.Run("second_schema", func(t *testing.T) {
		second, err := pgxpool.New(t.Context(), Postgres(t))
		if err != nil {
			t.Fatal(err)
		}
		defer second.Close()
		var isolated bool
		if err := second.QueryRow(t.Context(), "SELECT current_schema(), to_regclass('fixture_probe') IS NULL").Scan(&schema, &isolated); err != nil {
			t.Fatal(err)
		}
		if !isolated {
			t.Fatal("second fixture can see the first fixture's table")
		}
	}) {
		return
	}
	var dropped bool
	if err := first.QueryRow(t.Context(), "SELECT to_regnamespace($1) IS NULL", schema).Scan(&dropped); err != nil {
		t.Fatal(err)
	}
	if !dropped {
		t.Fatalf("second fixture schema %s still exists after cleanup", schema)
	}
}

func TestElasticsearchFixtureCleansOnlyItsIndex(t *testing.T) {
	t.Setenv("AIB_TEST_ES_USER", "fixture-user")
	t.Setenv("AIB_TEST_ES_PASSWORD", "fixture-password")
	deleted := make(chan string, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if user, password, ok := r.BasicAuth(); !ok || user != "fixture-user" || password != "fixture-password" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodHead && r.URL.Path == "/":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/aib_test_rows_"):
			deleted <- r.URL.Path
			fmt.Fprint(w, `{"acknowledged":true}`)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()

	var previous string
	for range 2 {
		var index string
		if !t.Run("isolated_index", func(t *testing.T) {
			index = elasticsearch(t, server.URL).Index
		}) {
			return
		}
		select {
		case path := <-deleted:
			if path != "/"+index || index == previous {
				t.Fatalf("cleanup path %q does not match a distinct fixture index %q", path, index)
			}
		default:
			t.Fatal("fixture did not delete its index")
		}
		previous = index
	}
}
