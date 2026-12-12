package tables

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func IntegrationTable(t *testing.T, d *Store, a Actor, input TableCreateInput) TableSummary {
	t.Helper()
	id, err := newID("tbl_test_")
	if err != nil {
		t.Fatal(err)
	}
	result, err := d.Create(context.Background(), a, id, input)
	if err != nil {
		t.Fatal(Error(err))
	}
	return result.(map[string]any)["table"].(TableSummary)
}

func TableText(s string) *string { return &s }

func testTableColumn(name, kind string) TableColumnInput {
	return TableColumnInput{Name: TableText(name), Type: TableText(kind)}
}

func NasTableFailure(err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		return fmt.Errorf("PostgreSQL SQLSTATE %s", pg.Code)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	var api *apiError
	if errors.As(err, &api) {
		return api
	}
	return fmt.Errorf("table backend error type %T", err)
}

type TableTestTransport func(*http.Request) (*http.Response, error)

func (transport TableTestTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return transport(r)
}
