package tableshttp

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ai-builder/controller/internal/capabilities/tables"
	"github.com/jackc/pgx/v5"
)

func TestTableGzipBodyLimits(t *testing.T) {
	compress := func(body string) []byte {
		var raw bytes.Buffer
		gz := gzip.NewWriter(&raw)
		if _, err := io.WriteString(gz, body); err != nil {
			t.Fatal(err)
		}
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
		return raw.Bytes()
	}
	const body = `{"rows":[{"Title":"A"}]}`
	good, bomb := compress(body), compress(strings.Repeat("z", 4096))
	for _, tc := range []struct {
		name          string
		raw           []byte
		limit, length int64
		status        int
	}{
		{"gzip", good, 128, int64(len(good)), 0},
		{"decompressed bomb", bomb, 128, -1, 413},
		{"chunked compressed bytes", good, int64(len(good) - 1), -1, 413},
		{"known compressed bytes", good, 64 << 20, (64 << 20) + 1, 413},
		{"corrupt gzip", good[:len(good)-2], 128, -1, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", "/", bytes.NewReader(tc.raw))
			req.Header.Set("Content-Encoding", "gzip")
			req.ContentLength = tc.length
			raw, err := ReadEncodedBody(httptest.NewRecorder(), req, tc.limit)
			if tc.status == 0 {
				if err != nil || string(raw) != body {
					t.Fatalf("decoded %q, error %v", raw, err)
				}
			} else {
				var api *apiError
				if !errors.As(err, &api) || api.Status != tc.status || tc.status == 413 && api.Code != "BODY_TOO_LARGE" {
					t.Fatalf("unexpected error %v", err)
				}
			}
		})
	}
}

type tableP1Scan func(...any) error

func (f tableP1Scan) Scan(dest ...any) error { return f(dest...) }

func tableP1SummaryScan(summary tables.TableSummary, dest ...any) error {
	src := []any{summary.ID, summary.Scope, summary.ProjectID, summary.OwnerID, summary.Name, summary.Description, summary.PrimaryColID,
		summary.DefaultRowHeight, summary.SchemaVersion, summary.Revision, summary.NextSeq, summary.RowEstimate, map[string]int{}, summary.CreatedAt, summary.UpdatedAt}
	for i, val := range src {
		reflect.ValueOf(dest[i]).Elem().Set(reflect.ValueOf(val))
	}
	return nil
}

type TableAppendReplayTx struct {
	pgx.Tx
	T        *testing.T
	Read     int
	BodyHash string
}

func (tx *TableAppendReplayTx) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	tx.Read++
	if tx.Read == 1 {
		if !strings.HasSuffix(sql, " FOR UPDATE") {
			tx.T.Fatal("receipt lookup must be serialized by the table lock")
		}
		return tableP1Scan(func(dest ...any) error {
			return tableP1SummaryScan(tables.TableSummary{ID: "tbl_a", Scope: "personal", OwnerID: "user_a", Revision: 9}, dest...)
		})
	}
	if !strings.Contains(sql, "FROM aib_http_idempotency") || len(args) != 5 || !reflect.DeepEqual(args[:4], []any{"tables.append", "tbl_a", "user_a", "request-1"}) {
		tx.T.Fatal("receipt scope or order is wrong")
	}
	return tableP1Scan(func(dest ...any) error {
		*dest[0].(*string) = tx.BodyHash
		*dest[1].(*tables.AppendResult) = tables.AppendResult{Inserted: 2, RowIDs: []string{"row_one", "row_two"}, Revision: 7}
		return nil
	})
}

func TestTableAppendIdempotencyReplayAndConflict(t *testing.T) {
	ctx := context.Background()
	r := httptest.NewRequest("POST", "/", nil)
	r.Header.Set("Idempotency-Key", "request-1")
	key, err := readTableAppendKey(r, []byte(`{"rows":[{},{}]}`))
	if err != nil || key == nil {
		t.Fatalf("valid key was rejected: %v", err)
	}
	for _, tc := range []struct {
		hash, actor string
		status      int
		code        string
		reads       int
	}{
		{key.Hash, "user_a", 200, "", 2},
		{digest([]byte("different")), "user_a", 200, "IDEMPOTENCY_CONFLICT", 2},
		{key.Hash, "user_b", 0, "NOT_FOUND", 1},
	} {
		tx := &TableAppendReplayTx{T: t, BodyHash: tc.hash}
		d := &tables.Store{}
		status, result, err := d.MutateTableTx(ctx, tx, "tbl_a", tables.Actor{UserID: tc.actor}, "rows", func(tx pgx.Tx) (any, error) {
			result, err := (Ledger{}).Lookup(ctx, tx, "tbl_a", tc.actor, *key, time.Now())
			if result != nil {
				result.Replayed = true
				return *result, nil
			}
			return nil, err
		}, func(pgx.Tx, *tables.TableSummary) (int, any, error) {
			t.Fatal("replay performed a new write")
			return 0, nil, nil
		})
		if tc.code == "" {
			if err != nil || status != tc.status || !reflect.DeepEqual(result, tables.AppendResult{Inserted: 2, RowIDs: []string{"row_one", "row_two"}, Revision: 7, Replayed: true}) {
				t.Fatalf("incorrect replay: %v %v", result, err)
			}
		} else {
			var api *apiError
			if !errors.As(err, &api) || string(api.Code) != tc.code || tc.code == "IDEMPOTENCY_CONFLICT" && api.Status != 409 {
				t.Fatalf("wrong replay error: %+v", err)
			}
		}
		if tx.Read != tc.reads {
			t.Fatal("receipt was read before authorization")
		}
	}
	for _, bad := range []string{"", strings.Repeat("k", 129), "newline\n"} {
		r.Header.Set("Idempotency-Key", bad)
		if _, err := readTableAppendKey(r, nil); err == nil {
			t.Fatalf("invalid key accepted: %q", bad)
		}
	}
}
