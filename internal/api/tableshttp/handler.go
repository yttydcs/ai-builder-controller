package tableshttp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"github.com/ai-builder/controller/internal/pgutil"
	"net/http"
	"time"

	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/capabilities/tables"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/jackc/pgx/v5"
)

type Control struct {
	Actor      func(*http.Request) (tables.Actor, error)
	Activity   func(context.Context, tables.Actor, tables.TableSummary, string, string, any, error)
	Attachment func(http.ResponseWriter, string, bool)
	Browser    func(*http.Request) error
	Origin     func(*http.Request) bool
	Sign       func(share, table, viewer string) string
	ViewerName func(user string) string
}

type Handler struct {
	tables  *tables.Store
	control Control
	now     func() time.Time
}

func NewHandler(store *tables.Store, ctrl Control, now func() time.Time) *Handler {
	return &Handler{store, ctrl, now}
}

type apiError = contract.Problem

func problem(status int, code, message string) error {
	return contract.NewProblem(status, contract.ErrorCode(code), message)
}
func invalid(message string) error              { return problem(400, "INVALID_ARGUMENT", message) }
func missing() error                            { return problem(404, "NOT_FOUND", "The requested resource does not exist.") }
func conflict(message string) error             { return problem(409, "STATE_CONFLICT", message) }
func safeID(id string) bool                     { return contract.EntityID(id).Valid() }
func strictDecode(raw []byte, target any) error { return api.DecodeJSON(raw, target) }
func decodeBody(raw []byte, target any) error {
	if err := strictDecode(raw, target); err != nil {
		return invalid("Invalid JSON body: " + err.Error())
	}
	return nil
}
func writeJSON(w http.ResponseWriter, status int, value any) { api.WriteJSON(w, status, value) }
func writeError(w http.ResponseWriter, err error)            { api.WriteError(w, err) }

const appendNamespace = "tables.append"

type Ledger struct{}

func (Ledger) Lookup(ctx context.Context, db pgutil.DB, id, actor string, key tables.AppendKey, now time.Time) (*tables.AppendResult, error) {
	return api.LookupReplay[tables.AppendResult](ctx, db, api.ReplayKey{Namespace: appendNamespace, Scope: id, Actor: actor, Key: key.Key}, key.Hash, now)
}
func (Ledger) Commit(ctx context.Context, tx pgx.Tx, id, actor string, key tables.AppendKey, result tables.AppendResult, now time.Time) error {
	expires := now.Add(time.Hour)
	return api.RecordReplay(ctx, tx, api.ReplayKey{Namespace: appendNamespace, Scope: id, Actor: actor, Key: key.Key}, key.Hash, result, api.ReplayRetention{Expires: &expires}, now)
}
func (Ledger) DeleteScope(ctx context.Context, tx pgx.Tx, id string) error {
	return api.DeleteReplayScope(ctx, tx, appendNamespace, id)
}
func digest(value []byte) string {
	result := sha256.Sum256(value)
	return hex.EncodeToString(result[:])
}
func newID(prefix string) (string, error) {
	value := make([]byte, 16)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(value), nil
}
func shareExpired() error {
	return problem(410, "SHARE_EXPIRED", "此分享已达到最大阅读次数或已过期。")
}
