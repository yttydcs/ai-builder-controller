package tables

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"github.com/ai-builder/controller/internal/pgutil"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/jackc/pgx/v5"
)

type apiError = contract.Problem

func problem(status int, code, message string) error {
	return contract.NewProblem(status, contract.ErrorCode(code), message)
}
func invalid(message string) error  { return problem(400, "INVALID_ARGUMENT", message) }
func missing() error                { return problem(404, "NOT_FOUND", "The requested resource does not exist.") }
func conflict(message string) error { return problem(409, "STATE_CONFLICT", message) }
func safeID(id string) bool         { return contract.EntityID(id).Valid() }

type Config struct {
	PostgresDSN, ElasticsearchURL, ElasticsearchUser, ElasticsearchPassword string
	DisableTables                                                           bool
	Now                                                                     func() time.Time
	Shares                                                                  ShareServices
	Ledger                                                                  ReplayLedger
}

type Request struct {
	Method, RowID, ColumnID, ShareID string
	Query                            url.Values
	Append                           func() (*AppendKey, error)
	Decode                           func([]byte, any) error
}

type ShareServices struct {
	Membership func(user, project string, members []string) (map[string]string, map[string]bool)
	ViewerName func(user string) string
	Seal, Open func([]byte) ([]byte, error)
	Sign       func(share, table, viewer string) string
	Signature  func(payload, table, viewer string) string
}

type TokenScope struct {
	Mode                                  string
	AllScopes, IncludeGlobal, AllowDelete bool
	ProjectIDs, Scopes                    []string
}
type EventCause struct {
	ID, RootEventID string
	HopCount        int
}

type ReplayLedger interface {
	Lookup(context.Context, pgutil.DB, string, string, AppendKey, time.Time) (*AppendResult, error)
	Commit(context.Context, pgx.Tx, string, string, AppendKey, AppendResult, time.Time) error
	DeleteScope(context.Context, pgx.Tx, string) error
}

func (v AppendResult) IsReplay() bool { return v.Replayed }
func bounded(s string, max int) bool {
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > max {
		return false
	}
	for _, r := range s {
		if r == 0 || (unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t') {
			return false
		}
	}
	return true
}
func label(s string, max int) bool {
	return strings.TrimSpace(s) != "" && bounded(s, max) && !strings.ContainsAny(s, "\r\n\t")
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
func sortedKeys[T any](values map[string]T) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
func editable(role string) bool   { return manageable(role) || role == "editor" }
func manageable(role string) bool { return role == "owner" || role == "admin" }
func siteAdminRequired() error {
	return problem(403, "SITE_ADMIN_REQUIRED", "Only site administrators can access system scope.")
}
func shareExpiry(now time.Time, permanent bool, seconds int) (*time.Time, error) {
	if permanent {
		if seconds != 0 {
			return nil, invalid("expiresInSeconds must be zero for a permanent link.")
		}
		return nil, nil
	}
	if seconds == 0 {
		seconds = 7 * 86400
	}
	if seconds < 1 || seconds > 365*86400 {
		return nil, invalid("expiresInSeconds must be between 1 second and 365 days.")
	}
	expires := now.Add(time.Duration(seconds) * time.Second)
	return &expires, nil
}
func shareExpired() error {
	return problem(410, "SHARE_EXPIRED", "此分享已达到最大阅读次数或已过期。")
}
func tableScope(scope, project string) (string, error) {
	if scope == "" {
		scope = "personal"
		if project != "" {
			scope = "project"
		}
	}
	if (scope == "personal" || scope == "system") && project == "" || scope == "project" && safeID(project) {
		return scope, nil
	}
	return "", invalid("Use system or personal scope without a projectId, or project scope with a projectId.")
}

func ValidVisitorName(name string) bool { return bounded(name, 128) }
