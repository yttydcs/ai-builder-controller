package storagehttp

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/capabilities/resources"
	"github.com/ai-builder/controller/internal/capabilities/storage"
	"github.com/ai-builder/controller/internal/contract"
)

type Control struct {
	Lock, Unlock func()
	View         func() storage.View
	Access       func(*http.Request, bool, bool) (storage.Access, error)
	PAT          func(*http.Request) (*storage.PAT, bool, error)
	PATAccess    func(*storage.PAT) storage.Access
	Node         func(*http.Request) (storage.NodeIdentity, error)
	Report       func(string, *storage.NodeStorageReport)
	Activity     func(session string, volume storage.StorageVolume, path, action string, entry storage.StorageEntry)
	SkillMeta    func(resources.Record) (string, string, []resources.SkillFileSummary)
	SkillSummary func(user string, rec resources.Record, entries []resources.SkillFileEntry) map[string]any
}

type Handler struct {
	storage   *storage.Store
	resources *resources.Store
	control   Control
	now       func() time.Time
	origin    string
}

func NewHandler(store *storage.Store, resources *resources.Store, ctrl Control, now func() time.Time, origin string) *Handler {
	return &Handler{store, resources, ctrl, now, origin}
}

type apiError = contract.Problem

func problem(status int, code, message string) error {
	return contract.NewProblem(status, contract.ErrorCode(code), message)
}
func invalid(message string) error                       { return problem(400, "INVALID_ARGUMENT", message) }
func missing() error                                     { return problem(404, "NOT_FOUND", "The requested resource does not exist.") }
func conflict(message string) error                      { return problem(409, "STATE_CONFLICT", message) }
func safeID(id string) bool                              { return contract.EntityID(id).Valid() }
func writeError(w http.ResponseWriter, err error)        { api.WriteError(w, err) }
func writeJSON(w http.ResponseWriter, status int, v any) { api.WriteJSON(w, status, v) }
func memoryUnauthorized() error {
	return problem(401, "UNAUTHORIZED", "A valid memory token or account session is required.")
}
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

// Paths belong to the machine's OS, not the controller's OS. Symlink resolution
// remains the enrolled Node's responsibility at the execution boundary.

func newID(prefix string) (string, error) {
	value := make([]byte, 16)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(value), nil
}
func digest(value []byte) string {
	result := sha256.Sum256(value)
	return hex.EncodeToString(result[:])
}
func sortedKeys[T any](values map[string]T) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
func loopbackHost(host string) bool {
	return strings.EqualFold(host, "localhost") || net.ParseIP(host) != nil && net.ParseIP(host).IsLoopback()
}
