package resources

import (
	"crypto/rand"
	"encoding/hex"
	"maps"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ai-builder/controller/internal/contract"
)

func problem(status int, code contract.ErrorCode, message string) error {
	return contract.NewProblem(status, code, message)
}
func invalid(message string) error  { return problem(400, "INVALID_ARGUMENT", message) }
func conflict(message string) error { return problem(409, "STATE_CONFLICT", message) }
func missing() error                { return problem(404, "NOT_FOUND", "The requested resource does not exist.") }
func safeID(value string) bool      { return contract.EntityID(value).Valid() }
func bounded(value string, limit int) bool {
	if !utf8.ValidString(value) || utf8.RuneCountInString(value) > limit {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t' {
			return false
		}
	}
	return true
}
func label(value string, limit int) bool {
	return strings.TrimSpace(value) != "" && bounded(value, limit) && !strings.ContainsAny(value, "\r\n\t")
}
func validHash(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, c := range value {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}
func sortedKeys[T any](values map[string]T) []string { return slices.Sorted(maps.Keys(values)) }

func newID(prefix string) (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(buf[:]), nil
}
