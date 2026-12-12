package messaging

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ai-builder/controller/internal/contract"
)

func problem(status int, code, message string) error {
	return contract.NewProblem(status, contract.ErrorCode(code), message)
}

type apiError = contract.Problem

func invalid(message string) error  { return problem(400, "INVALID_ARGUMENT", message) }
func conflict(message string) error { return problem(409, "STATE_CONFLICT", message) }
func missing() error                { return problem(404, "NOT_FOUND", "The requested resource does not exist.") }
func safeID(id string) bool         { return contract.EntityID(id).Valid() }
func newID(prefix string) (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(raw[:]), nil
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

func defaultScope(project string) string {
	if project != "" {
		return "project"
	}
	return "personal"
}

func truncateRunes(s string, maxRunes int) (string, bool) {
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s, false
	}
	if maxRunes <= 0 {
		return "", true
	}
	return string(runes[:maxRunes]) + "…", true
}

func truncateUTF8Bytes(s string, maxBytes int) (string, bool) {
	if len(s) <= maxBytes {
		return s, false
	}
	if maxBytes <= 3 {
		return "", true
	}
	limit := maxBytes - 3
	cut := 0
	for idx := range s {
		if idx > limit {
			break
		}
		cut = idx
	}
	return s[:cut] + "…", true
}

const maxAutomationHops = 15

func digest(input []byte) string {
	sum := sha256.Sum256(input)
	return hex.EncodeToString(sum[:])
}
func manageable(role string) bool { return role == "admin" || role == "owner" }
func editable(role string) bool   { return manageable(role) || role == "editor" }
func assignField[T any](current *T, input *T) {
	if input != nil {
		*current = *input
	}
}
func validPrefixedID(id, prefix string) bool {
	return strings.HasPrefix(id, prefix) && len(id) > len(prefix) && safeID(id)
}
func scriptDone(status string) bool {
	return status == "succeeded" || status == "failed" || status == "timed_out" || status == "canceled"
}

func activityText(value string, limit int) string {
	for i := range value {
		if limit == 0 {
			return value[:i]
		}
		limit--
	}
	return value
}
