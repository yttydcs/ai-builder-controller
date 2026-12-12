package scripts

import (
	"crypto/rand"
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
func memoryUnauthorized() error     { return problem(401, "UNAUTHORIZED", "Authentication required.") }
func editable(role string) bool     { return manageable(role) || role == "editor" }
func manageable(role string) bool   { return role == "owner" || role == "admin" }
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

func defaultMessageScope(project string) string {
	if project != "" {
		return "project"
	}
	return "personal"
}

func messageScope(scope, project string) (string, error) {
	if scope == "" {
		scope = defaultMessageScope(project)
	}
	if (scope == "personal" || scope == "system") && project == "" || scope == "project" && safeID(project) {
		return scope, nil
	}
	return "", invalid("Use system or personal scope without a projectId, or project scope with a projectId.")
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

const maxAutomationHops = 15
