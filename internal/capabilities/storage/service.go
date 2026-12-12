package storage

import (
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"path"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Config struct {
	Pool                                         *pgxpool.Pool
	Cipher                                       cipher.AEAD
	StorageDirectory                             string
	DisableStorage, AllowPrivateStorageEndpoints bool
}

type View struct {
	Users, Projects func() map[string]string
	HasUser         func(string) bool
	IsAdmin         func(string) bool
	ProjectRole     func(user, project string) string
	Machine         func(string) NodeIdentity
}

type NodeIdentity struct {
	InstanceID, OwnerID, TokenHash string
	Hidden, Revoked                bool
}

type PAT struct {
	OwnerID, Mode                         string
	AllowDelete, AllScopes, IncludeGlobal bool
	ProjectIDs                            []string
}

type Access struct {
	UserID, SessionID string
	Runtime           bool
	PAT               *PAT
	Authorize         func(project string, write bool) error
}

type apiError = contract.Problem

func safeID(id string) bool { return contract.EntityID(id).Valid() }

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
func canonicalRemotePath(value, osName string) (string, bool) {
	if !label(value, 4096) || strings.TrimSpace(value) != value {
		return "", false
	}
	if osName == "windows" {
		value = strings.ReplaceAll(value, "\\", "/")
		if strings.HasPrefix(value, "//") {
			return "", false
		} // Device and UNC paths require explicit future support.
		if len(value) < 3 || value[1] != ':' || value[2] != '/' || !((value[0] >= 'A' && value[0] <= 'Z') || (value[0] >= 'a' && value[0] <= 'z')) {
			return "", false
		}
		if strings.Contains(value[2:], ":") {
			return "", false
		}
		for _, part := range strings.Split(value[3:], "/") {
			if part == ".." || strings.TrimRight(part, " .") != part {
				return "", false
			}
		}
		return strings.ToLower(value[:2] + path.Clean(value[2:])), true
	}
	if !strings.HasPrefix(value, "/") || strings.Contains(value, "\\") {
		return "", false
	}
	for _, part := range strings.Split(value, "/") {
		if part == ".." {
			return "", false
		}
	}
	return path.Clean(value), true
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
func editable(role string) bool   { return manageable(role) || role == "editor" }
func manageable(role string) bool { return role == "owner" || role == "admin" }
