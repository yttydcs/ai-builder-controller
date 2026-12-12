package resourceshttp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/capabilities/resources"
	"github.com/ai-builder/controller/internal/contract"
)

type AssetAccess struct {
	UserID, CredentialKey, SessionID string
	AuthorizeScope                   func(project string, write bool) error
	AuthorizeRecord                  func(resources.Record, bool) error
	CheckSourceSession               func(id string) error
	PublishActivity                  func(contract.ResourceActivity)
}

type SkillSession struct{ OwnerID, ProjectID, MachineID string }

type Control struct {
	Lock, Unlock                 func()
	PersonalAccount              func(*http.Request) (string, error)
	CloudAccountLocked           func(*http.Request) (string, error)
	AssetsLocked                 func(*http.Request) (AssetAccess, error)
	ProjectRole                  func(user, project string) string
	ProjectName                  func(project string) string
	PendingApply                 func(id string) bool
	HasResourceSync              func(id string) bool
	CleanupAccountBindings       func(id string) error
	SkillStorageProject          func(user, volume string) (string, error)
	ReadStorageSkill             func(resources.Record) ([]resources.SkillFileEntry, error)
	WriteStorageSkill            func(context.Context, resources.Record, []resources.SkillFileEntry) error
	SkillEnabledForMachine       func(resources.Record, string) bool
	RuntimeSkillSessionLocked    func(*http.Request) (SkillSession, error)
	CommandSkillLocked           func(*http.Request) (resources.CloudSkillCommandItem, error)
	SupportsConfigurationSync    func(resources.Record) bool
	HasConfigurationPolicy       func(id string) bool
	InitConfigurationPolicies    func(owner string, records []resources.Record, now time.Time) error
	ReconcileConfigurationOwners func(map[string]bool) error
	UpdateOfficialPolicy         func(resources.Record, time.Time) error
	ProvisionKnowledgeToken      func(string) (string, string, error)
	DiscardKnowledgeToken        func(string) error
	KnowledgeEnabled             bool
	InvalidateRemote             func()
	CredentialPayload            func(vendor string, input resources.AccountCredentialInput) (*resources.AccountPayloadEnvelope, error)
	SetPayloadMetadata           func(*resources.SubscriptionAccount, *resources.AccountPayloadEnvelope) error
	ClearPayloadMetadata         func(*resources.SubscriptionAccount)
}

type Handler struct {
	resources      *resources.Store
	control        Control
	now            func() time.Time
	origin         string
	officialSkills *officialSkillsRuntime
}

func NewHandler(store *resources.Store, control Control, now func() time.Time, origin string) *Handler {
	return &Handler{resources: store, control: control, now: now, origin: origin}
}

func problem(status int, code contract.ErrorCode, message string) error {
	return contract.NewProblem(status, code, message)
}
func invalid(message string) error                           { return problem(400, "INVALID_ARGUMENT", message) }
func missing() error                                         { return problem(404, "NOT_FOUND", "The requested resource does not exist.") }
func conflict(message string) error                          { return problem(409, "STATE_CONFLICT", message) }
func writeError(w http.ResponseWriter, err error)            { api.WriteError(w, err) }
func writeJSON(w http.ResponseWriter, status int, value any) { api.WriteJSON(w, status, value) }
func decodeBody(raw []byte, target any) error {
	if err := api.DecodeJSON(raw, target); err != nil {
		return invalid("Invalid JSON body: " + err.Error())
	}
	return nil
}
func safeID(id string) bool                          { return contract.EntityID(id).Valid() }
func validUUID(key string) bool                      { return api.ValidUUIDKey(key) }
func sortedKeys[T any](values map[string]T) []string { return slices.Sorted(maps.Keys(values)) }
func editable(role string) bool                      { return role == "owner" || role == "admin" || role == "editor" }
func label(value string, limit int) bool {
	return strings.TrimSpace(value) != "" && utf8.ValidString(value) && utf8.RuneCountInString(value) <= limit && !containsControl(value)
}
func containsControl(value string) bool {
	for _, ch := range value {
		if unicode.IsControl(ch) {
			return true
		}
	}
	return false
}
func digest(value []byte) string { sum := sha256.Sum256(value); return hex.EncodeToString(sum[:]) }
func newID(prefix string) (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(buf[:]), nil
}
func sessionResourceScope(project string) string {
	if project != "" {
		return "project"
	}
	return "personal"
}
