package agentplatform

import (
	"encoding/json"
	"errors"
	"net/url"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"
)

const maxNativeSessionIDChars = 4096

var errStateLimit = errors.New("state capacity reached; archive the private state before accepting more history")

type report struct {
	nodeBuildReport
	NodeStorage      bool               `json:"nodeStorage,omitempty"`
	Storage          *NodeStorageReport `json:"storage,omitempty"`
	ScriptExecution  bool               `json:"scriptExecution,omitempty"`
	WorkspaceRuntime bool               `json:"workspaceRuntime,omitempty"`
	GitProxyRuntime  bool               `json:"gitProxyRuntime,omitempty"`
	WorkspaceProbe   bool               `json:"workspaceProbe,omitempty"`
	WorktreeIfGit    bool               `json:"worktreeIfGit,omitempty"`
	AIBRuntime       bool               `json:"aibRuntime,omitempty"`
	CloudSkills      bool               `json:"cloudSkills,omitempty"`
	ControllerURL    string             `json:"controllerUrl,omitempty"`
	MachineSettings  bool               `json:"machineSettings,omitempty"`
	SettingsVersion  int64              `json:"settingsVersion,omitempty"`
	Resources        *MachineResources  `json:"resources,omitempty"`
	OS               string             `json:"os"`
	Arch             string             `json:"arch"`
	Version          string             `json:"version"`
	InstanceID       string             `json:"instanceId"`
	Capacity         int                `json:"capacity"`
	Roots            []string           `json:"roots"`
	Harnesses        []Harness          `json:"harnesses"`
	ActiveSessionIDs []string           `json:"activeSessionIds,omitempty"`
	ResourceSync     bool               `json:"resourceSync,omitempty"`
	AccountSync      bool               `json:"accountSync,omitempty"`
	SessionConfig    bool               `json:"sessionConfig,omitempty"`
	CatalogProbe     bool               `json:"catalogProbe,omitempty"`
}

func safeID(s string) bool {
	if s == "" || len(s) > 128 || s == "." || s == ".." {
		return false
	}
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.') {
			return false
		}
	}
	return true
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

func validStatus(s string) bool {
	switch s {
	case "opening", "idle", "running", "waiting_permission", "closing", "closed", "error", "interrupted", "disconnected":
		return true
	}
	return false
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

func pathAllowed(cwd string, m Machine) bool {
	candidate, ok := canonicalRemotePath(cwd, m.OS)
	if !ok {
		return false
	}
	for _, root := range m.Roots {
		base, ok := canonicalRemotePath(root, m.OS)
		if ok && (candidate == base || strings.HasPrefix(candidate, strings.TrimSuffix(base, "/")+"/")) {
			return true
		}
	}
	return false
}

func validateReport(r report) error {
	if !r.nodeBuildReport.valid() {
		return errors.New("invalid Node build metadata or selfUpdateMode")
	}
	if err := validateNodeStorageReport(r.Storage); err != nil {
		return err
	}
	if !validControllerURL(r.ControllerURL) {
		return errors.New("controllerUrl must be an HTTP or HTTPS origin of at most 512 bytes without userinfo, path, query or fragment")
	}
	if r.SettingsVersion < 0 || r.SettingsVersion > maximumMachineMetadataVersion {
		return errors.New("invalid safe settings version")
	}
	if err := validateMachineResources(r.Resources); err != nil {
		return err
	}
	if (r.OS != "windows" && r.OS != "linux" && r.OS != "darwin") || !safeID(r.Arch) || !label(r.Version, 128) || !safeID(r.InstanceID) || r.Capacity < 1 || r.Capacity > 256 {
		return errors.New("valid os, arch, version, instanceId and capacity (1..256) are required")
	}
	if r.Roots == nil || len(r.Roots) > 64 || r.Harnesses == nil || len(r.Harnesses) > 64 || len(r.ActiveSessionIDs) > 256 {
		return errors.New("roots and harnesses must be arrays of at most 64 entries; activeSessionIds at most 256")
	}
	for _, root := range r.Roots {
		if _, ok := canonicalRemotePath(root, r.OS); !ok {
			return errors.New("roots must be safe absolute paths for the reported machine OS")
		}
	}
	seen := map[string]bool{}
	for _, h := range r.Harnesses {
		if !safeID(h.ID) || seen[h.ID] || !label(h.Name, 128) || !bounded(h.Reason, 2048) {
			return errors.New("harness ids must be safe and unique, with bounded names and reasons")
		}
		seen[h.ID] = true
		if h.Protocol != "acp" && h.Protocol != "codex-app-server" && h.Protocol != "pi-rpc" {
			return errors.New("unsupported harness protocol")
		}
	}
	seen = map[string]bool{}
	for _, id := range r.ActiveSessionIDs {
		if !safeID(id) || seen[id] {
			return errors.New("activeSessionIds must contain unique safe ids")
		}
		seen[id] = true
	}
	return nil
}

func validControllerURL(value string) bool {
	if value == "" {
		return true
	}
	u, err := url.Parse(value)
	return err == nil && len(value) <= 512 && (strings.HasPrefix(value, "http://") || strings.HasPrefix(value, "https://")) && u.Hostname() != "" && u.User == nil && (u.Path == "" || u.Path == "/") && u.RawPath == "" && !u.ForceQuery && u.RawQuery == "" && !strings.Contains(value, "#")
}

func decodeMap(data map[string]any, target any) error {
	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}
	return strictDecode(raw, target)
}

func findHarness(m Machine, id string) (Harness, bool) {
	for _, h := range m.Harnesses {
		if h.ID == id {
			return h, true
		}
	}
	return Harness{}, false
}

func validUUID(value string) bool {
	if len(value) != 32 && len(value) != 36 {
		return false
	}
	for i, c := range value {
		if len(value) == 36 && (i == 8 || i == 13 || i == 18 || i == 23) {
			if c != '-' {
				return false
			}
			continue
		}
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}
