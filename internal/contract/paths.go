package contract

import (
	"path"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MachinePath normalizes an absolute path in the Node's filesystem syntax.
func MachinePath(value string, windows bool) (string, bool) {
	if len(value) == 0 || len(value) > 4096 || !utf8.ValidString(value) || strings.TrimSpace(value) != value || strings.ContainsFunc(value, unicode.IsControl) {
		return "", false
	}
	drive := ""
	if windows {
		value = strings.ToLower(strings.ReplaceAll(value, "\\", "/"))
		if len(value) < 3 || value[0] < 'a' || value[0] > 'z' || value[1] != ':' || strings.Contains(value[2:], ":") {
			return "", false
		}
		drive, value = value[:2], value[2:]
	}
	if value[0] != '/' || strings.Contains(value, "\\") {
		return "", false
	}
	for _, part := range strings.Split(value, "/") {
		if part == ".." || windows && strings.TrimRight(part, " .") != part {
			return "", false
		}
	}
	return drive + path.Clean(value), true
}

func MachinePathWithin(value, root string, windows bool) bool {
	candidate, ok := MachinePath(value, windows)
	base, baseOK := MachinePath(root, windows)
	return ok && baseOK && (candidate == base || strings.HasPrefix(candidate, strings.TrimSuffix(base, "/")+"/"))
}
