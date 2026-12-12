package workspaces

import (
	"strings"
	"unicode"

	"github.com/ai-builder/controller/internal/contract"
)

func scopeProbe(w Record, kind Kind, windows bool, payload map[string]any) error {
	cwd, _ := payload["cwd"].(string)
	if cwd == "" {
		cwd = w.Path
	}
	if !contract.MachinePathWithin(cwd, w.Path, windows) {
		return contract.NewProblem(403, "PROJECT_DIRECTORY_DENIED", "Choose a directory inside the workspace.")
	}
	if kind == Files {
		query, _ := payload["query"].(string)
		if len(query) > 256 || strings.ContainsFunc(query, unicode.IsControl) {
			return invalid("Invalid workspace file query.")
		}
		limit, _ := payload["limit"].(int)
		if limit == 0 {
			limit = 1000
		}
		payload["query"], payload["limit"] = query, max(1, min(2500, limit))
	}
	payload["cwd"], payload["scopeCwd"], payload["projectId"] = cwd, w.Path, w.ProjectID
	return nil
}

func sameDirectory(a, b string, windows bool) bool {
	left, ok := contract.MachinePath(a, windows)
	right, rightOK := contract.MachinePath(b, windows)
	return ok && rightOK && left == right
}
