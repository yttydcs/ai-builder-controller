package resourceshttp

import (
	"net/http"
	"time"
	"unicode/utf8"

	"github.com/ai-builder/controller/internal/capabilities/resources"
)

type VariableScope struct {
	Owner          string
	Origin         string
	MachineOrigins map[string]string
	Save           func(string, resources.VariableUpdate, time.Time, func(string) bool) (resources.VariableSet, error)
}

func (s *Handler) ConfigurationVariables(r *http.Request, raw []byte, scope VariableScope) (any, error) {
	if len(r.URL.Query()) != 0 {
		return nil, invalid("Configuration variables do not accept query parameters.")
	}
	if scope.Owner == "" {
		return nil, problem(403, "ACCOUNT_REQUIRED", "Configuration variables require an account sign-in.")
	}
	if r.Method == http.MethodGet {
		return variablesResponse(s.resources.Variables(scope.Owner), scope), nil
	}
	if !utf8.Valid(raw) {
		return nil, invalid("Configuration variables require valid UTF-8.")
	}
	var input resources.VariableUpdate
	if err := decodeBody(raw, &input); err != nil {
		return nil, err
	}
	save := scope.Save
	if save == nil {
		save = s.resources.SaveVariables
	}
	set, err := save(scope.Owner, input, s.now().UTC(), func(id string) bool {
		_, ok := scope.MachineOrigins[id]
		return ok
	})
	if err != nil {
		return nil, err
	}
	return variablesResponse(set, scope), nil
}

func variablesResponse(set resources.VariableSet, scope VariableScope) any {
	variables := set.Variables
	if variables == nil {
		variables = []resources.Variable{}
	}
	return map[string]any{"version": set.Version, "variables": variables, "updatedAt": set.UpdatedAt, "machineOrigins": scope.MachineOrigins, "builtins": []map[string]string{
		{"name": "platform.origin", "description": "Platform origin for the target machine.", "defaultValue": scope.Origin},
		{"name": "platform.memoryMcpUrl", "description": "Shared memory MCP endpoint.", "defaultValue": scope.Origin + "/api/v1/mcp/memory"},
		{"name": "platform.memoryRestUrl", "description": "Shared memory HTTP endpoint.", "defaultValue": scope.Origin + "/api/v1/memory"},
	}}
}
