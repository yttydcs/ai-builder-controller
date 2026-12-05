package agentplatform

import (
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

type configurationVariable struct {
	Name             string            `json:"name"`
	Secret           bool              `json:"secret,omitempty"`
	Value            string            `json:"value,omitempty"`
	MachineOverrides map[string]string `json:"machineOverrides,omitempty"`
	HasValue         bool              `json:"hasValue,omitempty"`
	OverrideMachines []string          `json:"overrideMachines,omitempty"`
}

type configurationVariableSet struct {
	Version      int                     `json:"version"`
	Variables    []configurationVariable `json:"variables"`
	SecretBlobID string                  `json:"secretBlobId,omitempty"`
	SecretSize   int64                   `json:"secretSize,omitempty"`
	SecretHash   string                  `json:"secretHash,omitempty"`
	UpdatedAt    *time.Time              `json:"updatedAt,omitempty"`
}

type configurationSecretPayload struct {
	Values           map[string]string            `json:"values,omitempty"`
	MachineOverrides map[string]map[string]string `json:"machineOverrides,omitempty"`
}

var configurationVariableName = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{0,63}$`)

func validConfigurationValue(value string) bool {
	return len(value) <= 4096 && utf8.ValidString(value) && !strings.ContainsRune(value, 0)
}

func cloneConfigVariables(sets map[string]configurationVariableSet) map[string]configurationVariableSet {
	result := maps.Clone(sets)
	if result == nil {
		result = map[string]configurationVariableSet{}
	}
	for owner, set := range result {
		set.Variables = slices.Clone(set.Variables)
		for i := range set.Variables {
			set.Variables[i].MachineOverrides = maps.Clone(set.Variables[i].MachineOverrides)
			set.Variables[i].OverrideMachines = slices.Clone(set.Variables[i].OverrideMachines)
		}
		result[owner] = set
	}
	return result
}

func (s *resourceStore) readConfigurationSecrets(set configurationVariableSet) (configurationSecretPayload, error) {
	var payload configurationSecretPayload
	if set.SecretBlobID == "" {
		return payload, nil
	}
	content, err := s.readBlob(personalResource{BlobID: set.SecretBlobID, Size: set.SecretSize, Hash: set.SecretHash})
	if err != nil {
		return payload, err
	}
	if err := strictDecode(content, &payload); err != nil {
		return payload, errors.New("invalid configuration secret payload")
	}
	return payload, nil
}

func (s *resourceStore) validateConfigurationVariables() error {
	for owner, set := range s.state.ConfigVariables {
		if !safeID(owner) || set.Version < 1 || set.Version > 1<<53-1 || set.UpdatedAt == nil || set.UpdatedAt.IsZero() || set.Variables == nil || len(set.Variables) > 64 {
			return errors.New("invalid configuration variable set")
		}
		if set.SecretBlobID == "" {
			if set.SecretSize != 0 || set.SecretHash != "" {
				return errors.New("configuration secret metadata requires a blob")
			}
		} else if !safeID(set.SecretBlobID) || set.SecretSize <= 0 || !validHash(set.SecretHash) {
			return errors.New("invalid configuration secret blob metadata")
		}
		payload, err := s.readConfigurationSecrets(set)
		if err != nil {
			return err
		}
		seen := map[string]bool{}
		secretNames := map[string]bool{}
		for _, variable := range set.Variables {
			if !configurationVariableName.MatchString(variable.Name) || seen[variable.Name] || !validConfigurationValue(variable.Value) || len(variable.MachineOverrides) > 64 || len(variable.OverrideMachines) > 64 {
				return errors.New("invalid configuration variable")
			}
			seen[variable.Name] = true
			if variable.Secret {
				secretNames[variable.Name] = true
				value := payload.Values[variable.Name]
				overrides := payload.MachineOverrides[variable.Name]
				if variable.Value != "" || len(variable.MachineOverrides) != 0 || variable.HasValue != (value != "") || !validConfigurationValue(value) || value == "" && len(overrides) == 0 || !slices.Equal(variable.OverrideMachines, sortedKeys(overrides)) {
					return errors.New("invalid configuration secret metadata")
				}
				for id, value := range overrides {
					if !safeID(id) || value == "" || !validConfigurationValue(value) {
						return errors.New("invalid configuration secret override")
					}
				}
			} else {
				if variable.HasValue || len(variable.OverrideMachines) != 0 {
					return errors.New("plain configuration variable has secret metadata")
				}
				for id, value := range variable.MachineOverrides {
					if !safeID(id) || !validConfigurationValue(value) {
						return errors.New("invalid configuration variable override")
					}
				}
			}
		}
		for name, value := range payload.Values {
			if !secretNames[name] || value == "" {
				return errors.New("unexpected configuration secret value")
			}
		}
		for name, overrides := range payload.MachineOverrides {
			if len(overrides) == 0 || !secretNames[name] {
				return errors.New("unexpected configuration secret overrides")
			}
		}
		if (len(secretNames) > 0) != (set.SecretBlobID != "") {
			return errors.New("configuration secrets require an encrypted blob")
		}
	}
	return nil
}

func configurationVariablesAccount(r *http.Request) (string, error) {
	if len(r.URL.Query()) != 0 {
		return "", invalid("Configuration variables do not accept query parameters.")
	}
	p := actor(r)
	if p.Legacy || p.CookieToken == "" {
		return "", problem(403, "ACCOUNT_REQUIRED", "Configuration variables require an account sign-in.")
	}
	return p.UserID, nil
}

// The caller holds resources.mu; s.route already holds store.mu.
func (s *Server) configurationVariablesResponse(st *state, r *http.Request, owner string) any {
	set := s.resources.state.ConfigVariables[owner]
	variables := set.Variables
	if variables == nil {
		variables = []configurationVariable{}
	}
	origin := s.platformOrigin(r)
	origins := map[string]string{}
	for id, machine := range st.Machines {
		if machine.Machine.OwnerID == owner {
			origins[id] = configurationOrigin(machine.Machine, origin)
		}
	}
	return map[string]any{"version": set.Version, "variables": variables, "updatedAt": set.UpdatedAt, "machineOrigins": origins, "builtins": []map[string]string{
		{"name": "platform.origin", "description": "Platform origin for the target machine.", "defaultValue": origin},
		{"name": "platform.memoryMcpUrl", "description": "Shared memory MCP endpoint.", "defaultValue": origin + "/api/v1/mcp/memory"},
		{"name": "platform.memoryRestUrl", "description": "Shared memory HTTP endpoint.", "defaultValue": origin + "/api/v1/memory"},
	}}
}

func (s *Server) getConfigurationVariables(st *state, r *http.Request, _ []byte) (int, any, error) {
	owner, err := configurationVariablesAccount(r)
	if err != nil {
		return 0, nil, err
	}
	s.resources.mu.Lock()
	defer s.resources.mu.Unlock()
	return 200, s.configurationVariablesResponse(st, r, owner), nil
}

func (s *Server) setConfigurationVariables(st *state, r *http.Request, raw []byte) (int, any, error) {
	owner, err := configurationVariablesAccount(r)
	if err != nil {
		return 0, nil, err
	}
	if !utf8.Valid(raw) {
		return 0, nil, invalid("Configuration variables require valid UTF-8.")
	}
	var input struct {
		ExpectedVersion int `json:"expectedVersion"`
		Variables       []struct {
			Name                 string            `json:"name"`
			Secret               bool              `json:"secret"`
			Value                *string           `json:"value"`
			KeepValue            bool              `json:"keepValue"`
			MachineOverrides     map[string]string `json:"machineOverrides"`
			KeepOverrideMachines []string          `json:"keepOverrideMachines"`
		} `json:"variables"`
	}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	if input.Variables == nil || len(input.Variables) > 64 {
		return 0, nil, invalid("variables must be an array of at most 64 variables.")
	}
	// Release before reconciliation, which acquires resources.mu itself.
	response, err := func() (any, error) {
		s.resources.mu.Lock()
		defer s.resources.mu.Unlock()
		previous := s.resources.state.ConfigVariables[owner]
		if input.ExpectedVersion != previous.Version {
			return nil, problem(409, "RESOURCE_CHANGED", "Configuration variables changed; reload them before saving.")
		}
		if previous.Version >= 1<<53-1 {
			return nil, conflict("The configuration variables version cannot be incremented.")
		}
		oldSecrets, err := s.resources.readConfigurationSecrets(previous)
		if err != nil {
			return nil, err
		}
		owns := func(id string) bool { return st.Machines[id] != nil && st.Machines[id].Machine.OwnerID == owner }
		now := s.now().UTC()
		set := configurationVariableSet{Version: previous.Version + 1, Variables: []configurationVariable{}, UpdatedAt: &now}
		payload := configurationSecretPayload{Values: map[string]string{}, MachineOverrides: map[string]map[string]string{}}
		seen := map[string]bool{}
		for _, entry := range input.Variables {
			if !configurationVariableName.MatchString(entry.Name) || seen[entry.Name] {
				return nil, invalid("Variable names must be unique and match [a-zA-Z][a-zA-Z0-9_-]{0,63}.")
			}
			seen[entry.Name] = true
			if entry.Value != nil && !validConfigurationValue(*entry.Value) || len(entry.MachineOverrides) > 64 {
				return nil, invalid("Variable values require valid UTF-8 without NUL, at most 4096 bytes, and at most 64 machine overrides.")
			}
			for id, value := range entry.MachineOverrides {
				if !owns(id) {
					return nil, missing()
				}
				if !validConfigurationValue(value) {
					return nil, invalid("Override values require valid UTF-8 without NUL and at most 4096 bytes.")
				}
			}
			variable := configurationVariable{Name: entry.Name, Secret: entry.Secret}
			value := ""
			if entry.Value != nil {
				value = *entry.Value
			} else if entry.Secret && entry.KeepValue {
				value = oldSecrets.Values[entry.Name]
			}
			if entry.Secret {
				overrides := map[string]string{}
				for _, id := range entry.KeepOverrideMachines {
					if old := oldSecrets.MachineOverrides[entry.Name][id]; owns(id) && old != "" {
						overrides[id] = old
					}
				}
				for id, value := range entry.MachineOverrides {
					if value == "" {
						delete(overrides, id)
					} else {
						overrides[id] = value
					}
				}
				if len(overrides) > 64 || value == "" && len(overrides) == 0 {
					return nil, invalid("A secret requires a non-empty default or machine override, with at most 64 overrides.")
				}
				variable.HasValue, variable.OverrideMachines = value != "", sortedKeys(overrides)
				if value != "" {
					payload.Values[entry.Name] = value
				}
				if len(overrides) > 0 {
					payload.MachineOverrides[entry.Name] = overrides
				}
			} else {
				variable.Value, variable.MachineOverrides = value, entry.MachineOverrides
			}
			set.Variables = append(set.Variables, variable)
		}
		if len(payload.Values) > 0 || len(payload.MachineOverrides) > 0 {
			content, err := json.Marshal(payload)
			if err != nil {
				return nil, err
			}
			set.SecretBlobID, err = newID("blob_")
			if err != nil {
				return nil, err
			}
			set.SecretSize, set.SecretHash = int64(len(content)), digest(content)
			if err := s.resources.writeBlob(set.SecretBlobID, content); err != nil {
				s.resources.removeUnreferenced(set.SecretBlobID)
				return nil, err
			}
		}
		next := s.resources.state
		next.ConfigVariables = cloneConfigVariables(next.ConfigVariables)
		next.ConfigVariables[owner] = set
		if seen["memory_token"] {
			next.SeededIntegrations = cloneSeededIntegrations(next.SeededIntegrations)
			next.markIntegrationSeeded(owner, "ai-builder-memory-token")
		}
		if err := s.resources.save(next); err != nil {
			s.resources.removeUnreferenced(set.SecretBlobID)
			return nil, err
		}
		s.resources.removeUnreferenced(previous.SecretBlobID)
		return s.configurationVariablesResponse(st, r, owner), nil
	}()
	if err != nil {
		return 0, nil, err
	}
	for _, id := range sortedKeys(st.Machines) {
		if st.Machines[id].Machine.OwnerID == owner {
			if err := s.reconcileConfigurationSync(st, id); err != nil {
				return 0, nil, err
			}
		}
	}
	return 200, response, nil
}
