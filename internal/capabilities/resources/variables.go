package resources

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

var VariableNamePattern = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{0,63}$`)

func ValidVariableValue(value string) bool {
	return len(value) <= 4096 && utf8.ValidString(value) && !strings.ContainsRune(value, 0)
}

func CloneVariables(sets map[string]VariableSet) map[string]VariableSet {
	result := maps.Clone(sets)
	if result == nil {
		result = map[string]VariableSet{}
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

func (s *Store) ReadConfigurationSecrets(set VariableSet) (SecretPayload, error) {
	var payload SecretPayload
	if set.SecretBlobID == "" {
		return payload, nil
	}
	content, err := s.ReadBlob(Record{BlobID: set.SecretBlobID, Size: set.SecretSize, Hash: set.SecretHash})
	if err != nil {
		return payload, err
	}
	if err := decodeStoredJSON(content, &payload); err != nil {
		return payload, errors.New("invalid configuration secret payload")
	}
	return payload, nil
}

func (s *Store) validateConfigurationVariables() error {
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
		payload, err := s.ReadConfigurationSecrets(set)
		if err != nil {
			return err
		}
		seen := map[string]bool{}
		secretNames := map[string]bool{}
		for _, variable := range set.Variables {
			if !VariableNamePattern.MatchString(variable.Name) || seen[variable.Name] || !ValidVariableValue(variable.Value) || len(variable.MachineOverrides) > 64 || len(variable.OverrideMachines) > 64 {
				return errors.New("invalid configuration variable")
			}
			seen[variable.Name] = true
			if variable.Secret {
				secretNames[variable.Name] = true
				value := payload.Values[variable.Name]
				overrides := payload.MachineOverrides[variable.Name]
				if variable.Value != "" || len(variable.MachineOverrides) != 0 || variable.HasValue != (value != "") || !ValidVariableValue(value) || value == "" && len(overrides) == 0 || !slices.Equal(variable.OverrideMachines, sortedKeys(overrides)) {
					return errors.New("invalid configuration secret metadata")
				}
				for id, value := range overrides {
					if !safeID(id) || value == "" || !ValidVariableValue(value) {
						return errors.New("invalid configuration secret override")
					}
				}
			} else {
				if variable.HasValue || len(variable.OverrideMachines) != 0 {
					return errors.New("plain configuration variable has secret metadata")
				}
				for id, value := range variable.MachineOverrides {
					if !safeID(id) || !ValidVariableValue(value) {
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

func decodeStoredJSON(content []byte, target any) error {
	if bytes.Equal(bytes.TrimSpace(content), []byte("null")) {
		return errors.New("configuration secret payload must be an object")
	}
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return errors.New("trailing configuration secret data")
	}
	return nil
}

type VariableUpdate struct {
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

func (s *Store) Variables(owner string) VariableSet {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.ConfigVariables[owner]
}

func (s *Store) SaveVariables(owner string, input VariableUpdate, now time.Time, owns func(string) bool) (VariableSet, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var set VariableSet
	err := pgutil.WithTransaction(context.Background(), s.pg, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		set, err = s.SaveVariablesTx(ctx, tx, owner, input, now, owns)
		return err
	})
	return set, err
}

func (s *Store) SaveVariablesTx(ctx context.Context, tx pgx.Tx, owner string, input VariableUpdate, now time.Time, owns func(string) bool) (VariableSet, error) {
	if input.Variables == nil || len(input.Variables) > 64 {
		return VariableSet{}, invalid("variables must be an array of at most 64 variables.")
	}
	previous := s.state.ConfigVariables[owner]
	if input.ExpectedVersion != previous.Version {
		return VariableSet{}, problem(409, "RESOURCE_CHANGED", "Configuration variables changed; reload them before saving.")
	}
	if previous.Version >= 1<<53-1 {
		return VariableSet{}, conflict("The configuration variables version cannot be incremented.")
	}
	oldSecrets, err := s.ReadConfigurationSecrets(previous)
	if err != nil {
		return VariableSet{}, err
	}
	set := VariableSet{Version: previous.Version + 1, Variables: []Variable{}, UpdatedAt: &now}
	payload := SecretPayload{Values: map[string]string{}, MachineOverrides: map[string]map[string]string{}}
	seen := map[string]bool{}
	for _, entry := range input.Variables {
		if !VariableNamePattern.MatchString(entry.Name) || seen[entry.Name] {
			return VariableSet{}, invalid("Variable names must be unique and match [a-zA-Z][a-zA-Z0-9_-]{0,63}.")
		}
		seen[entry.Name] = true
		if entry.Value != nil && !ValidVariableValue(*entry.Value) || len(entry.MachineOverrides) > 64 {
			return VariableSet{}, invalid("Variable values require valid UTF-8 without NUL, at most 4096 bytes, and at most 64 machine overrides.")
		}
		for id, value := range entry.MachineOverrides {
			if !owns(id) {
				return VariableSet{}, missing()
			}
			if !ValidVariableValue(value) {
				return VariableSet{}, invalid("Override values require valid UTF-8 without NUL and at most 4096 bytes.")
			}
		}
		variable := Variable{Name: entry.Name, Secret: entry.Secret}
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
				return VariableSet{}, invalid("A secret requires a non-empty default or machine override, with at most 64 overrides.")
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
			return VariableSet{}, err
		}
		set.SecretBlobID, err = newID("blob_")
		if err != nil {
			return VariableSet{}, err
		}
		set.SecretSize, set.SecretHash = int64(len(content)), digest(content)
		if err := s.writeBlobTx(ctx, tx, set.SecretBlobID, content, now); err != nil {
			return VariableSet{}, err
		}
	}
	next := s.state
	next.ConfigVariables = CloneVariables(next.ConfigVariables)
	next.ConfigVariables[owner] = set
	if seen["memory_token"] {
		next.SeededIntegrations = CloneSeededIntegrations(next.SeededIntegrations)
		next.MarkIntegrationSeeded(owner, "ai-builder-memory-token")
	}
	if err := s.SaveInTransaction(ctx, tx, next); err != nil {
		return VariableSet{}, err
	}
	if previous.SecretBlobID != "" {
		_, err := tx.Exec(ctx, `DELETE FROM aib_res_blobs WHERE id=$1`, previous.SecretBlobID)
		if err != nil {
			return VariableSet{}, err
		}
	}
	return set, nil
}
