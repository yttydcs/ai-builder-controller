package resources

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"
)

type Variable struct {
	Name             string            `json:"name"`
	Secret           bool              `json:"secret,omitempty"`
	Value            string            `json:"value,omitempty"`
	MachineOverrides map[string]string `json:"machineOverrides,omitempty"`
	HasValue         bool              `json:"hasValue,omitempty"`
	OverrideMachines []string          `json:"overrideMachines,omitempty"`
}

type VariableSet struct {
	Version      int        `json:"version"`
	Variables    []Variable `json:"variables"`
	SecretBlobID string     `json:"secretBlobId,omitempty"`
	SecretSize   int64      `json:"secretSize,omitempty"`
	SecretHash   string     `json:"secretHash,omitempty"`
	UpdatedAt    *time.Time `json:"updatedAt,omitempty"`
}

type SecretPayload struct {
	Values           map[string]string            `json:"values,omitempty"`
	MachineOverrides map[string]map[string]string `json:"machineOverrides,omitempty"`
}

var configurationPlaceholder = regexp.MustCompile(`\{\{ *(platform|var|secret)\.([a-zA-Z0-9_.-]+) *\}\}`)

func RenderTemplate(kind string, content []byte, set VariableSet, secrets SecretPayload, machineID, origin string) ([]byte, error) {
	if !bytes.Contains(content, []byte("{{")) {
		return content, nil
	}
	resolve := func(namespace, name string) (string, error) {
		if namespace == "platform" {
			switch name {
			case "origin":
				return origin, nil
			case "memoryMcpUrl":
				return origin + "/api/v1/mcp/memory", nil
			case "memoryRestUrl":
				return origin + "/api/v1/memory", nil
			default:
				return "", fmt.Errorf("Unknown platform configuration key %q.", name)
			}
		}
		for _, variable := range set.Variables {
			if variable.Name != name {
				continue
			}
			if variable.Secret != (namespace == "secret") {
				return "", fmt.Errorf("Configuration variable %q does not belong to the %s namespace.", name, namespace)
			}
			if !variable.Secret {
				if value, exists := variable.MachineOverrides[machineID]; exists {
					return value, nil
				}
				return variable.Value, nil
			}
			if value := secrets.MachineOverrides[name][machineID]; value != "" {
				return value, nil
			}
			if value := secrets.Values[name]; value != "" {
				return value, nil
			}
			return "", fmt.Errorf("Secret configuration variable %q has no value for this machine.", name)
		}
		return "", fmt.Errorf("Undefined %s configuration variable %q.", namespace, name)
	}
	expand := func(input []byte, jsonString bool) ([]byte, error) {
		var output bytes.Buffer
		start := 0
		for _, match := range configurationPlaceholder.FindAllSubmatchIndex(input, -1) {
			if match[0] > 0 && input[match[0]-1] == '$' {
				continue
			}
			value, err := resolve(string(input[match[2]:match[3]]), string(input[match[4]:match[5]]))
			if err != nil {
				return nil, err
			}
			output.Write(input[start:match[0]])
			if jsonString {
				encoded, err := json.Marshal(value)
				if err != nil {
					return nil, err
				}
				output.Write(encoded[1 : len(encoded)-1])
			} else {
				output.WriteString(value)
			}
			start = match[1]
		}
		output.Write(input[start:])
		return output.Bytes(), nil
	}
	if kind != "json" {
		return expand(content, false)
	}
	var output bytes.Buffer
	for i := 0; i < len(content); {
		if content[i] != '"' {
			output.WriteByte(content[i])
			i++
			continue
		}
		start := i
		i++
		for i < len(content) {
			if content[i] == '\\' {
				i += 2
				continue
			}
			if content[i] == '"' {
				break
			}
			i++
		}
		if i >= len(content) {
			return nil, errors.New("Configuration template must be valid JSON.")
		}
		rendered, err := expand(content[start:i+1], true)
		if err != nil {
			return nil, err
		}
		output.Write(rendered)
		i++
	}
	if !json.Valid(output.Bytes()) {
		return nil, errors.New("Rendered configuration must be valid JSON.")
	}
	return output.Bytes(), nil
}
