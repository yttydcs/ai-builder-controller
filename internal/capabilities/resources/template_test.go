package resources

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestConfigurationTemplateExpansion(t *testing.T) {
	set := VariableSet{Variables: []Variable{
		{Name: "region", Value: "global", MachineOverrides: map[string]string{"machine": "local"}},
		{Name: "empty", Value: "default", MachineOverrides: map[string]string{"machine": ""}},
		{Name: "token", Secret: true},
		{Name: "overrideOnly", Secret: true},
		{Name: "quoted", Value: "quote\" slash\\ newline\n\t<>&"},
	}}
	secrets := SecretPayload{Values: map[string]string{"token": "SECRET_DEFAULT"}, MachineOverrides: map[string]map[string]string{"token": {"machine": "SECRET_OVERRIDE"}, "overrideOnly": {"machine": "OVERRIDE_ONLY"}}}
	for _, tc := range []struct{ kind, machine, input, want string }{
		{"text", "machine", "{{platform.origin}} {{ platform.memoryMcpUrl }} {{platform.memoryRestUrl}}", "https://origin.test https://origin.test/api/v1/mcp/memory https://origin.test/api/v1/memory"},
		{"skill", "machine", "{{var.region}}|{{var.empty}}|{{secret.token}}|{{secret.overrideOnly}}", "local||SECRET_OVERRIDE|OVERRIDE_ONLY"},
		{"text", "other", "{{var.region}} {{secret.token}}", "global SECRET_DEFAULT"},
		{"text", "machine", "{{ .Values.name }} {{message}} {{ user.name }} ${{var.missing}} ${{secret.missing}} {{\tvar.region\t}}", "{{ .Values.name }} {{message}} {{ user.name }} ${{var.missing}} ${{secret.missing}} {{\tvar.region\t}}"},
		{"json", "machine", ` { "x": "{{var.quoted}}", "secret": "{{secret.token}}", "helm": "{{ .Values.foo }}", "github": "${{var.missing}}" } `, ""},
		{"json", "machine", "invalid JSON without placeholders", "invalid JSON without placeholders"},
		{"json", "machine", ` {"escaped":"a\"{{var.region}}\\b", "unknown":"{{ other }}"} `, ` {"escaped":"a\"local\\b", "unknown":"{{ other }}"} `},
		{"json", "machine", `{"x":"{{var.region}}"}`, `{"x":"local"}`},
	} {
		t.Run(tc.kind+"/"+tc.input, func(t *testing.T) {
			rendered, err := RenderTemplate(tc.kind, []byte(tc.input), set, secrets, tc.machine, "https://origin.test")
			if err != nil {
				t.Fatal(err)
			}
			if tc.want != "" && string(rendered) != tc.want {
				t.Fatalf("got %q want %q", rendered, tc.want)
			}
			if tc.want == "" {
				var decoded map[string]string
				if err := json.Unmarshal(rendered, &decoded); err != nil || decoded["x"] != set.Variables[4].Value || decoded["secret"] != "SECRET_OVERRIDE" {
					t.Fatal("JSON escaping changed the value", err)
				}
			}
		})
	}
	for _, input := range []string{"{{var.missing}}", "{{secret.missing}}", "{{var.token}}", "{{secret.region}}", "{{platform.unknown}}", "{{platform.unknown.key}}"} {
		_, err := RenderTemplate("text", []byte(input), set, secrets, "machine", "https://origin.test")
		if err == nil || strings.Contains(err.Error(), "SECRET_") || strings.Contains(err.Error(), set.Variables[4].Value) {
			t.Fatal("missing or unsafe template error", input, err)
		}
	}
	if _, err := RenderTemplate("text", []byte("{{secret.overrideOnly}}"), set, secrets, "other", ""); err == nil {
		t.Fatal("missing machine secret accepted")
	}
	for _, input := range []string{`{"x": {{var.region}}}`, `{"x":"{{var.region}}}`, `{"x":"{{var.region}}",}`} {
		if _, err := RenderTemplate("json", []byte(input), set, secrets, "machine", ""); err == nil {
			t.Fatal("invalid rendered JSON accepted", input)
		}
	}
}
