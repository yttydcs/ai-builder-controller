package resources

import "testing"

func TestResourceSeededIntegrationsValidation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		seeded map[string][]string
		valid  bool
	}{
		{"absent", nil, true},
		{"valid", map[string][]string{"user_owner": {"ai-builder-memory-mcp", "ai-builder-memory-skill", "ai-builder-memory-token"}}, true},
		{"token only", map[string][]string{"user_owner": {"ai-builder-memory-token"}}, true},
		{"invalid owner", map[string][]string{"../owner": {"ai-builder-memory-mcp"}}, false},
		{"unknown key", map[string][]string{"user_owner": {"unknown"}}, false},
		{"empty key", map[string][]string{"user_owner": {""}}, false},
		{"duplicate key", map[string][]string{"user_owner": {"ai-builder-memory-mcp", "ai-builder-memory-mcp"}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &Store{state: State{Version: 1, Records: map[string]Record{}, SeededIntegrations: tc.seeded}}
			if err := store.validate(); (err == nil) != tc.valid {
				t.Fatal("unexpected validation result", err)
			}
		})
	}
}
