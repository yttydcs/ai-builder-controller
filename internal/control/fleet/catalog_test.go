package fleet

import (
	"encoding/json"
	"testing"
)

func TestCachedCatalogModelOptions(t *testing.T) {
	raw := json.RawMessage(`{"kind":"catalog","capabilities":{"models":true},"configOptions":[],
		"models":[{"id":"loaded","configOptions":[]},{"id":"missing"},{"id":"null","configOptions":null}]}`)
	for model, want := range map[string]bool{"": true, "loaded": true, "missing": false, "null": false, "unknown": false} {
		result, err := cachedCatalog(raw, model)
		if err != nil || (result != nil) != want {
			t.Fatalf("model %q: result %s, error %v", model, result, err)
		}
	}
}
