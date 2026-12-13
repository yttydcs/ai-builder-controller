package controlhttp

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ai-builder/controller/internal/control/sessions"
)

func TestCommandBatchWireSize(t *testing.T) {
	batch := newCommandBatch()
	add := func(content string, wantFull bool, wantCount int) {
		t.Helper()
		full, err := batch.add(sessions.Command{Type: "harness_sync", Payload: map[string]any{"content": content}})
		if err != nil || full != wantFull || len(batch.Commands) != wantCount {
			t.Fatal(full, len(batch.Commands), err)
		}
		data, err := json.Marshal(batch)
		if err != nil || len(data) != batch.size {
			t.Fatal(len(data), batch.size, err)
		}
	}
	add(strings.Repeat("x", 961<<10), false, 0)
	add(strings.Repeat("<", 80<<10), false, 1)
	add(strings.Repeat("&", 80<<10), true, 1)
	if batch.size > 900<<10 {
		t.Fatal(batch.size)
	}
	batch = newCommandBatch()
	add(strings.Repeat("x", 910<<10), true, 1)
}
