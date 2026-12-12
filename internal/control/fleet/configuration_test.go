package fleet

import (
	"encoding/json"
	"maps"
	"testing"
)

func TestResourceCommandPayloadTargets(t *testing.T) {
	payload, err := resourceCommandPayload(SyncRequest{
		Key:     SyncKey{HarnessID: "codex"},
		Action:  "targets",
		Desired: json.RawMessage(`{"contentHash":"stored","resourceName":"rules","resourceKind":"skill","filename":"SKILL.md","scope":"user"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(payload, map[string]any{"operationId": "", "action": "targets", "harnessId": "codex"}) {
		t.Fatalf("unexpected targets payload: %v", payload)
	}
}
