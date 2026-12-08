package agentplatform

import (
	"fmt"
	"strings"
	"testing"
)

func TestHandoffUpToSequence(t *testing.T) {
	f, machine, node, source, _ := m2Root(t, 6)
	first := len(f.server.store.state.Sessions[source].Events)
	cutoff := first + 2
	path := "/api/v1/machines/" + machine + "/sessions/" + source + "/events"
	code, value := f.request("POST", path, node, "", map[string]any{"events": []IncomingEvent{
		{EventID: "source-question", Type: "user_message", Text: "Original question"},
		{EventID: "selected-reply", Type: "assistant_message", Text: "Selected reply"},
		{EventID: "later-reply", Type: "assistant_message", Text: "Later reply in the same turn"},
		{EventID: "later-question", Type: "user_message", Text: "Later question"},
		{EventID: "later-error", Type: "error", Text: "Later error"},
		{EventID: "source-error", Type: "status", Data: map[string]any{"status": "error"}},
	}})
	expect(t, code, 200, value)
	code, value = f.request("POST", "/api/v1/sessions", ownerToken, f.key(), map[string]any{
		"machineId": machine, "harnessId": "codex", "cwd": "/work/project", "title": "Branch",
		"handoffFromSessionId": source, "handoffUpToSequence": cutoff, "handoffMode": "branch",
	})
	expect(t, code, 201, value)
	if value["handoffFromSessionId"] != source || value["handoffUpToSequence"] != float64(cutoff) || value["handoffMode"] != "branch" {
		t.Fatal(value)
	}
	target := value["id"].(string)
	f.event(machine, node, target, "branch-idle", "status", map[string]any{"status": "idle"})
	code, value = f.request("POST", "/api/v1/sessions/"+target+"/messages", ownerToken, f.key(), map[string]any{"text": "Continue from that reply"})
	expect(t, code, 202, value)
	st := f.server.store.state
	prompt := st.Commands[len(st.Commands)-1].Command.Payload["text"].(string)
	for _, part := range []string{fmt.Sprintf(`"upToSequence":%d`, cutoff), `"totalTurns":1`, `"status":"completed"`, "Original question", "Selected reply", "Continue from that reply"} {
		if !strings.Contains(prompt, part) {
			t.Fatalf("missing %q in %s", part, prompt)
		}
	}
	if strings.Contains(prompt, "Later") || strings.Contains(prompt, "Read full history") {
		t.Fatal(prompt)
	}
	code, value = f.request("GET", "/api/v1/sessions/"+target+"/events", ownerToken, "", nil)
	expect(t, code, 200, value)
	events := value["events"].([]any)
	message := events[len(events)-1].(map[string]any)
	from := message["data"].(map[string]any)["handoffFrom"].(map[string]any)
	if message["type"] != "user_message" || from["id"] != source || from["upToSequence"] != float64(cutoff) || from["mode"] != "branch" {
		t.Fatal(message)
	}
	if len(st.Sessions[source].Events) != first+6 {
		t.Fatal("branch creation changed source history")
	}
}

func TestHandoffOptionsValidation(t *testing.T) {
	f, machine, _, source, _ := m2Root(t, 6)
	for _, fields := range []string{
		`"handoffUpToSequence":1`,
		`"handoffMode":"fork"`,
		fmt.Sprintf(`"handoffFromSessionId":%q,"handoffUpToSequence":0`, source),
		fmt.Sprintf(`"handoffFromSessionId":%q,"handoffUpToSequence":-1`, source),
		fmt.Sprintf(`"handoffFromSessionId":%q,"handoffUpToSequence":1.5`, source),
		fmt.Sprintf(`"handoffFromSessionId":%q,"handoffUpToSequence":null`, source),
	} {
		raw := fmt.Sprintf(`{"machineId":%q,"harnessId":"codex","cwd":"/work/project","title":"Branch",%s}`, machine, fields)
		code, value := f.raw("POST", "/api/v1/sessions", ownerToken, f.key(), []byte(raw))
		expect(t, code, 400, value)
	}
}
