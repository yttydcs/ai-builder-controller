package agentplatform

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestFileReferenceValidationNormalizationAndDispatch(t *testing.T) {
	for _, path := range []string{"", "/etc/passwd", `C:\secret`, "a:b", "a//b", ".", "..", "a/../b", "a/./b", "a//", "a\x00b", "a\nb", strings.Repeat("中", 513), string([]byte{0xff})} {
		if normalized, err := normalizeFileReference(path); err == nil {
			t.Errorf("accepted %q as %q", path, normalized)
		}
	}
	for _, path := range []string{"src/main.go", `src\main.go`, "src/main.go/", "目录/文件.go"} {
		if _, err := normalizeFileReference(path); err != nil {
			t.Errorf("rejected %q: %v", path, err)
		}
	}
	f := setup(t)
	machine, node, report := f.machine("linux", 2)
	enableM1(f, machine, node, report)
	id, _ := f.open(machine, "/work")
	f.event(machine, node, id, "file-native", "native_session", map[string]any{"nativeSessionId": "files-native"})
	f.event(machine, node, id, "file-idle", "status", map[string]any{"status": "idle"})
	status, result := f.request("POST", "/api/v1/sessions/"+id+"/messages", ownerToken, f.key(), MessageInput{Text: "read", References: []ResourceReference{{Kind: "file", ID: `src\main.go`, Label: "forged", Sublabel: "file"}, {Kind: "file", ID: "src/", Sublabel: "dir"}, {Kind: "file", ID: "src/main.go"}}})
	expect(t, status, 202, result)
	for _, c := range f.server.store.state.Commands {
		if c.Command.ID != result["commandId"] {
			continue
		}
		raw, _ := json.Marshal(c.Command.Payload["fileReferences"])
		if string(raw) != `["src/main.go","src"]` {
			t.Fatal(string(raw))
		}
		text := c.Command.Payload["text"].(string)
		if !strings.Contains(text, `<referenced_resources>`) || !strings.Contains(text, `"kind":"file","path":"src","type":"dir"`) || strings.Contains(text, "forged") || strings.Contains(text, "shellCommand") {
			t.Fatal(text)
		}
	}
	status, result = f.request("POST", "/api/v1/sessions/"+id+"/messages", ownerToken, f.key(), MessageInput{Text: "bad", QueueIfBusy: true, References: []ResourceReference{{Kind: "file", ID: "../secret"}}})
	expect(t, status, 400, result)
	status, result = f.request("POST", "/api/v1/sessions/"+id+"/messages", ownerToken, f.key(), MessageInput{Text: "queued", QueueIfBusy: true, References: []ResourceReference{{Kind: "file", ID: "docs/", Sublabel: "dir"}}})
	expect(t, status, 202, result)
	f.restart()
	f.event(machine, node, id, "file-running", "status", map[string]any{"status": "running"})
	f.event(machine, node, id, "file-drain", "status", map[string]any{"status": "idle"})
	c := f.server.store.state.Commands[len(f.server.store.state.Commands)-1]
	raw, _ := json.Marshal(c.Command.Payload["fileReferences"])
	if c.Command.Type != "message" || string(raw) != `["docs"]` {
		t.Fatal(c.Command)
	}
}
