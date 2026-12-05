package agentplatform

import (
	"testing"
	"time"
)

func TestNativeConfigSelectionRequiresAdvertisementAndPersists(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 4)
	input := map[string]any{"machineId": machine, "harnessId": "codex", "cwd": "/work", "title": "Native choices", "modelId": "model-a", "configOptions": map[string]string{"thought_level": "deep"}}
	status, value := f.request("POST", "/api/v1/sessions", ownerToken, f.key(), input)
	expect(t, status, 422, value)
	report["sessionConfig"] = true
	enableV2(f, machine, node, report)
	status, value = f.request("POST", "/api/v1/sessions", ownerToken, f.key(), input)
	expect(t, status, 201, value)
	id := value["id"].(string)
	if f.server.store.state.Sessions[id].Session.ConfigOptions["thought_level"] != "deep" {
		t.Fatal("selected native option was not preserved")
	}
	f.event(machine, node, id, "ready", "status", map[string]any{"status": "idle"})
	status, value = f.request("POST", "/api/v1/sessions/"+id+"/messages", ownerToken, f.key(), map[string]any{"text": "Hello", "modelId": "model-b", "configOptions": map[string]string{"mode": "plan"}})
	expect(t, status, 202, value)
	if f.server.store.state.Sessions[id].Session.ConfigOptions["thought_level"] != "deep" {
		t.Fatal("queued choices were mistaken for confirmed native settings")
	}
	commandID := value["commandId"].(string)
	status, value = f.request("POST", "/api/v1/machines/"+machine+"/commands/"+commandID+"/result", node, "", map[string]any{"ok": true})
	expect(t, status, 200, value)
	selected := f.server.store.state.Sessions[id].Session.ConfigOptions
	if selected["mode"] != "plan" || selected["thought_level"] != "" {
		t.Fatal("old model-specific options leaked into a different model", selected)
	}
	f.restart()
	if f.server.store.state.Sessions[id].Session.ConfigOptions["mode"] != "plan" {
		t.Fatal("native selection did not persist")
	}
}

func TestNativeRefreshBudgetCancellationAndOldNodeCompatibility(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 4)
	enableV2(f, machine, node, report)
	path := "/api/v1/machines/" + machine + "/harnesses/codex/inspect"
	status, value := f.request("POST", path, ownerToken, f.key(), map[string]any{"kind": "catalog", "cwd": "/work", "forceRefresh": true})
	expect(t, status, 422, value)
	status, value = f.request("POST", path, ownerToken, f.key(), map[string]any{"kind": "catalog", "cwd": "/work"})
	expect(t, status, 202, value)
	oldID := value["operation"].(map[string]any)["id"].(string)
	for _, command := range f.server.store.state.Commands {
		if command.Command.ID == oldID && (command.Command.Payload["forceRefresh"] != nil || command.Command.Payload["modelId"] != nil) {
			t.Fatal("new fields were sent to an old Node")
		}
	}
	report["sessionConfig"] = true
	enableV2(f, machine, node, report)
	status, value = f.request("POST", path, ownerToken, f.key(), map[string]any{"kind": "catalog", "cwd": "/work", "forceRefresh": true, "modelId": "native-model"})
	expect(t, status, 202, value)
	id := value["operation"].(map[string]any)["id"].(string)
	op := f.server.store.state.Operations[id]
	if op.Operation.ExpiresAt.Sub(op.Operation.CreatedAt) != 210*time.Second {
		t.Fatal("cold catalog deadline does not cover native startup")
	}
	status, value = f.request("POST", "/api/v1/operations/"+id+"/cancel", ownerToken, f.key(), map[string]any{})
	expect(t, status, 202, value)
	if op = f.server.store.state.Operations[id]; op.Operation.Status != "cancelled" {
		t.Fatal("operation was not cancelled")
	}
	status, value = f.request("GET", "/api/v1/machines/"+machine+"/commands", node, "", nil)
	expect(t, status, 200, value)
	var cancelID string
	for _, raw := range value["commands"].([]any) {
		command := raw.(map[string]any)
		if command["id"] == id {
			t.Fatal("cancelled inspection was delivered again")
		}
		if command["type"] == "inspect_cancel" {
			cancelID = command["id"].(string)
			if command["payload"].(map[string]any)["inspectionId"] != id {
				t.Fatal(command)
			}
		}
	}
	if cancelID == "" {
		t.Fatal("native cancellation was not queued")
	}
	status, value = f.request("POST", "/api/v1/machines/"+machine+"/commands/"+cancelID+"/result", node, "", map[string]any{"ok": true})
	expect(t, status, 200, value)
	f.restart()
	if f.server.store.state.Operations[id].Operation.Status != "cancelled" {
		t.Fatal("cancelled state was lost")
	}
}

func TestNativeCatalogTypedMetadataAndBoundaries(t *testing.T) {
	option := InspectConfigOption{ID: "thought_level", Name: "Thinking", Category: "thought_level", Type: "select", CurrentValue: "deep", Options: []InspectConfigChoice{{Value: "deep", Name: "Deep"}, {Value: "fast", Name: "Fast"}}}
	result := &InspectResult{Kind: "catalog", HarnessKey: "acp:antigravity", Capabilities: InspectCapabilities{Models: true, ModelSelection: true}, Models: []InspectModel{{ID: "native-hidden", Name: "Native model", Hidden: true, ConfigOptions: []InspectConfigOption{option}}}, ConfigOptions: []InspectConfigOption{option}, Catalog: &InspectCatalogState{State: "ready", ModelID: "native-hidden", FetchedAt: "2026-11-28T00:00:00Z"}}
	if err := validateInspection("catalog", result); err != nil {
		t.Fatal(err)
	}
	result.ConfigOptions[0].Type = "arbitrary-executable"
	if validateInspection("catalog", result) == nil {
		t.Fatal("unsupported native config type was accepted")
	}
	for _, values := range []map[string]string{{"": "x"}, {"mode": ""}, {"mode": "\x00"}} {
		if validateConfigSelection(values) == nil {
			t.Fatal("invalid native selections were accepted", values)
		}
	}
}

func TestNativeCancellationCompletionRaceLateACKAndActorScope(t *testing.T) {
	f, owner, other := personalClients(t)
	machine, node, report := f.machine("linux", 3)
	report["sessionConfig"] = true
	enableV2(f, machine, node, report)
	start := func() string {
		status, value := owner.request("POST", "/api/v1/machines/"+machine+"/harnesses/codex/inspect", map[string]any{"kind": "catalog", "cwd": "/work", "forceRefresh": true})
		expect(t, status, 202, value)
		return value["operation"].(map[string]any)["id"].(string)
	}
	ack := func(id string) {
		status, value := f.request("POST", "/api/v1/machines/"+machine+"/commands/"+id+"/result", node, "", map[string]any{"ok": true, "data": InspectResult{Kind: "catalog", Warnings: []string{"Explicit no-model test peer"}}})
		expect(t, status, 200, value)
	}
	id := start()
	status, value := other.request("POST", "/api/v1/operations/"+id+"/cancel", map[string]any{})
	expect(t, status, 404, value)
	status, value = owner.request("POST", "/api/v1/operations/"+id+"/cancel", map[string]any{})
	expect(t, status, 202, value)
	commands := len(f.server.store.state.Commands)
	status, value = owner.request("POST", "/api/v1/operations/"+id+"/cancel", map[string]any{})
	expect(t, status, 200, value)
	if len(f.server.store.state.Commands) != commands {
		t.Fatal("duplicate cancellation added another side effect")
	}
	ack(id)
	ack(id)
	if f.server.store.state.Operations[id].Operation.Status != "cancelled" {
		t.Fatal("late/duplicate ACK resurrected a cancelled inspection")
	}
	completed := start()
	ack(completed)
	status, value = owner.request("POST", "/api/v1/operations/"+completed+"/cancel", map[string]any{})
	expect(t, status, 200, value)
	if value["cancelled"] != false || f.server.store.state.Operations[completed].Operation.Status != "succeeded" {
		t.Fatal("completion/cancellation race overwrote the terminal result")
	}
}

func TestNativeMessageFailedSelectionUsesConfirmedRecoveryOrUnknown(t *testing.T) {
	for _, state := range []string{"confirmed", "unknown"} {
		t.Run(state, func(t *testing.T) {
			f := setup(t)
			machine, node, report := f.machine("linux", 4)
			report["sessionConfig"] = true
			enableV2(f, machine, node, report)
			status, value := f.request("POST", "/api/v1/sessions", ownerToken, f.key(), map[string]any{"machineId": machine, "harnessId": "codex", "cwd": "/work", "title": "Choices", "modelId": "old", "configOptions": map[string]string{"mode": "safe"}})
			expect(t, status, 201, value)
			id := value["id"].(string)
			f.event(machine, node, id, "ready", "status", map[string]any{"status": "idle"})
			status, value = f.request("POST", "/api/v1/sessions/"+id+"/messages", ownerToken, f.key(), map[string]any{"text": "Hello", "modelId": "new", "configOptions": map[string]string{"mode": "other"}})
			expect(t, status, 202, value)
			command := value["commandId"].(string)
			result := NativeConfigResult{State: state}
			if state == "confirmed" {
				result.ModelID, result.ConfigOptions = "old-native-actual", map[string]string{"mode": "safe-native-actual"}
			}
			closeBefore := 0
			for _, pending := range f.server.store.state.Commands {
				if pending.Command.Type == "close" {
					closeBefore++
				}
			}
			status, value = f.request("POST", "/api/v1/machines/"+machine+"/commands/"+command+"/result", node, "", map[string]any{"ok": false, "error": "Native choice group failed", "configResult": result})
			expect(t, status, 200, value)
			current := f.server.store.state.Sessions[id].Session
			if state == "confirmed" && (current.ModelID != result.ModelID || current.ConfigOptions["mode"] != "safe-native-actual") {
				t.Fatal("confirmed recovery was replaced with stale Controller assumptions")
			}
			if state == "unknown" && (current.ModelID != "" || len(current.ConfigOptions) > 0 || current.ConfigState != "unknown" || current.Status != "error") {
				t.Fatal("unknown native choices were shown as applied or left runnable", current)
			}
			closeAfter := 0
			for _, pending := range f.server.store.state.Commands {
				if pending.Command.Type == "close" {
					closeAfter++
				}
			}
			if closeAfter != closeBefore {
				t.Fatal("Controller duplicated a Node's explicit unknown-state cleanup")
			}
		})
	}
}
