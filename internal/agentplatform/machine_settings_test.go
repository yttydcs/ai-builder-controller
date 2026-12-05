package agentplatform

import (
	"strings"
	"testing"
	"time"
)

func settingsFixture(t *testing.T) (*fixture, *accountClient, *accountClient, string, string, map[string]any) {
	f, owner, other := personalClients(t)
	machine, node, heartbeat := f.machine("linux", 3)
	heartbeat["machineSettings"] = true
	heartbeat["settingsVersion"] = 0
	heartbeat["resources"] = map[string]any{"cpuModel": "Synthetic CPU", "logicalCpuCount": 8, "totalMemoryBytes": 8192, "availableMemoryBytes": 0, "sampledAt": f.clock}
	status, response := f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", heartbeat)
	expect(t, status, 200, response)
	return f, owner, other, machine, node, heartbeat
}

func TestMachineSettingsHTTPAckCASReplayPermissionsAndRestart(t *testing.T) {
	f, owner, other, machine, node, heartbeat := settingsFixture(t)
	path := "/api/v1/machines/" + machine + "/settings"
	input := map[string]any{"capacity": 1, "expectedVersion": 0, "expectedInstanceId": "instance-1"}
	key := f.key()
	status, response := owner.withKey("POST", path, input, key)
	expect(t, status, 202, response)
	id := response["operation"].(map[string]any)["id"].(string)
	if f.server.store.state.Machines[machine].Machine.Capacity != 3 {
		t.Fatal("pending value presented as confirmed")
	}
	status, replay := owner.withKey("POST", path, input, key)
	expect(t, status, 202, replay)
	if replay["operation"].(map[string]any)["id"] != id {
		t.Fatal("same key queued duplicate mutation")
	}
	status, response = other.request("POST", path, input)
	expect(t, status, 404, response)
	status, response, _ = accountRequest(f, "POST", path, input, owner.cookie, "", f.key(), "", "http://localhost:5173")
	expect(t, status, 403, response)
	status, response = f.request("POST", path, ownerToken, f.key(), input)
	expect(t, status, 403, response)
	status, response = other.request("GET", "/api/v1/machine-settings/operations/"+id, nil)
	expect(t, status, 404, response)
	heartbeat["capacity"] = 1
	heartbeat["settingsVersion"] = 1
	status, response = f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", heartbeat)
	expect(t, status, 200, response)
	if f.server.store.state.Machines[machine].Machine.Capacity != 3 {
		t.Fatal("early heartbeat bypassed pending ACK")
	}
	ack := map[string]any{"ok": true, "settingsResult": MachineSettingsResult{Capacity: 1, SettingsVersion: 1}}
	status, response = f.request("POST", "/api/v1/machines/"+machine+"/commands/"+id+"/result", node, "", ack)
	expect(t, status, 200, response)
	status, response = f.request("POST", "/api/v1/machines/"+machine+"/commands/"+id+"/result", node, "", ack)
	expect(t, status, 200, response)
	status, response = owner.request("GET", "/api/v1/machine-settings/operations/"+id, nil)
	expect(t, status, 200, response)
	if response["operation"].(map[string]any)["status"] != "succeeded" {
		t.Fatal("ACK not reflected")
	}
	heartbeat["capacity"] = 3
	heartbeat["settingsVersion"] = 0
	status, response = f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", heartbeat)
	expect(t, status, 200, response)
	if f.server.store.state.Machines[machine].Machine.Capacity != 1 {
		t.Fatal("stale heartbeat overwrote confirmed capacity")
	}
	f.restart()
	status, response = owner.request("GET", "/api/v1/machine-settings/operations/"+id, nil)
	expect(t, status, 200, response)
	if f.server.store.state.Machines[machine].Machine.SettingsVersion != 1 {
		t.Fatal("restart lost confirmed setting")
	}
	status, response = owner.request("POST", path, input)
	expect(t, status, 409, response)
	input["expectedVersion"] = 1
	input["expectedInstanceId"] = "other-instance"
	status, response = owner.request("POST", path, input)
	expect(t, status, 409, response)
	// Live ownership is checked before replaying a once-authorized mutation.
	f.server.store.state.Machines[machine].Machine.OwnerID = other.userID
	status, response = owner.withKey("POST", path, map[string]any{"capacity": 1, "expectedVersion": 0, "expectedInstanceId": "instance-1"}, key)
	expect(t, status, 404, response)
}

func TestMachineSettingsExpiryInvalidOldNodeAndAckBoundaries(t *testing.T) {
	f, owner, other, machine, node, heartbeat := settingsFixture(t)
	path := "/api/v1/machines/" + machine + "/settings"
	for _, input := range []map[string]any{{"capacity": 0, "expectedVersion": 0, "expectedInstanceId": "instance-1"}, {"capacity": 257, "expectedVersion": 0, "expectedInstanceId": "instance-1"}, {"capacity": 1.2, "expectedVersion": 0, "expectedInstanceId": "instance-1"}, {"capacity": 1, "expectedVersion": nil, "expectedInstanceId": "instance-1"}, {"capacity": 1, "expectedVersion": 9007199254740992, "expectedInstanceId": "instance-1"}, {"capacity": 1, "expectedVersion": 0, "expectedInstanceId": "instance-1", "roots": []string{"/"}}} {
		status, response := owner.request("POST", path, input)
		expect(t, status, 400, response)
	}
	project := owner.project("Shared machine")
	status, response := owner.request("POST", "/api/v1/projects/"+project+"/locations", map[string]any{"machineId": machine, "cwd": "/work/project"})
	expect(t, status, 201, response)
	invite := owner.invite(project, "editor", "")
	status, response = other.request("POST", "/api/v1/invitations/accept", map[string]any{"inviteToken": invite})
	expect(t, status, 200, response)
	input := map[string]any{"capacity": 2, "expectedVersion": 0, "expectedInstanceId": "instance-1"}
	status, response = other.request("POST", path, input)
	expect(t, status, 404, response)
	f.server.store.state.Machines[machine].Machine.MachineSettings = false
	status, response = owner.request("POST", path, input)
	expect(t, status, 422, response)
	f.server.store.state.Machines[machine].Machine.MachineSettings = true
	status, response = owner.request("POST", path, input)
	expect(t, status, 202, response)
	id := response["operation"].(map[string]any)["id"].(string)
	status, response = f.request("POST", "/api/v1/machines/"+machine+"/commands/"+id+"/result", node, "", map[string]any{"ok": true, "settingsResult": MachineSettingsResult{Capacity: 9, SettingsVersion: 1}})
	expect(t, status, 400, response)
	f.clock = f.clock.Add(61 * time.Second)
	status, response = owner.request("GET", "/api/v1/machine-settings/operations/"+id, nil)
	expect(t, status, 200, response)
	if response["operation"].(map[string]any)["status"] != "expired" {
		t.Fatal("expired operation not explicit")
	}
	status, response = f.request("GET", "/api/v1/machines/"+machine+"/commands", node, "", nil)
	expect(t, status, 200, response)
	if len(response["commands"].([]any)) != 0 {
		t.Fatal("expired mutation delivered")
	}
	heartbeat["instanceId"] = "instance-2"
	status, response = f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", heartbeat)
	expect(t, status, 200, response)
	if f.server.store.state.MachineSettings[id].Operation.Status != "expired" {
		t.Fatal("restart revived an expired operation")
	}
}

func TestMachineResourceValidationAndSharedProjection(t *testing.T) {
	f, owner, other, machine, node, heartbeat := settingsFixture(t)
	project := owner.project("shared")
	status, response := owner.request("POST", "/api/v1/projects/"+project+"/locations", map[string]any{"machineId": machine, "cwd": "/work/project"})
	expect(t, status, 201, response)
	invite := owner.invite(project, "viewer", "")
	status, response = other.request("POST", "/api/v1/invitations/accept", map[string]any{"inviteToken": invite})
	expect(t, status, 200, response)
	status, response = other.request("GET", "/api/v1/machines", nil)
	expect(t, status, 200, response)
	shared := response["machines"].([]any)[0].(map[string]any)
	if shared["resources"] == nil || strings.Join([]string{shared["roots"].([]any)[0].(string)}, "") != "/work/project" {
		t.Fatal("resource metadata leaked private roots or missing public metrics")
	}
	for _, resources := range []map[string]any{{"sampledAt": f.clock, "totalMemoryBytes": 0}, {"sampledAt": f.clock, "totalMemoryBytes": 10, "availableMemoryBytes": 11}, {"sampledAt": f.clock, "totalMemoryBytes": 9007199254740992}, {"sampledAt": f.clock, "cpuModel": "bad\nmodel"}, {"logicalCpuCount": 8}} {
		heartbeat["resources"] = resources
		status, response = f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", heartbeat)
		expect(t, status, 400, response)
	}
	heartbeat["resources"] = map[string]any{"sampledAt": f.clock, "logicalCpuCount": 8}
	status, response = f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", heartbeat)
	expect(t, status, 200, response)
	if f.server.store.state.Machines[machine].Machine.Resources.AvailableMemoryBytes != nil {
		t.Fatal("unknown available memory invented")
	}
}

func TestMachineSettingsExpiredOutcomeReconcilesAndNoop(t *testing.T) {
	f, owner, _, machine, node, heartbeat := settingsFixture(t)
	path := "/api/v1/machines/" + machine + "/settings"
	status, response := owner.request("POST", path, map[string]any{"capacity": 2, "expectedVersion": 0, "expectedInstanceId": "instance-1"})
	expect(t, status, 202, response)
	oldID := response["operation"].(map[string]any)["id"].(string)
	f.clock = f.clock.Add(61 * time.Second)
	status, response = owner.request("GET", "/api/v1/machine-settings/operations/"+oldID, nil)
	expect(t, status, 200, response)
	if response["operation"].(map[string]any)["status"] != "expired" {
		t.Fatal("deadline was not terminal")
	}
	status, response = f.request("POST", "/api/v1/machines/"+machine+"/commands/"+oldID+"/result", node, "", map[string]any{"ok": true, "settingsResult": MachineSettingsResult{Capacity: 2, SettingsVersion: 1}})
	expect(t, status, 200, response)
	status, response = owner.request("GET", "/api/v1/machine-settings/operations/"+oldID, nil)
	expect(t, status, 200, response)
	if response["operation"].(map[string]any)["status"] != "expired" || f.server.store.state.Machines[machine].Machine.Capacity != 3 {
		t.Fatal("late ACK revived expired confirmation")
	}
	heartbeat["capacity"] = 2
	heartbeat["settingsVersion"] = 1
	status, response = f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", heartbeat)
	expect(t, status, 200, response)
	if f.server.store.state.Machines[machine].Machine.SettingsVersion != 1 {
		t.Fatal("expired unknown outcome prevented current Node reconciliation")
	}
	status, response = owner.request("POST", path, map[string]any{"capacity": 2, "expectedVersion": 1, "expectedInstanceId": "instance-1"})
	expect(t, status, 202, response)
	id := response["operation"].(map[string]any)["id"].(string)
	status, response = f.request("POST", "/api/v1/machines/"+machine+"/commands/"+id+"/result", node, "", map[string]any{"ok": true, "settingsResult": map[string]any{"capacity": 2}})
	expect(t, status, 400, response)
	status, response = f.request("POST", "/api/v1/machines/"+machine+"/commands/"+id+"/result", node, "", map[string]any{"ok": true, "settingsResult": MachineSettingsResult{Capacity: 2, SettingsVersion: 1}})
	expect(t, status, 200, response)
	if f.server.store.state.Machines[machine].Machine.SettingsVersion != 1 {
		t.Fatal("noop result incremented version")
	}
	// A sample-only heartbeat uses the ephemeral path, avoiding a history rewrite.
	if f.server.store.state.Machines[machine].Machine.Resources == nil {
		t.Fatal("resource snapshot disappeared")
	}
	f.restart()
}
