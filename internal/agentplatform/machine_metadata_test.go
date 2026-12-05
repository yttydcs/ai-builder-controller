package agentplatform

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func metadataMachine(t *testing.T, response map[string]any) map[string]any {
	t.Helper()
	machine, ok := response["machine"].(map[string]any)
	if !ok {
		t.Fatal("metadata response did not contain a machine")
	}
	return machine
}

func metadataRawRequest(owner *accountClient, machineID string, raw []byte) (int, map[string]any) {
	owner.f.t.Helper()
	r := httptest.NewRequest("POST", "http://controller/api/v1/machines/"+machineID+"/metadata", bytes.NewReader(raw))
	r.AddCookie(owner.cookie)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "http://localhost:5173")
	r.Header.Set("X-AIBuilder-Request", "1")
	r.Header.Set("X-CSRF-Token", owner.csrf)
	r.Header.Set("Idempotency-Key", owner.f.key())
	w := httptest.NewRecorder()
	owner.f.server.ServeHTTP(w, r)
	var response map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		owner.f.t.Fatal(err)
	}
	return w.Code, response
}

func TestMachineMetadataLifecycleCASAndIdempotency(t *testing.T) {
	f, owner, _ := personalClients(t)
	machineID, _, _ := f.machine("linux", 2)
	path := "/api/v1/machines/" + machineID + "/metadata"
	original := f.server.store.state.Machines[machineID].Machine
	for _, input := range []map[string]any{{"expectedVersion": 0}, {"description": "", "expectedVersion": 0}} {
		status, response := owner.request("POST", path, input)
		expect(t, status, 200, response)
		view := metadataMachine(t, response)
		if view["description"] != nil || view["metadataVersion"] != nil {
			t.Fatal("empty legacy metadata was not omitted")
		}
	}
	input := map[string]any{"description": "Build host\nLinux\tworkbench", "expectedVersion": 0}
	key := f.key()
	status, response := owner.withKey("POST", path, input, key)
	expect(t, status, 200, response)
	view := metadataMachine(t, response)
	if view["description"] != input["description"] || view["metadataVersion"] != float64(1) || view["version"] != original.Version {
		t.Fatal("description metadata was not independently versioned")
	}
	status, replay := owner.withKey("POST", path, input, key)
	expect(t, status, 200, replay)
	if metadataMachine(t, replay)["metadataVersion"] != float64(1) {
		t.Fatal("retry incremented metadata twice")
	}
	status, response = owner.withKey("POST", path, map[string]any{"description": "Different request", "expectedVersion": 1}, key)
	expect(t, status, 409, response)
	status, response = owner.request("POST", path, input)
	expect(t, status, 409, response)
	for _, input := range []map[string]any{{"expectedVersion": 1}, {"description": "Build host\nLinux\tworkbench", "expectedVersion": 1}} {
		status, response = owner.request("POST", path, input)
		expect(t, status, 200, response)
		if metadataMachine(t, response)["metadataVersion"] != float64(1) {
			t.Fatal("same-value/omitted update changed the revision")
		}
	}
	f.restart()
	status, response = owner.withKey("POST", path, input, key)
	expect(t, status, 200, response)
	if metadataMachine(t, response)["description"] != input["description"] {
		t.Fatal("restart lost metadata mutation receipt")
	}
	status, response = owner.request("POST", path, map[string]any{"description": "", "expectedVersion": 1})
	expect(t, status, 200, response)
	view = metadataMachine(t, response)
	if view["description"] != nil || view["metadataVersion"] != float64(2) {
		t.Fatal("explicit empty description did not clear it")
	}
	stored := f.server.store.state.Machines[machineID].Machine
	if stored.Name != original.Name || stored.Version != original.Version || !stored.LastSeen.Equal(original.LastSeen) || stored.Capacity != original.Capacity || stored.InstanceID != original.InstanceID {
		t.Fatal("metadata update changed Node-owned facts")
	}
}

func TestMachineMetadataOwnerPermissionBeforeReplayAndPrivateProjection(t *testing.T) {
	f, owner, other := personalClients(t)
	machineID, node, _ := f.machine("linux", 2)
	path := "/api/v1/machines/" + machineID + "/metadata"
	input := map[string]any{"description": "OWNER_PRIVATE_DESCRIPTION", "expectedVersion": 0}
	key := f.key()
	status, response := owner.withKey("POST", path, input, key)
	expect(t, status, 200, response)
	projectID := owner.project("Shared machine")
	status, response = owner.request("POST", "/api/v1/projects/"+projectID+"/locations", map[string]any{"machineId": machineID, "cwd": "/work/project"})
	expect(t, status, 201, response)
	invite := owner.invite(projectID, "editor", "")
	status, response = other.request("POST", "/api/v1/invitations/accept", map[string]any{"inviteToken": invite})
	expect(t, status, 200, response)
	status, response = other.request("POST", path, map[string]any{"description": "Forbidden", "expectedVersion": 1})
	expect(t, status, 404, response)
	status, response = other.request("GET", "/api/v1/machines", nil)
	expect(t, status, 200, response)
	shared := response["machines"].([]any)
	if len(shared) != 1 {
		t.Fatal("shared machine was not visible to its project member")
	}
	view := shared[0].(map[string]any)
	if view["description"] != nil || view["metadataVersion"] != nil {
		t.Fatal("project member read owner-only description metadata")
	}
	status, response = owner.request("GET", "/api/v1/machines", nil)
	expect(t, status, 200, response)
	if response["machines"].([]any)[0].(map[string]any)["description"] != input["description"] {
		t.Fatal("owner projection dropped its metadata")
	}
	status, response = f.request("POST", path, node, f.key(), input)
	expect(t, status, 401, response)
	status, response, _ = accountRequest(f, "POST", path, input, owner.cookie, "", f.key(), "", "http://localhost:5173")
	expect(t, status, 403, response)
	// An old successful response must not bypass the live owner check.
	f.server.store.state.Machines[machineID].Machine.OwnerID = other.userID
	status, response = owner.withKey("POST", path, input, key)
	expect(t, status, 404, response)
	status, response = f.request("POST", path, ownerToken, key, input)
	expect(t, status, 404, response)
	f.server.store.state.Machines[machineID].Machine.OwnerID = owner.userID
	status, response = f.request("POST", path, ownerToken, f.key(), map[string]any{"description": "Recovery owner", "expectedVersion": 1})
	expect(t, status, 200, response)
	if metadataMachine(t, response)["metadataVersion"] != float64(2) {
		t.Fatal("mapped owner recovery authentication was not retained")
	}
}

func TestMachineMetadataHeartbeatRestartAndOfflineEditing(t *testing.T) {
	f, owner, _ := personalClients(t)
	machineID, node, report := f.machine("linux", 2)
	path := "/api/v1/machines/" + machineID + "/metadata"
	status, response := owner.request("POST", path, map[string]any{"description": "Retain through heartbeat", "expectedVersion": 0})
	expect(t, status, 200, response)
	f.clock = f.clock.Add(5 * time.Second)
	status, response = f.request("POST", "/api/v1/machines/"+machineID+"/heartbeat", node, "", report)
	expect(t, status, 200, response)
	for field, value := range map[string]any{"description": "Node must not override", "metadataVersion": 50} {
		report[field] = value
		status, response = f.request("POST", "/api/v1/machines/"+machineID+"/heartbeat", node, "", report)
		expect(t, status, 400, response)
		delete(report, field)
	}
	report["capacity"], report["instanceId"] = 3, "instance-2"
	status, response = f.request("POST", "/api/v1/machines/"+machineID+"/heartbeat", node, "", report)
	expect(t, status, 200, response)
	f.restart()
	stored := f.server.store.state.Machines[machineID].Machine
	if stored.Description != "Retain through heartbeat" || stored.MetadataVersion != 1 || stored.Capacity != 3 || stored.InstanceID != "instance-2" {
		t.Fatal("changed/full heartbeat or restart lost owner metadata")
	}
	f.clock = f.clock.Add(time.Minute)
	status, response = owner.request("POST", path, map[string]any{"description": "Offline description", "expectedVersion": 1})
	expect(t, status, 200, response)
	if metadataMachine(t, response)["online"] != false || !f.server.store.state.Machines[machineID].Machine.LastSeen.Equal(stored.LastSeen) {
		t.Fatal("offline metadata edit faked a heartbeat")
	}
	status, response = owner.request("POST", "/api/v1/machines/"+machineID+"/revoke", map[string]any{})
	expect(t, status, 200, response)
	status, response = owner.request("POST", path, map[string]any{"description": "Archived machine", "expectedVersion": 2})
	expect(t, status, 200, response)
	view := metadataMachine(t, response)
	if view["online"] != false || view["revoked"] != true || view["metadataVersion"] != float64(3) {
		t.Fatal("revoked metadata edit changed execution/lifecycle facts")
	}
	if len(f.server.store.state.Commands) != 0 {
		t.Fatal("metadata edits queued a Node or Harness command")
	}
}

func TestMachineMetadataInputAndUnicodeBounds(t *testing.T) {
	f, owner, _ := personalClients(t)
	machineID, _, _ := f.machine("linux", 2)
	path := "/api/v1/machines/" + machineID + "/metadata"
	for _, input := range []map[string]any{
		{"description": "missing version"}, {"description": "null version", "expectedVersion": nil},
		{"description": "negative", "expectedVersion": -1}, {"description": "unsafe", "expectedVersion": int64(1 << 53)},
		{"description": "fractional", "expectedVersion": .5}, {"description": "wrong version type", "expectedVersion": "0"},
		{"description": nil, "expectedVersion": 0}, {"description": false, "expectedVersion": 0}, {"description": []string{}, "expectedVersion": 0},
		{"description": "NUL\x00character", "expectedVersion": 0}, {"description": "Escape\x1bcharacter", "expectedVersion": 0},
		{"description": strings.Repeat("x", 1025), "expectedVersion": 0}, {"description": strings.Repeat("\U0001f680", 1025), "expectedVersion": 0},
		{"description": "read-only", "expectedVersion": 0, "name": "not-allowed"}, {"description": "read-only", "expectedVersion": 0, "projectId": "project_unknown"},
	} {
		status, response := owner.request("POST", path, input)
		expect(t, status, 400, response)
	}
	for _, input := range [][]byte{[]byte("{\"description\":\"\xff\",\"expectedVersion\":0}"), []byte("{\"description\": \n null ,\"expectedVersion\":0}")} {
		status, response := metadataRawRequest(owner, machineID, input)
		expect(t, status, 400, response)
	}
	unicodeDescription := strings.Repeat("\U0001f680", 1024)
	status, response := owner.request("POST", path, map[string]any{"description": unicodeDescription, "expectedVersion": 0})
	expect(t, status, 200, response)
	if metadataMachine(t, response)["description"] != unicodeDescription {
		t.Fatal("description bound counted UTF-8 bytes instead of Unicode characters")
	}
	if f.server.store.state.Machines[machineID].Machine.MetadataVersion != 1 {
		t.Fatal("invalid writes changed metadata")
	}
}

func TestMachineMetadataSafeVersionOverflow(t *testing.T) {
	f, owner, _ := personalClients(t)
	machineID, _, _ := f.machine("linux", 2)
	path := "/api/v1/machines/" + machineID + "/metadata"
	f.server.store.state.Machines[machineID].Machine.MetadataVersion = maximumMachineMetadataVersion
	status, response := owner.request("POST", path, map[string]any{"description": "Cannot wrap", "expectedVersion": maximumMachineMetadataVersion})
	expect(t, status, 409, response)
	status, response = owner.request("POST", path, map[string]any{"description": "", "expectedVersion": maximumMachineMetadataVersion})
	expect(t, status, 200, response)
	if metadataMachine(t, response)["metadataVersion"] != float64(maximumMachineMetadataVersion) {
		t.Fatal("no-op wrapped the maximum safe metadata version")
	}
}

func TestMachineMetadataLegacyStateAndInvalidStoredMetadata(t *testing.T) {
	f := setup(t)
	machineID, _, _ := f.machine("linux", 2)
	raw, err := os.ReadFile(f.path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(`"description"`)) || bytes.Contains(raw, []byte(`"metadataVersion"`)) {
		t.Fatal("unmodified legacy machines gained metadata fields")
	}
	f.restart()
	stored := f.server.store.state.Machines[machineID].Machine
	if stored.Description != "" || stored.MetadataVersion != 0 || f.server.store.state.Version != 3 {
		t.Fatal("old schema3 metadata defaults changed")
	}
	for _, invalid := range []Machine{
		{Description: strings.Repeat("x", 1025)}, {Description: "invalid\x00metadata"},
		{MetadataVersion: -1}, {MetadataVersion: maximumMachineMetadataVersion + 1},
	} {
		candidate, err := cloneState(f.server.store.state)
		if err != nil {
			t.Fatal(err)
		}
		candidate.Machines[machineID].Machine.Description = invalid.Description
		candidate.Machines[machineID].Machine.MetadataVersion = invalid.MetadataVersion
		if validateState(candidate) == nil {
			t.Fatal("invalid stored machine metadata was accepted")
		}
	}
}
