package agentplatform

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"testing"
)

func validAccountResult() *InspectResult {
	return &InspectResult{Kind: "account", Capabilities: InspectCapabilities{Account: true}, HarnessKey: "codex-app-server:codex", Account: &NativeAccount{Status: "authenticated", AuthType: "chatgpt", Email: "developer@example.test", Plan: "team", QuotaStatus: "available", Quotas: []NativeAccountQuota{{ID: "primary", Name: "5 hours", UsedPercent: 25, WindowMinutes: 300, ResetsAt: "2026-11-29T12:00:00Z"}}, CheckedAt: "2026-11-29T10:00:00Z"}}
}

func TestAccountInspectionTypedBoundaries(t *testing.T) {
	if err := validateInspection("account", validAccountResult()); err != nil {
		t.Fatal(err)
	}
	for _, change := range []struct {
		name   string
		mutate func(*InspectResult)
	}{
		{"model mix", func(r *InspectResult) { r.Models = []InspectModel{{ID: "model", Name: "Model"}} }},
		{"catalog mix", func(r *InspectResult) { r.Catalog = &InspectCatalogState{State: "ready"} }},
		{"history mix", func(r *InspectResult) { r.NativeSession = &NativeSessionDetail{ID: "native", Cwd: "/work"} }},
		{"other capability", func(r *InspectResult) { r.Capabilities.Models = true }},
		{"cursor", func(r *InspectResult) { r.NextCursor = "private" }},
		{"missing account", func(r *InspectResult) { r.Account = nil }},
		{"null quotas", func(r *InspectResult) { r.Account.Quotas = nil }},
		{"unsupported but payload", func(r *InspectResult) { r.Capabilities.Account = false; r.Warnings = []string{"unsupported"} }},
		{"unknown status", func(r *InspectResult) { r.Account.Status = "ready" }},
		{"signed-out identity", func(r *InspectResult) { r.Account.Status = "signed_out" }},
		{"invalid email", func(r *InspectResult) { r.Account.Email = "invalid\nmail@example.test" }},
		{"invalid checkedAt", func(r *InspectResult) { r.Account.CheckedAt = "now" }},
		{"invalid reset", func(r *InspectResult) { r.Account.Quotas[0].ResetsAt = "later" }},
		{"negative quota", func(r *InspectResult) { r.Account.Quotas[0].UsedPercent = -1 }},
		{"overflow quota", func(r *InspectResult) { r.Account.Quotas[0].UsedPercent = 101 }},
		{"infinite quota", func(r *InspectResult) { r.Account.Quotas[0].UsedPercent = math.Inf(1) }},
		{"nan quota", func(r *InspectResult) { r.Account.Quotas[0].UsedPercent = math.NaN() }},
		{"zero window", func(r *InspectResult) { r.Account.Quotas[0].WindowMinutes = 0 }},
		{"duplicate window", func(r *InspectResult) { r.Account.Quotas = append(r.Account.Quotas, r.Account.Quotas[0]) }},
		{"hidden unavailable quota", func(r *InspectResult) { r.Account.QuotaStatus = "unavailable" }},
	} {
		t.Run(change.name, func(t *testing.T) {
			result := validAccountResult()
			change.mutate(result)
			if validateInspection("account", result) == nil {
				t.Fatal("invalid account result was accepted")
			}
		})
	}
	wrongKind := validAccountResult()
	wrongKind.Kind = "catalog"
	if validateInspection("catalog", wrongKind) == nil {
		t.Fatal("catalog accepted native account metadata")
	}
	unsupported := &InspectResult{Kind: "account", Warnings: []string{"This Harness has no public account API."}}
	if err := validateInspection("account", unsupported); err != nil {
		t.Fatal("explicit unsupported result was not accepted", err)
	}
	unsupported.Warnings = nil
	if validateInspection("account", unsupported) == nil {
		t.Fatal("unsupported account silently omitted diagnostics")
	}
	partial := validAccountResult()
	partial.Account.QuotaStatus = "unavailable"
	partial.Account.Quotas = []NativeAccountQuota{}
	partial.Warnings = []string{"Quota lookup failed; account identity remains available."}
	if err := validateInspection("account", partial); err != nil {
		t.Fatal("partial read could not retain verified identity", err)
	}
	for _, status := range []string{"signed_out", "not_required", "unavailable"} {
		result := &InspectResult{Kind: "account", Capabilities: InspectCapabilities{Account: true}, Account: &NativeAccount{Status: status, QuotaStatus: "not_applicable", Quotas: []NativeAccountQuota{}, CheckedAt: "2026-11-29T10:00:00Z"}}
		if status == "unavailable" {
			result.Account.QuotaStatus = "unavailable"
			result.Warnings = []string{"Native account lookup is unavailable."}
		}
		if err := validateInspection("account", result); err != nil {
			t.Fatal(status, err)
		}
	}
}

func TestAccountInspectionOwnerCookieOnlyAndPrivateResults(t *testing.T) {
	f, owner, other := personalClients(t)
	machine, node, report := f.machine("linux", 4)
	report["harnesses"].([]Harness)[0].Capabilities.Inspect = true
	report["sessionConfig"] = true
	status, result := f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
	expect(t, status, 200, result)
	project := owner.project("Shared machine")
	status, result = owner.request("POST", "/api/v1/projects/"+project+"/locations", map[string]any{"machineId": machine, "cwd": "/work/project"})
	expect(t, status, 201, result)
	otherProjectInvite := owner.invite(project, "viewer", "")
	status, result = other.request("POST", "/api/v1/invitations/accept", map[string]any{"inviteToken": otherProjectInvite})
	expect(t, status, 200, result)
	path := "/api/v1/machines/" + machine + "/harnesses/codex/inspect"
	input := map[string]any{"kind": "account", "cwd": "/work"}
	status, result = f.request("POST", path, ownerToken, f.key(), input)
	expect(t, status, 403, result)
	status, result = other.request("POST", path, map[string]any{"kind": "account", "cwd": "/work/project", "projectId": project})
	expect(t, status, 404, result)
	status, result = other.request("POST", path, input)
	expect(t, status, 404, result)
	for _, field := range []string{"projectId", "cursor", "nativeSessionId", "modelId"} {
		bad := map[string]any{"kind": "account", "cwd": "/work", field: "invalid"}
		status, result = owner.request("POST", path, bad)
		if field == "projectId" {
			expect(t, status, 404, result)
		} else {
			expect(t, status, 400, result)
		}
	}
	status, result = owner.request("POST", path, input)
	expect(t, status, 202, result)
	id := result["operation"].(map[string]any)["id"].(string)
	for _, command := range f.server.store.state.Commands {
		if command.Command.ID == id {
			if _, exists := command.Command.Payload["limit"]; exists {
				t.Fatal("private account command carried a catalog pagination limit")
			}
			if len(command.Command.Payload) != 3 {
				t.Fatal("account command carried unrelated provider request fields")
			}
		}
	}
	status, result = f.request("POST", "/api/v1/machines/"+machine+"/commands/"+id+"/result", node, "", map[string]any{"ok": true, "data": validAccountResult()})
	expect(t, status, 200, result)
	status, result = owner.request("GET", "/api/v1/operations/"+id, nil)
	expect(t, status, 200, result)
	if result["status"] != "succeeded" || result["result"].(map[string]any)["account"].(map[string]any)["email"] != "developer@example.test" {
		t.Fatal("owner did not receive typed account identity")
	}
	status, result = f.request("GET", "/api/v1/operations/"+id, ownerToken, "", nil)
	expect(t, status, 403, result)
	status, result = other.request("GET", "/api/v1/operations/"+id, nil)
	expect(t, status, 404, result)
	f.restart()
	status, result = owner.request("GET", "/api/v1/operations/"+id, nil)
	expect(t, status, 200, result)
	status, result = owner.request("POST", path, input)
	expect(t, status, 202, result)
	unsupportedID := result["operation"].(map[string]any)["id"].(string)
	status, result = f.request("POST", "/api/v1/machines/"+machine+"/commands/"+unsupportedID+"/result", node, "", map[string]any{"ok": true, "data": &InspectResult{Kind: "account", Warnings: []string{"This older Harness exposes no account API."}}})
	expect(t, status, 200, result)
	status, result = owner.request("GET", "/api/v1/operations/"+unsupportedID, nil)
	expect(t, status, 200, result)
	if result["status"] != "succeeded" || result["result"].(map[string]any)["account"] != nil {
		t.Fatal("explicit unsupported ACK was not completed honestly")
	}
	status, result = owner.request("POST", "/api/v1/machines/"+machine+"/revoke", map[string]any{})
	expect(t, status, 200, result)
	status, result = owner.request("GET", "/api/v1/operations/"+id, nil)
	expect(t, status, 404, result)
}

func TestAccountInspectionRejectsUnknownPrivateProviderFields(t *testing.T) {
	raw, err := json.Marshal(validAccountResult())
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]any
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	wire["account"].(map[string]any)["accessToken"] = "must-not-accept-native-auth-material"
	raw, _ = json.Marshal(wire)
	var result InspectResult
	if json.Unmarshal(raw, &result) == nil {
		t.Fatal("account DTO accepted a provider access token")
	}
}

func TestAccountInspectionProtocolFixtures(t *testing.T) {
	f, owner, _ := personalClients(t)
	machine, node, report := f.machine("linux", 4)
	report["harnesses"].([]Harness)[0].Capabilities.Inspect = true
	status, response := f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
	expect(t, status, 200, response)
	ready := validAccountResult()
	partial := validAccountResult()
	partial.Account.QuotaStatus, partial.Account.Quotas = "unavailable", []NativeAccountQuota{}
	partial.Warnings = []string{"Synthetic public quota lookup failed; verified identity is retained."}
	unsupported := &InspectResult{Kind: "account", Warnings: []string{"Synthetic Harness does not expose a public account API."}}
	output := os.Getenv("AI_BUILDER_TEST_CONTRACT_DIR")
	if output != "" {
		if !filepath.IsAbs(output) {
			t.Fatal("contract fixture output must be an explicitly selected absolute directory")
		}
		if err := os.MkdirAll(output, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, fixture := range []struct {
		name   string
		result *InspectResult
	}{{"ready", ready}, {"partial", partial}, {"unsupported", unsupported}} {
		t.Run(fixture.name, func(t *testing.T) {
			input := map[string]any{"kind": "account", "cwd": "/work"}
			status, response := owner.request("POST", "/api/v1/machines/"+machine+"/harnesses/codex/inspect", input)
			expect(t, status, 202, response)
			operationID := response["operation"].(map[string]any)["id"].(string)
			ack := map[string]any{"ok": true, "data": fixture.result}
			ackStatus, ackResponse := f.request("POST", "/api/v1/machines/"+machine+"/commands/"+operationID+"/result", node, "", ack)
			expect(t, ackStatus, 200, ackResponse)
			opStatus, operation := owner.request("GET", "/api/v1/operations/"+operationID, nil)
			expect(t, opStatus, 200, operation)
			if operation["status"] != "succeeded" {
				t.Fatal("accepted account ACK did not publish a successful operation")
			}
			if output != "" {
				data := map[string]any{"schema": 1, "synthetic": true, "case": fixture.name, "inspectionRequest": input, "nodeAcknowledgement": ack, "ackHttpStatus": ackStatus, "ackResponse": ackResponse, "operationHttpStatus": opStatus, "operationResponse": operation}
				raw, err := json.MarshalIndent(data, "", "  ")
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(output, "account-"+fixture.name+".json"), append(raw, '\n'), 0600); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
