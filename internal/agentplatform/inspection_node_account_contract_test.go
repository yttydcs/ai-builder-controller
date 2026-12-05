package agentplatform

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// This opt-in test posts the Node's actual durable ACK bytes through ServeHTTP;
// it does not reconstruct an account DTO or duplicate the Controller validator.
func TestNodeAccountAcknowledgementsThroughControllerHTTP(t *testing.T) {
	directory := os.Getenv("AI_BUILDER_NODE_ACCOUNT_CONTRACT_DIR")
	if directory == "" {
		t.Skip("an actual Node contract export was not selected")
	}
	output := os.Getenv("AI_BUILDER_NODE_ACCOUNT_HTTP_OUTPUT")
	sourceFile := os.Getenv("AI_BUILDER_NODE_ACCOUNT_SOURCE_MANIFEST")
	if !filepath.IsAbs(directory) || !filepath.IsAbs(output) || !filepath.IsAbs(sourceFile) {
		t.Fatal("Node contract input, source manifest and evidence output must be explicit absolute paths")
	}
	if err := os.MkdirAll(output, 0700); err != nil {
		t.Fatal(err)
	}
	rawSource, err := os.ReadFile(sourceFile)
	if err != nil {
		t.Fatal(err)
	}
	var source struct {
		BaseCommit string `json:"baseCommit"`
		Files      []struct {
			Path   string `json:"path"`
			SHA256 string `json:"sha256"`
		} `json:"files"`
	}
	if err = json.Unmarshal(rawSource, &source); err != nil {
		t.Fatal(err)
	}
	frozenPaths := map[string]string{"internal/platform/inspection.go": "", "internal/platform/catalog_cache.go": "", "internal/platform/inspection_account.go": "", "internal/platform/inspection_account_test.go": ""}
	for _, file := range source.Files {
		if _, owned := frozenPaths[file.Path]; owned {
			frozenPaths[file.Path] = file.SHA256
		}
	}
	for _, hash := range frozenPaths {
		if raw, err := hex.DecodeString(hash); err != nil || len(raw) != sha256.Size {
			t.Fatal("Node source proof omitted a frozen implementation input")
		}
	}
	rawManifest, err := os.ReadFile(filepath.Join(directory, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var producer struct {
		Producer         string `json:"producer"`
		RealProviderUsed bool   `json:"realProviderUsed"`
		Cases            []struct {
			Name             string `json:"name"`
			SHA256           string `json:"sha256"`
			Bounded          bool   `json:"bounded"`
			DurablyCompleted bool   `json:"durablyCompleted"`
		} `json:"cases"`
	}
	if err = json.Unmarshal(rawManifest, &producer); err != nil || producer.Producer != "Node inspectNative + boundedInspection + Store.Complete" || producer.RealProviderUsed || len(producer.Cases) != 3 {
		t.Fatal("input is not the selected synthetic Node outbox export")
	}
	revision, err := exec.Command("git", "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	f, owner, _ := personalClients(t)
	machine, node, heartbeat := f.machine("linux", 4)
	heartbeat["harnesses"].([]Harness)[0].Capabilities.Inspect = true
	status, response := f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", heartbeat)
	expect(t, status, 200, response)
	cases := []any{}
	seen := map[string]bool{}
	for _, fixture := range producer.Cases {
		if seen[fixture.Name] || fixture.Name != "ready" && fixture.Name != "partial" && fixture.Name != "unsupported" || !fixture.Bounded || !fixture.DurablyCompleted {
			t.Fatal("Node export did not identify the three bounded, durable cases")
		}
		seen[fixture.Name] = true
		t.Run(fixture.Name, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join(directory, fixture.Name+"-ack.json"))
			if err != nil {
				t.Fatal(err)
			}
			hash := sha256.Sum256(raw)
			if hex.EncodeToString(hash[:]) != fixture.SHA256 {
				t.Fatal("actual Node ACK bytes changed after export")
			}
			var acknowledgement map[string]any
			if err = json.Unmarshal(raw, &acknowledgement); err != nil || acknowledgement["ok"] != true {
				t.Fatal("Node export is not a complete successful command acknowledgement")
			}
			native := acknowledgement["data"].(map[string]any)
			status, response := owner.request("POST", "/api/v1/machines/"+machine+"/harnesses/codex/inspect", map[string]any{"kind": "account", "cwd": "/work"})
			expect(t, status, 202, response)
			operationID := response["operation"].(map[string]any)["id"].(string)
			ackStatus, ackResponse := f.raw("POST", "/api/v1/machines/"+machine+"/commands/"+operationID+"/result", node, "", raw)
			expect(t, ackStatus, 200, ackResponse)
			opStatus, operation := owner.request("GET", "/api/v1/operations/"+operationID, nil)
			expect(t, opStatus, 200, operation)
			published, ok := operation["result"].(map[string]any)
			if operation["status"] != "succeeded" || !ok || !reflect.DeepEqual(published["account"], native["account"]) || !reflect.DeepEqual(published["warnings"], native["warnings"]) {
				t.Fatal("Controller did not preserve the actual Node account result or diagnostics")
			}
			if fixture.Name == "partial" {
				account := published["account"].(map[string]any)
				quotas, array := account["quotas"].([]any)
				if !array || quotas == nil || len(quotas) != 0 || account["status"] != "authenticated" || account["quotaStatus"] != "unavailable" {
					t.Fatal("partial identity lost its explicit empty quota array")
				}
			}
			cases = append(cases, map[string]any{"case": fixture.Name, "actualNodeAckSHA256": fixture.SHA256, "nodeAcknowledgement": json.RawMessage(raw), "inspectHttpStatus": status, "ackHttpStatus": ackStatus, "operationHttpStatus": opStatus, "operationStatus": operation["status"], "publishedResult": published})
		})
	}
	sourceHash := sha256.Sum256(rawSource)
	manifestHash := sha256.Sum256(rawManifest)
	evidence := map[string]any{"synthetic": true, "realProviderUsed": false, "controllerSourceCommit": strings.TrimSpace(string(revision)), "nodeSourceBaseCommit": source.BaseCommit, "nodeSourceManifestSHA256": hex.EncodeToString(sourceHash[:]), "nodeFrozenPathSHA256": frozenPaths, "nodeExportManifestSHA256": hex.EncodeToString(manifestHash[:]), "cases": cases}
	raw, err := json.MarshalIndent(evidence, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.OpenFile(filepath.Join(output, "node-account-http-contract.json"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, err = file.Write(raw)
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		t.Fatalf("could not preserve HTTP contract evidence: %v %v", err, closeErr)
	}
}
