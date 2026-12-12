package architecture

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"strings"
	"testing"
)

const peerPackage = "internal/integration/controllerpeer"

const modulePath = "github.com/ai-builder/controller"

// Package layers from docs/specs/v2-architecture.md, section 4.
var packageLayers = map[string]int{
	"cmd/controller": 5,
	"internal/app":   4,

	"internal/api/controlhttp":   3,
	"internal/api/kernelhttp":    3,
	"internal/api/knowledgehttp": 3,
	"internal/api/messaginghttp": 3,
	"internal/api/tableshttp":    3,
	"internal/api/storagehttp":   3,
	"internal/api/resourceshttp": 3,
	"internal/api/scriptshttp":   3,

	"internal/control": 2,
	"internal/api":     2,

	"internal/control/identity":       1,
	"internal/control/fleet":          1,
	"internal/control/sessions":       1,
	"internal/control/workspaces":     1,
	"internal/control/remote":         1,
	"internal/control/schema":         1,
	"internal/kernel":                 1,
	"internal/api/stream":             1,
	"internal/capabilities/messaging": 1,
	"internal/capabilities/knowledge": 1,
	"internal/capabilities/tables":    1,
	"internal/capabilities/storage":   1,
	"internal/capabilities/resources": 1,
	"internal/capabilities/scripts":   1,

	"internal/contract":  0,
	"internal/crypto":    0,
	"internal/pgutil":    0,
	"internal/netpolicy": 0,
	"internal/buildinfo": 0,
}

func TestControllerImportLayers(t *testing.T) {
	cmd := exec.CommandContext(t.Context(), "go", "list", "-mod=readonly", "-deps", "-json", "./...")
	cmd.Dir = "../.."
	output, err := cmd.Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			t.Fatalf("go list: %v\n%s", err, exit.Stderr)
		}
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(output))
	for {
		var pkg struct {
			ImportPath                         string
			Imports, TestImports, XTestImports []string
		}
		err := dec.Decode(&pkg)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("decode go list: %v", err)
		}
		from, local := localPackage(pkg.ImportPath)
		if !local {
			continue
		}
		if _, ok := packageLayers[from]; !ok && from != peerPackage && from != "internal/testkit" && from != "internal/architecture" {
			t.Errorf("%s has no architecture layer", from)
		}
		for _, imports := range []struct {
			paths []string
			test  bool
		}{{pkg.Imports, false}, {pkg.TestImports, true}, {pkg.XTestImports, true}} {
			for _, path := range imports.paths {
				to, local := localPackage(path)
				if local && !allowedImport(from, to, imports.test) {
					t.Errorf("forbidden Controller import %s -> %s (test=%t)", from, to, imports.test)
				}
			}
		}
	}
}

func localPackage(path string) (string, bool) {
	if path == modulePath {
		return ".", true
	}
	return strings.CutPrefix(path, modulePath+"/")
}

func allowedImport(from, to string, inTest bool) bool {
	if from == peerPackage {
		return inTest && (to == "internal/app" || to == "internal/testkit" || to == peerPackage)
	}
	if from == "cmd/controller" {
		return to == "internal/app" || to == "internal/buildinfo"
	}
	fromLayer, fromKnown := packageLayers[from]
	toLayer, toKnown := packageLayers[to]
	if inTest && (to == "internal/testkit" || from == to && fromKnown) {
		return true
	}
	return fromKnown && toKnown && fromLayer > toLayer
}

func TestAllowedImport(t *testing.T) {
	for _, tc := range []struct {
		from, to        string
		inTest, allowed bool
	}{
		{"internal/app", "internal/api/kernelhttp", false, true},
		{"internal/api/kernelhttp", "internal/kernel", false, true},
		{"internal/control", "internal/control/sessions", false, true},
		{"internal/control/sessions", "internal/kernel", false, false},
		{"internal/capabilities/messaging", "internal/kernel", false, false},
		{"internal/kernel", "internal/capabilities/messaging", false, false},
		{"internal/api/messaginghttp", "internal/capabilities/messaging", false, true},
		{"internal/capabilities/messaging", "internal/capabilities/scripts", false, false},
		{"internal/capabilities/messaging", "internal/capabilities/tables", false, false},
		{"internal/capabilities/scripts", "internal/kernel", false, false},
		{"internal/kernel", "internal/capabilities/scripts", false, false},
		{"internal/api/scriptshttp", "internal/capabilities/scripts", false, true},

		{"internal/pgutil", "internal/crypto", false, false},
		{"internal/testkit", "internal/pgutil", false, false},
		{"internal/api", "internal/testkit", false, false},
		{"internal/api", "internal/testkit", true, true},
		{"cmd/controller", "internal/app", false, true},
		{"cmd/controller", "internal/buildinfo", true, true},
		{"cmd/controller", "internal/control", false, false},
		{"cmd/controller", "internal/unregistered", true, false},
		{"internal/unregistered", "internal/unregistered", true, false},
		{peerPackage, "internal/app", true, true},
		{peerPackage, "internal/testkit", true, true},
		{peerPackage, "internal/app", false, false},
		{peerPackage, "internal/control", true, false},
		{"internal/app", peerPackage, true, false},
	} {
		if got := allowedImport(tc.from, tc.to, tc.inTest); got != tc.allowed {
			t.Errorf("%s -> %s (test=%t): allowed=%t, want %t", tc.from, tc.to, tc.inTest, got, tc.allowed)
		}
	}
}
