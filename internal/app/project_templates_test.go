package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control/fleet"
	"github.com/ai-builder/controller/internal/kernel"
	"github.com/ai-builder/controller/internal/testkit"
)

func TestProjectTemplatesValidateAndSchema(t *testing.T) {
	templates := ListProjectTemplates()
	if len(templates) != 4 {
		t.Fatalf("expected 4 templates, got %d", len(templates))
	}
	wantIDs := []string{"blank", "software", "hardware", "research-ops"}
	for i, want := range wantIDs {
		if templates[i].ID != want {
			t.Fatalf("template[%d] = %q, want %q", i, templates[i].ID, want)
		}
	}

	for _, id := range []string{"", "blank", "software", "hardware", "research-ops"} {
		if err := ValidateProjectTemplateID(id); err != nil {
			t.Fatalf("ValidateProjectTemplateID(%q) unexpected error: %v", id, err)
		}
	}
	err := ValidateProjectTemplateID("does-not-exist")
	var prob *contract.Problem
	if !errors.As(err, &prob) || prob.Status != 400 || prob.Code != "INVALID_ARGUMENT" {
		t.Fatalf("expected 400 INVALID_ARGUMENT for unknown template, got %v", err)
	}

	scope := kernel.ScopeRef{Scope: "project", ID: "project_demo123"}
	placementCases := []struct {
		name     string
		machines []fleet.Machine
		wantLbl  []string
		wantHarn []string
	}{
		{
			name:     "fallback_no_machines",
			machines: nil,
			wantLbl:  []string{},
			wantHarn: []string{"codex"},
		},
		{
			name: "online_case_label_and_harnesses",
			machines: []fleet.Machine{
				{
					ID:     "m_offline",
					Online: false,
					NodeReport: fleet.NodeReport{
						OS:        "darwin",
						Harnesses: []fleet.Harness{{ID: "claude", Available: true}},
					},
				},
				{
					ID:         "m_online",
					Online:     true,
					CaseLabels: []string{"gpu-lab"},
					NodeReport: fleet.NodeReport{
						OS:                   "linux",
						CaseExecutionVersion: 1,
						Harnesses: []fleet.Harness{
							{ID: "claude", Available: true},
							{ID: "codex", Available: true},
						},
					},
				},
			},
			wantLbl:  []string{"gpu-lab"},
			wantHarn: []string{"claude", "codex"},
		},
		{
			name: "online_os_label_fallback",
			machines: []fleet.Machine{
				{
					ID:     "m_win",
					Online: true,
					NodeReport: fleet.NodeReport{
						OS:        "windows",
						Harnesses: []fleet.Harness{{ID: "codex", Available: true}},
					},
				},
			},
			wantLbl:  []string{"os:windows"},
			wantHarn: []string{"codex"},
		},
	}

	for _, pc := range placementCases {
		t.Run(pc.name, func(t *testing.T) {
			labels, prefs := pickTemplatePlacement(pc.machines)
			if !slices.Equal(labels, pc.wantLbl) {
				t.Fatalf("labels = %v, want %v", labels, pc.wantLbl)
			}
			gotHarnesses := make([]string, len(prefs))
			for i, p := range prefs {
				gotHarnesses[i] = p.HarnessID
			}
			if !slices.Equal(gotHarnesses, pc.wantHarn) {
				t.Fatalf("harnesses = %v, want %v", gotHarnesses, pc.wantHarn)
			}

			for _, tplID := range []string{"software", "hardware", "research-ops"} {
				cs, err := BuildProjectTemplateChangeSet(tplID, scope, labels, prefs)
				if err != nil {
					t.Fatalf("BuildProjectTemplateChangeSet(%q) error: %v", tplID, err)
				}
				if len(cs.Profiles) < 2 || len(cs.Protocols) != 2 {
					t.Fatalf("template %q expected >=2 profiles and 2 protocols, got %d / %d", tplID, len(cs.Profiles), len(cs.Protocols))
				}
				profileIDs := map[string]kernel.AgentProfile{}
				for _, prof := range cs.Profiles {
					rawProf, err := json.Marshal(prof)
					if err != nil {
						t.Fatal(err)
					}
					if err := kernel.ValidateSchema("profile", rawProf); err != nil {
						t.Fatalf("template %q profile %q failed schema validation: %v", tplID, prof.ID, err)
					}
					profileIDs[prof.ID] = prof
				}
				for _, proto := range cs.Protocols {
					rawProto, err := json.Marshal(proto)
					if err != nil {
						t.Fatal(err)
					}
					if err := kernel.ValidateSchema("protocol", rawProto); err != nil {
						t.Fatalf("template %q protocol %q failed schema validation: %v", tplID, proto.ID, err)
					}
					if err := kernel.ValidateProtocol(proto); err != nil {
						t.Fatalf("template %q protocol %q failed protocol validation: %v", tplID, proto.ID, err)
					}
					for nodeID, node := range proto.Nodes {
						if node.Kind == "agent" {
							prof, ok := profileIDs[node.Profile.ID]
							if !ok {
								t.Fatalf("template %q protocol %q node %q references unknown profile %q", tplID, proto.ID, nodeID, node.Profile.ID)
							}
							if proto.Autonomy == "L0" {
								if prof.Defaults.CanWriteCode || prof.Defaults.CanSpawnChild {
									t.Fatalf("L0 protocol %q references non-readonly profile %q", proto.ID, prof.ID)
								}
								for capName, access := range prof.Defaults.Capabilities {
									if access == "write" {
										t.Fatalf("L0 protocol %q profile %q has write capability %q", proto.ID, prof.ID, capName)
									}
								}
							}
						}
					}
				}
			}
		})
	}
}

func TestAppPostgresProjectTemplates(t *testing.T) {
	a, c := serveApp(t, appTestConfig(t, testkit.Postgres(t)))
	c.signIn("bootstrap", "templates@example.test", "")
	_, machine, _ := extensionNode(t, c)

	_, tplResp := c.request("GET", "/api/v1/project-templates", "", "", "", 200)
	templates := tplResp["templates"].([]any)
	if len(templates) != 4 {
		t.Fatalf("expected 4 templates from API, got %d", len(templates))
	}

	// Unknown templateId must return 400 INVALID_ARGUMENT and create no project.
	bad := c.account("/api/v1/projects", `{"name":"InvalidTpl","templateId":"nonexistent"}`, 400)
	if bad["error"].(map[string]any)["code"] != "INVALID_ARGUMENT" {
		t.Fatalf("expected INVALID_ARGUMENT, got %v", bad)
	}
	var projCount int
	require(t, a.state.QueryRow(t.Context(), `SELECT count(*) FROM aib_cp_projects`).Scan(&projCount))
	if projCount != 0 {
		t.Fatalf("invalid templateId should not create a project, got %d", projCount)
	}

	// Blank template creates project with no seeded release (version 0).
	blankProj := c.account("/api/v1/projects", `{"name":"BlankProj","templateId":"blank"}`, 201)["id"].(string)
	_, blankRel := c.request("GET", "/api/v1/automation/releases?scope=project&scopeId="+blankProj, "", "", "", 200)
	if len(blankRel["items"].([]any)) != 0 {
		t.Fatalf("blank project should not publish release, got %v", blankRel)
	}

	// All 3 non-blank templates seed & publish release v1 cleanly through kernel.Store.
	wantProtocols := map[string][]string{
		"software":     {"software-deliver/v1", "software-milestone/v1"},
		"hardware":     {"hardware-bringup/v1", "hardware-design-review/v1"},
		"research-ops": {"ops-runbook-deliver/v1", "readonly-investigate/v1"},
	}
	for _, tplID := range []string{"software", "hardware", "research-ops"} {
		projID := c.account("/api/v1/projects", fmt.Sprintf(`{"name":"Proj-%s","templateId":%q}`, tplID, tplID), 201)["id"].(string)
		_, relResp := c.request("GET", "/api/v1/automation/releases?scope=project&scopeId="+projID, "", "", "", 200)
		items := relResp["items"].([]any)
		if len(items) == 0 {
			t.Fatalf("template %q published no releases", tplID)
		}
		latest := items[0].(map[string]any)
		if latest["version"] != float64(1) {
			t.Fatalf("template %q expected release v1, got %v", tplID, latest["version"])
		}
		manifest := latest["manifest"].(map[string]any)
		protos := manifest["protocols"].(map[string]any)
		gotIDs := make([]string, 0, len(protos))
		for k := range protos {
			gotIDs = append(gotIDs, k)
		}
		slices.Sort(gotIDs)
		if !slices.Equal(gotIDs, wantProtocols[tplID]) {
			t.Fatalf("template %q published protocols %v, want %v", tplID, gotIDs, wantProtocols[tplID])
		}
		_ = machine
	}
}
