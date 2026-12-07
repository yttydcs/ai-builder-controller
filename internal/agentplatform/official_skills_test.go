package agentplatform

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func officialSkillTestFixture(t *testing.T, rawBase string) (*fixture, *accountClient) {
	t.Helper()
	f := setup(t)
	if err := f.server.initOfficialSkills(Config{
		OfficialSkillsRepo:          "https://github.com/yttydcs/ai-builder-skills",
		OfficialSkillsBranch:        "main",
		OfficialSkillsRawBase:       rawBase,
		OfficialSkillsCheckInterval: 0,
	}); err != nil {
		t.Fatal(err)
	}
	owner := newAccount(f, "official-skill@example.test", "bootstrap", "")
	return f, owner
}

func TestOfficialSkillsOutOfBoxProtectedAndNodeSyncToggle(t *testing.T) {
	// Point raw base to a closed server to verify offline embedded fallback works out of the box.
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	dead.Close()

	f, owner := officialSkillTestFixture(t, dead.URL)

	// 1. Out of the box: GET /api/v1/cloud-skills auto-provisions kb-curator from embedded fallback.
	status, listed := owner.request("GET", "/api/v1/cloud-skills", nil)
	expect(t, status, 200, listed)
	skills := listed["skills"].([]any)
	if len(skills) != 1 {
		t.Fatalf("expected 1 auto-installed official skill, got %d: %v", len(skills), skills)
	}
	sk := skills[0].(map[string]any)
	id := sk["id"].(string)
	if sk["slug"] != "kb-curator" || sk["skillBundle"] != false {
		t.Fatalf("unexpected official skill summary: %v", sk)
	}
	official := sk["official"].(map[string]any)
	if official["protected"] != true || official["autoUpdate"] != true || official["syncToNode"] != true || official["locallyModified"] != false {
		t.Fatalf("unexpected official metadata: %v", official)
	}

	// Default configuration sync-policy is autoSync=true, scope=all so Nodes receive it out of the box.
	status, polResp := owner.request("GET", "/api/v1/configurations/"+id+"/sync-policy", nil)
	expect(t, status, 200, polResp)
	pol := polResp["policy"].(map[string]any)
	if pol["autoSync"] != true || pol["scope"] != "all" {
		t.Fatalf("expected default autoSync=true scope=all, got %v", pol)
	}

	// 2. Protected: cannot delete via either cloud-skills or configurations endpoint.
	status, delRes := owner.request("POST", "/api/v1/cloud-skills/"+id+"/delete", map[string]any{"expectedVersion": 1})
	expect(t, status, 403, delRes)
	if errorCode(delRes) != "OFFICIAL_SKILL_PROTECTED" {
		t.Fatalf("expected OFFICIAL_SKILL_PROTECTED, got %v", delRes)
	}
	status, delRes = owner.request("POST", "/api/v1/configurations/"+id+"/delete", map[string]any{"expectedVersion": 1})
	expect(t, status, 403, delRes)
	if errorCode(delRes) != "OFFICIAL_SKILL_PROTECTED" {
		t.Fatalf("expected OFFICIAL_SKILL_PROTECTED on configurations delete, got %v", delRes)
	}

	// 3. Runtime visibility respects syncToNode toggle.
	project := owner.project("Official Skill Project")
	machine, node, report := f.machine("linux", 3)
	enableM1(f, machine, node, report)
	status, locRes := owner.request("POST", "/api/v1/projects/"+project+"/locations", map[string]any{"machineId": machine, "cwd": "/work"})
	expect(t, status, 201, locRes)
	status, opened := owner.request("POST", "/api/v1/sessions", map[string]any{
		"machineId": machine, "harnessId": "codex", "cwd": "/work", "projectId": project, "title": "Official skill runtime",
	})
	expect(t, status, 201, opened)
	sessionID := opened["id"].(string)
	rtToken := runtimeTokenFor(t, f, machine, node, sessionID)

	list1 := getCloudSkill(t, f, "/api/v1/runtime/skills", rtToken, 200)
	if !strings.Contains(list1.Body.String(), `"slug":"kb-curator"`) {
		t.Fatalf("expected kb-curator in runtime skills when syncToNode=true, got %s", list1.Body.String())
	}

	// Disable Node sync -> skill stays in Dashboard, sync-policy becomes autoSync=false, hidden from Node runtime!
	status, ctrl := owner.request("POST", "/api/v1/cloud-skills/"+id+"/official", map[string]any{"syncToNode": false})
	expect(t, status, 200, ctrl)
	if ctrl["skill"].(map[string]any)["official"].(map[string]any)["syncToNode"] != false {
		t.Fatalf("expected syncToNode=false: %v", ctrl)
	}
	status, polResp = owner.request("GET", "/api/v1/configurations/"+id+"/sync-policy", nil)
	expect(t, status, 200, polResp)
	if polResp["policy"].(map[string]any)["autoSync"] != false {
		t.Fatalf("expected configuration sync policy autoSync=false after disabling syncToNode: %v", polResp)
	}

	list2 := getCloudSkill(t, f, "/api/v1/runtime/skills", rtToken, 200)
	if strings.Contains(list2.Body.String(), `"slug":"kb-curator"`) {
		t.Fatalf("expected kb-curator hidden from runtime skills when syncToNode=false, got %s", list2.Body.String())
	}
	getCloudSkill(t, f, "/api/v1/runtime/skills/kb-curator/archive", rtToken, 404)

	// Re-enable via sync-policy endpoint -> syncToNode flips back to true!
	configurationPolicy(t, owner, id, 2, true, "all", nil, nil)
	status, detail := owner.request("GET", "/api/v1/cloud-skills/"+id, nil)
	expect(t, status, 200, detail)
	if detail["skill"].(map[string]any)["official"].(map[string]any)["syncToNode"] != true {
		t.Fatalf("expected syncToNode=true after re-enabling sync-policy: %v", detail)
	}
}

func TestOfficialSkillsAdoptExistingPersonalSkill(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "adopt-skill@example.test", "bootstrap", "")
	// User already created a personal kb-curator before official sync was enabled.
	existingID := createCloudSkill(t, owner, "kb-curator", "", false)

	if err := f.server.initOfficialSkills(Config{
		OfficialSkillsRepo:   "https://github.com/yttydcs/ai-builder-skills",
		OfficialSkillsBranch: "main",
	}); err != nil {
		t.Fatal(err)
	}
	status, listed := owner.request("GET", "/api/v1/cloud-skills", nil)
	expect(t, status, 200, listed)
	skills := listed["skills"].([]any)
	if len(skills) != 1 {
		t.Fatalf("expected existing kb-curator to be adopted without duplicate, got %d: %v", len(skills), skills)
	}
	sk := skills[0].(map[string]any)
	if sk["id"] != existingID {
		t.Fatalf("expected adopted id %s, got %v", existingID, sk["id"])
	}
	if sk["official"].(map[string]any)["protected"] != true {
		t.Fatalf("expected adopted skill to be protected: %v", sk)
	}
}

func TestOfficialSkillsUpstreamAutoUpdateAndCustomProtection(t *testing.T) {
	var mu sync.Mutex
	skillBody := "---\nname: kb-curator\ndescription: v1 desc\n---\n\n# KB Curator v1\n"
	manifestJSON := `{"version":1,"skills":[{"key":"official-skill:kb-curator","slug":"kb-curator","name":"知识库整理与维护","description":"v1 desc","path":"skills/kb-curator","files":["SKILL.md"],"autoInstall":true,"defaultSyncToNode":true}]}`

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/manifest.json":
			_, _ = w.Write([]byte(manifestJSON))
		case "/skills/kb-curator/SKILL.md":
			_, _ = w.Write([]byte(skillBody))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	f, owner := officialSkillTestFixture(t, upstream.URL)

	// Provision initial embedded version, then check upstream -> auto-updates cleanly to v1!
	status, check1 := owner.request("POST", "/api/v1/cloud-skills/official/check", map[string]any{})
	expect(t, status, 200, check1)
	updated1 := check1["updatedIds"].([]any)
	if len(updated1) != 1 {
		t.Fatalf("expected 1 auto-updated skill on initial upstream check, got %v", check1)
	}
	id := updated1[0].(string)

	// Upstream releases v2 while user has NOT modified locally -> auto-updates!
	mu.Lock()
	skillBody = "---\nname: kb-curator\ndescription: v2 desc\n---\n\n# KB Curator v2\n"
	manifestJSON = `{"version":1,"skills":[{"key":"official-skill:kb-curator","slug":"kb-curator","name":"知识库整理与维护","description":"v2 desc","path":"skills/kb-curator","files":["SKILL.md"],"autoInstall":true,"defaultSyncToNode":true}]}`
	mu.Unlock()

	status, check2 := owner.request("POST", "/api/v1/cloud-skills/official/check", map[string]any{})
	expect(t, status, 200, check2)
	if len(check2["updatedIds"].([]any)) != 1 {
		t.Fatalf("expected auto-update to v2, got %v", check2)
	}
	status, detail2 := owner.request("GET", "/api/v1/cloud-skills/"+id, nil)
	expect(t, status, 200, detail2)
	ver := int(detail2["skill"].(map[string]any)["version"].(float64))
	files2 := detail2["skill"].(map[string]any)["files"].([]any)
	if !strings.Contains(files2[0].(map[string]any)["content"].(string), "KB Curator v2") {
		t.Fatalf("expected v2 content, got %v", files2)
	}

	// User customizes locally -> autoUpdate automatically turns off and locallyModified=true!
	status, edited := owner.request("POST", "/api/v1/cloud-skills/"+id, map[string]any{
		"name":            "知识库整理与维护",
		"slug":            "kb-curator",
		"description":     "my custom desc",
		"expectedVersion": ver,
		"files":           []map[string]any{{"path": "SKILL.md", "content": "---\nname: kb-curator\ndescription: my custom desc\n---\n\n# My Custom Rules\n"}},
	})
	expect(t, status, 200, edited)
	offEdited := edited["skill"].(map[string]any)["official"].(map[string]any)
	if offEdited["autoUpdate"] != false || offEdited["locallyModified"] != true {
		t.Fatalf("expected autoUpdate=false and locallyModified=true after user edit: %v", offEdited)
	}

	// Upstream releases v3 -> check MUST NOT overwrite user's custom rules, only flag updateAvailable=true!
	mu.Lock()
	skillBody = "---\nname: kb-curator\ndescription: v3 desc\n---\n\n# KB Curator v3\n"
	manifestJSON = `{"version":1,"skills":[{"key":"official-skill:kb-curator","slug":"kb-curator","name":"知识库整理与维护","description":"v3 desc","path":"skills/kb-curator","files":["SKILL.md"],"autoInstall":true,"defaultSyncToNode":true}]}`
	mu.Unlock()

	status, check3 := owner.request("POST", "/api/v1/cloud-skills/official/check", map[string]any{})
	expect(t, status, 200, check3)
	if len(check3["updatedIds"].([]any)) != 0 {
		t.Fatalf("expected custom skill NOT to be auto-overwritten, got %v", check3)
	}
	status, detail3 := owner.request("GET", "/api/v1/cloud-skills/"+id, nil)
	expect(t, status, 200, detail3)
	off3 := detail3["skill"].(map[string]any)["official"].(map[string]any)
	if off3["updateAvailable"] != true || off3["locallyModified"] != true {
		t.Fatalf("expected updateAvailable=true & locallyModified=true: %v", off3)
	}
	if !strings.Contains(detail3["skill"].(map[string]any)["files"].([]any)[0].(map[string]any)["content"].(string), "My Custom Rules") {
		t.Fatalf("user customization was overwritten!")
	}

	// Explicit apply -> pulls v3 cleanly and clears locallyModified & updateAvailable!
	status, applied := owner.request("POST", "/api/v1/cloud-skills/"+id+"/official", map[string]any{"action": "apply"})
	expect(t, status, 200, applied)
	offApplied := applied["skill"].(map[string]any)["official"].(map[string]any)
	if offApplied["updateAvailable"] != false || offApplied["locallyModified"] != false {
		t.Fatalf("expected clean state after apply: %v", offApplied)
	}
	if !strings.Contains(applied["skill"].(map[string]any)["files"].([]any)[0].(map[string]any)["content"].(string), "KB Curator v3") {
		t.Fatalf("expected v3 content after apply: %v", applied)
	}

	// Restart persistence check!
	f.restart()
	status, afterRestart := owner.request("GET", "/api/v1/cloud-skills/"+id, nil)
	expect(t, status, 200, afterRestart)
	rawBytes, _ := json.Marshal(afterRestart["skill"].(map[string]any)["official"])
	if !strings.Contains(string(rawBytes), `"protected":true`) {
		t.Fatalf("official metadata lost after restart: %s", string(rawBytes))
	}
}
