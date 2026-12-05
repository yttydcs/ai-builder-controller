package agentplatform

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func buildTestZip(t *testing.T, files map[string]string) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

func TestCloudSkillsBundleScopesZipAndNodePreSync(t *testing.T) {
	f := setup(t)
	machine, node, rep := f.machine("linux", 4)
	rep["aibRuntime"] = true
	rep["cloudSkills"] = true
	enableM1(f, machine, node, rep)

	owner := newAccount(f, "skills-owner@example.test", "bootstrap", "")
	project := owner.project("Cloud Skills Project")
	status, result := owner.request("POST", "/api/v1/projects/"+project+"/locations", map[string]any{"machineId": machine, "cwd": "/work"})
	expect(t, status, 201, result)

	editor := newAccount(f, "skills-editor@example.test", "register", owner.invite(project, "editor", ""))
	viewer := newAccount(f, "skills-viewer@example.test", "register", owner.invite(project, "viewer", ""))
	outsider := newAccount(f, "skills-outsider@example.test", "register", owner.invite(owner.project("Other Project"), "viewer", ""))

	// 1. Parse & upload a wrapped .zip multi-file skill into the shared project (by editor)
	zipB64 := buildTestZip(t, map[string]string{
		"release-audit/SKILL.md":            "---\nname: release-audit\ndescription: 线上发布前全链路巡检规范\n---\n\n# 发布巡检\n执行 `python scripts/audit.py` 并查阅 `references/checklist.md`。\n",
		"release-audit/scripts/audit.py":    "print('audit ok')\n",
		"release-audit/references/check.md": "## 核验清单\n- 检查迁移\n",
	})
	status, parsed := editor.request("POST", "/api/v1/cloud-skills/parse-zip", map[string]any{"zipBase64": zipB64})
	expect(t, status, 200, parsed)
	if parsed["slug"] != "release-audit" || len(parsed["files"].([]any)) != 3 {
		t.Fatalf("unexpected parsed zip: %#v", parsed)
	}

	status, created := editor.request("POST", "/api/v1/cloud-skills", map[string]any{
		"name":        "发布前巡检",
		"slug":        "release-audit",
		"description": "线上发布前全链路巡检规范",
		"projectId":   project,
		"zipBase64":   zipB64,
	})
	expect(t, status, 201, created)
	projSkill := created["skill"].(map[string]any)
	projSkillID := projSkill["id"].(string)
	if projSkill["scope"] != "project" || projSkill["hasScripts"] != true || int(projSkill["fileCount"].(float64)) != 3 {
		t.Fatalf("unexpected created project skill: %#v", projSkill)
	}

	// Duplicate $slug in same project is rejected with 409 SKILL_SLUG_CONFLICT
	status, conflictRes := owner.request("POST", "/api/v1/cloud-skills", map[string]any{
		"name":      "重复巡检",
		"slug":      "release-audit",
		"projectId": project,
		"files":     []map[string]any{{"path": "SKILL.md", "content": "# dup\n"}},
	})
	expect(t, status, 409, conflictRes)

	// Viewer can read & export .zip, but cannot modify; outsider cannot see at all
	status, viewerList := viewer.request("GET", "/api/v1/cloud-skills", nil)
	expect(t, status, 200, viewerList)
	if len(viewerList["skills"].([]any)) != 1 {
		t.Fatalf("viewer expected 1 project skill, got %#v", viewerList)
	}
	status, _ = viewer.request("POST", "/api/v1/cloud-skills/"+projSkillID+"/delete", map[string]any{"expectedVersion": 1})
	if status != 403 {
		t.Fatalf("expected viewer delete 403, got %d", status)
	}
	status, _ = outsider.request("GET", "/api/v1/cloud-skills/"+projSkillID, nil)
	if status != 404 {
		t.Fatalf("expected outsider read 404, got %d", status)
	}
	dlZip := resourceDownload(viewer, "/api/v1/cloud-skills/"+projSkillID+"/export")
	if dlZip.Code != 200 || !strings.Contains(dlZip.Header().Get("Content-Type"), "application/zip") || dlZip.Body.Len() < 100 {
		t.Fatalf("expected valid exported zip, got code=%d len=%d", dlZip.Code, dlZip.Body.Len())
	}

	// 2. Owner creates a personal multi-file skill ($my-private-tool)
	status, personalCreated := owner.request("POST", "/api/v1/cloud-skills", map[string]any{
		"name":        "个人排障工具箱",
		"slug":        "my-private-tool",
		"description": "仅本人按需调用的排障脚本包",
		"files": []map[string]any{
			{"path": "SKILL.md", "content": "# 个人排障\n运行 `scripts/diag.sh`"},
			{"path": "scripts/diag.sh", "content": "#!/usr/bin/env bash\necho ok\n"},
		},
	})
	expect(t, status, 201, personalCreated)
	personalSkillID := personalCreated["skill"].(map[string]any)["id"].(string)

	// 3. Open a project session and invoke both `$release-audit` and `$my-private-tool` in one prompt!
	status, sessRes := owner.request("POST", "/api/v1/sessions", map[string]any{
		"machineId": machine,
		"harnessId": "codex",
		"cwd":       "/work",
		"projectId": project,
		"title":     "Skill Invocation Test",
	})
	expect(t, status, 201, sessRes)
	sessionID := sessRes["id"].(string)
	_ = runtimeTokenFor(t, f, machine, node, sessionID)
	f.event(machine, node, sessionID, "cs-native", "native_session", map[string]any{"nativeSessionId": "native-cs-1"})
	f.event(machine, node, sessionID, "cs-idle", "status", map[string]any{"status": "idle"})

	promptText := "请结合 $release-audit 和 $my-private-tool 检查当前服务状态"
	status, msgRes := owner.request("POST", "/api/v1/sessions/"+sessionID+"/messages", map[string]any{
		"text": promptText,
	})
	expect(t, status, 202, msgRes)
	cmdID := msgRes["commandId"].(string)

	// Verify user_message event keeps clean user text without dumping XML
	sessRecord := f.server.store.state.Sessions[sessionID]
	lastEv := sessRecord.Events[len(sessRecord.Events)-1]
	if lastEv.Type != "user_message" || lastEv.Text != promptText {
		t.Fatalf("expected clean user_message text, got type=%s text=%q", lastEv.Type, lastEv.Text)
	}

	// Poll Node commands and verify cloudSkills payload + lock-free .tar.gz download with exact SHA-256
	status, pollRes := f.request("GET", "/api/v1/machines/"+machine+"/commands", node, "", nil)
	expect(t, status, 200, pollRes)
	var msgCmd map[string]any
	for _, rawCmd := range pollRes["commands"].([]any) {
		c := rawCmd.(map[string]any)
		if c["id"] == cmdID {
			msgCmd = c
			break
		}
	}
	if msgCmd == nil {
		t.Fatalf("message command %s not found in polled commands", cmdID)
	}
	payload := msgCmd["payload"].(map[string]any)
	rawCS, err := json.Marshal(payload["cloudSkills"])
	if err != nil {
		t.Fatal(err)
	}
	var cmdSkills []CloudSkillCommandItem
	if err := json.Unmarshal(rawCS, &cmdSkills); err != nil {
		t.Fatal(err)
	}
	if len(cmdSkills) != 2 {
		t.Fatalf("expected 2 resolved cloudSkills, got %#v", cmdSkills)
	}

	// Node downloads the first cloud skill bundle lock-free and verifies hash + unpacked files
	for _, cs := range cmdSkills {
		req := httptest.NewRequest("GET", "http://controller/api/v1/node/commands/"+cmdID+"/cloud-skills/"+cs.ID, nil)
		req.Header.Set("Authorization", "Bearer "+node)
		uw := &unlockedAttachmentWriter{ResponseRecorder: httptest.NewRecorder(), s: f.server, t: t}
		f.server.ServeHTTP(uw, req)
		if uw.Code != 200 {
			t.Fatalf("expected 200 downloading cloud skill %s, got %d: %s", cs.Slug, uw.Code, uw.Body.String())
		}
		gotBytes := uw.Body.Bytes()
		if int64(len(gotBytes)) != cs.ArchiveSize || digest(gotBytes) != cs.ArchiveHash {
			t.Fatalf("archive hash/size mismatch for %s: got len=%d hash=%s, want len=%d hash=%s", cs.Slug, len(gotBytes), digest(gotBytes), cs.ArchiveSize, cs.ArchiveHash)
		}
		unpacked, err := unpackSkillTarGz(gotBytes)
		if err != nil || len(unpacked) != cs.FileCount {
			t.Fatalf("unpack failed for %s: err=%v count=%d", cs.Slug, err, len(unpacked))
		}
	}

	// Unreferenced skill ID on the same command must return 404
	status, extraSkill := owner.request("POST", "/api/v1/cloud-skills", map[string]any{
		"name":  "未引用技能",
		"slug":  "unused-skill",
		"files": []map[string]any{{"path": "SKILL.md", "content": "# unused\n"}},
	})
	expect(t, status, 201, extraSkill)
	unusedID := extraSkill["skill"].(map[string]any)["id"].(string)
	badReq := httptest.NewRequest("GET", "http://controller/api/v1/node/commands/"+cmdID+"/cloud-skills/"+unusedID, nil)
	badReq.Header.Set("Authorization", "Bearer "+node)
	badW := httptest.NewRecorder()
	f.server.ServeHTTP(badW, badReq)
	if badW.Code != 404 {
		t.Fatalf("expected 404 for unreferenced cloud skill on command, got %d", badW.Code)
	}
	status, updated := owner.request("POST", "/api/v1/cloud-skills/"+personalSkillID, map[string]any{
		"name": "Updated", "slug": "my-private-tool", "expectedVersion": 1,
		"files": []map[string]any{{"path": "SKILL.md", "content": "# Updated private content"}},
	})
	expect(t, status, 200, updated)
	stale := getCloudSkill(t, f, "/api/v1/node/commands/"+cmdID+"/cloud-skills/"+personalSkillID, node, 409)
	if !strings.Contains(stale.Body.String(), "CLOUD_SKILL_CHANGED") {
		t.Fatal(stale.Body.String())
	}
}

func getCloudSkill(t *testing.T, f *fixture, path, token string, want int) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest("GET", "http://controller"+path, nil)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	f.server.ServeHTTP(w, r)
	if w.Code != want {
		t.Fatalf("GET %s: wanted %d, got %d: %s", path, want, w.Code, w.Body.String())
	}
	return w
}

func createCloudSkill(t *testing.T, owner *accountClient, slug, project string, bundle bool) string {
	t.Helper()
	files := []map[string]any{{"path": "SKILL.md", "content": "# " + slug}}
	if bundle {
		files = append(files, map[string]any{"path": "scripts/check.sh", "content": "echo ok"})
	}
	input := map[string]any{"slug": slug, "name": slug, "files": files}
	if project != "" {
		input["projectId"] = project
	}
	status, result := owner.request("POST", "/api/v1/cloud-skills", input)
	expect(t, status, 201, result)
	return result["skill"].(map[string]any)["id"].(string)
}

func TestRuntimeCloudSkillsScopeAndDeterministicArchive(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "skill-runtime@example.test", "bootstrap", "")
	project := owner.project("Skills runtime")
	otherProject := owner.project("Other skills")
	member := newAccount(f, "skill-runtime-member@example.test", "register", owner.invite(project, "editor", ""))
	machine, node, report := f.machine("linux", 3)
	enableM1(f, machine, node, report)
	status, result := owner.request("POST", "/api/v1/projects/"+project+"/locations", map[string]any{"machineId": machine, "cwd": "/work"})
	expect(t, status, 201, result)
	personal := createCloudSkill(t, owner, "same-slug", "", false)
	shared := createCloudSkill(t, member, "same-slug", project, true)
	otherShared := createCloudSkill(t, owner, "other-project", otherProject, true)
	otherPersonal := createCloudSkill(t, member, "other-private", "", true)
	status, opened := owner.request("POST", "/api/v1/sessions", map[string]any{
		"machineId": machine, "harnessId": "codex", "cwd": "/work", "projectId": project, "title": "Runtime skills",
	})
	expect(t, status, 201, opened)
	id := opened["id"].(string)
	token := runtimeTokenFor(t, f, machine, node, id)
	const path = "/api/v1/runtime/skills"
	list := getCloudSkill(t, f, path, token, 200)
	var resultList struct {
		Skills []map[string]any `json:"skills"`
	}
	if err := json.Unmarshal(list.Body.Bytes(), &resultList); err != nil || len(resultList.Skills) != 2 {
		t.Fatalf("bad list: %v %s", err, list.Body.String())
	}
	fields := []string{"description", "fileCount", "hasScripts", "id", "name", "scope", "slug"}
	for _, item := range resultList.Skills {
		if !slices.Equal(sortedKeys(item), fields) || item["slug"] != "same-slug" {
			t.Fatal(item)
		}
		switch item["id"] {
		case personal:
			if item["scope"] != "personal" || item["fileCount"] != float64(1) || item["hasScripts"] != false {
				t.Fatal(item)
			}
		case shared:
			if item["scope"] != "project" || item["fileCount"] != float64(2) || item["hasScripts"] != true {
				t.Fatal(item)
			}
		default:
			t.Fatal(item)
		}
	}
	getCloudSkill(t, f, path, "", 401)
	getCloudSkill(t, f, path, ownerToken, 401)
	getCloudSkill(t, f, path+"/same-slug/archive", ownerToken, 401)
	for _, selector := range []string{otherShared, otherPersonal, "other-project", "other-private"} {
		getCloudSkill(t, f, path+"/"+selector+"/archive", token, 404)
	}
	bySlug := getCloudSkill(t, f, path+"/same-slug/archive", token, 200)
	byID := getCloudSkill(t, f, path+"/"+shared+"/archive", token, 200)
	if !bytes.Equal(bySlug.Body.Bytes(), byID.Body.Bytes()) || byID.Header().Get("X-Cloud-Skill-Hash") != digest(byID.Body.Bytes()) {
		t.Fatal("archive differs by selector or hash")
	}
	if files, err := unpackSkillTarGz(byID.Body.Bytes()); err != nil || len(files) != 2 || !files[1].Executable {
		t.Fatalf("shared archive: %v %+v", err, files)
	}
	legacy := getCloudSkill(t, f, path+"/"+personal+"/archive", token, 200)
	if files, err := unpackSkillTarGz(legacy.Body.Bytes()); err != nil || len(files) != 1 || files[0].Path != "SKILL.md" {
		t.Fatalf("single-file archive: %v %+v", err, files)
	}

	f.server.store.state.Sessions[id].AutomationScopes = automationScopePointer([]string{"files"})
	getCloudSkill(t, f, path, token, 403)
	getCloudSkill(t, f, path+"/"+shared+"/archive", token, 403)
	f.server.store.state.Sessions[id].AutomationScopes = nil
	f.server.store.state.Sessions[id].RuntimeTokenHash = ""
	getCloudSkill(t, f, path, token, 401)
}

func TestCloudSkillsInboxMergesAuthorizedSenders(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 2)
	report["cloudSkills"] = true
	enableM1(f, machine, node, report)
	owner := newAccount(f, "skill-inbox@example.test", "bootstrap", "")
	visitor := newAccount(f, "skill-inbox-visitor@example.test", "register", owner.invite(owner.project("Visitor membership"), "viewer", ""))
	first := createCloudSkill(t, owner, "first", "", true)
	second := createCloudSkill(t, owner, "second", "", false)
	mention := createCloudSkill(t, owner, "from-mention", "", true)
	ownerPrivate := createCloudSkill(t, owner, "owner-private", "", false)
	visitorPrivate := createCloudSkill(t, visitor, "visitor-skill", "", false)
	status, opened := owner.request("POST", "/api/v1/sessions", map[string]any{
		"machineId": machine, "harnessId": "codex", "cwd": "/work", "title": "Skill inbox",
	})
	expect(t, status, 201, opened)
	id := opened["id"].(string)
	path := "/api/v1/sessions/" + id
	f.event(machine, node, id, "skill-inbox-idle", "status", map[string]any{"status": "idle"})
	status, result := owner.request("POST", path+"/messages", map[string]any{"text": "start"})
	expect(t, status, 202, result)
	f.event(machine, node, id, "skill-inbox-running", "status", map[string]any{"status": "running"})

	for _, message := range []map[string]any{
		{"text": "use first", "cloudSkillIds": []string{first}, "queueIfBusy": true},
		{"text": "use $from-mention for this", "cloudSkillIds": []string{second, first}, "queueIfBusy": true},
		{"text": "last owner message has no selection", "queueIfBusy": true},
	} {
		status, result = owner.request("POST", path+"/messages", message)
		expect(t, status, 202, result)
		if result["queued"] != true {
			t.Fatal(result)
		}
	}
	status, result = owner.request("POST", path+"/events/ingest", map[string]any{
		"kind": "connector", "source": "mail:inbox", "summary": "run $owner-private now", "dedupKey": "skill-inbox",
	})
	expect(t, status, 202, result)
	share := owner.createShare(id, map[string]any{
		"scope": "public", "contentMode": "live", "permission": "write", "permanent": true, "maxViews": 2,
	})
	for _, viewer := range []struct {
		account *accountClient
		id      string
		text    string
	}{
		{nil, "anonymous", "$owner-private please"},
		{visitor, "visitor", "$owner-private and $visitor-skill"},
	} {
		body := map[string]any{"shareToken": share["shareToken"], "visitorId": viewer.id, "visitorName": viewer.id}
		opened := shareRequest(f, viewer.account, "POST", "/api/v1/public-shares/open", body, "", 200)
		body["viewToken"], body["text"], body["queueIfBusy"] = opened["viewToken"], viewer.text, true
		result := shareRequest(f, viewer.account, "POST", "/api/v1/public-shares/messages", body, "", 202)
		if result["queued"] != true {
			t.Fatal(result)
		}
	}
	f.event(machine, node, id, "skill-inbox-finished", "status", map[string]any{"status": "idle"})
	st := &f.server.store.state
	record := st.Sessions[id]
	if len(record.Inbox) != 0 {
		t.Fatal(record.InboxError)
	}
	last := st.Commands[len(st.Commands)-1].Command
	for _, wanted := range []string{first, second, mention, visitorPrivate} {
		if _, ok := commandCloudSkill(last.Payload["cloudSkills"], wanted); !ok {
			t.Fatalf("skill %s missing from batch: %#v", wanted, last.Payload["cloudSkills"])
		}
	}
	if _, ok := commandCloudSkill(last.Payload["cloudSkills"], ownerPrivate); ok {
		t.Fatal("non-owner text selected the owner's private skill")
	}
	raw, err := json.Marshal(last.Payload["cloudSkills"])
	if err != nil {
		t.Fatal(err)
	}
	var skills []CloudSkillCommandItem
	if err := json.Unmarshal(raw, &skills); err != nil || len(skills) != 4 {
		t.Fatalf("expected four distinct skills: %v %s", err, raw)
	}
}

func TestCloudSkillsPendingClusterWorkerReceivesArchive(t *testing.T) {
	f, cluster := clusterFixture(t)
	skillID := createCloudSkill(t, f.owner, "worker-skill", "", true)
	status, opened := poolRequest(f.owner, "POST", "/api/v1/sessions", map[string]any{
		"machineId": cluster, "harnessId": "codex", "cwd": "/workspace", "title": "Cold worker skill",
	})
	expect(t, status, 201, opened)
	id := opened["id"].(string)
	status, result := poolRequest(f.owner, "POST", "/api/v1/sessions/"+id+"/messages", map[string]any{"text": "use $worker-skill"})
	expect(t, status, 202, result)
	s := f.f.server
	r := s.store.state.Sessions[id]
	if _, ok := commandCloudSkill(r.PendingClusterMessage["cloudSkills"], skillID); !ok || !r.WaitingClusterWorker {
		t.Fatal("cold turn did not retain cloud skill metadata")
	}
	oldToken := clusterFakeWorker(t, f, cluster, "worker-00")
	s.store.state.Machines["worker-00"].Machine.CloudSkills = false
	worker := "worker-01"
	token := clusterFakeWorker(t, f, cluster, worker)
	s.store.mu.Lock()
	next, err := cloneState(s.store.state)
	if err == nil {
		err = s.assignWaitingClusterSessions(&next, cluster)
	}
	if err == nil {
		err = s.saveRuntimeState(next)
	}
	s.store.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	r = s.store.state.Sessions[id]
	if r.WorkerMachineID != worker || r.WaitingClusterWorker || r.PendingClusterMessage != nil {
		t.Fatalf("unexpected worker binding: %s, waiting=%t", r.WorkerMachineID, r.WaitingClusterWorker)
	}
	commands := poolPendingCommands(f.f, id)
	if len(commands) != 2 || commands[1].Type != "message" || commands[1].MachineID != worker {
		t.Fatal(commands)
	}
	selected, ok := commandCloudSkill(commands[1].Payload["cloudSkills"], skillID)
	if !ok {
		t.Fatal(commands[1].Payload)
	}
	path := "/api/v1/node/commands/" + commands[1].ID + "/cloud-skills/" + skillID
	getCloudSkill(t, f.f, path, oldToken, 403)
	got := getCloudSkill(t, f.f, path, token, 200)
	if selected.ArchiveHash != digest(got.Body.Bytes()) || selected.ArchiveSize != int64(got.Body.Len()) {
		t.Fatal("archive does not match the delivered command")
	}
}

func TestCloudSkillArchivesRejectIncompatiblePaths(t *testing.T) {
	for _, paths := range [][]string{
		{"manual.md", "Manual.md"},
		{"docs", "docs/intro.md"},
		{"Docs/one.md", "docs/two.md"},
		{"NUL.txt"},
		{"../outside"},
		{"/absolute"},
	} {
		t.Run(strings.Join(paths, " "), func(t *testing.T) {
			files := map[string]string{"SKILL.md": "# Test"}
			for _, rel := range paths {
				files[rel] = "unsafe"
			}
			raw, err := base64.StdEncoding.DecodeString(buildTestZip(t, files))
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := parseUploadedSkillZip(raw); err == nil {
				t.Fatal("archive was accepted")
			}
		})
	}
}

func TestCloneAccountResourcesCopiesCloudSkillFiles(t *testing.T) {
	original := resourceState{Records: map[string]personalResource{
		"resource_skill": {SkillFiles: []SkillFileSummary{{Path: "SKILL.md"}}},
	}}
	copied := cloneAccountResources(original)
	copied.Records["resource_skill"].SkillFiles[0].Path = "changed"
	if original.Records["resource_skill"].SkillFiles[0].Path != "SKILL.md" {
		t.Fatal("cloned skill files share the original backing array")
	}
}

func TestCloudSkillBundleAndReplaySurviveControllerRestart(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "skill-restart@example.test", "bootstrap", "")
	project := owner.project("Skill persistence")
	createCloudSkill(t, owner, "personal-receipt", "", false)
	binary := make([]byte, (1<<20)+1024)
	if _, err := rand.Read(binary); err != nil {
		t.Fatal(err)
	}
	payload := map[string]any{"slug": "large-bundle", "name": "Large bundle", "projectId": project, "files": []map[string]any{
		{"path": "SKILL.md", "content": "# Large package"},
		{"path": "assets/data.bin", "contentBase64": base64.StdEncoding.EncodeToString(binary)},
	}}
	const path = "/api/v1/cloud-skills"
	key := f.key()
	status, created := owner.withKey("POST", path, payload, key)
	if status != 201 {
		t.Fatalf("create large Skill returned %d", status)
	}
	id := created["skill"].(map[string]any)["id"].(string)
	if f.server.resources.state.Records[id].Size <= 1<<20 {
		t.Fatal("expected compressed bundle above the old configuration limit")
	}
	f.restart()
	status, replay := owner.withKey("POST", path, payload, key)
	if status != 201 || replay["skill"].(map[string]any)["id"] != id {
		t.Fatalf("saved cloud Skill receipt did not replay: %d", status)
	}
	status, detail := owner.request("GET", path+"/"+id, nil)
	if status != 200 || detail["skill"].(map[string]any)["fileCount"] != float64(2) {
		t.Fatalf("saved cloud Skill bundle unavailable: %d", status)
	}
}

func TestCloudSkillInlineFallbackRejectsUndeliverableCommand(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 2)
	enableM1(f, machine, node, report)
	owner := newAccount(f, "skill-budget@example.test", "bootstrap", "")
	status, created := owner.request("POST", "/api/v1/cloud-skills", map[string]any{
		"slug": "oversized-inline", "name": "Large inline instructions",
		"files": []map[string]any{{"path": "SKILL.md", "content": strings.Repeat("a", 1<<20)}},
	})
	if status != 201 {
		t.Fatalf("create large Skill returned %d", status)
	}
	if created["skill"].(map[string]any)["fileCount"] != float64(1) {
		t.Fatal("expected a single-file skill")
	}
	status, opened := owner.request("POST", "/api/v1/sessions", map[string]any{
		"machineId": machine, "harnessId": "codex", "cwd": "/work", "title": "Legacy Node",
	})
	expect(t, status, 201, opened)
	id := opened["id"].(string)
	f.event(machine, node, id, "inline-skill-idle", "status", map[string]any{"status": "idle"})
	status, result := owner.request("POST", "/api/v1/sessions/"+id+"/messages", map[string]any{"text": "Use $oversized-inline"})
	expect(t, status, 422, result)
	if errorCode(result) != "CLOUD_SKILL_PROMPT_TOO_LARGE" {
		t.Fatal(result)
	}
	if record := f.server.store.state.Sessions[id]; record.Session.Status != "idle" || record.LastTurnPrompt != nil {
		t.Fatal("oversized command changed the persisted session")
	}
}
