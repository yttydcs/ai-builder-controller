package agentplatform

import (
	"encoding/base64"
	"strings"
	"testing"
)

func fileUpload(projectID, name string) map[string]any {
	return map[string]any{"name": name, "projectId": projectID, "contentBase64": base64.StdEncoding.EncodeToString([]byte("project file"))}
}

func TestProjectFilesCookieRolesAndReplay(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "files-owner@example.test", "bootstrap", "")
	project := owner.project("Files project")
	viewer := newAccount(f, "files-viewer@example.test", "register", owner.invite(project, "viewer", ""))
	editor := newAccount(f, "files-editor@example.test", "register", owner.invite(project, "editor", ""))
	admin := newAccount(f, "files-admin@example.test", "register", owner.invite(project, "admin", ""))
	other := newAccount(f, "files-other@example.test", "register", owner.invite(owner.project("Other files"), "editor", ""))
	const assets = "/api/v1/assets"
	upload := func(c *accountClient, projectID, name string) string {
		t.Helper()
		status, result := c.request("POST", assets, fileUpload(projectID, name))
		expect(t, status, 201, result)
		file := result["asset"].(map[string]any)
		id := file["id"].(string)
		if !strings.HasPrefix(id, "asset_") || file["ownerId"] != c.userID ||
			projectID != "" && file["projectId"] != projectID || projectID == "" && file["projectId"] != nil {
			t.Fatal(file)
		}
		return id
	}
	ownerID := upload(owner, project, "owner.txt")
	editorID := upload(editor, project, "editor.txt")
	personalID := upload(owner, "", "personal.txt")
	f.restart()
	status, result := owner.request("GET", assets, nil)
	expect(t, status, 200, result)
	files := result["assets"].([]any)
	if len(files) != 1 || files[0].(map[string]any)["id"] != personalID {
		t.Fatal(files)
	}
	status, result = viewer.request("GET", assets+"?projectId="+project, nil)
	expect(t, status, 200, result)
	if len(result["assets"].([]any)) != 2 {
		t.Fatal(result)
	}
	status, result = other.request("GET", assets+"?projectId="+project, nil)
	expect(t, status, 404, result)
	if out := resourceDownload(viewer, assets+"/"+editorID+"/content"); out.Code != 200 || out.Body.String() != "project file" {
		t.Fatal(out.Code, out.Body.String())
	}
	if out := resourceDownload(other, assets+"/"+editorID+"/content"); out.Code != 404 {
		t.Fatal(out.Code, out.Body.String())
	}
	status, result = viewer.request("POST", assets, fileUpload(project, "denied.txt"))
	expect(t, status, 403, result)
	if errorCode(result) != "PROJECT_READ_ONLY" {
		t.Fatal(result)
	}
	remove := map[string]any{"expectedVersion": 1}
	for _, c := range []*accountClient{viewer, editor} {
		status, result = c.request("POST", assets+"/"+ownerID+"/delete", remove)
		expect(t, status, 403, result)
	}
	status, result = editor.request("POST", assets+"/"+editorID, map[string]any{"name": "renamed.txt", "expectedVersion": 1})
	expect(t, status, 200, result)
	if file := result["asset"].(map[string]any); file["name"] != "renamed.txt" || file["ownerId"] != editor.userID || file["projectId"] != project {
		t.Fatal(file)
	}
	status, result = editor.request("POST", assets+"/"+editorID+"/delete", map[string]any{"expectedVersion": 2})
	expect(t, status, 200, result)
	adminTarget := assets + "/" + ownerID + "/delete"
	key := f.key()
	status, result = admin.withKey("POST", adminTarget, remove, key)
	expect(t, status, 200, result)
	f.restart()
	status, result = admin.withKey("POST", adminTarget, remove, key)
	expect(t, status, 200, result)
	status, result = owner.request("POST", "/api/v1/projects/"+project+"/members/"+admin.userID+"/remove", map[string]any{})
	expect(t, status, 200, result)
	status, result = admin.withKey("POST", adminTarget, remove, key)
	expect(t, status, 404, result)
	status, result = owner.request("POST", assets+"/"+upload(editor, project, "cleanup.txt")+"/delete", remove)
	expect(t, status, 200, result)
}

func TestProjectFilesRuntimeAndPAT(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 4)
	enableM1(f, machine, node, report)
	owner := newAccount(f, "files-runtime@example.test", "bootstrap", "")
	project := owner.project("Runtime files")
	otherProject := owner.project("Other files")
	status, result := owner.request("POST", "/api/v1/projects/"+project+"/locations", map[string]any{"machineId": machine, "cwd": "/work"})
	expect(t, status, 201, result)
	start := func(projectID string) (string, string) {
		t.Helper()
		status, result := owner.request("POST", "/api/v1/sessions", map[string]any{
			"machineId": machine, "harnessId": "codex", "cwd": "/work", "projectId": projectID, "title": "Files",
		})
		expect(t, status, 201, result)
		session := result["id"].(string)
		return session, runtimeTokenFor(t, f, machine, node, session)
	}
	session, runtime := start(project)
	_, personalRuntime := start("")
	const assets = "/api/v1/assets"
	bearer := func(token, method, path string, body any, code int) map[string]any {
		t.Helper()
		status, raw := memoryTokenCallKey(t, f, token, method, path, body, f.key())
		result := memoryDecode(t, raw)
		expect(t, status, code, result)
		return result
	}
	remove := map[string]any{"expectedVersion": 1}
	projectQuery := assets + "?projectId=" + project
	projectFile := bearer(runtime, "POST", assets, fileUpload(project, "runtime.txt"), 201)["asset"].(map[string]any)["id"].(string)
	personalFile := uploadMessageAsset(t, owner, "", "personal.txt", []byte("attachment content"))
	bearer(runtime, "GET", assets+"/"+projectFile, nil, 200)
	bearer(runtime, "GET", projectQuery, nil, 200)
	bearer(runtime, "GET", assets, nil, 403)
	bearer(runtime, "GET", assets+"?projectId="+otherProject, nil, 403)
	bearer(runtime, "POST", assets, fileUpload("", "out-of-scope.txt"), 403)
	bearer(runtime, "GET", assets+"/"+personalFile, nil, 403)
	bearer(personalRuntime, "GET", assets+"/"+personalFile, nil, 200)
	bearer(personalRuntime, "GET", projectQuery, nil, 403)
	bearer(personalRuntime, "GET", assets+"/"+projectFile, nil, 403)
	bearer(personalRuntime, "GET", "/api/v1/configurations", nil, 401)
	bearer(personalRuntime, "POST", assets, fileUpload("", "personal-runtime.txt"), 201)
	f.event(machine, node, session, "files-native", "native_session", map[string]any{"nativeSessionId": "native-files"})
	f.event(machine, node, session, "files-idle", "status", map[string]any{"status": "idle"})
	owner.shareProject(session, "write")
	editor := newAccount(f, "files-attachment-editor@example.test", "register", owner.invite(project, "editor", ""))
	status, result = editor.request("POST", "/api/v1/sessions/"+session+"/messages", map[string]any{
		"text": "Use this project file", "attachments": []MessageAttachment{{AssetID: projectFile}},
	})
	expect(t, status, 202, result)
	if out := resourceDownload(editor, "/api/v1/sessions/"+session+"/attachments/"+projectFile); out.Code != 200 {
		t.Fatal(out.Code, out.Body.String())
	}
	status, result = owner.request("POST", "/api/v1/sessions/"+session+"/messages", map[string]any{
		"text": "Use this personal file", "queueIfBusy": true, "attachments": []MessageAttachment{{AssetID: personalFile}},
	})
	expect(t, status, 202, result)
	status, content, _ := memoryCallRaw(f, runtime, "GET", assets+"/"+personalFile+"/content", nil)
	if status != 200 || string(content) != "attachment content" {
		t.Fatal(status, string(content))
	}
	bearer(runtime, "POST", assets+"/"+personalFile+"/delete", remove, 403)

	_, reader := owner.memoryToken(map[string]any{"name": "Project reader", "mode": "read", "scopes": []string{"files"}, "projectIds": []string{project}, "includeGlobal": false, "allowDelete": true})
	bearer(reader, "GET", projectQuery, nil, 200)
	bearer(reader, "GET", assets+"/"+personalFile, nil, 403)
	bearer(reader, "GET", assets+"?projectId="+otherProject, nil, 403)
	bearer(reader, "POST", assets, fileUpload(project, "denied.txt"), 403)
	bearer(reader, "POST", assets+"/"+projectFile+"/delete", remove, 403)
	status, content, _ = memoryCallRaw(f, reader, "GET", assets+"/"+projectFile+"/content", nil)
	if status != 200 || string(content) != "project file" {
		t.Fatal(status, string(content))
	}
	_, writer := owner.memoryToken(map[string]any{"name": "Files writer", "mode": "write", "scopes": []string{"files"}, "allScopes": true, "includeGlobal": false})
	bearer(writer, "GET", assets+"/"+personalFile, nil, 200)
	bearer(writer, "GET", assets+"?projectId="+otherProject, nil, 200)
	patFile := bearer(writer, "POST", assets, fileUpload(project, "pat.txt"), 201)["asset"].(map[string]any)["id"].(string)
	bearer(writer, "POST", assets+"/"+patFile+"/delete", remove, 403)
	_, deleter := owner.memoryToken(map[string]any{"name": "Files deleter", "mode": "write", "scopes": []string{"files"}, "projectIds": []string{project}, "includeGlobal": false, "allowDelete": true})
	bearer(deleter, "POST", assets+"/"+patFile+"/delete", remove, 200)
	bearer(runtime, "POST", assets+"/"+projectFile+"/delete", remove, 200)
}
