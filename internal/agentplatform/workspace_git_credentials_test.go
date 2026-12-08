package agentplatform

import (
	"testing"
)

func TestProjectHostScopedGitCredentialsStayInController(t *testing.T) {
	m3Isolate(t)
	f := setup(t)
	machine, node, report := f.machine("linux", 4)
	report["workspaceRuntime"] = true
	enableM1(f, machine, node, report)
	owner := newAccount(f, "multi-git-owner@example.test", "bootstrap", "")
	otherProj := owner.project("OtherInvite")
	other := newAccount(f, "multi-git-other@example.test", "register", owner.invite(otherProj, "viewer", ""))

	ghCred := createPrivateProfile(t, owner, "credentials", "credential", map[string]any{
		"name": "GitHub PAT", "type": "api_key", "username": "gh-bot", "secret": "GH_PRIVATE_SECRET_1",
	})
	glCred := createPrivateProfile(t, owner, "credentials", "credential", map[string]any{
		"name": "GitLab PAT", "type": "password", "username": "gl-bot", "secret": "GL_PRIVATE_SECRET_2",
	})
	defaultCred := createPrivateProfile(t, owner, "credentials", "credential", map[string]any{
		"name": "Default Git", "type": "api_key", "username": "def-bot", "secret": "DEF_PRIVATE_SECRET_3",
	})
	foreignCred := createPrivateProfile(t, other, "credentials", "credential", map[string]any{
		"name": "Foreign Git", "type": "api_key", "secret": "FOREIGN_SECRET",
	})

	// 1. Create project with mixed-case host and host:port in gitCredentialIds + managed location.
	status, created := owner.request("POST", "/api/v1/projects", map[string]any{
		"name":            "MultiHost",
		"gitCredentialId": defaultCred,
		"gitCredentialIds": map[string]string{
			"Github.EXAMPLE.TEST":       ghCred,
			"gitlab.example.test:20443": glCred,
			"unused.example.test":       "",
		},
		"repoManifest": map[string]any{
			"subrepos": []any{
				map[string]any{"relPath": "docs", "remoteUrl": "https://github.example.test/org/docs.git", "defaultBranch": "main"},
				map[string]any{"relPath": "repo/server", "remoteUrl": "https://gitlab.example.test:20443/org/server.git", "defaultBranch": "main"},
			},
		},
		"initialLocations": []any{
			map[string]any{"machineId": machine, "mode": "managed"},
		},
	})
	expect(t, status, 201, created)
	projectID := created["id"].(string)

	gotMap, ok := created["gitCredentialIds"].(map[string]any)
	if !ok || len(gotMap) != 2 || gotMap["github.example.test"] != ghCred || gotMap["gitlab.example.test:20443"] != glCred {
		t.Fatalf("unexpected normalized gitCredentialIds: %#v", created["gitCredentialIds"])
	}

	// Host-scoped credentials are sealed in state and delivered to the trusted Node on poll.
	f.server.store.mu.Lock()
	var syncCmd *commandRecord
	for _, cmd := range f.server.store.state.Commands {
		if cmd.Command.Type == "repo_sync" {
			syncCmd = cmd
		}
	}
	f.server.store.mu.Unlock()
	if syncCmd == nil {
		t.Fatal("expected repo_sync command to be queued")
	}
	if len(syncCmd.GitCredentialsCipher) == 0 || syncCmd.Command.Payload["gitCredentials"] != nil {
		t.Fatal("expected repo_sync to seal host-scoped gitCredentials in command state")
	}
	status, polled := f.request("GET", "/api/v1/machines/"+machine+"/commands", node, "", nil)
	expect(t, status, 200, polled)
	cmds := polled["commands"].([]any)
	payload := cmds[len(cmds)-1].(map[string]any)["payload"].(map[string]any)
	if payload["gitCredentials"] == nil || payload["gitBootstrapProxy"] != nil {
		t.Fatal("Node poll did not receive decrypted host-scoped gitCredentials")
	}

	// 4. Validation errors on PATCH.
	endpoint := "/api/v1/projects/" + projectID
	for _, bad := range []map[string]any{
		{"gitCredentialIds": nil},
		{"gitCredentialIds": map[string]string{"https://github.example.test": ghCred}},
		{"gitCredentialIds": map[string]string{"github.example.test/org": ghCred}},
		{"gitCredentialIds": map[string]string{"github.example.test:99999": ghCred}},
		{"gitCredentialIds": map[string]string{"Github.example.test": ghCred, "github.example.test": glCred}},
		{"gitCredentialIds": map[string]string{"github.example.test": foreignCred}},
		{"gitCredentialIds": map[string]string{"github.example.test": "missing_cred"}},
	} {
		status, res := owner.withKey("PATCH", endpoint, bad, f.key())
		expect(t, status, 400, res)
	}

	// 5. Clear gitCredentialIds via empty map {}.
	status, patched := owner.withKey("PATCH", endpoint, map[string]any{"gitCredentialIds": map[string]string{}}, f.key())
	expect(t, status, 200, patched)
	projObj := patched["project"].(map[string]any)
	if _, exists := projObj["gitCredentialIds"]; exists {
		t.Fatalf("expected gitCredentialIds to be cleared, got %#v", projObj["gitCredentialIds"])
	}
}

func TestHostScopedGitCredentialMachineBoundaryAndScriptSensitivity(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "host-cred-owner@example.test", "bootstrap", "")
	project := owner.project("Host Cred Boundary")
	admin := newAccount(f, "host-cred-admin@example.test", "register", owner.invite(project, "admin", ""))

	ownerMachine, ownerNode, ownerReport := accountMachine(t, owner)
	adminMachine, adminNode, adminReport := accountMachine(t, admin)
	ownerReport["workspaceRuntime"], adminReport["workspaceRuntime"] = true, true
	enableM1(f, ownerMachine, ownerNode, ownerReport)
	enableM1(f, adminMachine, adminNode, adminReport)

	path := "/api/v1/projects/" + project
	ownerLoc := checkedAccount(owner, "POST", path+"/locations", map[string]any{"machineId": ownerMachine, "cwd": "/work/repo", "mode": "managed"}, 201)["id"].(string)
	adminLoc := checkedAccount(admin, "POST", path+"/locations", map[string]any{"machineId": adminMachine, "cwd": "/work/repo", "mode": "managed"}, 201)["id"].(string)

	adminCred := createPrivateProfile(t, admin, "credentials", "credential", map[string]any{
		"name": "Admin GitLab", "type": "api_key", "secret": "admin-gitlab-secret",
	})
	checkedAccount(admin, "PATCH", path, map[string]any{
		"gitCredentialIds": map[string]string{"gitlab.example.test": adminCred},
		"repoManifest":     map[string]any{"primaryRemoteUrl": "https://gitlab.example.test/org/repo.git"},
	}, 200)

	// Admin's host-scoped credential must NOT be delivered to owner's machine.
	res := checkedAccount(admin, "POST", path+"/locations/"+ownerLoc+"/sync", map[string]any{}, 403)
	if errorCode(res) != "CREDENTIAL_MACHINE_MISMATCH" {
		t.Fatalf("expected CREDENTIAL_MACHINE_MISMATCH, got %#v", res)
	}

	// The admin's own machine receives the host-scoped credentials directly.
	checkedAccount(admin, "POST", path+"/locations/"+adminLoc+"/sync", map[string]any{}, 202)
	status, body := f.request("GET", "/api/v1/machines/"+adminMachine+"/commands", adminNode, "", nil)
	expect(t, status, 200, body)
	cmds := body["commands"].([]any)
	payload := cmds[len(cmds)-1].(map[string]any)["payload"].(map[string]any)
	if payload["gitCredentials"] == nil || payload["gitBootstrapProxy"] != nil {
		t.Fatal("Node did not receive host-scoped gitCredentials")
	}

	// Script sensitivity recognizes gitCredentialIds even when default gitCredentialId is empty.
	f.server.store.mu.Lock()
	sensitive := scriptSensitive(&f.server.store.state, ScriptDetail{ProjectID: project, ExecMode: "repo"})
	f.server.store.mu.Unlock()
	if !sensitive {
		t.Fatal("expected repo script to be sensitive when project has gitCredentialIds")
	}
}
