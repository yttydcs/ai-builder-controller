package agentplatform

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestWorkspaceFilesHTTPProjectScopeWaiterAndResults(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 2)
	enableM1(f, machine, node, report)
	owner := newAccount(f, "files-owner@example.test", "bootstrap", "")
	project := owner.project("File search")
	status, result := owner.request("POST", "/api/v1/projects/"+project+"/locations", map[string]any{"machineId": machine, "cwd": "/work/project"})
	expect(t, status, 201, result)
	viewer := newAccount(f, "files-viewer@example.test", "register", owner.invite(project, "viewer", ""))
	endpoint := "/api/v1/machines/" + machine + "/workspace-files"
	for _, input := range []map[string]any{{}, {"cwd": "/work"}, {"projectId": project, "cwd": "/work/sibling"}, {"projectId": project, "cwd": "/work/project/../sibling"}} {
		status, result = viewer.request("POST", endpoint, input)
		expect(t, status, 403, result)
	}
	for _, input := range []map[string]any{{}, {"cwd": "/work", "query": strings.Repeat("x", 257)}, {"cwd": "/work", "limit": 2.5}} {
		status, result = owner.request("POST", endpoint, input)
		expect(t, status, 400, result)
	}
	for _, test := range []struct {
		name        string
		limit, want int
		revoke      bool
	}{{"default", 0, 1000, false}, {"ceiling", 9999, 2500, false}, {"floor", -1, 1, false}, {"revoked during query", 25, 25, true}} {
		t.Run(test.name, func(t *testing.T) {
			raw, _ := json.Marshal(map[string]any{"projectId": project, "query": "MaIn", "limit": test.limit})
			r := httptest.NewRequest("POST", "http://controller"+endpoint, bytes.NewReader(raw))
			r.AddCookie(viewer.cookie)
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", "http://localhost:5173")
			r.Header.Set("X-CSRF-Token", viewer.csrf)
			w := httptest.NewRecorder()
			done := make(chan struct{})
			go func() { f.server.ServeHTTP(w, r); close(done) }()
			var id string
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				f.server.store.mu.Lock()
				for commandID := range f.server.probeWaiters {
					id = commandID
				}
				f.server.store.mu.Unlock()
				if id != "" {
					break
				}
				time.Sleep(time.Millisecond)
			}
			if id == "" {
				t.Fatal("workspace_files not queued")
			}
			f.server.store.mu.Lock()
			for _, c := range f.server.store.state.Commands {
				if c.Command.ID != id {
					continue
				}
				payload := c.Command.Payload
				if c.Command.Type != "workspace_files" || payload["cwd"] != "/work/project" || payload["scopeCwd"] != "/work/project" || payload["query"] != "MaIn" || fmt.Sprint(payload["limit"]) != fmt.Sprint(test.want) {
					t.Error(c.Command)
				}
			}
			if test.revoke {
				delete(f.server.store.state.Projects[project].Members, viewer.userID)
			}
			f.server.store.mu.Unlock()
			// Wrong result field cannot satisfy this command's waiter.
			status, result := f.request("POST", fmt.Sprintf("/api/v1/machines/%s/commands/%s/result", machine, id), node, "", map[string]any{"ok": true, "workspaceProbe": map[string]any{}})
			expect(t, status, 400, result)
			status, result = f.request("POST", fmt.Sprintf("/api/v1/machines/%s/commands/%s/result", machine, id), node, "", map[string]any{"ok": true, "workspaceFiles": map[string]any{"cwd": "/work/project", "files": []any{map[string]any{"path": "main.go", "isDir": false}}, "truncated": false}})
			expect(t, status, 200, result)
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("waiter did not complete")
			}
			want := 200
			if test.revoke {
				want = 404
			}
			if w.Code != want || !test.revoke && !strings.Contains(w.Body.String(), "main.go") {
				t.Fatal(w.Code, w.Body.String())
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := httptest.NewRequest("POST", "http://controller"+endpoint, strings.NewReader(`{"cwd":"/work"}`)).WithContext(ctx)
	r.Header.Set("Authorization", "Bearer "+ownerToken)
	w := httptest.NewRecorder()
	f.server.ServeHTTP(w, r)
	if w.Code != 504 {
		t.Fatal(w.Code, w.Body.String())
	}
	if len(f.server.probeWaiters) != 0 {
		t.Fatal("waiter leaked")
	}
	last := f.server.store.state.Commands[len(f.server.store.state.Commands)-1]
	if last.Command.Type != "workspace_files" || !last.Retired {
		t.Fatal("timed-out command not retired")
	}
	f.restart()
}
