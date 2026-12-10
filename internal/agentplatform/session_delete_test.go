package agentplatform

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDeleteArchivedSessionAndPurge(t *testing.T) {
	f := setup(t)
	machineID, nodeToken, _ := f.machine("linux", 4)
	owner := newAccount(f, "archive-owner@example.test", "bootstrap", "")
	member := newAccount(f, "archive-member@example.test", "register", owner.invite(owner.project("Shared Project"), "editor", ""))
	openOwned := func(title string) string {
		t.Helper()
		status, body := owner.request("POST", "/api/v1/sessions", map[string]any{
			"machineId": machineID,
			"harnessId": "codex",
			"cwd":       "/work",
			"title":     title,
		})
		expect(t, status, 201, body)
		id := body["id"].(string)
		f.event(machineID, nodeToken, id, "idle-"+id, "status", map[string]any{"status": "idle"})
		return id
	}

	s1 := openOwned("Archived single delete")
	s2 := openOwned("Active stays intact")
	s3 := openOwned("Archived purge parent")
	s4 := openOwned("Archived purge child")
	s5 := openOwned("Archived parent with active child")
	s6 := openOwned("Active child blocks parent purge")

	// Set delegation relationships directly under store lock
	f.server.store.mu.Lock()
	f.server.store.state.Sessions[s4].Session.ParentSessionID = s3
	f.server.store.state.Sessions[s4].Session.DelegationDepth = 1
	f.server.store.state.Sessions[s6].Session.ParentSessionID = s5
	f.server.store.state.Sessions[s6].Session.DelegationDepth = 1
	f.server.store.mu.Unlock()

	// Create a public share & sidecar archive file for s1
	owner.createShare(s1, map[string]any{
		"scope":          "public",
		"permission":     "read",
		"contentMode":    "live",
		"permanent":      true,
		"unlimitedViews": true,
	})
	archiveDir := filepath.Join(f.server.store.path+".sessions", s1)
	if err := os.MkdirAll(archiveDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(archiveDir, "archive.tar.gz"), []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}

	// Cannot delete unarchived session -> 409
	status, body := owner.withKey("DELETE", "/api/v1/sessions/"+s1, map[string]any{}, f.key())
	expect(t, status, 409, body)

	// Archive s1, s3, s4, s5
	for _, id := range []string{s1, s3, s4, s5} {
		st, b := owner.request("POST", "/api/v1/sessions/"+id+"/archive", map[string]any{})
		expect(t, st, 200, b)
	}

	// Non-owner cannot delete s1 -> 403
	status, body = member.withKey("DELETE", "/api/v1/sessions/"+s1, map[string]any{}, f.key())
	expect(t, status, 403, body)

	// Cannot delete s5 because unarchived child s6 still references it -> 409
	status, body = owner.withKey("DELETE", "/api/v1/sessions/"+s5, map[string]any{}, f.key())
	expect(t, status, 409, body)

	// Delete archived s1 -> 200 and cleans shares + commands + disk archive
	status, body = owner.withKey("DELETE", "/api/v1/sessions/"+s1, map[string]any{}, f.key())
	expect(t, status, 200, body)
	if body["deleted"] != true || body["id"] != s1 {
		t.Fatalf("unexpected delete response: %+v", body)
	}
	if _, err := os.Stat(archiveDir); !os.IsNotExist(err) {
		t.Fatalf("expected session archive dir to be removed, err=%v", err)
	}
	f.server.store.mu.Lock()
	if f.server.store.state.Sessions[s1] != nil {
		t.Fatal("deleted session still in state")
	}
	for _, share := range f.server.store.state.SessionShares {
		if share.Share.SessionID == s1 {
			t.Fatal("deleted session share leaked in state")
		}
	}
	for _, cmd := range f.server.store.state.Commands {
		if cmd.Command.SessionID == s1 {
			t.Fatal("deleted session command leaked in state")
		}
	}
	f.server.store.mu.Unlock()

	// Revoke machine and verify purge still works for owner's remaining archived sessions:
	// s3 & s4 (both archived) MUST be purged together; s5 MUST be skipped because s6 is active.
	status, body = owner.request("POST", "/api/v1/machines/"+machineID+"/revoke", map[string]any{})
	expect(t, status, 200, body)

	status, body = owner.request("POST", "/api/v1/sessions/archived/purge", map[string]any{})
	expect(t, status, 200, body)
	if int(body["deletedCount"].(float64)) != 2 || int(body["skippedCount"].(float64)) != 1 {
		t.Fatalf("unexpected purge counts: %+v", body)
	}

	// Verify active sessions (s2, s6) and skipped parent (s5) remain, while s3 and s4 are gone.
	f.server.store.mu.Lock()
	if f.server.store.state.Sessions[s3] != nil || f.server.store.state.Sessions[s4] != nil {
		t.Fatal("purged archived parent+child still exist in state")
	}
	if f.server.store.state.Sessions[s2] == nil || f.server.store.state.Sessions[s5] == nil || f.server.store.state.Sessions[s6] == nil {
		t.Fatal("active or blocked sessions were unexpectedly removed")
	}
	if err := validateState(f.server.store.state); err != nil {
		t.Fatalf("validateState failed after purge: %v", err)
	}
	f.server.store.mu.Unlock()

	// Member purging archived sessions does not affect owner's sessions and returns 0 cleanly
	status, body = member.request("POST", "/api/v1/sessions/archived/purge", map[string]any{})
	expect(t, status, 200, body)
	if int(body["deletedCount"].(float64)) != 0 {
		t.Fatalf("expected 0 deleted for member, got %+v", body)
	}
}
