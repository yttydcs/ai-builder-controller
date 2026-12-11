package agentplatform

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
)

func TestStoreRepairsLegacyWorkspaceCommandsAndRejectsNewOnes(t *testing.T) {
	f := setup(t)
	machine, _, _ := f.machine("linux", 1)
	session, _ := f.open(machine, "/work")
	next, err := cloneState(f.server.store.state)
	if err != nil {
		t.Fatal(err)
	}
	first := len(next.Commands)
	for _, kind := range []string{"workspace_probe", "workspace_files", "repo_sync", "git_diff"} {
		next.Commands = append(next.Commands, &commandRecord{Command: Command{
			ID: "command_legacy_" + kind, MachineID: machine, SessionID: session, Type: kind, CreatedAt: f.now(),
		}, InstanceID: "instance-1"})
	}
	before, err := os.ReadFile(f.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.server.store.commit(next, false); err == nil || err.Error() != "invalid workspace probe command" {
		t.Fatalf("commit malformed commands: %v", err)
	}
	after, err := os.ReadFile(f.path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) || len(f.server.store.state.Commands) != first {
		t.Fatal("rejected commit changed persisted or in-memory state")
	}
	legacy, err := json.Marshal(next)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.path, legacy, 0600); err != nil {
		t.Fatal(err)
	}
	f.restart()
	repaired, err := os.ReadFile(f.path)
	if err != nil {
		t.Fatal(err)
	}
	var persisted state
	if err := json.Unmarshal(repaired, &persisted); err != nil {
		t.Fatal(err)
	}
	for _, snapshot := range []state{f.server.store.state, persisted} {
		if err := validateState(snapshot); err != nil {
			t.Fatal(err)
		}
		if len(snapshot.Commands) != len(next.Commands) || snapshot.Commands[0].Command.SessionID != session || snapshot.Commands[0].Retired {
			t.Fatal("repair changed the existing session command")
		}
		for i, c := range snapshot.Commands[first:] {
			if c.Command.ID != next.Commands[first+i].Command.ID || c.Command.SessionID != "" || !c.Retired {
				t.Fatalf("unexpected repaired command: %+v", c)
			}
		}
	}
}
