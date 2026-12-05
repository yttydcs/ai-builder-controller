package agentplatform

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"time"
)

type probeOutcome struct {
	Data  json.RawMessage
	Error string
}

// Only the existing command queue is durable. Waiting HTTP requests hold a
// short-lived channel; no Operation record or additional state file is needed.
func (s *Server) workspaceProbeHTTP(w http.ResponseWriter, r *http.Request) {
	s.workspaceQueryHTTP(w, r, "workspace_probe")
}
func (s *Server) workspaceFilesHTTP(w http.ResponseWriter, r *http.Request) {
	s.workspaceQueryHTTP(w, r, "workspace_files")
}
func (s *Server) workspaceQueryHTTP(w http.ResponseWriter, r *http.Request, kind string) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		writeError(w, invalid("Unable to read probe request."))
		return
	}
	var input struct {
		Cwd       string `json:"cwd,omitempty"`
		ProjectID string `json:"projectId,omitempty"`
		Query     string `json:"query,omitempty"`
		Limit     int    `json:"limit,omitempty"`
	}
	if err := decodeBody(raw, &input); err != nil {
		writeError(w, err)
		return
	}
	if kind == "workspace_files" {
		if !bounded(input.Query, 256) {
			writeError(w, invalid("query must contain at most 256 valid characters."))
			return
		}
		if input.Limit == 0 {
			input.Limit = 1000
		}
		input.Limit = max(1, min(2500, input.Limit))
	} else if input.Query != "" || input.Limit != 0 {
		writeError(w, invalid("query and limit require workspace-files."))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	var commandID string
	var synthetic any
	waiter := make(chan probeOutcome, 1)
	err = func() error {
		s.store.mu.Lock()
		defer s.store.mu.Unlock()
		st := &s.store.state
		p, err := s.authenticate(st, r)
		if err != nil {
			return err
		}
		m := st.Machines[r.PathValue("id")]
		if m == nil || !canReadMachine(st, p.UserID, m.Machine.ID) {
			return missing()
		}
		if !m.Machine.WorkspaceProbe {
			return problem(422, "NODE_UPDATE_REQUIRED", "Update this Node before probing workspaces.")
		}
		if !s.machineAvailable(st, m.Machine) {
			return conflict("The machine is offline.")
		}
		withActor(r, p)
		if input.ProjectID != "" && input.Cwd == "" {
			for _, id := range sortedKeys(st.Locations) {
				l := st.Locations[id]
				if l.ProjectID == input.ProjectID && l.MachineID == m.Machine.ID {
					input.Cwd = l.Cwd
					break
				}
			}
			if input.Cwd == "" && m.Machine.OwnerID == p.UserID && manageable(projectRole(st, p.UserID, input.ProjectID)) {
				input.Cwd = defaultManagedRoot(m.Machine, input.ProjectID)
			}
		}
		scope, err := s.workspaceQueryScope(st, r, m.Machine, input.ProjectID, input.Cwd)
		if err != nil {
			return err
		}
		if kind == "workspace_files" && input.Cwd == "" {
			return invalid("cwd is required for workspace-files.")
		}
		if input.Cwd != "" && !pathAllowed(input.Cwd, m.Machine) {
			return problem(403, "ROOT_DENIED", "Choose a directory within the machine roots.")
		}
		if m.Machine.Kind == "kubernetes_cluster" {
			worker := s.clusterQueryWorker(st, m.Machine.ID, input.Cwd)
			if worker == nil {
				if kind == "workspace_probe" {
					synthetic = map[string]any{"roots": []string{"/workspace"}, "currentCwd": input.Cwd, "entries": []any{}, "workspace": map[string]any{"isGitRepo": false, "subrepos": []any{}, "worktrees": []any{}, "localFiles": map[string]any{"instructionFiles": []any{}, "skills": []any{}, "mcpFiles": []any{}}}}
				} else {
					synthetic = map[string]any{"cwd": input.Cwd, "files": []any{}, "truncated": false}
				}
				return nil
			}
			m = worker
		}
		if len(st.Commands) >= 100000 {
			return errStateLimit
		}
		id, err := newID("command_")
		if err != nil {
			return err
		}
		next, err := cloneState(*st)
		if err != nil {
			return err
		}
		payload := map[string]any{}
		if input.Cwd != "" {
			payload["cwd"] = input.Cwd
		}
		if scope != "" {
			payload["scopeCwd"] = scope
			payload["projectId"] = input.ProjectID
		}
		if kind == "workspace_files" {
			payload["query"], payload["limit"] = input.Query, input.Limit
		}
		next.Commands = append(next.Commands, &commandRecord{Command: Command{ID: id, MachineID: m.Machine.ID, Type: kind, Payload: payload, CreatedAt: s.now().UTC()}, InstanceID: m.Machine.InstanceID})
		encoded, err := json.Marshal(next)
		if err != nil {
			return err
		}
		if len(encoded) > 60<<20 {
			return errStateLimit
		}
		if err := s.store.save(next, encoded); err != nil {
			return err
		}
		if s.probeWaiters == nil {
			s.probeWaiters = map[string]chan probeOutcome{}
		}
		s.probeWaiters[id] = waiter
		commandID = id
		return nil
	}()
	if err != nil {
		writeError(w, err)
		return
	}
	if synthetic != nil {
		writeJSON(w, 200, synthetic)
		return
	}
	defer func() {
		s.store.mu.Lock()
		defer s.store.mu.Unlock()
		delete(s.probeWaiters, commandID)
		for _, c := range s.store.state.Commands {
			if c.Command.ID == commandID && c.Result == nil && !c.Retired {
				next, err := cloneState(s.store.state)
				if err == nil {
					for _, c := range next.Commands {
						if c.Command.ID == commandID {
							c.Retired = true
							break
						}
					}
					var raw []byte
					raw, err = json.Marshal(next)
					if err == nil {
						err = s.store.save(next, raw)
					}
				}
				if err != nil {
					slog.Error("retire timed-out workspace probe", "error", err)
				}
				break
			}
		}
	}()
	select {
	case result := <-waiter:
		// Membership or directory bindings may have changed during the wait.
		err := func() error {
			s.store.mu.Lock()
			defer s.store.mu.Unlock()
			st := &s.store.state
			p, err := s.authenticate(st, r)
			if err != nil {
				return err
			}
			if !canReadMachine(st, p.UserID, r.PathValue("id")) {
				return missing()
			}
			m := st.Machines[r.PathValue("id")]
			if m.Machine.Revoked {
				return missing()
			}
			withActor(r, p)
			_, err = s.workspaceQueryScope(st, r, m.Machine, input.ProjectID, input.Cwd)
			return err
		}()
		if err != nil {
			writeError(w, err)
			return
		}
		if result.Error != "" {
			writeError(w, problem(422, "WORKSPACE_PROBE_FAILED", result.Error))
			return
		}
		w.WriteHeader(200)
		_, _ = w.Write(result.Data)
	case <-ctx.Done():
		writeError(w, problem(504, "WORKSPACE_PROBE_TIMEOUT", "Workspace probe did not complete within 10 seconds; retry when the Node is responsive."))
	}
}
func (s *Server) workspaceQueryScope(st *state, r *http.Request, machine Machine, projectID, cwd string) (string, error) {
	userID := actor(r).UserID
	if projectID == "" {
		if machine.OwnerID != userID {
			return "", problem(403, "PROJECT_REQUIRED", "Shared-machine probes require projectId.")
		}
		return "", nil
	}
	role := projectRole(st, userID, projectID)
	if role == "" {
		return "", missing()
	}
	if worktree := projectWorktree(st, machine, projectID, cwd, true); worktree != nil {
		if !validWorktreeCwd(st, worktree, worktree.Session.Cwd) {
			return "", problem(403, "PROJECT_DIRECTORY_DENIED", "This worktree is no longer bound to the project.")
		}
		if _, err := s.sessionRequestShare(st, r, worktree.Session); err != nil {
			return "", err
		}
		return worktree.Session.Cwd, nil
	}
	limited := machine
	for _, loc := range st.Locations {
		if loc.ProjectID == projectID && loc.MachineID == machine.ID {
			limited.Roots = []string{loc.Cwd}
			if pathAllowed(cwd, limited) {
				return loc.Cwd, nil
			}
		}
	}
	if manageable(role) && machine.OwnerID == userID {
		root := defaultManagedRoot(machine, projectID)
		limited.Roots = []string{root}
		if pathAllowed(cwd, limited) {
			return root, nil
		}
	}
	return "", problem(403, "PROJECT_DIRECTORY_DENIED", "Choose a directory inside a project location.")
}

func (s *Server) notifyWorkspaceProbe(st *state, r *http.Request, raw []byte) {
	waiter := s.probeWaiters[r.PathValue("commandId")]
	if waiter == nil {
		return
	}
	var input struct {
		OK             bool            `json:"ok"`
		Error          string          `json:"error"`
		WorkspaceProbe json.RawMessage `json:"workspaceProbe"`
		WorkspaceFiles json.RawMessage `json:"workspaceFiles"`
	}
	if json.Unmarshal(raw, &input) != nil {
		return
	}
	for _, c := range st.Commands {
		if c.Command.ID == r.PathValue("commandId") && (c.Command.Type == "workspace_probe" || c.Command.Type == "workspace_files") && c.Result != nil && !c.Retired && c.InstanceID == st.Machines[c.Command.MachineID].Machine.InstanceID {
			out := probeOutcome{Data: input.WorkspaceProbe}
			if c.Command.Type == "workspace_files" {
				out.Data = input.WorkspaceFiles
			}
			if !input.OK {
				out.Error = input.Error
				if out.Error == "" {
					out.Error = "The Node could not inspect the workspace."
				}
			}
			select {
			case waiter <- out:
			default:
			}
			return
		}
	}
}
