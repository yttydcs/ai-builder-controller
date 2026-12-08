package agentplatform

import (
	"errors"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
)

const maximumSessionArchive = 32 << 20

func (s *Server) sessionArchiveRoutes() {
	s.mux.HandleFunc("PUT /api/v1/machines/{id}/sessions/{sessionId}/archive", s.sessionArchiveHTTP)
	s.mux.HandleFunc("GET /api/v1/machines/{id}/sessions/{sessionId}/archive", s.sessionArchiveHTTP)
	s.mux.HandleFunc("GET /api/v1/machines/{id}/workspace-commands/{commandId}/archive", s.workspaceArchiveHTTP)
}

func (s *Server) loadSessionArchive(id string) ([]byte, error) {
	directory, err := sessionArchiveDirectory(s.store.path, id)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(directory, "archive.bin")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, missing()
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > maximumSessionArchive+64 {
		return nil, problem(500, "ARCHIVE_UNAVAILABLE", "Session archive is unavailable or invalid.")
	}
	raw, err := os.ReadFile(path)
	if err == nil {
		raw, err = s.store.unseal(raw)
	}
	if err != nil {
		return nil, problem(500, "ARCHIVE_UNAVAILABLE", "Session archive could not be authenticated.")
	}
	return raw, nil
}

func (s *Server) workspaceArchiveHTTP(w http.ResponseWriter, r *http.Request) {
	raw, err := func() ([]byte, error) {
		s.store.mu.Lock()
		defer s.store.mu.Unlock()
		st := &s.store.state
		if err := s.authorize(st, r, "node"); err != nil {
			return nil, err
		}
		worker := st.Machines[r.PathValue("id")]
		c := workspaceDependency(st, r.PathValue("commandId"))
		if c == nil || !workspacePending(c) || c.Command.MachineID != worker.Machine.ID || c.InstanceID != worker.Machine.InstanceID {
			return nil, missing()
		}
		workspace := workspaceByID(st, c.WorkspaceID)
		sessionID, _ := c.Command.Payload["workspaceArchiveSessionId"].(string)
		if sessionID == "" || !emptyDirWorkspace(st, workspace) || !workspace.Workspace.NeedsRebuild ||
			workspace.PendingCommandID != c.Command.ID || workspace.WorkerMachineID != worker.Machine.ID ||
			workspaceArchiveSession(st, workspace) != sessionID {
			return nil, missing()
		}
		return s.loadSessionArchive(sessionID)
	}()
	if err != nil {
		writeError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(raw)
}
func sessionArchiveDirectory(statePath, id string) (string, error) {
	if !safeID(id) {
		return "", missing()
	}
	root := statePath + ".sessions"
	for _, dir := range []string{root, filepath.Join(root, id)} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return "", err
		}
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("session archives require real private directories")
		}
	}
	return filepath.Join(root, id), nil
}
func (s *Server) sessionArchiveHTTP(w http.ResponseWriter, r *http.Request) {
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	if err := s.authorize(&s.store.state, r, "node"); err != nil {
		writeError(w, err)
		return
	}
	record := s.store.state.Sessions[r.PathValue("sessionId")]
	if record == nil || !sessionRunsOn(record, r.PathValue("id")) || record.InstanceID != s.store.state.Machines[r.PathValue("id")].Machine.InstanceID {
		writeError(w, missing())
		return
	}
	directory, err := sessionArchiveDirectory(s.store.path, record.Session.ID)
	if err != nil {
		writeError(w, err)
		return
	}
	path := filepath.Join(directory, "archive.bin")
	if r.Method == http.MethodGet {
		raw, err := s.loadSessionArchive(record.Session.ID)
		if err != nil {
			writeError(w, err)
			return
		}
		s.store.mu.Unlock()
		defer s.store.mu.Lock()
		w.Header().Set("Content-Type", "application/gzip")
		w.WriteHeader(200)
		_, _ = w.Write(raw)
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/gzip" {
		writeError(w, problem(415, "UNSUPPORTED_MEDIA_TYPE", "Upload an application/gzip archive."))
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maximumSessionArchive))
	if err != nil {
		writeError(w, problem(413, "ARCHIVE_TOO_LARGE", "Session archives must be at most 32 MiB."))
		return
	}
	if len(raw) < 2 || raw[0] != 0x1f || raw[1] != 0x8b {
		writeError(w, invalid("Expected a gzip session archive."))
		return
	}
	cipher, err := s.store.seal(raw)
	if err != nil {
		writeError(w, err)
		return
	}
	if err := resourceAtomicWrite(directory, path, cipher); err != nil {
		writeError(w, err)
		return
	}
	next, err := cloneState(s.store.state)
	if err != nil {
		writeError(w, err)
		return
	}
	now := s.now().UTC()
	next.Sessions[record.Session.ID].Session.PlatformArchived = true
	next.Sessions[record.Session.ID].Session.ArchiveUpdatedAt = &now
	if err := s.saveRuntimeState(next); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}
