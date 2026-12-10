package agentplatform

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const maxNodeBinaryBytes = 128 << 20
const nodeReleaseUploadPath = "/api/v1/node-releases/upload"
const nodeReleaseDeleteRoute = "DELETE /api/v1/node-releases/{version}"

var nodeBinaryNames = map[string]string{
	"linux/amd64": "linux-amd64", "linux/arm64": "linux-arm64", "windows/amd64": "windows-amd64.exe",
}

type nodeArtifact struct {
	Filename  string `json:"filename"`
	Size      int64  `json:"size"`
	SHA256    string `json:"sha256"`
	Signature string `json:"signature,omitempty"`
}

func validEd25519Signature(value string) bool {
	if len(value) != 128 || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

type nodeRelease struct {
	Version   string                  `json:"version"`
	Channel   string                  `json:"channel"`
	Commit    string                  `json:"commit"`
	BuiltAt   string                  `json:"builtAt"`
	Source    string                  `json:"source"`
	Artifacts map[string]nodeArtifact `json:"artifacts"`
}

func validNodeReleaseVersion(version string) bool {
	return safeID(version) && filepath.IsLocal(version) && !strings.HasSuffix(version, ".")
}

func nodeReleaseChannel(version string) string {
	if strings.HasPrefix(version, "dev-") || version == "dev" {
		return "dev"
	}
	return "stable"
}

func (s *Server) nodeReleaseRoutes() {
	s.mux.HandleFunc("GET /api/v1/node-releases", s.listNodeReleases)
	s.mux.HandleFunc("POST "+nodeReleaseUploadPath, s.uploadNodeRelease)
	s.mux.HandleFunc("POST /api/v1/node-releases/sync", s.syncNodeRelease)
	s.mux.HandleFunc(nodeReleaseDeleteRoute, s.deleteNodeRelease)
	s.mux.HandleFunc("GET /api/v1/machines/{id}/node-releases/{version}/binary/{os}/{arch}", s.downloadNodeRelease)
}

func (s *Server) authorizeSystemAdmin(st *state, r *http.Request) error {
	if err := s.authorize(st, r, "admin"); err != nil {
		return err
	}
	if !isSiteAdmin(st, actor(r).UserID) {
		return siteAdminRequired()
	}
	return nil
}

func (s *Server) authorizeReleaseRequest(r *http.Request) (NodeUpdateSettings, error) {
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	if err := s.authorizeSystemAdmin(&s.store.state, r); err != nil {
		return NodeUpdateSettings{}, err
	}
	return s.store.state.systemSettings().NodeUpdate, nil
}

func (s *Server) nodeReleaseRoot() string {
	return filepath.Join(filepath.Dir(s.store.path), "node-releases")
}

func (s *Server) readNodeRelease(version string) (nodeRelease, error) {
	var release nodeRelease
	if !validNodeReleaseVersion(version) {
		return release, invalid("A safe release version is required.")
	}
	data, err := os.ReadFile(filepath.Join(s.nodeReleaseRoot(), version, "manifest.json"))
	if errors.Is(err, os.ErrNotExist) {
		return release, missing()
	}
	if err != nil {
		return release, err
	}
	if err := json.Unmarshal(data, &release); err != nil {
		return release, fmt.Errorf("read node release manifest: %w", err)
	}
	if release.Version != version || len(release.Artifacts) == 0 {
		return release, errors.New("invalid node release manifest")
	}
	for platform, artifact := range release.Artifacts {
		if nodeBinaryNames[platform] == "" || artifact.Filename != nodeBinaryNames[platform] ||
			artifact.Size <= 0 || artifact.Size > maxNodeBinaryBytes || !validHash(artifact.SHA256) ||
			(artifact.Signature != "" && !validEd25519Signature(artifact.Signature)) {
			return release, errors.New("invalid node release artifact metadata")
		}
	}
	return release, nil
}

func (s *Server) listNodeReleases(w http.ResponseWriter, r *http.Request) {
	settings, err := s.authorizeReleaseRequest(r)
	if err != nil {
		writeError(w, err)
		return
	}
	s.nodeReleaseMu.RLock()
	defer s.nodeReleaseMu.RUnlock()
	entries, err := os.ReadDir(s.nodeReleaseRoot())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		writeError(w, err)
		return
	}
	releases := []nodeRelease{}
	for _, entry := range entries {
		if entry.IsDir() && validNodeReleaseVersion(entry.Name()) {
			release, err := s.readNodeRelease(entry.Name())
			if err != nil {
				writeError(w, err)
				return
			}
			releases = append(releases, release)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"releases": releases, "targetVersion": settings.TargetVersion})
}

func (s *Server) stageNodeRelease() (string, error) {
	root := s.nodeReleaseRoot()
	if err := os.MkdirAll(root, 0700); err != nil {
		return "", err
	}
	return os.MkdirTemp(root, "~stage-")
}

func stageNodeArtifact(path string, data io.Reader, expected string) (nodeArtifact, error) {
	if expected != "" && !validHash(expected) {
		return nodeArtifact{}, invalid("sha256 must be a 64-digit hexadecimal digest.")
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nodeArtifact{}, err
	}
	hash := sha256.New()
	size, copyErr := io.Copy(io.MultiWriter(file, hash), io.LimitReader(data, maxNodeBinaryBytes+1))
	err = errors.Join(copyErr, file.Close())
	if err != nil {
		return nodeArtifact{}, err
	}
	if size > maxNodeBinaryBytes {
		return nodeArtifact{}, problem(413, "BODY_TOO_LARGE", "Node binary exceeds 128 MiB.")
	}
	if size == 0 {
		return nodeArtifact{}, invalid("Node binary is empty.")
	}
	checksum := hex.EncodeToString(hash.Sum(nil))
	if expected != "" && !strings.EqualFold(expected, checksum) {
		return nodeArtifact{}, problem(422, "CHECKSUM_MISMATCH", "The Node binary SHA-256 does not match.")
	}
	return nodeArtifact{Size: size, SHA256: checksum}, nil
}

func (s *Server) publishNodeRelease(stage string, release nodeRelease) (nodeRelease, error) {
	s.nodeReleaseMu.Lock()
	defer s.nodeReleaseMu.Unlock()

	dir := filepath.Join(s.nodeReleaseRoot(), release.Version)
	current, err := s.readNodeRelease(release.Version)
	existing := err == nil
	var api *apiError
	if existing {
		for platform, artifact := range release.Artifacts {
			if old, ok := current.Artifacts[platform]; ok && old != artifact {
				return nodeRelease{}, conflict("This version and platform already have a different binary.")
			}
		}
	} else if !errors.As(err, &api) || api.status != http.StatusNotFound {
		return nodeRelease{}, err
	}

	if existing {
		for platform, artifact := range current.Artifacts {
			release.Artifacts[platform] = artifact
		}
		if release.Source == "upload" {
			release.Channel, release.Commit, release.BuiltAt, release.Source = current.Channel, current.Commit, current.BuiltAt, current.Source
		}
	}
	data, err := json.Marshal(release)
	if err != nil {
		return nodeRelease{}, err
	}
	manifest := filepath.Join(stage, "manifest.json")
	if err := os.WriteFile(manifest, data, 0600); err != nil {
		return nodeRelease{}, err
	}
	if !existing {
		return release, os.Rename(stage, dir)
	}
	// The manifest is published last. Existing artifacts are immutable once visible.
	for platform, artifact := range release.Artifacts {
		if _, ok := current.Artifacts[platform]; ok {
			continue
		}
		if err := os.Rename(filepath.Join(stage, artifact.Filename), filepath.Join(dir, artifact.Filename)); err != nil {
			return nodeRelease{}, err
		}
	}
	return release, os.Rename(manifest, filepath.Join(dir, "manifest.json"))
}

func (s *Server) uploadNodeRelease(w http.ResponseWriter, r *http.Request) {
	if _, err := s.authorizeReleaseRequest(r); err != nil {
		writeError(w, err)
		return
	}
	controller := http.NewResponseController(w)
	deadline := time.Now().Add(5 * time.Minute)
	_ = controller.SetReadDeadline(deadline)
	_ = controller.SetWriteDeadline(deadline)
	r.Body = http.MaxBytesReader(w, r.Body, maxNodeBinaryBytes+(64<<10))
	if err := r.ParseMultipartForm(1 << 20); err != nil {
		var large *http.MaxBytesError
		if errors.As(err, &large) {
			writeError(w, problem(413, "BODY_TOO_LARGE", "Node binary exceeds 128 MiB."))
		} else {
			writeError(w, invalid("Send a multipart form with version, os, arch and file."))
		}
		return
	}
	defer r.MultipartForm.RemoveAll()
	version := r.FormValue("version")
	platform := r.FormValue("os") + "/" + r.FormValue("arch")
	filename := nodeBinaryNames[platform]
	file, _, err := r.FormFile("file")
	if err != nil {
		writeError(w, invalid("A binary file is required."))
		return
	}
	defer file.Close()
	if !validNodeReleaseVersion(version) || filename == "" {
		writeError(w, invalid("A safe version and supported os/arch are required."))
		return
	}
	stage, err := s.stageNodeRelease()
	if err != nil {
		writeError(w, err)
		return
	}
	defer os.RemoveAll(stage)
	artifact, err := stageNodeArtifact(filepath.Join(stage, filename), file, r.FormValue("sha256"))
	if err != nil {
		writeError(w, err)
		return
	}
	artifact.Filename = filename
	if sig := strings.ToLower(strings.TrimSpace(r.FormValue("signature"))); sig != "" {
		if !validEd25519Signature(sig) {
			writeError(w, invalid("signature must be a 128-character hex Ed25519 signature."))
			return
		}
		artifact.Signature = sig
	}
	release, err := s.publishNodeRelease(stage, nodeRelease{Version: version, Channel: nodeReleaseChannel(version), Source: "upload", Artifacts: map[string]nodeArtifact{platform: artifact}})
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"release": release})
}

func (s *Server) deleteNodeRelease(w http.ResponseWriter, r *http.Request) {
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	if err := s.authorizeSystemAdmin(&s.store.state, r); err != nil {
		writeError(w, err)
		return
	}
	version := r.PathValue("version")
	if !validNodeReleaseVersion(version) {
		writeError(w, invalid("A safe release version is required."))
		return
	}
	if strings.EqualFold(version, s.store.state.systemSettings().NodeUpdate.TargetVersion) {
		writeError(w, conflict("Select a different target version before deleting this release."))
		return
	}
	s.nodeReleaseMu.Lock()
	defer s.nodeReleaseMu.Unlock()
	if _, err := s.readNodeRelease(version); err != nil {
		writeError(w, err)
		return
	}
	if err := os.RemoveAll(filepath.Join(s.nodeReleaseRoot(), version)); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) openNodeArtifact(version, platform string) (*os.File, nodeArtifact, error) {
	release, err := s.readNodeRelease(version)
	if err != nil {
		return nil, nodeArtifact{}, err
	}
	artifact, ok := release.Artifacts[platform]
	if !ok {
		return nil, nodeArtifact{}, missing()
	}
	file, err := os.Open(filepath.Join(s.nodeReleaseRoot(), version, artifact.Filename))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nodeArtifact{}, missing()
	}
	if err != nil {
		return nil, nodeArtifact{}, err
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != artifact.Size {
		file.Close()
		return nil, nodeArtifact{}, errors.New("hosted Node binary does not match its manifest")
	}
	return file, artifact, nil
}

func (s *Server) downloadNodeRelease(w http.ResponseWriter, r *http.Request) {
	version, platform := r.PathValue("version"), r.PathValue("os")+"/"+r.PathValue("arch")
	s.store.mu.Lock()
	if err := s.authorize(&s.store.state, r, "node"); err != nil {
		s.store.mu.Unlock()
		writeError(w, err)
		return
	}
	s.nodeReleaseMu.RLock()
	file, artifact, err := s.openNodeArtifact(version, platform)
	s.nodeReleaseMu.RUnlock()
	if err == nil && r.Method == http.MethodGet {
		err = s.noteNodeDownload(r.PathValue("id"), version, platform)
	}
	s.store.mu.Unlock()
	if file != nil {
		defer file.Close()
	}
	if err != nil {
		writeError(w, err)
		return
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(5 * time.Minute))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Checksum-SHA256", artifact.SHA256)
	if artifact.Signature != "" {
		w.Header().Set("X-Signature-Ed25519", artifact.Signature)
	}
	http.ServeContent(w, r, artifact.Filename, time.Time{}, file)
}

func (s *Server) noteNodeDownload(id, version, platform string) error {
	m := s.store.state.Machines[id].Machine
	if m.UpdateStatus != "pending" || m.UpdateTargetVersion != version || m.OS+"/"+m.Arch != platform {
		return nil
	}
	next, err := cloneState(s.store.state)
	if err != nil {
		return err
	}
	next.Machines[id].Machine.UpdateStatus = "downloading"
	if err := s.store.commit(next, true); err != nil {
		slog.Error("persist Node download status", "error", err)
		return err
	}
	return nil
}
