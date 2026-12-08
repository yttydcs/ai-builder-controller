package agentplatform

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

const nodeReleaseSyncTimeout = 10 * time.Minute

type upstreamNodeAsset struct {
	Name        string `json:"name"`
	URL         string `json:"url"`
	DownloadURL string `json:"browser_download_url"`
}

type upstreamNodeRelease struct {
	Version         string              `json:"version"`
	Tag             string              `json:"tag_name"`
	Draft           bool                `json:"draft"`
	Prerelease      bool                `json:"prerelease"`
	Channel         string              `json:"channel"`
	Commit          string              `json:"commit"`
	TargetCommitish string              `json:"target_commitish"`
	BuiltAt         string              `json:"builtAt"`
	BaseURL         string              `json:"baseUrl"`
	Assets          []upstreamNodeAsset `json:"assets"`
}

func (s *Server) syncNodeRelease(w http.ResponseWriter, r *http.Request) {
	settings, err := s.authorizeReleaseRequest(r)
	if err != nil {
		writeError(w, err)
		return
	}
	var input struct {
		Version   string `json:"version"`
		Channel   string `json:"channel"`
		SourceURL string `json:"sourceUrl"`
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		writeError(w, invalid("Unable to read sync request body (maximum 1 MiB)."))
		return
	}
	if len(raw) != 0 {
		if err := decodeBody(raw, &input); err != nil {
			writeError(w, err)
			return
		}
	}
	if input.Channel == "" {
		input.Channel = settings.Channel
	}
	if input.SourceURL == "" {
		input.SourceURL = settings.ReleaseSourceURL
	}
	if input.Version == "" && input.Channel == "pinned" {
		input.Version = settings.TargetVersion
		if input.Version == "" {
			writeError(w, invalid("Select a version to sync on the pinned channel."))
			return
		}
	}
	source, ok := releaseURL(input.SourceURL)
	if !ok || !validNodeChannel(input.Channel) || input.Version != "" && !validNodeReleaseVersion(input.Version) {
		writeError(w, invalid("Provide a valid channel, HTTP(S) release source and optional safe version."))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), nodeReleaseSyncTimeout)
	defer cancel()
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(nodeReleaseSyncTimeout + 5*time.Second))
	client := &http.Client{}
	release, sources, err := resolveNodeRelease(ctx, client, source, input.Version, input.Channel, settings.TargetVersion)
	if err != nil {
		writeError(w, err)
		return
	}

	release, err = s.syncResolvedNodeRelease(ctx, client, release, sources)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"release": release})
}

func (s *Server) syncResolvedNodeRelease(ctx context.Context, client *http.Client, release nodeRelease, sources []map[string]string) (nodeRelease, error) {
	stage, err := s.stageNodeRelease()
	if err != nil {
		return nodeRelease{}, err
	}
	defer os.RemoveAll(stage)
	if err := fetchNodeArtifacts(ctx, client, stage, &release, sources); err != nil {
		return nodeRelease{}, err
	}
	return s.publishNodeRelease(stage, release)
}

func (s *Server) startNodeReleaseChecker() {
	s.nodeReleaseWG.Go(func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-ticker.C:
				if err := s.checkAndSyncNodeRelease(s.ctx); err != nil {
					slog.Error("persist Node release check", "error", err)
				}
			}
		}
	})
}

func (s *Server) checkAndSyncNodeRelease(ctx context.Context) error {
	s.store.mu.Lock()
	snapshot := s.store.state.systemSettings()
	s.store.mu.Unlock()
	settings := snapshot.NodeUpdate
	if ctx.Err() != nil || !settings.AutoCheck || settings.ReleaseSourceURL == "" ||
		settings.LastCheckedAt != nil && s.now().Sub(*settings.LastCheckedAt) < time.Duration(settings.CheckIntervalMinutes)*time.Minute {
		return nil
	}

	checkCtx, cancel := context.WithTimeout(ctx, nodeReleaseSyncTimeout)
	defer cancel()
	release, checkErr := s.checkUpstreamNodeRelease(checkCtx, settings)

	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	current := s.store.state.systemSettings()
	// Keep results and automatic target changes tied to the settings that started the check.
	if ctx.Err() != nil || current.Version != snapshot.Version {
		return nil
	}
	now := s.now().UTC()
	update := &current.NodeUpdate
	update.LastCheckedAt = &now
	setTarget := update.AutoSetTarget && update.Channel != "pinned" && update.TargetVersion != release.Version
	if checkErr == nil && setTarget {
		// The release may have been deleted while the check was outside the state lock.
		_, checkErr = s.cachedNodeRelease(release.Version)
	}
	if checkErr != nil {
		update.LastCheckError, _ = truncateRunes(checkErr.Error(), 512)
	} else {
		update.LastCheckError = ""
		update.LatestAvailableVersion = release.Version
		if setTarget {
			update.TargetVersion = release.Version
			current.Version++
			current.UpdatedAt = now
		}
	}
	next := s.store.state
	next.SystemSettings = &current
	encoded, err := json.Marshal(next)
	if err != nil {
		return err
	}
	return s.store.save(next, encoded)
}

func (s *Server) checkUpstreamNodeRelease(ctx context.Context, settings NodeUpdateSettings) (nodeRelease, error) {
	source, ok := releaseURL(settings.ReleaseSourceURL)
	if !ok {
		return nodeRelease{}, invalid("An HTTP(S) release source is required.")
	}
	version := ""
	if settings.Channel == "pinned" {
		version = settings.TargetVersion
		if version == "" {
			return nodeRelease{}, invalid("Select a version to sync on the pinned channel.")
		}
	}
	client := &http.Client{}
	release, sources, err := resolveNodeRelease(ctx, client, source, version, settings.Channel, version)
	if err != nil {
		return nodeRelease{}, err
	}
	cached, err := s.cachedNodeRelease(release.Version)
	if err == nil {
		return cached, nil
	}
	var api *apiError
	if !errors.As(err, &api) || api.status != http.StatusNotFound {
		return nodeRelease{}, err
	}
	return s.syncResolvedNodeRelease(ctx, client, release, sources)
}

func (s *Server) cachedNodeRelease(version string) (nodeRelease, error) {
	s.nodeReleaseMu.RLock()
	defer s.nodeReleaseMu.RUnlock()
	return s.readNodeRelease(version)
}

func getNodeUpstream(ctx context.Context, client *http.Client, rawURL string) (*http.Response, error) {
	u, ok := releaseURL(rawURL)
	if !ok {
		return nil, problem(502, "NODE_RELEASE_SOURCE", "Upstream supplied an invalid asset URL.")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	token := strings.TrimSpace(os.Getenv("AI_BUILDER_GITHUB_TOKEN"))
	if token == "" {
		token = strings.TrimSpace(os.Getenv("GITHUB_TOKEN"))
	}
	setNodeUpstreamHeaders(req, token)
	upstream := *client
	upstream.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if client.CheckRedirect != nil {
			if err := client.CheckRedirect(req, via); err != nil {
				return err
			}
		} else if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		setNodeUpstreamHeaders(req, token)
		return nil
	}
	resp, err := upstream.Do(req)
	if err != nil {
		return nil, problem(502, "NODE_RELEASE_SOURCE", "Could not connect to the Node release source.")
	}
	return resp, nil
}

func setNodeUpstreamHeaders(req *http.Request, token string) {
	host := strings.ToLower(req.URL.Hostname())
	req.Header.Set("User-Agent", "ai-builder-controller")
	req.Header.Del("Accept")
	if host == "api.github.com" {
		req.Header.Set("Accept", "application/vnd.github+json")
	}
	// net/http can forward Authorization to subdomains on redirects.
	req.Header.Del("Authorization")
	if token != "" && (host == "api.github.com" || host == "github.com") {
		req.Header.Set("Authorization", "Bearer "+token)
	}
}

func nodeReleaseMetadataError(resp *http.Response) error {
	switch {
	case resp.StatusCode == http.StatusForbidden && resp.Header.Get("X-RateLimit-Remaining") == "0":
		return problem(502, "NODE_RELEASE_SOURCE", "GitHub API rate limit exceeded (HTTP 403); configure GITHUB_TOKEN or use a mirror URL.")
	case resp.StatusCode == http.StatusNotFound:
		return problem(502, "NODE_RELEASE_SOURCE", "Release or repository not found at release source (HTTP 404).")
	default:
		return problem(502, "NODE_RELEASE_SOURCE", fmt.Sprintf("Release source returned HTTP %d.", resp.StatusCode))
	}
}

func resolveNodeRelease(ctx context.Context, client *http.Client, source *url.URL, version, channel, target string) (nodeRelease, []map[string]string, error) {
	upstream := upstreamNodeRelease{Version: version}
	if version == "" {
		upstream.Version = target
	}
	base := source
	githubAPI := strings.EqualFold(source.Hostname(), "api.github.com")
	// A trailing slash identifies a directory. Other URLs may serve either JSON or a directory index.
	if githubAPI || !strings.HasSuffix(source.Path, "/") {
		metadataURL := source
		if version != "" && githubAPI && strings.HasSuffix(strings.TrimSuffix(source.Path, "/"), "/releases") {
			metadataURL = source.JoinPath("tags", version)
		}
		resp, err := getNodeUpstream(ctx, client, metadataURL.String())
		if err != nil {
			return nodeRelease{}, nil, err
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return nodeRelease{}, nil, nodeReleaseMetadataError(resp)
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, (4<<20)+1))
		resp.Body.Close()
		if err != nil || len(raw) > 4<<20 {
			return nodeRelease{}, nil, problem(502, "NODE_RELEASE_SOURCE", "Could not read release metadata within 4 MiB.")
		}
		raw = []byte(strings.TrimSpace(string(raw)))
		if len(raw) > 0 && (raw[0] == '[' || raw[0] == '{') {
			base = resp.Request.URL
			upstream, err = selectNodeRelease(raw, version, channel)
			if err != nil {
				return nodeRelease{}, nil, err
			}
			if upstream.BaseURL == "" && len(upstream.Assets) == 0 {
				base = base.ResolveReference(&url.URL{Path: "."})
			}
		} else if strings.HasSuffix(source.Path, ".json") || githubAPI {
			return nodeRelease{}, nil, problem(502, "NODE_RELEASE_SOURCE", "Release source did not return release JSON.")
		}
	}
	if !validNodeReleaseVersion(upstream.Version) {
		return nodeRelease{}, nil, invalid("A version is required when syncing a directory mirror.")
	}
	if upstream.Channel == "" {
		upstream.Channel = nodeReleaseChannel(upstream.Version)
		if upstream.Prerelease {
			upstream.Channel = "dev"
		}
	}
	if upstream.Commit == "" && len(upstream.TargetCommitish) == 40 {
		if _, err := hex.DecodeString(upstream.TargetCommitish); err == nil {
			upstream.Commit = upstream.TargetCommitish
		}
	}
	release := nodeRelease{Version: upstream.Version, Channel: upstream.Channel, Commit: upstream.Commit, BuiltAt: upstream.BuiltAt, Source: source.Redacted(), Artifacts: map[string]nodeArtifact{}}
	assets := map[string]string{}
	if upstream.BaseURL != "" {
		mirror, err := base.Parse(upstream.BaseURL)
		if err != nil {
			return nodeRelease{}, nil, problem(502, "NODE_RELEASE_SOURCE", "Invalid mirror base URL.")
		}
		base = mirror
	}
	if len(upstream.Assets) == 0 {
		direct := nodeMirrorAssets(base)
		if path.Base(base.Path) != release.Version && upstream.BaseURL == "" {
			return release, []map[string]string{nodeMirrorAssets(base.JoinPath(release.Version)), direct}, nil
		}
		return release, []map[string]string{direct}, nil
	}
	for _, asset := range upstream.Assets {
		if asset.DownloadURL == "" {
			asset.DownloadURL = asset.URL
		}
		u, err := base.Parse(asset.DownloadURL)
		if err != nil || asset.DownloadURL == "" {
			return nodeRelease{}, nil, problem(502, "NODE_RELEASE_SOURCE", "Invalid release asset URL.")
		}
		assets[asset.Name] = u.String()
	}
	return release, []map[string]string{assets}, nil
}

func nodeMirrorAssets(base *url.URL) map[string]string {
	assets := map[string]string{"SHA256SUMS": base.JoinPath("SHA256SUMS").String()}
	for _, name := range nodeBinaryNames {
		assets[name] = base.JoinPath(name).String()
		fullName := "ai-builder-node-" + name
		assets[fullName] = base.JoinPath(fullName).String()
	}
	return assets
}

func selectNodeRelease(raw []byte, version, channel string) (upstreamNodeRelease, error) {
	var candidates []upstreamNodeRelease
	if raw[0] == '[' {
		if err := json.Unmarshal(raw, &candidates); err != nil {
			return upstreamNodeRelease{}, problem(502, "NODE_RELEASE_SOURCE", "Invalid release list JSON.")
		}
	} else {
		var candidate upstreamNodeRelease
		if err := json.Unmarshal(raw, &candidate); err != nil {
			return upstreamNodeRelease{}, problem(502, "NODE_RELEASE_SOURCE", "Invalid release JSON.")
		}
		candidates = append(candidates, candidate)
	}
	for _, candidate := range candidates {
		if candidate.Version == "" {
			candidate.Version = candidate.Tag
		}
		if candidate.Channel == "" {
			candidate.Channel = nodeReleaseChannel(candidate.Version)
			if candidate.Prerelease {
				candidate.Channel = "dev"
			}
		}
		if !candidate.Draft && validNodeReleaseVersion(candidate.Version) && validNodeChannel(candidate.Channel) &&
			(version == candidate.Version || version == "" && candidate.Channel == channel) {
			return candidate, nil
		}
	}
	return upstreamNodeRelease{}, problem(404, "NODE_RELEASE_NOT_FOUND", "The release source has no matching version or channel.")
}

func readNodeChecksums(body io.Reader) (map[string]string, error) {
	checksums := map[string]string{}
	scanner := bufio.NewScanner(body)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 {
			continue
		}
		if len(fields) != 2 || !validHash(strings.ToLower(fields[0])) {
			return nil, errors.New("invalid SHA256SUMS line")
		}
		name := strings.TrimPrefix(fields[1], "*")
		checksum := strings.ToLower(fields[0])
		if previous, ok := checksums[name]; ok && previous != checksum {
			return nil, errors.New("conflicting SHA256SUMS entries")
		}
		checksums[name] = checksum
	}
	return checksums, scanner.Err()
}

func fetchNodeArtifacts(ctx context.Context, client *http.Client, stage string, release *nodeRelease, sources []map[string]string) error {
	for _, assets := range sources {
		resp, err := getNodeUpstream(ctx, client, assets["SHA256SUMS"])
		if err != nil {
			return err
		}
		if resp.StatusCode == http.StatusOK {
			defer resp.Body.Close()
			return verifyNodeArtifacts(ctx, client, stage, release, assets, resp.Body)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			break
		}
	}
	return problem(502, "NODE_RELEASE_SOURCE", "The release source did not provide SHA256SUMS.")
}

func verifyNodeArtifacts(ctx context.Context, client *http.Client, stage string, release *nodeRelease, assets map[string]string, sums io.Reader) error {
	const maxChecksums = 64 << 10
	body := &io.LimitedReader{R: sums, N: maxChecksums + 1}
	checksums, err := readNodeChecksums(body)
	if err != nil || body.N == 0 {
		return problem(502, "NODE_RELEASE_SOURCE", "Invalid SHA256SUMS from the release source.")
	}
	for platform, filename := range nodeBinaryNames {
		upstreamName := filename
		if checksums[upstreamName] == "" {
			upstreamName = "ai-builder-node-" + filename
		}
		expected := checksums[upstreamName]
		if expected == "" {
			return problem(502, "NODE_RELEASE_SOURCE", "Missing checksum for "+filename+".")
		}
		artifact, err := fetchNodeArtifact(ctx, client, stage, filename, assets[upstreamName], expected)
		if err != nil {
			return err
		}
		release.Artifacts[platform] = artifact
	}
	return nil
}

func fetchNodeArtifact(ctx context.Context, client *http.Client, stage, filename, rawURL, expected string) (nodeArtifact, error) {
	resp, err := getNodeUpstream(ctx, client, rawURL)
	if err != nil {
		return nodeArtifact{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nodeArtifact{}, problem(502, "NODE_RELEASE_SOURCE", fmt.Sprintf("The release source did not provide %s (HTTP %d).", filename, resp.StatusCode))
	}
	artifact, err := stageNodeArtifact(filepath.Join(stage, filename), resp.Body, expected)
	artifact.Filename = filename
	return artifact, err
}
