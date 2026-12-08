package agentplatform

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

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
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(10*time.Minute + 5*time.Second))
	client := &http.Client{Transport: http.DefaultTransport}
	release, sources, err := resolveNodeRelease(ctx, client, source, input.Version, input.Channel, settings.TargetVersion)
	if err != nil {
		writeError(w, err)
		return
	}

	stage, err := s.stageNodeRelease()
	if err != nil {
		writeError(w, err)
		return
	}
	defer os.RemoveAll(stage)
	if err := fetchNodeArtifacts(ctx, client, stage, &release, sources); err != nil {
		writeError(w, err)
		return
	}
	release, err = s.publishNodeRelease(stage, release)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"release": release})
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
	resp, err := client.Do(req)
	if err != nil {
		return nil, problem(502, "NODE_RELEASE_SOURCE", "Could not connect to the Node release source.")
	}
	return resp, nil
}

func resolveNodeRelease(ctx context.Context, client *http.Client, source *url.URL, version, channel, target string) (nodeRelease, []map[string]string, error) {
	upstream := upstreamNodeRelease{Version: version}
	if version == "" {
		upstream.Version = target
	}
	base := source
	// A trailing slash identifies a directory. Other URLs may serve either JSON or a directory index.
	if !strings.HasSuffix(source.Path, "/") {
		metadataURL := source
		if version != "" && source.Hostname() == "api.github.com" && strings.HasSuffix(source.Path, "/releases") {
			metadataURL = source.JoinPath("tags", version)
		}
		resp, err := getNodeUpstream(ctx, client, metadataURL.String())
		if err != nil {
			return nodeRelease{}, nil, err
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, (4<<20)+1))
		resp.Body.Close()
		if err != nil || len(raw) > 4<<20 {
			return nodeRelease{}, nil, problem(502, "NODE_RELEASE_SOURCE", "Could not read release metadata within 4 MiB.")
		}
		raw = []byte(strings.TrimSpace(string(raw)))
		if resp.StatusCode == http.StatusOK && len(raw) > 0 && (raw[0] == '[' || raw[0] == '{') {
			base = resp.Request.URL
			upstream, err = selectNodeRelease(raw, version, channel)
			if err != nil {
				return nodeRelease{}, nil, err
			}
			if upstream.BaseURL == "" && len(upstream.Assets) == 0 {
				base = base.ResolveReference(&url.URL{Path: "."})
			}
		} else if strings.HasSuffix(source.Path, ".json") || source.Hostname() == "api.github.com" || resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusForbidden {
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
