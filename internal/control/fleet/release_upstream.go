package fleet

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
	"path"
	"strings"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/jackc/pgx/v5"
)

type Upstream struct {
	Client      *http.Client
	GitHubToken string
}

type ReleaseSource struct {
	Cached  bool   `json:"-"`
	Version string `json:"version"`
	Channel string `json:"channel"`
	URL     string `json:"sourceUrl"`
}

func (r *Repository) SyncRelease(ctx context.Context, u Upstream, input ReleaseSource, target string, authorize func(context.Context, pgx.Tx) error) (Release, contract.CommittedChanges, error) {
	source, ok := releaseURL(input.URL)
	if !ok || !validReleaseChannel(input.Channel) || input.Version != "" && !releaseVersion(input.Version) {
		return Release{}, nil, invalid("Provide a valid channel, HTTP(S) release source and optional safe version.")
	}
	if input.Version == "" && input.Channel == "pinned" {
		input.Version = target
		if input.Version == "" {
			return Release{}, nil, invalid("Select a version to sync on the pinned channel.")
		}
	}
	release, sources, err := u.resolve(ctx, source, input.Version, input.Channel, target)
	if err != nil {
		return Release{}, nil, err
	}
	if input.Cached {
		current, err := readRelease(ctx, r.artifacts, release.Version)
		if err == nil && len(current.Artifacts) == len(binaryNames) {
			return current, nil, nil
		}
		if err != nil {
			var missing *contract.Problem
			if !errors.As(err, &missing) || missing.Status != 404 {
				return Release{}, nil, err
			}
		}
	}
	var sums map[string]string
	var assets map[string]string
	for _, files := range sources {
		res, err := u.get(ctx, files["SHA256SUMS"])
		if err != nil {
			return Release{}, nil, err
		}
		if res.StatusCode == http.StatusOK {
			const maxChecksums = 64 << 10
			body := &io.LimitedReader{R: res.Body, N: maxChecksums + 1}
			sums, err = readNodeChecksums(body)
			res.Body.Close()
			if err != nil || body.N == 0 {
				return Release{}, nil, problem(502, "NODE_RELEASE_SOURCE", "Invalid SHA256SUMS from the release source.")
			}
			assets = files
			break
		}
		res.Body.Close()
		if res.StatusCode != http.StatusNotFound {
			break
		}
	}
	if assets == nil {
		return Release{}, nil, problem(502, "NODE_RELEASE_SOURCE", "The release source did not provide SHA256SUMS.")
	}
	inputs := make(map[string]ArtifactInput, len(binaryNames))
	for platform, name := range binaryNames {
		upstreamName := name
		if sums[upstreamName] == "" {
			upstreamName = "ai-builder-node-" + name
		}
		if sums[upstreamName] == "" || assets[upstreamName] == "" {
			return Release{}, nil, problem(502, "NODE_RELEASE_SOURCE", "Missing checksum or asset for "+name+".")
		}
		res, err := u.get(ctx, assets[upstreamName])
		if err != nil {
			return Release{}, nil, err
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			return Release{}, nil, problem(502, "NODE_RELEASE_SOURCE", fmt.Sprintf("The source did not provide %s (HTTP %d).", name, res.StatusCode))
		}
		inputs[platform] = ArtifactInput{Body: res.Body, SHA256: sums[upstreamName]}
	}
	return r.publishRelease(ctx, release, inputs, authorize)
}

func publicReleaseSource(u *url.URL) string {
	source := *u
	source.RawQuery, source.ForceQuery = "", false
	return source.String()
}

func releaseURL(raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	return u, err == nil && len(raw) <= 2048 && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" && u.User == nil && u.Fragment == ""
}

func validReleaseChannel(value string) bool {
	return value == "stable" || value == "dev" || value == "pinned"
}
func releaseChannel(version string) string {
	if version == "dev" || strings.HasPrefix(version, "dev-") {
		return "dev"
	}
	return "stable"
}

func problem(status int, code contract.ErrorCode, message string) error {
	return contract.NewProblem(status, code, message)
}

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

func (u Upstream) get(ctx context.Context, rawURL string) (*http.Response, error) {
	target, ok := releaseURL(rawURL)
	if !ok {
		return nil, problem(502, "NODE_RELEASE_SOURCE", "Upstream supplied an invalid asset URL.")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, err
	}
	setNodeUpstreamHeaders(req, u.GitHubToken)
	upstream := *u.Client
	upstream.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if _, ok := releaseURL(req.URL.String()); !ok {
			return errors.New("invalid release redirect URL")
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		if u.Client.CheckRedirect != nil {
			if err := u.Client.CheckRedirect(req, via); err != nil {
				return err
			}
		}
		setNodeUpstreamHeaders(req, u.GitHubToken)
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
	if token != "" && req.URL.Scheme == "https" && (host == "api.github.com" || host == "github.com") {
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

func (u Upstream) resolve(ctx context.Context, source *url.URL, version, channel, target string) (Release, []map[string]string, error) {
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
		resp, err := u.get(ctx, metadataURL.String())
		if err != nil {
			return Release{}, nil, err
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return Release{}, nil, nodeReleaseMetadataError(resp)
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, (4<<20)+1))
		resp.Body.Close()
		if err != nil || len(raw) > 4<<20 {
			return Release{}, nil, problem(502, "NODE_RELEASE_SOURCE", "Could not read release metadata within 4 MiB.")
		}
		raw = []byte(strings.TrimSpace(string(raw)))
		if len(raw) > 0 && (raw[0] == '[' || raw[0] == '{') {
			base = resp.Request.URL
			upstream, err = selectNodeRelease(raw, version, channel)
			if err != nil {
				return Release{}, nil, err
			}
			if upstream.BaseURL == "" && len(upstream.Assets) == 0 {
				base = base.ResolveReference(&url.URL{Path: "."})
			}
		} else if strings.HasSuffix(source.Path, ".json") || githubAPI {
			return Release{}, nil, problem(502, "NODE_RELEASE_SOURCE", "Release source did not return release JSON.")
		}
	}
	if !releaseVersion(upstream.Version) {
		return Release{}, nil, invalid("A version is required when syncing a directory mirror.")
	}
	if upstream.Channel == "" {
		upstream.Channel = releaseChannel(upstream.Version)
		if upstream.Prerelease {
			upstream.Channel = "dev"
		}
	}
	if upstream.Commit == "" && len(upstream.TargetCommitish) == 40 {
		if _, err := hex.DecodeString(upstream.TargetCommitish); err == nil {
			upstream.Commit = upstream.TargetCommitish
		}
	}
	release := Release{Version: upstream.Version, Channel: upstream.Channel, Commit: upstream.Commit, BuiltAt: upstream.BuiltAt, Source: publicReleaseSource(source), Artifacts: map[string]Artifact{}}
	assets := map[string]string{}
	if upstream.BaseURL != "" {
		mirror, err := base.Parse(upstream.BaseURL)
		if err != nil {
			return Release{}, nil, problem(502, "NODE_RELEASE_SOURCE", "Invalid mirror base URL.")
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
			return Release{}, nil, problem(502, "NODE_RELEASE_SOURCE", "Invalid release asset URL.")
		}
		assets[asset.Name] = u.String()
	}
	return release, []map[string]string{assets}, nil
}

func nodeMirrorAssets(base *url.URL) map[string]string {
	assets := map[string]string{"SHA256SUMS": base.JoinPath("SHA256SUMS").String()}
	for _, name := range binaryNames {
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
			candidate.Channel = releaseChannel(candidate.Version)
			if candidate.Prerelease {
				candidate.Channel = "dev"
			}
		}
		if !candidate.Draft && releaseVersion(candidate.Version) && validReleaseChannel(candidate.Channel) &&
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
		if len(fields) != 2 || !validDigest(strings.ToLower(fields[0])) {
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
