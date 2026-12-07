package agentplatform

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

//go:embed official_skills/manifest.json official_skills/skills/kb-curator/SKILL.md
var embeddedOfficialSkillsFS embed.FS

const (
	DefaultOfficialSkillsRepo          = "https://github.com/yttydcs/ai-builder-skills"
	DefaultOfficialSkillsBranch        = "main"
	DefaultOfficialSkillsCheckInterval = 6 * time.Hour
	maxOfficialManifestBytes           = 256 << 10
	maxOfficialSkillsCount             = 64
)

type OfficialSkillMeta struct {
	Key           string     `json:"key"`
	Repo          string     `json:"repo"`
	Branch        string     `json:"branch"`
	Path          string     `json:"path"`
	Protected     bool       `json:"protected"`
	AutoUpdate    bool       `json:"autoUpdate"`
	SyncToNode    bool       `json:"syncToNode"`
	SyncedHash    string     `json:"syncedHash,omitempty"`
	AvailableHash string     `json:"availableHash,omitempty"`
	LastCheckedAt *time.Time `json:"lastCheckedAt,omitempty"`
	LastSyncedAt  *time.Time `json:"lastSyncedAt,omitempty"`
	LastError     string     `json:"lastError,omitempty"`
}

func cloneOfficialSkillMeta(src *OfficialSkillMeta) *OfficialSkillMeta {
	if src == nil {
		return nil
	}
	cp := *src
	if src.LastCheckedAt != nil {
		t := *src.LastCheckedAt
		cp.LastCheckedAt = &t
	}
	if src.LastSyncedAt != nil {
		t := *src.LastSyncedAt
		cp.LastSyncedAt = &t
	}
	return &cp
}

func officialSkillDTO(record personalResource) map[string]any {
	meta := record.OfficialSkill
	if meta == nil {
		return nil
	}
	locallyModified := meta.SyncedHash != "" && record.Hash != "" && record.Hash != meta.SyncedHash
	updateAvailable := meta.AvailableHash != "" && meta.AvailableHash != record.Hash
	out := map[string]any{
		"key":             meta.Key,
		"repo":            meta.Repo,
		"branch":          meta.Branch,
		"path":            meta.Path,
		"protected":       meta.Protected,
		"autoUpdate":      meta.AutoUpdate,
		"syncToNode":      meta.SyncToNode,
		"locallyModified": locallyModified,
		"updateAvailable": updateAvailable,
	}
	if meta.LastCheckedAt != nil {
		out["lastCheckedAt"] = meta.LastCheckedAt
	}
	if meta.LastSyncedAt != nil {
		out["lastSyncedAt"] = meta.LastSyncedAt
	}
	if meta.LastError != "" {
		out["lastError"] = meta.LastError
	}
	return out
}

func officialSkillEnabledForNode(st *state, rec personalResource, machineID string) bool {
	if rec.OfficialSkill == nil {
		return true
	}
	if !rec.OfficialSkill.SyncToNode {
		return false
	}
	if machineID == "" || st == nil {
		return true
	}
	syncRec := st.ConfigurationSync[rec.ID]
	if syncRec == nil {
		return true
	}
	if !syncRec.Policy.AutoSync {
		return false
	}
	if syncRec.Policy.Scope == "machines" {
		return slices.Contains(syncRec.Policy.MachineIDs, machineID)
	}
	if syncRec.Policy.Scope == "harnesses" {
		for _, target := range syncRec.Policy.Harnesses {
			if target.MachineID == machineID {
				return true
			}
		}
		return false
	}
	return true
}

type officialSkillManifest struct {
	Version int                         `json:"version"`
	Skills  []officialSkillManifestItem `json:"skills"`
}

type officialSkillManifestItem struct {
	Key               string   `json:"key"`
	Slug              string   `json:"slug"`
	Name              string   `json:"name"`
	Description       string   `json:"description"`
	Path              string   `json:"path"`
	Files             []string `json:"files"`
	AutoInstall       bool     `json:"autoInstall"`
	DefaultSyncToNode *bool    `json:"defaultSyncToNode,omitempty"`
}

type officialSkillSnapshot struct {
	Key               string
	Slug              string
	Name              string
	Description       string
	Path              string
	AutoInstall       bool
	DefaultSyncToNode bool
	SkillBundle       bool
	SkillFiles        []SkillFileSummary
	BlobBytes         []byte
	Hash              string
}

type officialSkillsRuntime struct {
	enabled    bool
	repo       string
	branch     string
	rawBase    string
	interval   time.Duration
	httpClient *http.Client

	mu       sync.Mutex
	embedded []officialSkillSnapshot
	cached   []officialSkillSnapshot

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func deriveOfficialSkillsRawBase(repoURL, branch, override string) string {
	if trimmed := strings.TrimSpace(override); trimmed != "" {
		return strings.TrimRight(trimmed, "/")
	}
	parsed, err := url.Parse(strings.TrimSpace(repoURL))
	if err != nil || parsed.Host == "" {
		return ""
	}
	if strings.EqualFold(parsed.Host, "github.com") {
		parts := strings.Split(strings.Trim(parsed.Path, "/"), "/")
		if len(parts) >= 2 {
			owner := parts[0]
			repo := strings.TrimSuffix(parts[1], ".git")
			if owner != "" && repo != "" {
				return fmt.Sprintf("https://raw.githubusercontent.com/%s/%s/%s", owner, repo, url.PathEscape(branch))
			}
		}
	}
	return strings.TrimRight(strings.TrimSpace(repoURL), "/")
}

func (s *Server) initOfficialSkills(cfg Config) error {
	repo := strings.TrimSpace(cfg.OfficialSkillsRepo)
	branch := strings.TrimSpace(cfg.OfficialSkillsBranch)
	if branch == "" {
		branch = DefaultOfficialSkillsBranch
	}
	ctx, cancel := context.WithCancel(context.Background())
	rt := &officialSkillsRuntime{
		enabled:    repo != "" && !strings.EqualFold(repo, "off") && !strings.EqualFold(repo, "disabled"),
		repo:       repo,
		branch:     branch,
		rawBase:    deriveOfficialSkillsRawBase(repo, branch, cfg.OfficialSkillsRawBase),
		interval:   cfg.OfficialSkillsCheckInterval,
		httpClient: &http.Client{Timeout: 15 * time.Second},
		ctx:        ctx,
		cancel:     cancel,
	}
	if rt.enabled {
		snaps, err := loadEmbeddedOfficialSnapshots()
		if err != nil {
			cancel()
			return fmt.Errorf("load embedded official skills: %w", err)
		}
		rt.embedded = snaps
	}
	s.officialSkills = rt
	return nil
}

func (s *Server) saveControlStateLocked() error {
	encoded, err := json.Marshal(s.store.state)
	if err != nil {
		return err
	}
	return s.store.save(s.store.state, encoded)
}

func (s *Server) officialSkillsEnabled() bool {
	return s.officialSkills != nil && s.officialSkills.enabled
}

func (s *Server) startOfficialSkillsChecker() {
	if !s.officialSkillsEnabled() || s.officialSkills.interval <= 0 || s.officialSkills.rawBase == "" {
		return
	}
	s.officialSkills.wg.Add(1)
	go func() {
		defer s.officialSkills.wg.Done()
		// Non-blocking initial check shortly after boot.
		select {
		case <-time.After(15 * time.Second):
			_, _, _ = s.checkOfficialSkills(s.officialSkills.ctx, "")
		case <-s.officialSkills.ctx.Done():
			return
		}
		ticker := time.NewTicker(s.officialSkills.interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				_, _, _ = s.checkOfficialSkills(s.officialSkills.ctx, "")
			case <-s.officialSkills.ctx.Done():
				return
			}
		}
	}()
}

func (s *Server) stopOfficialSkillsChecker() {
	if s.officialSkills == nil {
		return
	}
	s.officialSkills.cancel()
	s.officialSkills.wg.Wait()
}

func buildOfficialSnapshot(item officialSkillManifestItem, readFile func(rel string) ([]byte, error)) (officialSkillSnapshot, error) {
	key := strings.TrimSpace(item.Key)
	if key == "" || len(key) > 96 || !label(key, 96) {
		return officialSkillSnapshot{}, fmt.Errorf("invalid official skill key %q", item.Key)
	}
	slug := normalizeCloudSkillSlugCandidate(item.Slug)
	if !validCloudSkillSlug(slug) {
		return officialSkillSnapshot{}, fmt.Errorf("invalid official skill slug %q", item.Slug)
	}
	relDir := path.Clean(strings.Trim(strings.TrimSpace(item.Path), "/"))
	if relDir == "" || relDir == "." || strings.HasPrefix(relDir, "..") || strings.ContainsRune(relDir, '\\') {
		return officialSkillSnapshot{}, fmt.Errorf("invalid official skill path %q", item.Path)
	}
	files := item.Files
	if len(files) == 0 {
		files = []string{"SKILL.md"}
	}
	if len(files) > maxCloudSkillFiles {
		return officialSkillSnapshot{}, fmt.Errorf("too many files in official skill %q", slug)
	}
	var entries []SkillFileEntry
	var total int64
	hasEntry := false
	for _, rawRel := range files {
		rel := strings.TrimSpace(rawRel)
		if strings.EqualFold(rel, "skill.md") {
			rel = "SKILL.md"
		}
		if !validCloudSkillFilePath(rel) {
			return officialSkillSnapshot{}, fmt.Errorf("invalid file path %q in official skill %q", rawRel, slug)
		}
		data, err := readFile(path.Join(relDir, rel))
		if err != nil {
			return officialSkillSnapshot{}, err
		}
		total += int64(len(data))
		if total > maxCloudSkillBundleBytes {
			return officialSkillSnapshot{}, fmt.Errorf("official skill %q exceeds bundle size limit", slug)
		}
		if rel == "SKILL.md" {
			hasEntry = true
			normalized := strings.ReplaceAll(string(data), "\r\n", "\n")
			data = []byte(normalized)
		}
		entries = append(entries, SkillFileEntry{
			Path:   rel,
			Size:   int64(len(data)),
			SHA256: digest(data),
			IsText: true,
			raw:    data,
		})
	}
	if !hasEntry {
		return officialSkillSnapshot{}, fmt.Errorf("official skill %q missing SKILL.md", slug)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })

	var entryMarkdown string
	for _, e := range entries {
		if e.Path == "SKILL.md" {
			entryMarkdown = string(e.raw)
			break
		}
	}
	_, fmDesc, _ := parseSkillFrontmatter(entryMarkdown)
	desc := strings.TrimSpace(item.Description)
	if desc == "" {
		desc = fmDesc
	}
	name := strings.TrimSpace(item.Name)
	if name == "" {
		name = slug
	}
	// Ensure frontmatter aligns with slug/desc cleanly.
	syncedMD := ensureSkillFrontmatter(entryMarkdown, slug, desc)
	for i := range entries {
		if entries[i].Path == "SKILL.md" {
			entries[i].raw = []byte(syncedMD)
			entries[i].Size = int64(len(entries[i].raw))
			entries[i].SHA256 = digest(entries[i].raw)
		}
	}

	useBundle := len(entries) > 1 || (len(entries) == 1 && (entries[0].Path != "SKILL.md" || entries[0].Executable || !entries[0].IsText))
	var blobBytes []byte
	var err error
	if useBundle {
		blobBytes, err = buildDeterministicSkillTarGz(entries)
		if err != nil {
			return officialSkillSnapshot{}, err
		}
	} else {
		blobBytes = entries[0].raw
	}

	summaries := make([]SkillFileSummary, len(entries))
	for i, e := range entries {
		summaries[i] = SkillFileSummary{Path: e.Path, Size: e.Size, SHA256: e.SHA256, Executable: e.Executable, IsText: e.IsText}
	}
	defaultSync := true
	if item.DefaultSyncToNode != nil {
		defaultSync = *item.DefaultSyncToNode
	}
	return officialSkillSnapshot{
		Key:               key,
		Slug:              slug,
		Name:              name,
		Description:       desc,
		Path:              relDir,
		AutoInstall:       item.AutoInstall,
		DefaultSyncToNode: defaultSync,
		SkillBundle:       useBundle,
		SkillFiles:        summaries,
		BlobBytes:         blobBytes,
		Hash:              digest(blobBytes),
	}, nil
}

func loadEmbeddedOfficialSnapshots() ([]officialSkillSnapshot, error) {
	rawManifest, err := embeddedOfficialSkillsFS.ReadFile("official_skills/manifest.json")
	if err != nil {
		return nil, err
	}
	var manifest officialSkillManifest
	if err := json.Unmarshal(rawManifest, &manifest); err != nil {
		return nil, err
	}
	if manifest.Version != 1 || len(manifest.Skills) == 0 || len(manifest.Skills) > maxOfficialSkillsCount {
		return nil, errors.New("invalid embedded official skills manifest")
	}
	out := make([]officialSkillSnapshot, 0, len(manifest.Skills))
	for _, item := range manifest.Skills {
		snap, err := buildOfficialSnapshot(item, func(rel string) ([]byte, error) {
			return embeddedOfficialSkillsFS.ReadFile(path.Join("official_skills", rel))
		})
		if err != nil {
			return nil, err
		}
		out = append(out, snap)
	}
	return out, nil
}

func (rt *officialSkillsRuntime) fetchUpstreamSnapshots(ctx context.Context) ([]officialSkillSnapshot, error) {
	if rt.rawBase == "" {
		return nil, errors.New("official skills raw base URL is not configured")
	}
	fetch := func(rel string, maxBytes int64) ([]byte, error) {
		target := rt.rawBase + "/" + strings.TrimLeft(rel, "/")
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "ai-builder-controller/official-skills")
		resp, err := rt.httpClient.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("upstream returned HTTP %d for %s", resp.StatusCode, rel)
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
		if err != nil {
			return nil, err
		}
		if int64(len(data)) > maxBytes {
			return nil, fmt.Errorf("upstream file %s exceeds size limit", rel)
		}
		return data, nil
	}

	rawManifest, err := fetch("manifest.json", maxOfficialManifestBytes)
	if err != nil {
		return nil, err
	}
	var manifest officialSkillManifest
	if err := json.Unmarshal(rawManifest, &manifest); err != nil {
		return nil, fmt.Errorf("parse official manifest: %w", err)
	}
	if manifest.Version != 1 || len(manifest.Skills) == 0 || len(manifest.Skills) > maxOfficialSkillsCount {
		return nil, errors.New("unsupported official skills manifest version or size")
	}
	seenKeys := map[string]bool{}
	seenSlugs := map[string]bool{}
	out := make([]officialSkillSnapshot, 0, len(manifest.Skills))
	for _, item := range manifest.Skills {
		snap, err := buildOfficialSnapshot(item, func(rel string) ([]byte, error) {
			return fetch(rel, maxCloudSkillBundleBytes)
		})
		if err != nil {
			return nil, err
		}
		if seenKeys[snap.Key] || seenSlugs[snap.Slug] {
			return nil, fmt.Errorf("duplicate official skill key/slug in manifest: %s", snap.Slug)
		}
		seenKeys[snap.Key] = true
		seenSlugs[snap.Slug] = true
		out = append(out, snap)
	}
	rt.mu.Lock()
	rt.cached = out
	rt.mu.Unlock()
	return out, nil
}

func (rt *officialSkillsRuntime) activeSnapshots() []officialSkillSnapshot {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if len(rt.cached) > 0 {
		return slices.Clone(rt.cached)
	}
	return slices.Clone(rt.embedded)
}

func (s *Server) ensureOfficialSkills(userID string) error {
	if !s.officialSkillsEnabled() || !safeID(userID) {
		return nil
	}
	snaps := s.officialSkills.activeSnapshots()
	autoSnaps := make([]officialSkillSnapshot, 0, len(snaps))
	for _, snap := range snaps {
		if snap.AutoInstall {
			autoSnaps = append(autoSnaps, snap)
		}
	}
	if len(autoSnaps) == 0 {
		return nil
	}

	// Fast path without acquiring s.store.mu when already provisioned.
	s.resources.mu.Lock()
	missingAny := false
	for _, snap := range autoSnaps {
		found := false
		for _, rec := range s.resources.state.Records {
			if rec.OwnerID == userID && rec.ProjectID == "" && rec.OfficialSkill != nil && rec.OfficialSkill.Key == snap.Key {
				found = true
				break
			}
		}
		if !found {
			missingAny = true
			break
		}
	}
	s.resources.mu.Unlock()
	if !missingAny {
		return nil
	}

	// Lock order: store.mu -> resources.mu.
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	st := &s.store.state

	s.resources.mu.Lock()
	next := cloneAccountResources(s.resources.state)
	next.SeededIntegrations = cloneSeededIntegrations(s.resources.state.SeededIntegrations)
	next.ConfigVariables = cloneConfigVariables(s.resources.state.ConfigVariables)
	next.ModelPins = make(map[string]modelPinPreferences, len(s.resources.state.ModelPins))
	for owner, pins := range s.resources.state.ModelPins {
		next.ModelPins[owner] = pins
	}

	now := s.now().UTC()
	changedResources := false
	var createdBlobs []string
	var initPolicies []personalResource

	for _, snap := range autoSnaps {
		already := false
		var adoptID string
		for id, rec := range next.Records {
			if rec.OwnerID != userID || rec.ProjectID != "" || !isCloudSkillRecord(rec) {
				continue
			}
			if rec.OfficialSkill != nil && rec.OfficialSkill.Key == snap.Key {
				already = true
				break
			}
			slug, _, _ := inferRecordSkillMeta(rec, nil)
			if slug == snap.Slug && adoptID == "" {
				adoptID = id
			}
		}
		if already {
			continue
		}
		if adoptID != "" {
			rec := next.Records[adoptID]
			meta := &OfficialSkillMeta{
				Key:          snap.Key,
				Repo:         s.officialSkills.repo,
				Branch:       s.officialSkills.branch,
				Path:         snap.Path,
				Protected:    true,
				AutoUpdate:   true,
				SyncToNode:   snap.DefaultSyncToNode,
				SyncedHash:   rec.Hash,
				LastSyncedAt: &now,
			}
			if rec.Hash != snap.Hash {
				meta.AvailableHash = snap.Hash
			}
			rec.OfficialSkill = meta
			next.Records[adoptID] = rec
			changedResources = true
			if configurationSyncSupported(rec) && st.ConfigurationSync[rec.ID] == nil {
				initPolicies = append(initPolicies, rec)
			}
			continue
		}

		id, err := newID("resource_")
		if err != nil {
			s.resources.mu.Unlock()
			for _, b := range createdBlobs {
				s.resources.removeUnreferenced(b)
			}
			return err
		}
		blobID, err := newID("blob_")
		if err != nil {
			s.resources.mu.Unlock()
			for _, b := range createdBlobs {
				s.resources.removeUnreferenced(b)
			}
			return err
		}
		if err := s.resources.writeBlob(blobID, snap.BlobBytes); err != nil {
			s.resources.mu.Unlock()
			for _, b := range createdBlobs {
				s.resources.removeUnreferenced(b)
			}
			return err
		}
		createdBlobs = append(createdBlobs, blobID)
		rec := personalResource{
			ID:          id,
			OwnerID:     userID,
			Name:        snap.Name,
			Kind:        "skill",
			Category:    "skill",
			Filename:    "SKILL.md",
			SkillSlug:   snap.Slug,
			Description: snap.Description,
			SkillBundle: snap.SkillBundle,
			SkillFiles:  slices.Clone(snap.SkillFiles),
			Size:        int64(len(snap.BlobBytes)),
			CreatedAt:   now,
			UpdatedAt:   now,
			Version:     1,
			BlobID:      blobID,
			Hash:        snap.Hash,
			OfficialSkill: &OfficialSkillMeta{
				Key:          snap.Key,
				Repo:         s.officialSkills.repo,
				Branch:       s.officialSkills.branch,
				Path:         snap.Path,
				Protected:    true,
				AutoUpdate:   true,
				SyncToNode:   snap.DefaultSyncToNode,
				SyncedHash:   snap.Hash,
				LastSyncedAt: &now,
			},
		}
		next.Records[id] = rec
		changedResources = true
		if configurationSyncSupported(rec) {
			initPolicies = append(initPolicies, rec)
		}
	}

	if changedResources {
		if err := s.resources.save(next); err != nil {
			s.resources.mu.Unlock()
			for _, b := range createdBlobs {
				s.resources.removeUnreferenced(b)
			}
			return err
		}
	}
	s.resources.mu.Unlock()

	if len(initPolicies) > 0 {
		if st.ConfigurationSync == nil {
			st.ConfigurationSync = map[string]*configurationSyncRecord{}
		}
		for _, rec := range initPolicies {
			if st.ConfigurationSync[rec.ID] != nil {
				continue
			}
			st.ConfigurationSync[rec.ID] = &configurationSyncRecord{
				OwnerID: rec.OwnerID,
				Policy: ConfigurationSyncPolicy{
					ResourceID: rec.ID,
					Version:    1,
					AutoSync:   rec.OfficialSkill.SyncToNode,
					Scope:      "all",
					MachineIDs: []string{},
					Harnesses:  []ConfigurationSyncHarness{},
					UpdatedAt:  &now,
				},
				Deployments: map[string]*configurationSyncDeployment{},
			}
		}
		for _, mid := range sortedKeys(st.Machines) {
			if st.Machines[mid].Machine.OwnerID == userID {
				_ = s.reconcileConfigurationSync(st, mid)
			}
		}
		if err := s.saveControlStateLocked(); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) checkOfficialSkills(ctx context.Context, targetUserID string) (updatedIDs []string, checkedAt time.Time, fetchErr error) {
	checkedAt = s.now().UTC()
	if !s.officialSkillsEnabled() {
		return nil, checkedAt, nil
	}
	if targetUserID != "" {
		if err := s.ensureOfficialSkills(targetUserID); err != nil {
			return nil, checkedAt, err
		}
	}
	snaps, fetchErr := s.officialSkills.fetchUpstreamSnapshots(ctx)
	byKey := map[string]officialSkillSnapshot{}
	for _, snap := range snaps {
		byKey[snap.Key] = snap
	}

	errText := ""
	if fetchErr != nil {
		errText = fetchErr.Error()
		if len(errText) > 240 {
			errText = errText[:240]
		}
	}

	// Lock order: store.mu -> resources.mu.
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	st := &s.store.state

	s.resources.mu.Lock()
	next := cloneAccountResources(s.resources.state)
	next.SeededIntegrations = cloneSeededIntegrations(s.resources.state.SeededIntegrations)
	next.ConfigVariables = cloneConfigVariables(s.resources.state.ConfigVariables)
	next.ModelPins = make(map[string]modelPinPreferences, len(s.resources.state.ModelPins))
	for owner, pins := range s.resources.state.ModelPins {
		next.ModelPins[owner] = pins
	}

	changed := false
	var newBlobs, retiredBlobs []string
	affectedOwners := map[string]bool{}

	for _, id := range sortedKeys(next.Records) {
		rec := next.Records[id]
		if rec.OfficialSkill == nil || (targetUserID != "" && rec.OwnerID != targetUserID) {
			continue
		}
		meta := cloneOfficialSkillMeta(rec.OfficialSkill)
		meta.LastCheckedAt = &checkedAt
		meta.LastError = errText
		if fetchErr != nil {
			rec.OfficialSkill = meta
			next.Records[id] = rec
			changed = true
			continue
		}
		snap, ok := byKey[meta.Key]
		if !ok {
			rec.OfficialSkill = meta
			next.Records[id] = rec
			changed = true
			continue
		}
		if rec.Hash == snap.Hash {
			meta.SyncedHash = snap.Hash
			meta.AvailableHash = ""
			meta.LastSyncedAt = &checkedAt
			rec.OfficialSkill = meta
			next.Records[id] = rec
			changed = true
			continue
		}
		locallyModified := meta.SyncedHash != "" && rec.Hash != meta.SyncedHash
		if meta.AutoUpdate && !locallyModified {
			blobID, err := newID("blob_")
			if err != nil {
				continue
			}
			if err := s.resources.writeBlob(blobID, snap.BlobBytes); err != nil {
				continue
			}
			newBlobs = append(newBlobs, blobID)
			retiredBlobs = append(retiredBlobs, rec.BlobID)
			rec.Name = snap.Name
			rec.Description = snap.Description
			rec.SkillSlug = snap.Slug
			rec.SkillBundle = snap.SkillBundle
			rec.SkillFiles = slices.Clone(snap.SkillFiles)
			rec.Size = int64(len(snap.BlobBytes))
			rec.Hash = snap.Hash
			rec.BlobID = blobID
			rec.Version++
			rec.UpdatedAt = checkedAt
			meta.SyncedHash = snap.Hash
			meta.AvailableHash = ""
			meta.LastSyncedAt = &checkedAt
			rec.OfficialSkill = meta
			next.Records[id] = rec
			updatedIDs = append(updatedIDs, id)
			if meta.SyncToNode {
				affectedOwners[rec.OwnerID] = true
			}
			changed = true
		} else {
			meta.AvailableHash = snap.Hash
			rec.OfficialSkill = meta
			next.Records[id] = rec
			changed = true
		}
	}

	if changed {
		if err := s.resources.save(next); err != nil {
			s.resources.mu.Unlock()
			for _, b := range newBlobs {
				s.resources.removeUnreferenced(b)
			}
			return nil, checkedAt, err
		}
	}
	s.resources.mu.Unlock()
	for _, b := range retiredBlobs {
		s.resources.removeUnreferenced(b)
	}

	if len(affectedOwners) > 0 {
		for _, mid := range sortedKeys(st.Machines) {
			if affectedOwners[st.Machines[mid].Machine.OwnerID] {
				_ = s.reconcileConfigurationSync(st, mid)
			}
		}
		_ = s.saveControlStateLocked()
	}
	return updatedIDs, checkedAt, fetchErr
}

func (s *Server) officialSkillsCheckHTTP(w http.ResponseWriter, r *http.Request) {
	p, err := s.personalPrincipal(r)
	if err != nil {
		writeError(w, err)
		return
	}
	if !s.officialSkillsEnabled() {
		writeError(w, problem(404, "OFFICIAL_SKILLS_DISABLED", "Official skills repository synchronization is disabled."))
		return
	}
	updatedIDs, checkedAt, fetchErr := s.checkOfficialSkills(r.Context(), p.UserID)
	if updatedIDs == nil {
		updatedIDs = []string{}
	}

	s.store.mu.Lock()
	s.resources.mu.Lock()
	st := &s.store.state
	var records []personalResource
	for _, rec := range s.resources.state.Records {
		if s.canReadCloudSkill(st, p.UserID, rec) {
			records = append(records, rec)
		}
	}
	items := make([]map[string]any, 0, len(records))
	for _, rec := range records {
		items = append(items, s.cloudSkillSummaryDTO(st, p.UserID, rec))
	}
	s.resources.mu.Unlock()
	s.store.mu.Unlock()

	resp := map[string]any{
		"checkedAt":  checkedAt,
		"updatedIds": updatedIDs,
		"skills":     items,
	}
	if fetchErr != nil {
		resp["error"] = fetchErr.Error()
		slog.Warn("official skills check failed", "userId", p.UserID, "error", fetchErr)
	}
	writeJSON(w, 200, resp)
}

func (s *Server) officialSkillControlHTTP(w http.ResponseWriter, r *http.Request) {
	p, err := s.personalPrincipal(r)
	if err != nil {
		writeError(w, err)
		return
	}
	id := r.PathValue("id")
	if !safeID(id) {
		writeError(w, missing())
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
	if err != nil {
		writeError(w, invalid("Unable to read official skill control request."))
		return
	}
	var input struct {
		AutoUpdate      *bool  `json:"autoUpdate"`
		SyncToNode      *bool  `json:"syncToNode"`
		Action          string `json:"action"`
		ExpectedVersion *int   `json:"expectedVersion"`
	}
	if err := decodeBody(raw, &input); err != nil {
		writeError(w, err)
		return
	}
	action := strings.TrimSpace(input.Action)
	if action != "" && action != "apply" {
		writeError(w, invalid("Unsupported official skill action; use \"apply\" or omit."))
		return
	}
	if action == "" && input.AutoUpdate == nil && input.SyncToNode == nil {
		writeError(w, invalid("Provide autoUpdate, syncToNode, or action.\"apply\"."))
		return
	}

	var fetchedByKey map[string]officialSkillSnapshot
	if action == "apply" {
		if !s.officialSkillsEnabled() {
			writeError(w, problem(404, "OFFICIAL_SKILLS_DISABLED", "Official skills repository synchronization is disabled."))
			return
		}
		snaps, fetchErr := s.officialSkills.fetchUpstreamSnapshots(r.Context())
		if fetchErr != nil {
			writeError(w, problem(502, "OFFICIAL_SKILL_UPSTREAM_FAILED", "Could not fetch latest official skill from upstream repository: "+fetchErr.Error()))
			return
		}
		fetchedByKey = make(map[string]officialSkillSnapshot, len(snaps))
		for _, snap := range snaps {
			fetchedByKey[snap.Key] = snap
		}
	}

	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	st := &s.store.state

	s.resources.mu.Lock()
	rec, ok := s.resources.state.Records[id]
	if !ok || rec.OwnerID != p.UserID || rec.ProjectID != "" || rec.OfficialSkill == nil {
		s.resources.mu.Unlock()
		writeError(w, missing())
		return
	}
	if input.ExpectedVersion != nil {
		if err := versionMatches(rec, *input.ExpectedVersion); err != nil {
			s.resources.mu.Unlock()
			writeError(w, err)
			return
		}
	}

	next := cloneAccountResources(s.resources.state)
	next.SeededIntegrations = cloneSeededIntegrations(s.resources.state.SeededIntegrations)
	next.ConfigVariables = cloneConfigVariables(s.resources.state.ConfigVariables)
	next.ModelPins = make(map[string]modelPinPreferences, len(s.resources.state.ModelPins))
	for owner, pins := range s.resources.state.ModelPins {
		next.ModelPins[owner] = pins
	}

	meta := cloneOfficialSkillMeta(rec.OfficialSkill)
	now := s.now().UTC()
	var newBlob, retiredBlob string
	syncChanged := false

	if input.AutoUpdate != nil {
		meta.AutoUpdate = *input.AutoUpdate
	}
	if input.SyncToNode != nil && meta.SyncToNode != *input.SyncToNode {
		meta.SyncToNode = *input.SyncToNode
		syncChanged = true
	}
	if action == "apply" {
		snap, exists := fetchedByKey[meta.Key]
		if !exists {
			s.resources.mu.Unlock()
			writeError(w, problem(404, "OFFICIAL_SKILL_NOT_IN_UPSTREAM", "This official skill is no longer present in the upstream manifest."))
			return
		}
		meta.LastCheckedAt = &now
		meta.LastError = ""
		if rec.Hash != snap.Hash {
			blobID, err := newID("blob_")
			if err != nil {
				s.resources.mu.Unlock()
				writeError(w, err)
				return
			}
			if err := s.resources.writeBlob(blobID, snap.BlobBytes); err != nil {
				s.resources.mu.Unlock()
				writeError(w, err)
				return
			}
			newBlob = blobID
			retiredBlob = rec.BlobID
			rec.Name = snap.Name
			rec.Description = snap.Description
			rec.SkillSlug = snap.Slug
			rec.SkillBundle = snap.SkillBundle
			rec.SkillFiles = slices.Clone(snap.SkillFiles)
			rec.Size = int64(len(snap.BlobBytes))
			rec.Hash = snap.Hash
			rec.BlobID = blobID
			rec.Version++
			rec.UpdatedAt = now
			syncChanged = true
		}
		meta.SyncedHash = snap.Hash
		meta.AvailableHash = ""
		meta.LastSyncedAt = &now
	}

	rec.OfficialSkill = meta
	next.Records[id] = rec
	if err := s.resources.save(next); err != nil {
		s.resources.mu.Unlock()
		s.resources.removeUnreferenced(newBlob)
		writeError(w, err)
		return
	}
	entries, entriesErr := s.readSkillEntries(rec)
	detail := s.cloudSkillSummaryWithEntries(st, p.UserID, rec, entries)
	if entriesErr == nil {
		detail["files"] = entries
	}
	s.resources.mu.Unlock()
	s.resources.removeUnreferenced(retiredBlob)

	if syncChanged && configurationSyncSupported(rec) {
		if st.ConfigurationSync == nil {
			st.ConfigurationSync = map[string]*configurationSyncRecord{}
		}
		prev := st.ConfigurationSync[rec.ID]
		pol := defaultConfigurationSyncPolicy(rec.ID)
		deployments := map[string]*configurationSyncDeployment{}
		if prev != nil {
			pol = prev.Policy
			deployments = prev.Deployments
		}
		pol.Version++
		pol.AutoSync = meta.SyncToNode
		pol.UpdatedAt = &now
		st.ConfigurationSync[rec.ID] = &configurationSyncRecord{
			OwnerID:     rec.OwnerID,
			Policy:      pol,
			Deployments: deployments,
		}
		s.retireConfigurationSync(st, rec.ID)
		for _, mid := range sortedKeys(st.Machines) {
			if st.Machines[mid].Machine.OwnerID == rec.OwnerID {
				_ = s.reconcileConfigurationSync(st, mid)
			}
		}
		_ = s.saveControlStateLocked()
	}

	writeJSON(w, 200, map[string]any{"skill": detail})
}
