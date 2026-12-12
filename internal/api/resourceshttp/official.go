package resourceshttp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/capabilities/resources"
)

const (
	DefaultOfficialSkillsRepo          = "https://github.com/yttydcs/ai-builder-skills"
	DefaultOfficialSkillsBranch        = "main"
	DefaultOfficialSkillsCheckInterval = 6 * time.Hour
)

type officialSkillsRuntime struct {
	enabled    bool
	repo       string
	branch     string
	rawBase    string
	interval   time.Duration
	httpClient *http.Client

	mu       sync.Mutex
	embedded []resources.OfficialSkillSnapshot
	cached   []resources.OfficialSkillSnapshot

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

func (s *Handler) InitOfficialSkills(repo, branch, rawBase string, interval time.Duration) error {
	repo = strings.TrimSpace(repo)
	branch = strings.TrimSpace(branch)
	if branch == "" {
		branch = DefaultOfficialSkillsBranch
	}
	ctx, cancel := context.WithCancel(context.Background())
	rt := &officialSkillsRuntime{
		enabled:    repo != "" && !strings.EqualFold(repo, "off") && !strings.EqualFold(repo, "disabled"),
		repo:       repo,
		branch:     branch,
		rawBase:    deriveOfficialSkillsRawBase(repo, branch, rawBase),
		interval:   interval,
		httpClient: &http.Client{Timeout: 15 * time.Second},
		ctx:        ctx,
		cancel:     cancel,
	}
	if rt.enabled {
		snaps, err := resources.LoadEmbeddedOfficialSkills()
		if err != nil {
			cancel()
			return fmt.Errorf("load embedded official skills: %w", err)
		}
		rt.embedded = snaps
	}
	s.officialSkills = rt
	return nil
}

func (s *Handler) officialSkillsEnabled() bool {
	return s.officialSkills != nil && s.officialSkills.enabled
}

func (s *Handler) StartOfficialChecker() {
	if !s.officialSkillsEnabled() || s.officialSkills.interval <= 0 || s.officialSkills.rawBase == "" {
		return
	}
	s.officialSkills.wg.Add(1)
	go func() {
		defer s.officialSkills.wg.Done()
		// Non-blocking initial check shortly after boot.
		select {
		case <-time.After(15 * time.Second):
			_, _, _ = s.CheckOfficialSkills(s.officialSkills.ctx, "")
		case <-s.officialSkills.ctx.Done():
			return
		}
		ticker := time.NewTicker(s.officialSkills.interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				_, _, _ = s.CheckOfficialSkills(s.officialSkills.ctx, "")
			case <-s.officialSkills.ctx.Done():
				return
			}
		}
	}()
}

func (s *Handler) StopOfficialChecker() {
	if s.officialSkills == nil {
		return
	}
	s.officialSkills.cancel()
	s.officialSkills.wg.Wait()
}

func (rt *officialSkillsRuntime) fetchUpstreamSnapshots(ctx context.Context) ([]resources.OfficialSkillSnapshot, error) {
	snapshots, err := resources.FetchOfficialSkills(ctx, rt.rawBase, rt.httpClient)
	if err != nil {
		return nil, err
	}
	rt.mu.Lock()
	rt.cached = snapshots
	rt.mu.Unlock()
	return snapshots, nil
}

func (rt *officialSkillsRuntime) activeSnapshots() []resources.OfficialSkillSnapshot {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if len(rt.cached) > 0 {
		return slices.Clone(rt.cached)
	}
	return slices.Clone(rt.embedded)
}

func (s *Handler) EnsureOfficialSkills(userID string) error {
	if !s.officialSkillsEnabled() || !safeID(userID) {
		return nil
	}
	snaps := s.officialSkills.activeSnapshots()
	autoSnaps := make([]resources.OfficialSkillSnapshot, 0, len(snaps))
	for _, snap := range snaps {
		if snap.AutoInstall {
			autoSnaps = append(autoSnaps, snap)
		}
	}
	if len(autoSnaps) == 0 {
		return nil
	}

	s.resources.Lock()
	missingAny := false
	for _, snap := range autoSnaps {
		found := false
		for _, rec := range s.resources.Current().Records {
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
	s.resources.Unlock()
	if !missingAny {
		return nil
	}

	// Lock order: store.mu -> resources.mu.
	s.control.Lock()
	defer s.control.Unlock()

	s.resources.Lock()
	next := resources.CloneState(s.resources.Current())
	next.SeededIntegrations = resources.CloneSeededIntegrations(s.resources.Current().SeededIntegrations)
	next.ConfigVariables = resources.CloneVariables(s.resources.Current().ConfigVariables)
	next.ModelPins = make(map[string]resources.ModelPinPreferences, len(s.resources.Current().ModelPins))
	for owner, pins := range s.resources.Current().ModelPins {
		next.ModelPins[owner] = pins
	}

	now := s.now().UTC()
	changedResources := false
	var createdBlobs []string
	var initPolicies []resources.Record

	for _, snap := range autoSnaps {
		already := false
		var adoptID string
		for id, rec := range next.Records {
			if rec.OwnerID != userID || rec.ProjectID != "" || !resources.IsCloudSkill(rec) {
				continue
			}
			if rec.OfficialSkill != nil && rec.OfficialSkill.Key == snap.Key {
				already = true
				break
			}
			slug, _, _ := resources.InferSkillMeta(rec, nil)
			if slug == snap.Slug && adoptID == "" {
				adoptID = id
			}
		}
		if already {
			continue
		}
		if adoptID != "" {
			rec := next.Records[adoptID]
			meta := &resources.OfficialSkillMeta{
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
			if s.control.SupportsConfigurationSync(rec) && !s.control.HasConfigurationPolicy(rec.ID) {
				initPolicies = append(initPolicies, rec)
			}
			continue
		}

		id, err := newID("resource_")
		if err != nil {
			s.resources.Unlock()
			for _, b := range createdBlobs {
				s.resources.RemoveUnreferenced(b)
			}
			return err
		}
		blobID, err := newID("blob_")
		if err != nil {
			s.resources.Unlock()
			for _, b := range createdBlobs {
				s.resources.RemoveUnreferenced(b)
			}
			return err
		}
		if err := s.resources.WriteBlob(blobID, snap.BlobBytes); err != nil {
			s.resources.Unlock()
			for _, b := range createdBlobs {
				s.resources.RemoveUnreferenced(b)
			}
			return err
		}
		createdBlobs = append(createdBlobs, blobID)
		rec := resources.Record{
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
			OfficialSkill: &resources.OfficialSkillMeta{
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
		if s.control.SupportsConfigurationSync(rec) {
			initPolicies = append(initPolicies, rec)
		}
	}

	if changedResources {
		if err := s.resources.Save(next); err != nil {
			s.resources.Unlock()
			for _, b := range createdBlobs {
				s.resources.RemoveUnreferenced(b)
			}
			return err
		}
	}
	s.resources.Unlock()

	if len(initPolicies) > 0 {
		return s.control.InitConfigurationPolicies(userID, initPolicies, now)
	}
	return nil
}

func (s *Handler) CheckOfficialSkills(ctx context.Context, targetUserID string) (updatedIDs []string, checkedAt time.Time, fetchErr error) {
	checkedAt = s.now().UTC()
	if !s.officialSkillsEnabled() {
		return nil, checkedAt, nil
	}
	if targetUserID != "" {
		if err := s.EnsureOfficialSkills(targetUserID); err != nil {
			return nil, checkedAt, err
		}
	}
	snaps, fetchErr := s.officialSkills.fetchUpstreamSnapshots(ctx)
	byKey := map[string]resources.OfficialSkillSnapshot{}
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
	s.control.Lock()
	defer s.control.Unlock()

	s.resources.Lock()
	next := resources.CloneState(s.resources.Current())
	next.SeededIntegrations = resources.CloneSeededIntegrations(s.resources.Current().SeededIntegrations)
	next.ConfigVariables = resources.CloneVariables(s.resources.Current().ConfigVariables)
	next.ModelPins = make(map[string]resources.ModelPinPreferences, len(s.resources.Current().ModelPins))
	for owner, pins := range s.resources.Current().ModelPins {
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
		meta := resources.CloneOfficialSkillMeta(rec.OfficialSkill)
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
			if err := s.resources.WriteBlob(blobID, snap.BlobBytes); err != nil {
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
		if err := s.resources.Save(next); err != nil {
			s.resources.Unlock()
			for _, b := range newBlobs {
				s.resources.RemoveUnreferenced(b)
			}
			return nil, checkedAt, err
		}
	}
	s.resources.Unlock()
	for _, b := range retiredBlobs {
		s.resources.RemoveUnreferenced(b)
	}

	if len(affectedOwners) > 0 {
		fetchErr = errors.Join(fetchErr, s.control.ReconcileConfigurationOwners(affectedOwners))
	}
	return updatedIDs, checkedAt, fetchErr
}

func (s *Handler) CheckOfficialHTTP(w http.ResponseWriter, r *http.Request) {
	userID, err := s.control.PersonalAccount(r)
	if err != nil {
		writeError(w, err)
		return
	}
	if !s.officialSkillsEnabled() {
		writeError(w, problem(404, "OFFICIAL_SKILLS_DISABLED", "Official skills repository synchronization is disabled."))
		return
	}
	updatedIDs, checkedAt, fetchErr := s.CheckOfficialSkills(r.Context(), userID)
	if updatedIDs == nil {
		updatedIDs = []string{}
	}

	s.control.Lock()
	s.resources.Lock()
	var records []resources.Record
	for _, rec := range s.resources.Current().Records {
		if s.canReadCloudSkill(userID, rec) {
			records = append(records, rec)
		}
	}
	items := make([]map[string]any, 0, len(records))
	for _, rec := range records {
		items = append(items, s.cloudSkillSummaryDTO(userID, rec))
	}
	s.resources.Unlock()
	s.control.Unlock()

	resp := map[string]any{
		"checkedAt":  checkedAt,
		"updatedIds": updatedIDs,
		"skills":     items,
	}
	if fetchErr != nil {
		resp["error"] = fetchErr.Error()
		slog.Warn("official skills check failed", "userId", userID, "error", fetchErr)
	}
	writeJSON(w, 200, resp)
}

func (s *Handler) ManageOfficialHTTP(w http.ResponseWriter, r *http.Request) {
	userID, err := s.control.PersonalAccount(r)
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

	var fetchedByKey map[string]resources.OfficialSkillSnapshot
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
		fetchedByKey = make(map[string]resources.OfficialSkillSnapshot, len(snaps))
		for _, snap := range snaps {
			fetchedByKey[snap.Key] = snap
		}
	}

	s.control.Lock()
	releaseControl := sync.OnceFunc(s.control.Unlock)
	defer releaseControl()
	w = api.ReleaseBeforeWrite(w, releaseControl)

	s.resources.Lock()
	rec, ok := s.resources.Current().Records[id]
	if !ok || rec.OwnerID != userID || rec.ProjectID != "" || rec.OfficialSkill == nil {
		s.resources.Unlock()
		writeError(w, missing())
		return
	}
	if input.ExpectedVersion != nil {
		if err := resources.VersionMatches(rec, *input.ExpectedVersion); err != nil {
			s.resources.Unlock()
			writeError(w, err)
			return
		}
	}

	next := resources.CloneState(s.resources.Current())
	next.SeededIntegrations = resources.CloneSeededIntegrations(s.resources.Current().SeededIntegrations)
	next.ConfigVariables = resources.CloneVariables(s.resources.Current().ConfigVariables)
	next.ModelPins = make(map[string]resources.ModelPinPreferences, len(s.resources.Current().ModelPins))
	for owner, pins := range s.resources.Current().ModelPins {
		next.ModelPins[owner] = pins
	}

	meta := resources.CloneOfficialSkillMeta(rec.OfficialSkill)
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
			s.resources.Unlock()
			writeError(w, problem(404, "OFFICIAL_SKILL_NOT_IN_UPSTREAM", "This official skill is no longer present in the upstream manifest."))
			return
		}
		meta.LastCheckedAt = &now
		meta.LastError = ""
		if rec.Hash != snap.Hash {
			blobID, err := newID("blob_")
			if err != nil {
				s.resources.Unlock()
				writeError(w, err)
				return
			}
			if err := s.resources.WriteBlob(blobID, snap.BlobBytes); err != nil {
				s.resources.Unlock()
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
	if err := s.resources.Save(next); err != nil {
		s.resources.Unlock()
		s.resources.RemoveUnreferenced(newBlob)
		writeError(w, err)
		return
	}
	entries, entriesErr := s.readSkillEntries(rec)
	detail := s.SkillSummaryWithEntries(userID, rec, entries)
	if entriesErr == nil {
		detail["files"] = entries
	}
	s.resources.Unlock()
	s.resources.RemoveUnreferenced(retiredBlob)

	if syncChanged && s.control.SupportsConfigurationSync(rec) {
		if err := s.control.UpdateOfficialPolicy(rec, now); err != nil {
			writeError(w, err)
			return
		}
	}
	releaseControl()

	writeJSON(w, 200, map[string]any{"skill": detail})
}
