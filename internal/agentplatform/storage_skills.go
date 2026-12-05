package agentplatform

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"path"
	"slices"
	"strings"
	"time"
)

type storageSkillInput struct {
	Path                   string `json:"path"`
	Slug                   string `json:"slug"`
	Name                   string `json:"name"`
	Description            string `json:"description"`
	ProjectID              string `json:"projectId"`
	CreateSkillMdIfMissing bool   `json:"createSkillMdIfMissing"`
}

const boundCloudSkillKind = "storage_skill"

func isCloudSkillRecord(record personalResource) bool {
	return record.Kind == "skill" || record.Kind == boundCloudSkillKind && record.StorageBinding != nil
}

func (s *Server) registerStorageSkillHTTP(w http.ResponseWriter, r *http.Request, a assetAccess, volume StorageVolume) {
	var input storageSkillInput
	if err := readStorageJSON(w, r, &input); err != nil {
		writeError(w, err)
		return
	}
	s.store.mu.Lock()
	v, err := s.storage.authorizedVolume(&s.store.state, a, volume.ID, true)
	s.store.mu.Unlock()
	if err != nil {
		writeError(w, err)
		return
	}
	rec, entries, err := s.prepareAndSaveStorageSkill(r.Context(), a, v, input)
	if err != nil {
		writeError(w, err)
		return
	}
	s.store.mu.Lock()
	detail := s.cloudSkillSummaryWithEntries(&s.store.state, a.userID, rec, entries)
	s.store.mu.Unlock()
	detail["files"] = entries
	writeJSON(w, 201, map[string]any{"skill": detail})
}

func (s *Server) prepareAndSaveStorageSkill(ctx context.Context, a assetAccess, v StorageVolume, input storageSkillInput) (personalResource, []SkillFileEntry, error) {
	var rec personalResource
	p, err := storagePath(input.Path)
	if err != nil {
		return rec, nil, err
	}
	if input.ProjectID == "" {
		input.ProjectID = v.ProjectID
	}
	if input.ProjectID != v.ProjectID {
		return rec, nil, problem(403, "CLOUD_SKILL_SCOPE_MISMATCH", "A project skill must be backed by its own project storage volume.")
	}
	slug := strings.TrimPrefix(strings.TrimSpace(input.Slug), "$")
	if slug == "" {
		slug = normalizeCloudSkillSlugCandidate(path.Base(p))
	}
	if !validCloudSkillSlug(slug) {
		return rec, nil, invalid("Supply a skill slug with 1..64 lowercase letters, digits or hyphens.")
	}
	name := strings.TrimSpace(input.Name)
	if name == "" {
		name = slug
	}
	if !label(name, 128) {
		return rec, nil, invalid("A cloud skill name must contain 1..128 characters.")
	}
	desc := sanitizeSingleLineDescription(input.Description)
	if desc == "" {
		desc = name
	}
	info, err := s.storage.stat(ctx, v, p)
	if err != nil {
		return rec, nil, err
	}
	if !info.IsDir {
		return rec, nil, invalid("A cloud skill binding requires a storage folder.")
	}
	id, err := newID("resource_")
	if err != nil {
		return rec, nil, err
	}
	now := s.now().UTC()
	rec = personalResource{ID: id, OwnerID: a.userID, ProjectID: input.ProjectID, Name: name, Kind: boundCloudSkillKind, Category: "skill", Filename: "SKILL.md", SkillSlug: slug,
		Description: desc, SkillBundle: true, Version: 1, CreatedAt: now, UpdatedAt: now, StorageBinding: &CloudSkillStorageBinding{VolumeID: v.ID, Path: p}}
	mainPath := path.Join(p, "SKILL.md")
	_, err = s.storage.stat(ctx, v, mainPath)
	if storageNotFound(err) && input.CreateSkillMdIfMissing {
		_, err = s.storage.put(ctx, v, mainPath, strings.NewReader(ensureSkillFrontmatter("", slug, desc)), false, "")
	}
	if err != nil {
		return rec, nil, err
	}
	entries, err := s.storageSkillEntries(ctx, rec)
	if err != nil {
		return rec, nil, err
	}
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	if _, err := s.storage.authorizedVolume(&s.store.state, a, v.ID, true); err != nil {
		return rec, nil, err
	}
	s.resources.mu.Lock()
	defer s.resources.mu.Unlock()
	for _, other := range s.resources.state.Records {
		if !isCloudSkillRecord(other) || other.ProjectID != input.ProjectID || other.ProjectID == "" && other.OwnerID != a.userID {
			continue
		}
		otherSlug, _, _ := s.cloudSkillRecordMeta(other)
		if otherSlug == slug {
			return rec, nil, conflict("A cloud skill in this scope already uses that slug.")
		}
		if first := other.StorageBinding; first != nil && first.VolumeID == v.ID && first.Path == p {
			return rec, nil, conflict("This folder is already bound to a cloud skill.")
		}
	}
	if len(s.resources.state.Records) >= maximumResources {
		return rec, nil, problem(507, "RESOURCE_QUOTA", "The cloud skill registry is full.")
	}
	next := cloneAccountResources(s.resources.state)
	next.Records[id] = rec
	if err := s.resources.save(next); err != nil {
		return rec, nil, err
	}
	return rec, entries, nil
}

func (s *Server) storageSkillVolume(rec personalResource) (StorageVolume, error) {
	if rec.StorageBinding == nil || s.storage == nil {
		return StorageVolume{}, missing()
	}
	s.storage.mu.Lock()
	defer s.storage.mu.Unlock()
	v, ok := s.storage.registry.Volumes[rec.StorageBinding.VolumeID]
	if !ok || v.ProjectID != rec.ProjectID || v.Scope == storagePersonal && rec.OwnerID != v.OwnerID {
		return v, missing()
	}
	return v, nil
}

func (s *Server) storageSkillEntries(ctx context.Context, record personalResource) ([]SkillFileEntry, error) {
	return s.readStorageSkillFiles(ctx, record, true)
}

func (s *Server) readStorageSkillFiles(ctx context.Context, record personalResource, requireManifest bool) ([]SkillFileEntry, error) {
	v, err := s.storageSkillVolume(record)
	if err != nil {
		return nil, err
	}
	base := record.StorageBinding.Path
	entries := []SkillFileEntry{}
	remaining := int64(maxCloudSkillBundleBytes)
	seen := map[string]cloudSkillPathEntry{}
	var readDir func(string) error
	readDir = func(p string) error {
		list, err := s.storage.list(ctx, v, p)
		if err != nil {
			return err
		}
		for _, item := range list {
			name := relativeStoragePath(strings.TrimPrefix(item.Path, base))
			if !validCloudSkillFilePath(name) {
				return invalid("A linked cloud skill contains an unsupported file path.")
			}
			if item.IsDir {
				if item.IsMountPoint {
					return invalid("Cloud skill folders cannot include storage mounts.")
				}
				if err := readDir(item.Path); err != nil {
					return err
				}
				continue
			}
			if len(entries) >= maxCloudSkillFiles || item.Size > remaining {
				return problem(413, "RESOURCE_TOO_LARGE", "Linked cloud skill exceeds the package file count or size limit.")
			}
			if !addCloudSkillPath(seen, name) {
				return invalid("A linked cloud skill contains conflicting paths.")
			}
			body, _, _, err := s.storage.open(ctx, v, item.Path, 0, remaining+1)
			if err != nil {
				return err
			}
			raw, err := io.ReadAll(io.LimitReader(body, remaining+1))
			if err := errors.Join(err, body.Close()); err != nil {
				return err
			}
			remaining -= int64(len(raw))
			if remaining < 0 {
				return problem(413, "RESOURCE_TOO_LARGE", "Linked cloud skill exceeds the package size limit.")
			}
			e := SkillFileEntry{Path: name, Size: int64(len(raw)), SHA256: digest(raw), Executable: defaultExecutablePath(name), IsText: isLikelyUTF8Text(raw), raw: raw}
			if e.IsText {
				e.Content = string(raw)
			} else {
				e.ContentBase64 = base64.StdEncoding.EncodeToString(raw)
			}
			entries = append(entries, e)
		}
		return nil
	}
	if err := readDir(base); err != nil {
		return nil, err
	}
	if requireManifest && !slices.ContainsFunc(entries, func(e SkillFileEntry) bool {
		return e.Path == "SKILL.md" && e.IsText && strings.TrimSpace(e.Content) != ""
	}) {
		return nil, invalid("A linked cloud skill requires a non-empty UTF-8 SKILL.md file.")
	}
	slices.SortFunc(entries, func(a, b SkillFileEntry) int {
		if a.Path == "SKILL.md" {
			if b.Path == "SKILL.md" {
				return 0
			}
			return -1
		}
		if b.Path == "SKILL.md" {
			return 1
		}
		return strings.Compare(a.Path, b.Path)
	})
	return entries, nil
}

func (s *Server) writeStorageSkillEntries(ctx context.Context, rec personalResource, entries []SkillFileEntry) error {
	v, err := s.storageSkillVolume(rec)
	if err != nil {
		return err
	}
	current, err := s.readStorageSkillFiles(ctx, rec, false)
	if err != nil && !storageNotFound(err) {
		return err
	}
	now := map[string]bool{}
	for _, e := range entries {
		p := path.Join(rec.StorageBinding.Path, e.Path)
		if _, err := s.storage.put(ctx, v, p, bytes.NewReader(e.raw), true, ""); err != nil {
			return err
		}
		now[e.Path] = true
	}
	for _, e := range current {
		if !now[e.Path] {
			if err := s.storage.delete(ctx, v, path.Join(rec.StorageBinding.Path, e.Path), false); err != nil {
				return err
			}
		}
	}
	return nil
}

func summarizeStorageSkill(entries []SkillFileEntry) ([]SkillFileSummary, string) {
	files := make([]SkillFileSummary, 0, len(entries))
	var description string
	for _, e := range entries {
		files = append(files, SkillFileSummary{Path: e.Path, Size: e.Size, SHA256: e.SHA256, Executable: e.Executable, IsText: e.IsText})
		if e.Path == "SKILL.md" {
			_, description, _ = parseSkillFrontmatter(string(e.raw))
		}
	}
	return files, description
}

func (s *Server) liveStorageSkillEntries(rec personalResource) ([]SkillFileEntry, error) {
	ctx, cancel := context.WithTimeout(s.storage.ctx, 45*time.Second)
	defer cancel()
	return s.storageSkillEntries(ctx, rec)
}
