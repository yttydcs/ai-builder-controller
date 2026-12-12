package storagehttp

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

	"github.com/ai-builder/controller/internal/capabilities/resources"
	"github.com/ai-builder/controller/internal/capabilities/storage"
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

func (s *Handler) registerStorageSkillHTTP(w http.ResponseWriter, r *http.Request, a storage.Access, volume storage.StorageVolume) {
	var input storageSkillInput
	if err := ReadJSON(w, r, &input); err != nil {
		writeError(w, err)
		return
	}
	s.control.Lock()
	v, err := s.storage.AuthorizeVolume(s.control.View(), a, volume.ID, true)
	s.control.Unlock()
	if err != nil {
		writeError(w, err)
		return
	}
	rec, entries, err := s.prepareAndSaveStorageSkill(r.Context(), a, v, input)
	if err != nil {
		writeError(w, err)
		return
	}
	s.control.Lock()
	detail := s.control.SkillSummary(a.UserID, rec, entries)
	s.control.Unlock()
	detail["files"] = entries
	writeJSON(w, 201, map[string]any{"skill": detail})
}

func (s *Handler) prepareAndSaveStorageSkill(ctx context.Context, a storage.Access, v storage.StorageVolume, input storageSkillInput) (resources.Record, []resources.SkillFileEntry, error) {
	var rec resources.Record
	p, err := storage.Path(input.Path)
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
		slug = resources.NormalizeSkillSlug(path.Base(p))
	}
	if !resources.ValidSkillSlug(slug) {
		return rec, nil, invalid("Supply a skill slug with 1..64 lowercase letters, digits or hyphens.")
	}
	name := strings.TrimSpace(input.Name)
	if name == "" {
		name = slug
	}
	if !label(name, 128) {
		return rec, nil, invalid("A cloud skill name must contain 1..128 characters.")
	}
	desc := resources.SkillDescription(input.Description)
	if desc == "" {
		desc = name
	}
	info, err := s.storage.Stat(ctx, v, p)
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
	rec = resources.Record{ID: id, OwnerID: a.UserID, ProjectID: input.ProjectID, Name: name, Kind: boundCloudSkillKind, Category: "skill", Filename: "SKILL.md", SkillSlug: slug,
		Description: desc, SkillBundle: true, Version: 1, CreatedAt: now, UpdatedAt: now, StorageBinding: &CloudSkillStorageBinding{VolumeID: v.ID, Path: p}}
	mainPath := path.Join(p, "SKILL.md")
	_, err = s.storage.Stat(ctx, v, mainPath)
	if storage.IsNotFound(err) && input.CreateSkillMdIfMissing {
		_, err = s.storage.Put(ctx, v, mainPath, strings.NewReader(resources.EnsureSkillFrontmatter("", slug, desc)), false, "")
	}
	if err != nil {
		return rec, nil, err
	}
	entries, err := s.storageSkillEntries(ctx, rec)
	if err != nil {
		return rec, nil, err
	}
	s.control.Lock()
	defer s.control.Unlock()
	if _, err := s.storage.AuthorizeVolume(s.control.View(), a, v.ID, true); err != nil {
		return rec, nil, err
	}
	s.resources.Lock()
	defer s.resources.Unlock()
	for _, other := range s.resources.Current().Records {
		if !resources.IsCloudSkill(other) || other.ProjectID != input.ProjectID || other.ProjectID == "" && other.OwnerID != a.UserID {
			continue
		}
		otherSlug, _, _ := s.control.SkillMeta(other)
		if otherSlug == slug {
			return rec, nil, conflict("A cloud skill in this scope already uses that slug.")
		}
		if first := other.StorageBinding; first != nil && first.VolumeID == v.ID && first.Path == p {
			return rec, nil, conflict("This folder is already bound to a cloud skill.")
		}
	}
	if len(s.resources.Current().Records) >= resources.MaximumResources {
		return rec, nil, problem(507, "RESOURCE_QUOTA", "The cloud skill registry is full.")
	}
	next := resources.CloneState(s.resources.Current())
	next.Records[id] = rec
	if err := s.resources.Save(next); err != nil {
		return rec, nil, err
	}
	return rec, entries, nil
}

func (s *Handler) storageSkillVolume(rec resources.Record) (storage.StorageVolume, error) {
	if rec.StorageBinding == nil || s.storage == nil {
		return storage.StorageVolume{}, missing()
	}
	v, ok := s.storage.Volume(rec.StorageBinding.VolumeID)
	if !ok || v.ProjectID != rec.ProjectID || v.Scope == storage.StoragePersonal && rec.OwnerID != v.OwnerID {
		return v, missing()
	}
	return v, nil
}

func (s *Handler) storageSkillEntries(ctx context.Context, record resources.Record) ([]resources.SkillFileEntry, error) {
	return s.readStorageSkillFiles(ctx, record, true)
}

func (s *Handler) readStorageSkillFiles(ctx context.Context, record resources.Record, requireManifest bool) ([]resources.SkillFileEntry, error) {
	v, err := s.storageSkillVolume(record)
	if err != nil {
		return nil, err
	}
	base := record.StorageBinding.Path
	entries := []resources.SkillFileEntry{}
	remaining := int64(resources.MaxSkillBundleBytes)
	seen := resources.SkillPaths{}
	var readDir func(string) error
	readDir = func(p string) error {
		list, err := s.storage.List(ctx, v, p)
		if err != nil {
			return err
		}
		for _, item := range list {
			name := storage.RelativePath(strings.TrimPrefix(item.Path, base))
			if !resources.ValidSkillPath(name) {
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
			if len(entries) >= resources.MaxSkillFiles || item.Size > remaining {
				return problem(413, "RESOURCE_TOO_LARGE", "Linked cloud skill exceeds the package file count or size limit.")
			}
			if !seen.Add(name) {
				return invalid("A linked cloud skill contains conflicting paths.")
			}
			body, _, _, err := s.storage.Open(ctx, v, item.Path, 0, remaining+1)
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
			e := resources.SkillFileEntry{Path: name, Size: int64(len(raw)), SHA256: digest(raw), Executable: resources.DefaultSkillExecutable(name), IsText: resources.IsSkillText(raw), Raw: raw}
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
	if requireManifest && !slices.ContainsFunc(entries, func(e resources.SkillFileEntry) bool {
		return e.Path == "SKILL.md" && e.IsText && strings.TrimSpace(e.Content) != ""
	}) {
		return nil, invalid("A linked cloud skill requires a non-empty UTF-8 SKILL.md file.")
	}
	slices.SortFunc(entries, func(a, b resources.SkillFileEntry) int {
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

func (s *Handler) WriteSkillEntries(ctx context.Context, rec resources.Record, entries []resources.SkillFileEntry) error {
	v, err := s.storageSkillVolume(rec)
	if err != nil {
		return err
	}
	current, err := s.readStorageSkillFiles(ctx, rec, false)
	if err != nil && !storage.IsNotFound(err) {
		return err
	}
	now := map[string]bool{}
	for _, e := range entries {
		p := path.Join(rec.StorageBinding.Path, e.Path)
		if _, err := s.storage.Put(ctx, v, p, bytes.NewReader(e.Raw), true, ""); err != nil {
			return err
		}
		now[e.Path] = true
	}
	for _, e := range current {
		if !now[e.Path] {
			if err := s.storage.Delete(ctx, v, path.Join(rec.StorageBinding.Path, e.Path), false); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Handler) ReadSkillEntries(rec resources.Record) ([]resources.SkillFileEntry, error) {
	ctx, cancel := context.WithTimeout(s.storage.Ctx, 45*time.Second)
	defer cancel()
	return s.storageSkillEntries(ctx, rec)
}
