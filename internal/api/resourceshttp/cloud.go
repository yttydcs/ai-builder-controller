package resourceshttp

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/capabilities/resources"
)

func (s *Handler) readSkillEntries(record resources.Record) ([]resources.SkillFileEntry, error) {
	if record.StorageBinding != nil {
		return s.control.ReadStorageSkill(record)
	}
	raw, err := s.resources.ReadBlob(record)
	if err != nil {
		return nil, err
	}
	if !record.SkillBundle {
		return []resources.SkillFileEntry{{
			Path:    "SKILL.md",
			Size:    int64(len(raw)),
			SHA256:  digest(raw),
			IsText:  true,
			Content: string(raw),
			Raw:     raw,
		}}, nil
	}
	return resources.UnpackSkillTarGz(raw)
}

type cloudSkillFileInput struct {
	Path          string  `json:"path"`
	Content       *string `json:"content,omitempty"`
	ContentBase64 *string `json:"contentBase64,omitempty"`
	Executable    *bool   `json:"executable,omitempty"`
}

type cloudSkillWriteInput struct {
	Name            string                `json:"name"`
	Slug            string                `json:"slug"`
	Description     string                `json:"description,omitempty"`
	ProjectID       *string               `json:"projectId,omitempty"`
	Files           []cloudSkillFileInput `json:"files,omitempty"`
	ZipBase64       string                `json:"zipBase64,omitempty"`
	ExpectedVersion int                   `json:"expectedVersion,omitempty"`
}

func (s *Handler) ParseSkillZip(w http.ResponseWriter, r *http.Request) {
	if _, err := s.control.PersonalAccount(r); err != nil {
		writeError(w, err)
		return
	}
	mediaType, _, parseErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if parseErr != nil || mediaType != "application/json" {
		writeError(w, problem(415, "UNSUPPORTED_MEDIA_TYPE", "Send an application/json request body."))
		return
	}
	limit := int64((resources.MaxSkillZipBytes+2)/3*4 + 16384)
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		writeError(w, problem(413, "RESOURCE_TOO_LARGE", "The .zip request exceeds the 8 MiB limit."))
		return
	}
	var input struct {
		ZipBase64 string `json:"zipBase64"`
	}
	if err := decodeBody(raw, &input); err != nil {
		writeError(w, err)
		return
	}
	zipBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(input.ZipBase64))
	if err != nil || len(zipBytes) == 0 {
		writeError(w, invalid("zipBase64 must contain valid Base64 .zip data."))
		return
	}
	entries, folderName, err := resources.ParseSkillZip(zipBytes)
	if err != nil {
		writeError(w, err)
		return
	}
	var mainMD string
	for _, e := range entries {
		if e.Path == "SKILL.md" {
			mainMD = e.Content
			break
		}
	}
	fmName, fmDesc, _ := resources.ParseSkillFrontmatter(mainMD)
	slug := resources.NormalizeSkillSlug(fmName)
	if slug == "" {
		slug = resources.NormalizeSkillSlug(folderName)
	}
	displayName := strings.TrimSpace(fmName)
	if displayName == "" {
		displayName = folderName
	}
	writeJSON(w, 200, map[string]any{
		"name":        displayName,
		"slug":        slug,
		"description": resources.SkillDescription(fmDesc),
		"files":       entries,
	})
}

func (s *Handler) canReadCloudSkill(userID string, record resources.Record) bool {
	if !resources.IsCloudSkill(record) {
		return false
	}
	if record.ProjectID == "" {
		return record.OwnerID == userID
	}
	return s.control.ProjectRole(userID, record.ProjectID) != ""
}

func (s *Handler) canEditCloudSkill(userID string, record resources.Record) bool {
	if !resources.IsCloudSkill(record) {
		return false
	}
	if record.ProjectID == "" {
		return record.OwnerID == userID
	}
	return editable(s.control.ProjectRole(userID, record.ProjectID))
}

func (s *Handler) SkillRecordMeta(record resources.Record) (string, string, []resources.SkillFileSummary) {
	var raw []byte
	if !record.SkillBundle && (record.SkillSlug == "" || len(record.SkillFiles) == 0) {
		raw, _ = s.resources.ReadBlob(record)
	}
	return resources.InferSkillMeta(record, raw)
}

func (s *Handler) inCloudSkillScope(userID, projectID string, rec resources.Record) bool {
	return (rec.ProjectID == "" || rec.ProjectID == projectID) && s.canReadCloudSkill(userID, rec)
}

func (s *Handler) cloudSkillsBySlug(userID, projectID string) map[string]resources.Record {
	out := make(map[string]resources.Record)
	for _, id := range sortedKeys(s.resources.Current().Records) {
		rec := s.resources.Current().Records[id]
		if !s.inCloudSkillScope(userID, projectID, rec) {
			continue
		}
		slug, _, _ := s.SkillRecordMeta(rec)
		if current, ok := out[slug]; !ok || current.ProjectID == "" && rec.ProjectID != "" {
			out[slug] = rec
		}
	}
	return out
}

func (s *Handler) cloudSkillSummaryDTO(userID string, record resources.Record) map[string]any {
	return s.SkillSummaryWithEntries(userID, record, nil)
}

func (s *Handler) SkillSummaryWithEntries(userID string, record resources.Record, entries []resources.SkillFileEntry) map[string]any {
	slug, desc, files := s.SkillRecordMeta(record)
	var archiveHash string
	var contentUnavailable bool
	if record.StorageBinding != nil {
		var err error
		if entries == nil {
			entries, err = s.control.ReadStorageSkill(record)
		}
		if err == nil {
			var liveDescription string
			files, liveDescription = resources.SummarizeSkill(entries)
			if liveDescription != "" {
				desc = liveDescription
			}
			archive, _, _, _, buildErr := resources.BuildSkillArchive(record, slices.Clone(entries), s.origin)
			if buildErr == nil {
				archiveHash = digest(archive)
			}
			err = buildErr
		}
		contentUnavailable = err != nil
	}
	var totalBytes int64
	for _, f := range files {
		totalBytes += f.Size
	}
	if totalBytes == 0 {
		totalBytes = record.Size
	}
	scope := "personal"
	projectName := ""
	if record.ProjectID != "" {
		scope = "project"
		if name := s.control.ProjectName(record.ProjectID); name != "" {
			projectName = name
		}
	}
	out := map[string]any{
		"id":          record.ID,
		"ownerId":     record.OwnerID,
		"scope":       scope,
		"name":        record.Name,
		"slug":        slug,
		"description": desc,
		"fileCount":   max(1, len(files)),
		"files":       files,
		"hasScripts":  resources.SkillHasScripts(files),
		"size":        totalBytes,
		"skillBundle": record.SkillBundle,
		"canEdit":     s.canEditCloudSkill(userID, record),
		"version":     record.Version,
		"createdAt":   record.CreatedAt,
		"updatedAt":   record.UpdatedAt,
	}
	if record.ProjectID != "" {
		out["projectId"] = record.ProjectID
		out["projectName"] = projectName
	}
	if record.IntegrationKey != "" {
		out["integrationKey"] = record.IntegrationKey
	}
	if official := resources.OfficialSkillDTO(record); official != nil {
		out["official"] = official
	}
	if record.StorageBinding != nil {
		out["storageBinding"] = record.StorageBinding
		if contentUnavailable {
			out["contentUnavailable"] = true
		} else {
			out["archiveHash"] = archiveHash
		}
	}
	return out
}

func cloudSkillReplayPrefix(userID string) string {
	return "cloud_skill:" + userID + ":"
}

func (s *Handler) CloudSkills(w http.ResponseWriter, r *http.Request) {
	if len(r.URL.Query()) > 0 {
		writeError(w, invalid("Unsupported cloud-skills query."))
		return
	}
	s.control.Lock()
	userID, err := s.control.CloudAccountLocked(r)
	if err != nil {
		s.control.Unlock()
		writeError(w, err)
		return
	}

	var raw []byte
	if r.Method == "GET" && r.PathValue("id") == "" {
		s.control.Unlock()
		if err := s.EnsureOfficialSkills(userID); err != nil {
			slog.Warn("ensure official skills", "userId", userID, "error", err)
		}
		s.control.Lock()
	}
	if r.Method == "POST" {
		s.control.Unlock()
		mediaType, _, parseErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if parseErr != nil || mediaType != "application/json" {
			writeError(w, problem(415, "UNSUPPORTED_MEDIA_TYPE", "Send an application/json request body."))
			return
		}
		if !validUUID(r.Header.Get("Idempotency-Key")) {
			writeError(w, invalid("Idempotency-Key must be a stable UUID."))
			return
		}
		if !s.resources.AcquireWriteSlot() {
			writeError(w, problem(429, "RESOURCE_BUSY", "Other resource writes are in progress; retry this request with the same key."))
			return
		}
		defer s.resources.ReleaseWriteSlot()
		limit := int64((resources.MaxSkillBundleBytes+2)/3*4 + 65536)
		raw, err = io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
		if err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				writeError(w, problem(413, "RESOURCE_TOO_LARGE", "The cloud skill request exceeds the 8 MiB package limit."))
			} else {
				writeError(w, invalid("Unable to read the cloud skill request."))
			}
			return
		}
		s.control.Lock()
	}

	s.resources.Lock()
	releaseResources := sync.OnceFunc(s.resources.Unlock)
	releaseControl := sync.OnceFunc(s.control.Unlock)
	release := func() { releaseResources(); releaseControl() }
	defer release()
	w = api.ReleaseBeforeWrite(w, release)

	id := r.PathValue("id")

	if r.Method == "GET" {
		if id == "" {
			var records []resources.Record
			for _, rec := range s.resources.Current().Records {
				if s.canReadCloudSkill(userID, rec) {
					records = append(records, rec)
				}
			}
			sort.Slice(records, func(i, j int) bool {
				if records[i].UpdatedAt.Equal(records[j].UpdatedAt) {
					return records[i].ID < records[j].ID
				}
				return records[i].UpdatedAt.After(records[j].UpdatedAt)
			})
			items := make([]map[string]any, 0, len(records))
			for _, rec := range records {
				items = append(items, s.cloudSkillSummaryDTO(userID, rec))
			}
			writeJSON(w, 200, map[string]any{
				"skills": items,
				"limits": map[string]any{
					"maxBundleBytes": resources.MaxSkillBundleBytes,
					"maxFiles":       resources.MaxSkillFiles,
				},
			})
			return
		}

		rec, ok := s.resources.Current().Records[id]
		if !safeID(id) || !ok || !s.canReadCloudSkill(userID, rec) {
			writeError(w, missing())
			return
		}
		entries, err := s.readSkillEntries(rec)
		if err != nil {
			slog.Error("read cloud skill entries", "id", id, "error", err)
			writeError(w, problem(500, "RESOURCE_CONTENT_UNAVAILABLE", "Cloud skill content could not be read."))
			return
		}
		slug, _, _ := resources.InferSkillMeta(rec, nil)
		if strings.HasSuffix(r.URL.Path, "/export") {
			zipBytes, err := resources.BuildSkillZip(slug, entries)
			if err != nil {
				writeError(w, problem(500, "ARCHIVE_FAILED", "Failed to build skill .zip archive."))
				return
			}
			w.Header().Set("Content-Type", "application/zip")
			w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": slug + ".zip"}))
			w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
			w.Header().Set("Content-Length", fmt.Sprint(len(zipBytes)))
			w.WriteHeader(200)
			_, _ = w.Write(zipBytes)
			return
		}
		detail := s.SkillSummaryWithEntries(userID, rec, entries)
		detail["files"] = entries
		writeJSON(w, 200, map[string]any{"skill": detail})
		return
	}

	// POST mutation (create / update / delete)
	key := cloudSkillReplayPrefix(userID) + r.Header.Get("Idempotency-Key")
	h := sha256.New()
	_, _ = io.WriteString(h, r.Method+" "+r.URL.Path+"\n")
	_, _ = h.Write(raw)
	requestHash := hex.EncodeToString(h.Sum(nil))
	replay, err := s.resources.LookupReplay(r.Context(), key, userID, requestHash, s.now())
	if err != nil {
		writeError(w, err)
		return
	}
	if replay != nil {
		if replay.ProjectID != "" && !editable(s.control.ProjectRole(userID, replay.ProjectID)) {
			writeError(w, problem(403, "FORBIDDEN", "Your project role cannot modify shared cloud skills."))
			return
		}
		w.WriteHeader(replay.Status)
		_, _ = w.Write(replay.Body)
		return
	}

	if id != "" {
		if s.control.PendingApply(id) {
			writeError(w, conflict("This skill has a pending device apply; wait for its result before changing or deleting it."))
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
	status, response, projID, newBlob, retiredBlob, mutErr := s.mutateCloudSkill(&next, r, raw, userID)
	if mutErr != nil {
		s.resources.RemoveUnreferenced(newBlob)
		writeError(w, mutErr)
		return
	}
	encoded, err := json.Marshal(response)
	if err != nil {
		s.resources.RemoveUnreferenced(newBlob)
		writeError(w, err)
		return
	}
	receipt := resources.Receipt{
		OwnerID:   userID,
		ProjectID: projID,
		Hash:      requestHash,
		Status:    status,
		Body:      encoded,
		Expires:   s.now().UTC().Add(7 * 24 * time.Hour),
	}
	if err := s.resources.SaveReplay(next, key, receipt, s.now(), problem(507, "RESOURCE_QUOTA", "Resource request history is full.")); err != nil {
		s.resources.RemoveUnreferenced(newBlob)
		slog.Error("persist cloud skill", "error", err)
		writeError(w, err)
		return
	}
	s.resources.RemoveUnreferenced(retiredBlob)
	w.WriteHeader(status)
	_, _ = w.Write(encoded)
}

func (s *Handler) mutateCloudSkill(next *resources.State, r *http.Request, raw []byte, userID string) (status int, response any, projectID, newBlob, retiredBlob string, err error) {
	id := r.PathValue("id")
	var record resources.Record
	if id != "" {
		var ok bool
		record, ok = next.Records[id]
		if !safeID(id) || !ok || !s.canReadCloudSkill(userID, record) {
			err = missing()
			return
		}
		if !s.canEditCloudSkill(userID, record) {
			err = problem(403, "FORBIDDEN", "Your project role cannot modify shared cloud skills.")
			return
		}
		projectID = record.ProjectID
		if strings.HasSuffix(r.URL.Path, "/delete") {
			if record.OfficialSkill != nil && record.OfficialSkill.Protected {
				err = problem(403, "OFFICIAL_SKILL_PROTECTED", "Official built-in skills cannot be deleted; disable Node sync instead.")
				return
			}
			var delIn struct {
				ExpectedVersion int `json:"expectedVersion"`
			}
			if err = decodeBody(raw, &delIn); err != nil {
				return
			}
			if err = resources.VersionMatches(record, delIn.ExpectedVersion); err != nil {
				return
			}
			delete(next.Records, id)
			return 200, map[string]bool{"ok": true}, projectID, "", record.BlobID, nil
		}
		retiredBlob = record.BlobID
	} else {
		id, err = newID("resource_")
		if err != nil {
			return
		}
		record = resources.Record{
			ID:        id,
			OwnerID:   userID,
			Kind:      "skill",
			Category:  "skill",
			Filename:  "SKILL.md",
			CreatedAt: s.now().UTC(),
		}
	}

	var input cloudSkillWriteInput
	if err = decodeBody(raw, &input); err != nil {
		return
	}
	if record.Version > 0 {
		if err = resources.VersionMatches(record, input.ExpectedVersion); err != nil {
			return
		}
	} else if input.ExpectedVersion != 0 {
		err = invalid("New cloud skills must not specify expectedVersion.")
		return
	}

	targetProjectID := record.ProjectID
	if input.ProjectID != nil {
		targetProjectID = strings.TrimSpace(*input.ProjectID)
	}
	if targetProjectID != "" {
		if record.OfficialSkill != nil && record.OfficialSkill.Protected {
			err = invalid("Official built-in skills must remain in personal scope.")
			return
		}
		if s.control.ProjectRole(userID, targetProjectID) == "" {
			err = missing()
			return
		}
		if !editable(s.control.ProjectRole(userID, targetProjectID)) {
			err = problem(403, "FORBIDDEN", "Your project role cannot create or move shared cloud skills.")
			return
		}
		if record.Version > 0 && record.ProjectID == "" && s.control.HasResourceSync(record.ID) {
			err = conflict("Disable machine sync records before moving a personal skill into a project.")
			return
		}
	}
	record.ProjectID = targetProjectID
	projectID = targetProjectID
	if binding := record.StorageBinding; binding != nil {
		var volumeProject string
		volumeProject, err = s.control.SkillStorageProject(userID, binding.VolumeID)
		if err != nil {
			return
		}
		if volumeProject != targetProjectID {
			err = invalid("The storage-backed skill must remain in its volume's scope.")
			return
		}
	}

	var entries []resources.SkillFileEntry
	var inferredFolder string
	if strings.TrimSpace(input.ZipBase64) != "" {
		if len(input.Files) > 0 {
			err = invalid("Provide either files or zipBase64, not both.")
			return
		}
		var zipBytes []byte
		zipBytes, err = base64.StdEncoding.DecodeString(strings.TrimSpace(input.ZipBase64))
		if err != nil || len(zipBytes) == 0 {
			err = invalid("zipBase64 must contain valid Base64 .zip data.")
			return
		}
		entries, inferredFolder, err = resources.ParseSkillZip(zipBytes)
		if err != nil {
			return
		}
	} else {
		if len(input.Files) == 0 || len(input.Files) > resources.MaxSkillFiles {
			err = invalid("Provide 1..64 files in the cloud skill package (including SKILL.md).")
			return
		}
		seen := resources.SkillPaths{}
		var totalBytes int64
		for _, f := range input.Files {
			rel := strings.TrimSpace(f.Path)
			if strings.EqualFold(rel, "skill.md") {
				rel = "SKILL.md"
			}
			if !resources.ValidSkillPath(rel) {
				err = invalid(fmt.Sprintf("Invalid or unsafe skill file path: %q.", f.Path))
				return
			}
			if !seen.Add(rel) {
				err = invalid(fmt.Sprintf("Conflicting skill file path: %q.", rel))
				return
			}

			var data []byte
			isText := false
			if f.Content != nil && f.ContentBase64 != nil {
				err = invalid(fmt.Sprintf("File %q must specify either content or contentBase64.", rel))
				return
			}
			if f.Content != nil {
				if !utf8.ValidString(*f.Content) || strings.ContainsRune(*f.Content, 0) {
					err = invalid(fmt.Sprintf("Text file %q must be valid UTF-8 without NUL bytes.", rel))
					return
				}
				data = []byte(*f.Content)
				isText = true
			} else if f.ContentBase64 != nil {
				data, err = base64.StdEncoding.DecodeString(strings.TrimSpace(*f.ContentBase64))
				if err != nil {
					err = invalid(fmt.Sprintf("File %q has invalid Base64 data.", rel))
					return
				}
				isText = resources.IsSkillText(data)
			} else {
				err = invalid(fmt.Sprintf("File %q requires content or contentBase64.", rel))
				return
			}
			totalBytes += int64(len(data))
			if totalBytes > resources.MaxSkillBundleBytes {
				err = problem(413, "RESOURCE_TOO_LARGE", "Cloud skill package exceeds the 8 MiB limit.")
				return
			}
			execFlag := resources.DefaultSkillExecutable(rel)
			if f.Executable != nil {
				execFlag = *f.Executable
			}
			entries = append(entries, resources.SkillFileEntry{
				Path:       rel,
				Size:       int64(len(data)),
				SHA256:     digest(data),
				Executable: execFlag,
				IsText:     isText,
				Raw:        data,
			})
		}
	}

	mainIdx := -1
	for i := range entries {
		if entries[i].Path == "SKILL.md" {
			mainIdx = i
			break
		}
	}
	if mainIdx < 0 || !entries[mainIdx].IsText || strings.TrimSpace(string(entries[mainIdx].Raw)) == "" {
		err = invalid("Cloud skills require a non-empty UTF-8 SKILL.md entry file.")
		return
	}

	fmName, fmDesc, _ := resources.ParseSkillFrontmatter(string(entries[mainIdx].Raw))
	slug := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(input.Slug), "$"))
	if slug == "" {
		slug = resources.NormalizeSkillSlug(fmName)
	}
	if slug == "" {
		slug = resources.NormalizeSkillSlug(input.Name)
	}
	if slug == "" {
		slug = resources.NormalizeSkillSlug(inferredFolder)
	}
	if !resources.ValidSkillSlug(slug) {
		err = invalid("Skill slug must be 1..64 lowercase letters, digits, or hyphens (e.g. deploy-check).")
		return
	}

	displayName := strings.TrimSpace(input.Name)
	if displayName == "" {
		displayName = strings.TrimSpace(fmName)
	}
	if displayName == "" {
		displayName = inferredFolder
	}
	if displayName == "" {
		displayName = slug
	}
	if !label(displayName, 128) {
		err = invalid("Skill name must be 1..128 characters.")
		return
	}

	desc := resources.SkillDescription(input.Description)
	if desc == "" {
		desc = resources.SkillDescription(fmDesc)
	}
	if desc == "" {
		desc = displayName
	}

	// Synchronize SKILL.md frontmatter with canonical slug & description
	syncedMD := resources.EnsureSkillFrontmatter(string(entries[mainIdx].Raw), slug, desc)
	entries[mainIdx].Raw = []byte(syncedMD)
	entries[mainIdx].Content = syncedMD
	entries[mainIdx].Size = int64(len(entries[mainIdx].Raw))
	entries[mainIdx].SHA256 = digest(entries[mainIdx].Raw)

	// Enforce unique $slug within the same scope (Personal of OwnerID, or ProjectID)
	for existingID, existing := range next.Records {
		if existingID == record.ID || !resources.IsCloudSkill(existing) {
			continue
		}
		sameScope := false
		if record.ProjectID != "" {
			sameScope = existing.ProjectID == record.ProjectID
		} else {
			sameScope = existing.ProjectID == "" && existing.OwnerID == record.OwnerID
		}
		if !sameScope {
			continue
		}
		exSlug := existing.SkillSlug
		if exSlug == "" && !existing.SkillBundle {
			if rawEx, rErr := s.resources.ReadBlob(existing); rErr == nil {
				exSlug, _, _ = resources.InferSkillMeta(existing, rawEx)
			}
		}
		if exSlug == slug {
			err = problem(409, "SKILL_SLUG_CONFLICT", fmt.Sprintf("Another skill in this scope already uses $%s.", slug))
			return
		}
	}

	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Path == "SKILL.md" {
			return entries[j].Path != "SKILL.md"
		}
		if entries[j].Path == "SKILL.md" {
			return false
		}
		return entries[i].Path < entries[j].Path
	})

	summaries := make([]resources.SkillFileSummary, 0, len(entries))
	var totalUncompressed int64
	for _, e := range entries {
		totalUncompressed += e.Size
		summaries = append(summaries, resources.SkillFileSummary{
			Path:       e.Path,
			Size:       e.Size,
			SHA256:     e.SHA256,
			Executable: e.Executable,
			IsText:     e.IsText,
		})
	}
	if totalUncompressed > resources.MaxSkillBundleBytes {
		err = problem(413, "RESOURCE_TOO_LARGE", "Cloud skill package exceeds the 8 MiB limit.")
		return
	}

	useBundle := len(entries) > 1 || entries[0].Executable || record.ProjectID != "" || int64(len(entries[0].Raw)) > s.resources.Limits().MaxConfigurationBytes
	var blobBytes []byte
	if useBundle {
		blobBytes, err = resources.BuildSkillTarGz(entries)
		if err != nil {
			return
		}
	} else {
		blobBytes = entries[0].Raw
	}

	record.Name = displayName
	record.Category = "skill"
	record.Filename = "SKILL.md"
	record.SkillSlug = slug
	record.Description = desc
	record.SkillBundle = useBundle
	record.SkillFiles = summaries
	record.Size = int64(len(blobBytes))
	record.Hash = digest(blobBytes)
	if record.OfficialSkill != nil && record.OfficialSkill.SyncedHash != "" && record.Hash != record.OfficialSkill.SyncedHash {
		meta := resources.CloneOfficialSkillMeta(record.OfficialSkill)
		meta.AutoUpdate = false
		record.OfficialSkill = meta
	}

	if record.StorageBinding == nil {
		err = s.resources.CheckQuota(*next, record)
	}
	if err != nil {
		return
	}
	if record.StorageBinding != nil {
		if err = s.control.WriteStorageSkill(r.Context(), record, entries); err != nil {
			return
		}
		record.SkillBundle = true
		record.Size = 0
		record.Hash = ""
	} else {
		newBlob, err = newID("blob_")
		if err != nil {
			return
		}
		record.BlobID = newBlob
		if err = s.resources.WriteBlob(newBlob, blobBytes); err != nil {
			return
		}
	}
	record.Version++
	record.UpdatedAt = s.now().UTC()
	next.Records[record.ID] = record

	status = 200
	if record.Version == 1 {
		status = 201
	}
	summary := s.SkillSummaryWithEntries(userID, record, entries)
	for i := range entries {
		if entries[i].IsText {
			entries[i].Content = string(entries[i].Raw)
		} else {
			entries[i].ContentBase64 = base64.StdEncoding.EncodeToString(entries[i].Raw)
		}
	}
	summary["files"] = entries
	return status, map[string]any{"skill": summary}, projectID, newBlob, retiredBlob, nil
}

func (s *Handler) buildCloudSkillArchiveBytes(record resources.Record) ([]byte, []resources.SkillFileEntry, string, string, error) {
	entries, err := s.readSkillEntries(record)
	if err != nil {
		return nil, nil, "", "", err
	}
	return resources.BuildSkillArchive(record, entries, s.origin)
}

func (s *Handler) ResolveMessageSkills(session SkillSession, sources []resources.SkillSource) ([]resources.CloudSkillCommandItem, map[string]string, error) {
	s.resources.Lock()
	defer s.resources.Unlock()
	records, err := s.SelectMessageSkillsLocked(session, sources)
	if err != nil {
		return nil, nil, err
	}
	return s.BuildMessageSkills(records)
}

// SelectMessageSkillsLocked resolves only inventory metadata.
func (s *Handler) SelectMessageSkillsLocked(session SkillSession, sources []resources.SkillSource) ([]resources.Record, error) {
	if !slices.ContainsFunc(sources, func(source resources.SkillSource) bool {
		return len(source.IDs) != 0 || source.UserID != "" && strings.Contains(source.Text, "$")
	}) {
		return nil, nil
	}
	var selectedRecords []resources.Record
	seenID := map[string]bool{}
	var bySender map[string]map[string]resources.Record

	for _, source := range sources {
		if source.UserID == "" {
			if len(source.IDs) > 0 {
				return nil, problem(403, "ACCOUNT_REQUIRED", "Sign in to invoke cloud skills.")
			}
			continue
		}
		seenSlug := map[string]bool{}
		for _, rawID := range source.IDs {
			id := strings.TrimPrefix(strings.TrimSpace(rawID), "cloud_skill:")
			if !safeID(id) {
				return nil, invalid("Invalid cloudSkillId.")
			}
			rec, ok := s.resources.Current().Records[id]
			if !ok || !s.canReadCloudSkill(source.UserID, rec) || !s.control.SkillEnabledForMachine(rec, session.MachineID) {
				return nil, problem(404, "CLOUD_SKILL_NOT_FOUND", "A selected cloud skill does not exist or you do not have access to it.")
			}
			if rec.ProjectID != "" && rec.ProjectID != session.ProjectID {
				return nil, problem(403, "CLOUD_SKILL_SCOPE_MISMATCH", "Project cloud skills can only be invoked inside their own project sessions.")
			}
			slug, _, _ := s.SkillRecordMeta(rec)
			seenSlug[slug] = true
			if !seenID[id] {
				seenID[id] = true
				selectedRecords = append(selectedRecords, rec)
			}
		}
		mentions := resources.SkillMentions(source.Text)
		if len(mentions) > 0 && (len(sources) != 1 || len(selectedRecords) < resources.MaxSkillsPerPrompt) {
			if bySender == nil {
				bySender = make(map[string]map[string]resources.Record)
			}
			index, ok := bySender[source.UserID]
			if !ok {
				index = s.cloudSkillsBySlug(source.UserID, session.ProjectID)
				bySender[source.UserID] = index
			}
			for _, slug := range mentions {
				if rec, ok := index[slug]; ok && !seenSlug[slug] && !seenID[rec.ID] && s.control.SkillEnabledForMachine(rec, session.MachineID) {
					seenID[rec.ID] = true
					selectedRecords = append(selectedRecords, rec)
				}
				if len(sources) == 1 && len(selectedRecords) == resources.MaxSkillsPerPrompt {
					break
				}
			}
		}
		if len(selectedRecords) > resources.MaxSkillsPerPrompt {
			return nil, problem(422, "CLOUD_SKILL_LIMIT", "At most 16 distinct cloud skills can be dispatched together. Remove some queued messages from the session inbox.")
		}
	}
	return selectedRecords, nil
}

// BuildMessageSkills packages the selected records outside the caller's
// transaction. A bound Skill may require reads from external storage.
func (s *Handler) BuildMessageSkills(selectedRecords []resources.Record) ([]resources.CloudSkillCommandItem, map[string]string, error) {
	if len(selectedRecords) == 0 {
		return nil, nil, nil
	}

	items := make([]resources.CloudSkillCommandItem, 0, len(selectedRecords))
	inlineFallbacks := map[string]string{}
	for _, rec := range selectedRecords {
		archiveBytes, entries, slug, desc, err := s.buildCloudSkillArchiveBytes(rec)
		if err != nil {
			return nil, nil, problem(500, "CLOUD_SKILL_UNAVAILABLE", "Unable to package referenced cloud skill.")
		}
		summaries := make([]resources.SkillFileSummary, 0, len(entries))
		for _, e := range entries {
			summaries = append(summaries, resources.SkillFileSummary{
				Path:       e.Path,
				Size:       e.Size,
				SHA256:     e.SHA256,
				Executable: e.Executable,
				IsText:     e.IsText,
			})
			if e.Path == "SKILL.md" {
				inlineFallbacks[rec.ID] = e.Content
			}
		}
		items = append(items, resources.CloudSkillCommandItem{
			ID:          rec.ID,
			Slug:        slug,
			Name:        rec.Name,
			Description: desc,
			ProjectID:   rec.ProjectID,
			ArchiveHash: digest(archiveBytes),
			ArchiveSize: int64(len(archiveBytes)),
			FileCount:   len(entries),
			Files:       summaries,
		})
	}
	return items, inlineFallbacks, nil
}

func (s *Handler) CommandSkillHTTP(w http.ResponseWriter, r *http.Request) {
	s.control.Lock()
	releaseControl := sync.OnceFunc(s.control.Unlock)
	defer releaseControl()

	w = api.ReleaseBeforeWrite(w, releaseControl)
	selected, err := s.control.CommandSkillLocked(r)
	if err != nil {
		writeError(w, err)
		return
	}
	skillID := selected.ID

	s.resources.Lock()
	releaseResources := sync.OnceFunc(s.resources.Unlock)
	release := func() { releaseResources(); releaseControl() }
	defer release()
	w = api.ReleaseBeforeWrite(w, release)

	rec, ok := s.resources.Current().Records[skillID]
	if !ok || !resources.IsCloudSkill(rec) || rec.ProjectID != selected.ProjectID {
		writeError(w, missing())
		return
	}
	archiveBytes, _, slug, _, err := s.buildCloudSkillArchiveBytes(rec)
	if err != nil {
		slog.Error("build command cloud skill archive", "skillId", skillID, "error", err)
		writeError(w, problem(500, "CLOUD_SKILL_UNAVAILABLE", "Cloud skill bundle is unavailable."))
		return
	}
	hash := digest(archiveBytes)
	if int64(len(archiveBytes)) != selected.ArchiveSize || hash != selected.ArchiveHash {
		writeError(w, problem(409, "CLOUD_SKILL_CHANGED", "The cloud skill changed after this message was queued. Send a new message to use the updated version."))
		return
	}
	writeCloudSkillArchive(w, slug, hash, archiveBytes)
}

func writeCloudSkillArchive(w http.ResponseWriter, slug, hash string, archiveBytes []byte) {
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": slug + ".tar.gz"}))
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Cloud-Skill-Hash", hash)
	w.Header().Set("Content-Length", fmt.Sprint(len(archiveBytes)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(archiveBytes)
}

func (s *Handler) RuntimeSkills(w http.ResponseWriter, r *http.Request) {
	s.control.Lock()
	session, err := s.control.RuntimeSkillSessionLocked(r)
	s.control.Unlock()
	if err != nil {
		writeError(w, err)
		return
	}

	if err := s.EnsureOfficialSkills(session.OwnerID); err != nil {
		slog.Warn("ensure official skills for runtime", "userId", session.OwnerID, "error", err)
	}
	s.control.Lock()
	releaseControl := sync.OnceFunc(s.control.Unlock)
	defer releaseControl()
	w = api.ReleaseBeforeWrite(w, releaseControl)
	session, err = s.control.RuntimeSkillSessionLocked(r)
	if err != nil {
		writeError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")

	s.resources.Lock()
	releaseResources := sync.OnceFunc(s.resources.Unlock)
	defer releaseResources()
	w = api.ReleaseBeforeWrite(w, func() {
		releaseResources()
		releaseControl()
	})

	selector := r.PathValue("slugOrId")
	if selector == "" {
		type skill struct {
			ID             string                              `json:"id"`
			Slug           string                              `json:"slug"`
			Name           string                              `json:"name"`
			Description    string                              `json:"description"`
			Scope          string                              `json:"scope"`
			FileCount      int                                 `json:"fileCount"`
			HasScripts     bool                                `json:"hasScripts"`
			StorageBinding *resources.CloudSkillStorageBinding `json:"storageBinding,omitempty"`
			ArchiveHash    string                              `json:"archiveHash,omitempty"`
		}
		items := []skill{}
		for _, id := range sortedKeys(s.resources.Current().Records) {
			rec := s.resources.Current().Records[id]
			if !s.inCloudSkillScope(session.OwnerID, session.ProjectID, rec) || !s.control.SkillEnabledForMachine(rec, session.MachineID) {
				continue
			}
			slug, desc, files := s.SkillRecordMeta(rec)
			var archiveHash string
			if rec.StorageBinding != nil {
				archive, entries, _, liveDescription, err := s.buildCloudSkillArchiveBytes(rec)
				if err != nil {
					continue
				}
				archiveHash = digest(archive)
				files, _ = resources.SummarizeSkill(entries)
				desc = liveDescription
			}
			scope := "personal"
			if rec.ProjectID != "" {
				scope = "project"
			}
			items = append(items, skill{rec.ID, slug, rec.Name, desc, scope, max(1, len(files)), resources.SkillHasScripts(files), rec.StorageBinding, archiveHash})
		}
		writeJSON(w, http.StatusOK, map[string]any{"skills": items})
		return
	}
	if !safeID(selector) {
		writeError(w, missing())
		return
	}
	rec, ok := s.resources.Current().Records[selector]
	if !ok && resources.ValidSkillSlug(selector) {
		rec, ok = s.cloudSkillsBySlug(session.OwnerID, session.ProjectID)[selector]
	}
	if !ok || !s.inCloudSkillScope(session.OwnerID, session.ProjectID, rec) || !s.control.SkillEnabledForMachine(rec, session.MachineID) {
		writeError(w, missing())
		return
	}
	archiveBytes, _, slug, _, err := s.buildCloudSkillArchiveBytes(rec)
	if err != nil {
		slog.Error("build runtime cloud skill archive", "skillId", rec.ID, "error", err)
		writeError(w, problem(500, "CLOUD_SKILL_UNAVAILABLE", "Cloud skill bundle is unavailable."))
		return
	}
	writeCloudSkillArchive(w, slug, digest(archiveBytes), archiveBytes)
}
