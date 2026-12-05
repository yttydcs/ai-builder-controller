package agentplatform

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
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
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	maxCloudSkillBundleBytes  = 8 << 20 // 8 MiB total uncompressed package content
	maxCloudSkillArchiveBytes = maxCloudSkillBundleBytes + (1 << 20)
	maxCloudSkillZipBytes     = 8 << 20 // 8 MiB uploaded .zip archive
	maxCloudSkillFiles        = 64
	maxCloudSkillsPerPrompt   = 16
)

var cloudSkillSlugPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$`)

type SkillFileSummary struct {
	Path       string `json:"path"`
	Size       int64  `json:"size"`
	SHA256     string `json:"sha256"`
	Executable bool   `json:"executable,omitempty"`
	IsText     bool   `json:"isText"`
}

type SkillFileEntry struct {
	Path          string `json:"path"`
	Size          int64  `json:"size"`
	SHA256        string `json:"sha256"`
	Executable    bool   `json:"executable,omitempty"`
	IsText        bool   `json:"isText"`
	Content       string `json:"content,omitempty"`
	ContentBase64 string `json:"contentBase64,omitempty"`
	raw           []byte
}

type CloudSkillCommandItem struct {
	ID          string             `json:"id"`
	Slug        string             `json:"slug"`
	Name        string             `json:"name"`
	Description string             `json:"description,omitempty"`
	ProjectID   string             `json:"projectId,omitempty"`
	ArchiveHash string             `json:"archiveHash"`
	ArchiveSize int64              `json:"archiveSize"`
	FileCount   int                `json:"fileCount"`
	Files       []SkillFileSummary `json:"files,omitempty"`
}

func (s *Server) cloudSkillRoutes() {
	s.mux.HandleFunc("GET /api/v1/cloud-skills", s.cloudSkillsHTTP)
	s.mux.HandleFunc("POST /api/v1/cloud-skills", s.cloudSkillsHTTP)
	s.mux.HandleFunc("POST /api/v1/cloud-skills/parse-zip", s.parseCloudSkillZipHTTP)
	s.mux.HandleFunc("GET /api/v1/cloud-skills/{id}", s.cloudSkillsHTTP)
	s.mux.HandleFunc("POST /api/v1/cloud-skills/{id}", s.cloudSkillsHTTP)
	s.mux.HandleFunc("POST /api/v1/cloud-skills/{id}/delete", s.cloudSkillsHTTP)
	s.mux.HandleFunc("GET /api/v1/cloud-skills/{id}/export", s.cloudSkillsHTTP)
	s.mux.HandleFunc("GET /api/v1/node/commands/{commandId}/cloud-skills/{skillId}", s.commandCloudSkillHTTP)
}

func validCloudSkillSlug(slug string) bool {
	return len(slug) >= 1 && len(slug) <= 64 && cloudSkillSlugPattern.MatchString(slug)
}

func normalizeCloudSkillSlugCandidate(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "$")
	var b strings.Builder
	prevHyphen := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevHyphen = false
		} else if (r == '-' || r == '_' || r == ' ' || r == '.') && b.Len() > 0 && !prevHyphen {
			b.WriteByte('-')
			prevHyphen = true
		}
		if b.Len() >= 64 {
			break
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return ""
	}
	return out
}

func validCloudSkillFilePath(rel string) bool {
	if rel == "" || len(rel) > 240 || !utf8.ValidString(rel) || strings.HasPrefix(rel, "/") || strings.HasSuffix(rel, "/") || strings.ContainsRune(rel, '\\') {
		return false
	}
	for _, ch := range rel {
		if unicode.IsControl(ch) || strings.ContainsRune(`<>:"|?*`, ch) {
			return false
		}
	}
	parts := strings.Split(rel, "/")
	if len(parts) > 6 {
		return false
	}
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." || strings.TrimSpace(seg) != seg || strings.HasSuffix(seg, ".") || len(seg) > 120 {
			return false
		}
		base := strings.ToUpper(strings.TrimRight(strings.SplitN(seg, ".", 2)[0], " "))
		if base == "CON" || base == "PRN" || base == "AUX" || base == "NUL" || base == "CONIN$" || base == "CONOUT$" {
			return false
		}
		if len(base) > 3 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) {
			digit, width := utf8.DecodeRuneInString(base[3:])
			if len(base) == 3+width && strings.ContainsRune("123456789\u00b9\u00b2\u00b3", digit) {
				return false
			}
		}
	}
	return true
}

type cloudSkillPathEntry struct {
	path string
	file bool
}

// Track implicit directories too, so every accepted bundle has the same layout
// on case-sensitive and case-insensitive filesystems.
func addCloudSkillPath(seen map[string]cloudSkillPathEntry, rel string) bool {
	for current := rel; current != "."; current = path.Dir(current) {
		key := strings.ToUpper(current)
		entry := cloudSkillPathEntry{path: current, file: current == rel}
		if prior, ok := seen[key]; ok && (prior != entry || entry.file) {
			return false
		}
		seen[key] = entry
	}
	return true
}

func parseSkillFrontmatter(md string) (name, description, body string) {
	normalized := strings.ReplaceAll(md, "\r\n", "\n")
	if !strings.HasPrefix(normalized, "---\n") {
		return "", "", md
	}
	rest := normalized[4:]
	endIdx := strings.Index(rest, "\n---\n")
	endLen := 5
	if endIdx < 0 && strings.HasSuffix(rest, "\n---") {
		endIdx = len(rest) - 4
		endLen = 4
	}
	if endIdx < 0 {
		return "", "", md
	}
	header := rest[:endIdx]
	body = strings.TrimLeft(rest[endIdx+endLen:], "\n")
	for _, line := range strings.Split(header, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		val := strings.TrimSpace(v)
		val = strings.Trim(val, `"'`)
		switch key {
		case "name":
			if name == "" {
				name = val
			}
		case "description":
			if description == "" {
				description = val
			}
		}
	}
	return name, description, body
}

func sanitizeSingleLineDescription(desc string) string {
	collapsed := strings.Join(strings.Fields(strings.ReplaceAll(strings.ReplaceAll(desc, "\r", " "), "\n", " ")), " ")
	if utf8.RuneCountInString(collapsed) > 1024 {
		runes := []rune(collapsed)
		collapsed = string(runes[:1024])
	}
	return collapsed
}

func ensureSkillFrontmatter(md, slug, description string) string {
	_, parsedDesc, body := parseSkillFrontmatter(md)
	if description == "" {
		description = parsedDesc
	}
	cleanDesc := sanitizeSingleLineDescription(description)
	if cleanDesc == "" {
		cleanDesc = slug
	}
	escapedDesc := strings.ReplaceAll(cleanDesc, `"`, `\"`)
	needsQuotes := strings.ContainsAny(cleanDesc, `:#{}[]&*!|>'%@`+"`")
	descField := cleanDesc
	if needsQuotes {
		descField = `"` + escapedDesc + `"`
	}
	trimmedBody := strings.TrimLeft(strings.ReplaceAll(body, "\r\n", "\n"), "\n")
	if trimmedBody == "" {
		trimmedBody = "# " + slug + "\n"
	} else if !strings.HasSuffix(trimmedBody, "\n") {
		trimmedBody += "\n"
	}
	return fmt.Sprintf("---\nname: %s\ndescription: %s\n---\n\n%s", slug, descField, trimmedBody)
}

func inferRecordSkillMeta(record personalResource, rawBlob []byte) (slug, desc string, files []SkillFileSummary) {
	slug = record.SkillSlug
	desc = record.Description
	files = record.SkillFiles
	if !record.SkillBundle && len(rawBlob) > 0 {
		fmName, fmDesc, _ := parseSkillFrontmatter(string(rawBlob))
		if slug == "" {
			if validCloudSkillSlug(fmName) {
				slug = fmName
			} else {
				slug = normalizeCloudSkillSlugCandidate(fmName)
			}
		}
		if desc == "" && fmDesc != "" {
			desc = sanitizeSingleLineDescription(fmDesc)
		}
		if len(files) == 0 {
			files = []SkillFileSummary{{
				Path:   "SKILL.md",
				Size:   int64(len(rawBlob)),
				SHA256: digest(rawBlob),
				IsText: true,
			}}
		}
	}
	if slug == "" {
		slug = normalizeCloudSkillSlugCandidate(record.Name)
	}
	if slug == "" {
		slug = "skill-" + strings.TrimPrefix(record.ID, "resource_")
		if len(slug) > 24 {
			slug = slug[:24]
		}
	}
	return slug, desc, files
}

func isLikelyUTF8Text(data []byte) bool {
	if len(data) == 0 {
		return true
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return false
	}
	return utf8.Valid(data)
}

func defaultExecutablePath(relPath string) bool {
	lower := strings.ToLower(relPath)
	return strings.HasPrefix(lower, "scripts/") && (strings.HasSuffix(lower, ".sh") || strings.HasSuffix(lower, ".py") || strings.HasSuffix(lower, ".pl") || strings.HasSuffix(lower, ".rb") || !strings.Contains(path.Base(lower), "."))
}

func buildDeterministicSkillTarGz(entries []SkillFileEntry) ([]byte, error) {
	sorted := slices.Clone(entries)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Path == "SKILL.md" {
			return sorted[j].Path != "SKILL.md"
		}
		if sorted[j].Path == "SKILL.md" {
			return false
		}
		return sorted[i].Path < sorted[j].Path
	})
	var buf bytes.Buffer
	gzw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	gzw.ModTime = time.Unix(0, 0).UTC()
	tw := tar.NewWriter(gzw)
	for _, entry := range sorted {
		mode := int64(0o644)
		if entry.Executable {
			mode = 0o755
		}
		hdr := &tar.Header{
			Name:     entry.Path,
			Size:     int64(len(entry.raw)),
			Mode:     mode,
			Uid:      0,
			Gid:      0,
			ModTime:  time.Unix(0, 0).UTC(),
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			_ = tw.Close()
			_ = gzw.Close()
			return nil, err
		}
		if _, err := tw.Write(entry.raw); err != nil {
			_ = tw.Close()
			_ = gzw.Close()
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		_ = gzw.Close()
		return nil, err
	}
	if err := gzw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func unpackSkillTarGz(raw []byte) ([]SkillFileEntry, error) {
	gzr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	defer gzr.Close()
	tr := tar.NewReader(gzr)
	seen := map[string]cloudSkillPathEntry{}
	var entries []SkillFileEntry
	var total int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if hdr.Typeflag == tar.TypeDir {
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			return nil, errors.New("unsupported tar entry type in skill bundle")
		}
		cleanPath := strings.TrimPrefix(hdr.Name, "./")
		if !validCloudSkillFilePath(cleanPath) || !addCloudSkillPath(seen, cleanPath) {
			return nil, errors.New("invalid path in skill bundle")
		}
		if len(entries) >= maxCloudSkillFiles {
			return nil, errors.New("skill bundle exceeds maximum file count")
		}
		if hdr.Size < 0 || total+hdr.Size > maxCloudSkillBundleBytes {
			return nil, errors.New("skill bundle exceeds maximum byte size")
		}
		data, err := io.ReadAll(io.LimitReader(tr, maxCloudSkillBundleBytes-total+1))
		if err != nil {
			return nil, err
		}
		total += int64(len(data))
		if total > maxCloudSkillBundleBytes {
			return nil, errors.New("skill bundle exceeds maximum byte size")
		}
		isText := isLikelyUTF8Text(data)
		entry := SkillFileEntry{
			Path:       cleanPath,
			Size:       int64(len(data)),
			SHA256:     digest(data),
			Executable: hdr.Mode&0o111 != 0,
			IsText:     isText,
			raw:        data,
		}
		if isText {
			entry.Content = string(data)
		} else {
			entry.ContentBase64 = base64.StdEncoding.EncodeToString(data)
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

func (s *Server) readSkillEntries(record personalResource) ([]SkillFileEntry, error) {
	if record.StorageBinding != nil {
		return s.liveStorageSkillEntries(record)
	}
	raw, err := s.resources.readBlob(record)
	if err != nil {
		return nil, err
	}
	if !record.SkillBundle {
		return []SkillFileEntry{{
			Path:    "SKILL.md",
			Size:    int64(len(raw)),
			SHA256:  digest(raw),
			IsText:  true,
			Content: string(raw),
			raw:     raw,
		}}, nil
	}
	return unpackSkillTarGz(raw)
}

func extractSkillPrimaryMarkdownFromBlob(record personalResource, raw []byte) (string, error) {
	if !record.SkillBundle {
		return string(raw), nil
	}
	entries, err := unpackSkillTarGz(raw)
	if err != nil {
		return "", err
	}
	for _, entry := range entries {
		if entry.Path == "SKILL.md" {
			return string(entry.raw), nil
		}
	}
	return "", errors.New("SKILL.md missing from skill bundle")
}

func buildSkillZipArchive(slug string, entries []SkillFileEntry) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	prefix := slug
	if prefix == "" {
		prefix = "skill"
	}
	for _, entry := range entries {
		hdr := &zip.FileHeader{
			Name:   prefix + "/" + entry.Path,
			Method: zip.Deflate,
		}
		hdr.Modified = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		if entry.Executable {
			hdr.SetMode(0o755)
		} else {
			hdr.SetMode(0o644)
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			_ = zw.Close()
			return nil, err
		}
		if _, err := w.Write(entry.raw); err != nil {
			_ = zw.Close()
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func parseUploadedSkillZip(zipBytes []byte) ([]SkillFileEntry, string, error) {
	if int64(len(zipBytes)) > maxCloudSkillZipBytes {
		return nil, "", problem(413, "RESOURCE_TOO_LARGE", "Uploaded .zip archive exceeds the 8 MiB limit.")
	}
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return nil, "", invalid("Uploaded file is not a valid .zip archive.")
	}
	type rawZipItem struct {
		rel  string
		exec bool
		data []byte
	}
	var rawItems []rawZipItem
	var totalBytes int64
	for _, zf := range zr.File {
		if zf.FileInfo().IsDir() {
			continue
		}
		if !zf.Mode().IsRegular() {
			return nil, "", invalid("Only regular files are permitted in skill archives.")
		}
		clean := strings.ReplaceAll(zf.Name, "\\", "/")
		if clean == "" || strings.HasPrefix(clean, "__MACOSX/") || strings.HasSuffix(clean, "/.DS_Store") || clean == ".DS_Store" {
			continue
		}
		for _, segment := range strings.Split(clean, "/") {
			if !validCloudSkillFilePath(segment) {
				return nil, "", invalid(fmt.Sprintf("Invalid or unsafe file path in archive: %q.", clean))
			}
		}
		rc, err := zf.Open()
		if err != nil {
			return nil, "", invalid("Unable to read entry inside .zip archive.")
		}
		data, readErr := io.ReadAll(io.LimitReader(rc, maxCloudSkillBundleBytes-totalBytes+1))
		_ = rc.Close()
		if readErr != nil {
			return nil, "", invalid("Unable to decompress entry inside .zip archive.")
		}
		totalBytes += int64(len(data))
		if totalBytes > maxCloudSkillBundleBytes {
			return nil, "", problem(413, "RESOURCE_TOO_LARGE", "Uncompressed skill files exceed the 8 MiB package limit.")
		}
		rawItems = append(rawItems, rawZipItem{
			rel:  clean,
			exec: zf.Mode()&0o111 != 0,
			data: data,
		})
		if len(rawItems) > maxCloudSkillFiles {
			return nil, "", invalid("A skill package can contain at most 64 files.")
		}
	}
	if len(rawItems) == 0 {
		return nil, "", invalid("The .zip archive contains no files.")
	}

	// Automatically strip a common single wrapper folder (e.g. my-skill/SKILL.md -> SKILL.md)
	inferredFolder := ""
	hasRootSkill := false
	for _, item := range rawItems {
		if strings.EqualFold(item.rel, "SKILL.md") {
			hasRootSkill = true
			break
		}
	}
	if !hasRootSkill {
		firstSeg := ""
		allSharePrefix := true
		for _, item := range rawItems {
			seg, rest, ok := strings.Cut(item.rel, "/")
			if !ok || seg == "" || rest == "" {
				allSharePrefix = false
				break
			}
			if firstSeg == "" {
				firstSeg = seg
			} else if firstSeg != seg {
				allSharePrefix = false
				break
			}
		}
		if allSharePrefix && firstSeg != "" {
			inferredFolder = firstSeg
			for i := range rawItems {
				_, rest, _ := strings.Cut(rawItems[i].rel, "/")
				rawItems[i].rel = rest
			}
		}
	}

	seen := map[string]cloudSkillPathEntry{}
	var entries []SkillFileEntry
	foundMain := false
	for _, item := range rawItems {
		rel := item.rel
		if strings.EqualFold(rel, "skill.md") {
			rel = "SKILL.md"
		}
		if !validCloudSkillFilePath(rel) {
			return nil, "", invalid(fmt.Sprintf("Invalid or unsafe file path in archive: %q.", rel))
		}
		if !addCloudSkillPath(seen, rel) {
			return nil, "", invalid(fmt.Sprintf("Conflicting file path in archive: %q.", rel))
		}
		if rel == "SKILL.md" {
			foundMain = true
			if !isLikelyUTF8Text(item.data) || strings.TrimSpace(string(item.data)) == "" {
				return nil, "", invalid("SKILL.md must be non-empty UTF-8 Markdown text.")
			}
		}
		isText := isLikelyUTF8Text(item.data)
		entry := SkillFileEntry{
			Path:       rel,
			Size:       int64(len(item.data)),
			SHA256:     digest(item.data),
			Executable: item.exec || defaultExecutablePath(rel),
			IsText:     isText,
			raw:        item.data,
		}
		if isText {
			entry.Content = string(item.data)
		} else {
			entry.ContentBase64 = base64.StdEncoding.EncodeToString(item.data)
		}
		entries = append(entries, entry)
	}
	if !foundMain {
		return nil, "", invalid("Skill package must contain a root SKILL.md file.")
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
	return entries, inferredFolder, nil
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

func (s *Server) parseCloudSkillZipHTTP(w http.ResponseWriter, r *http.Request) {
	if _, err := s.personalPrincipal(r); err != nil {
		writeError(w, err)
		return
	}
	mediaType, _, parseErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if parseErr != nil || mediaType != "application/json" {
		writeError(w, problem(415, "UNSUPPORTED_MEDIA_TYPE", "Send an application/json request body."))
		return
	}
	limit := int64((maxCloudSkillZipBytes+2)/3*4 + 16384)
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
	entries, folderName, err := parseUploadedSkillZip(zipBytes)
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
	fmName, fmDesc, _ := parseSkillFrontmatter(mainMD)
	slug := normalizeCloudSkillSlugCandidate(fmName)
	if slug == "" {
		slug = normalizeCloudSkillSlugCandidate(folderName)
	}
	displayName := strings.TrimSpace(fmName)
	if displayName == "" {
		displayName = folderName
	}
	writeJSON(w, 200, map[string]any{
		"name":        displayName,
		"slug":        slug,
		"description": sanitizeSingleLineDescription(fmDesc),
		"files":       entries,
	})
}

func (s *Server) canReadCloudSkill(st *state, userID string, record personalResource) bool {
	if !isCloudSkillRecord(record) {
		return false
	}
	if record.ProjectID == "" {
		return record.OwnerID == userID
	}
	return st.Projects[record.ProjectID] != nil && projectRole(st, userID, record.ProjectID) != ""
}

func (s *Server) canEditCloudSkill(st *state, userID string, record personalResource) bool {
	if !isCloudSkillRecord(record) {
		return false
	}
	if record.ProjectID == "" {
		return record.OwnerID == userID
	}
	return st.Projects[record.ProjectID] != nil && editable(projectRole(st, userID, record.ProjectID))
}

func (s *Server) cloudSkillRecordMeta(record personalResource) (string, string, []SkillFileSummary) {
	var raw []byte
	if !record.SkillBundle && (record.SkillSlug == "" || len(record.SkillFiles) == 0) {
		raw, _ = s.resources.readBlob(record)
	}
	return inferRecordSkillMeta(record, raw)
}

func (s *Server) inCloudSkillScope(st *state, userID, projectID string, rec personalResource) bool {
	return (rec.ProjectID == "" || rec.ProjectID == projectID) && s.canReadCloudSkill(st, userID, rec)
}

func (s *Server) cloudSkillsBySlug(st *state, userID, projectID string) map[string]personalResource {
	out := make(map[string]personalResource)
	for _, id := range sortedKeys(s.resources.state.Records) {
		rec := s.resources.state.Records[id]
		if !s.inCloudSkillScope(st, userID, projectID, rec) {
			continue
		}
		slug, _, _ := s.cloudSkillRecordMeta(rec)
		if current, ok := out[slug]; !ok || current.ProjectID == "" && rec.ProjectID != "" {
			out[slug] = rec
		}
	}
	return out
}

func cloudSkillHasScripts(files []SkillFileSummary) bool {
	return slices.ContainsFunc(files, func(f SkillFileSummary) bool {
		return f.Executable || strings.HasPrefix(strings.ToLower(f.Path), "scripts/")
	})
}

func (s *Server) cloudSkillSummaryDTO(st *state, userID string, record personalResource) map[string]any {
	return s.cloudSkillSummaryWithEntries(st, userID, record, nil)
}

func (s *Server) cloudSkillSummaryWithEntries(st *state, userID string, record personalResource, entries []SkillFileEntry) map[string]any {
	slug, desc, files := s.cloudSkillRecordMeta(record)
	var archiveHash string
	var contentUnavailable bool
	if record.StorageBinding != nil {
		var err error
		if entries == nil {
			entries, err = s.liveStorageSkillEntries(record)
		}
		if err == nil {
			var liveDescription string
			files, liveDescription = summarizeStorageSkill(entries)
			if liveDescription != "" {
				desc = liveDescription
			}
			archive, _, _, _, buildErr := s.buildCloudSkillArchiveFromEntries(record, slices.Clone(entries))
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
		if p := st.Projects[record.ProjectID]; p != nil {
			projectName = p.Project.Name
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
		"hasScripts":  cloudSkillHasScripts(files),
		"size":        totalBytes,
		"skillBundle": record.SkillBundle,
		"canEdit":     s.canEditCloudSkill(st, userID, record),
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

func (s *Server) cloudSkillsHTTP(w http.ResponseWriter, r *http.Request) {
	if len(r.URL.Query()) > 0 {
		writeError(w, invalid("Unsupported cloud-skills query."))
		return
	}
	s.store.mu.Lock()
	p, err := s.authenticate(&s.store.state, r)
	if err != nil {
		s.store.mu.Unlock()
		writeError(w, err)
		return
	}
	if p.Legacy || p.CookieToken == "" {
		s.store.mu.Unlock()
		writeError(w, problem(403, "ACCOUNT_REQUIRED", "Sign in with a personal account to manage cloud skills."))
		return
	}
	withActor(r, p)

	var raw []byte
	if r.Method == "POST" {
		s.store.mu.Unlock()
		mediaType, _, parseErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if parseErr != nil || mediaType != "application/json" {
			writeError(w, problem(415, "UNSUPPORTED_MEDIA_TYPE", "Send an application/json request body."))
			return
		}
		if !validUUID(r.Header.Get("Idempotency-Key")) {
			writeError(w, invalid("Idempotency-Key must be a stable UUID."))
			return
		}
		select {
		case s.resources.readSlots <- struct{}{}:
			defer func() { <-s.resources.readSlots }()
		default:
			writeError(w, problem(429, "RESOURCE_BUSY", "Other resource writes are in progress; retry this request with the same key."))
			return
		}
		limit := int64((maxCloudSkillBundleBytes+2)/3*4 + 65536)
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
		s.store.mu.Lock()
	}

	s.resources.mu.Lock()
	releaseResources := sync.OnceFunc(s.resources.mu.Unlock)
	releaseControl := sync.OnceFunc(s.store.mu.Unlock)
	release := func() { releaseResources(); releaseControl() }
	defer release()
	w = &resourceResponseWriter{ResponseWriter: w, release: release}

	st := &s.store.state
	id := r.PathValue("id")

	if r.Method == "GET" {
		if id == "" {
			var records []personalResource
			for _, rec := range s.resources.state.Records {
				if s.canReadCloudSkill(st, p.UserID, rec) {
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
				items = append(items, s.cloudSkillSummaryDTO(st, p.UserID, rec))
			}
			writeJSON(w, 200, map[string]any{
				"skills": items,
				"limits": map[string]any{
					"maxBundleBytes": maxCloudSkillBundleBytes,
					"maxFiles":       maxCloudSkillFiles,
				},
			})
			return
		}

		rec, ok := s.resources.state.Records[id]
		if !safeID(id) || !ok || !s.canReadCloudSkill(st, p.UserID, rec) {
			writeError(w, missing())
			return
		}
		entries, err := s.readSkillEntries(rec)
		if err != nil {
			slog.Error("read cloud skill entries", "id", id, "error", err)
			writeError(w, problem(500, "RESOURCE_CONTENT_UNAVAILABLE", "Cloud skill content could not be read."))
			return
		}
		slug, _, _ := inferRecordSkillMeta(rec, nil)
		if strings.HasSuffix(r.URL.Path, "/export") {
			zipBytes, err := buildSkillZipArchive(slug, entries)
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
		detail := s.cloudSkillSummaryWithEntries(st, p.UserID, rec, entries)
		detail["files"] = entries
		writeJSON(w, 200, map[string]any{"skill": detail})
		return
	}

	// POST mutation (create / update / delete)
	key := cloudSkillReplayPrefix(p.UserID) + r.Header.Get("Idempotency-Key")
	h := sha256.New()
	_, _ = io.WriteString(h, r.Method+" "+r.URL.Path+"\n")
	_, _ = h.Write(raw)
	requestHash := hex.EncodeToString(h.Sum(nil))
	if replay, ok := s.resources.state.Replays[key]; ok && s.now().Before(replay.Expires) {
		if replay.Hash != requestHash {
			writeError(w, problem(409, "IDEMPOTENCY_CONFLICT", "This key was used for a different cloud-skill request."))
			return
		}
		if replay.ProjectID != "" && !editable(projectRole(st, p.UserID, replay.ProjectID)) {
			writeError(w, problem(403, "FORBIDDEN", "Your project role cannot modify shared cloud skills."))
			return
		}
		w.WriteHeader(replay.Status)
		_, _ = w.Write(replay.Body)
		return
	}

	if id != "" {
		for _, op := range st.ResourceSync {
			if op.Operation.ResourceID == id && op.Operation.Action == "apply" && op.Operation.Status == "pending" && s.now().Before(op.Operation.ExpiresAt) {
				writeError(w, conflict("This skill has a pending device apply; wait for its result before changing or deleting it."))
				return
			}
		}
	}

	next := cloneAccountResources(s.resources.state)
	next.Replays = map[string]resourceReplay{}
	next.SeededIntegrations = cloneSeededIntegrations(s.resources.state.SeededIntegrations)
	next.ConfigVariables = cloneConfigVariables(s.resources.state.ConfigVariables)
	next.ModelPins = make(map[string]modelPinPreferences, len(s.resources.state.ModelPins))
	for owner, pins := range s.resources.state.ModelPins {
		next.ModelPins[owner] = pins
	}
	for rid, replay := range s.resources.state.Replays {
		if s.now().Before(replay.Expires) {
			next.Replays[rid] = replay
		}
	}
	if len(next.Replays) >= maximumResourceReplays {
		writeError(w, problem(507, "RESOURCE_QUOTA", "Resource request history is full."))
		return
	}

	status, response, projID, newBlob, retiredBlob, mutErr := s.mutateCloudSkill(st, &next, r, raw, p.UserID)
	if mutErr != nil {
		s.resources.removeUnreferenced(newBlob)
		writeError(w, mutErr)
		return
	}
	encoded, err := json.Marshal(response)
	if err != nil {
		s.resources.removeUnreferenced(newBlob)
		writeError(w, err)
		return
	}
	next.Replays[key] = resourceReplay{
		OwnerID:   p.UserID,
		ProjectID: projID,
		Hash:      requestHash,
		Status:    status,
		Body:      encoded,
		Expires:   s.now().UTC().Add(7 * 24 * time.Hour),
	}
	if err := s.resources.save(next); err != nil {
		s.resources.removeUnreferenced(newBlob)
		slog.Error("persist cloud skill", "error", err)
		writeError(w, err)
		return
	}
	s.resources.removeUnreferenced(retiredBlob)
	w.WriteHeader(status)
	_, _ = w.Write(encoded)
}

func (s *Server) mutateCloudSkill(st *state, next *resourceState, r *http.Request, raw []byte, userID string) (status int, response any, projectID, newBlob, retiredBlob string, err error) {
	id := r.PathValue("id")
	var record personalResource
	if id != "" {
		var ok bool
		record, ok = next.Records[id]
		if !safeID(id) || !ok || !s.canReadCloudSkill(st, userID, record) {
			err = missing()
			return
		}
		if !s.canEditCloudSkill(st, userID, record) {
			err = problem(403, "FORBIDDEN", "Your project role cannot modify shared cloud skills.")
			return
		}
		projectID = record.ProjectID
		if strings.HasSuffix(r.URL.Path, "/delete") {
			var delIn struct {
				ExpectedVersion int `json:"expectedVersion"`
			}
			if err = decodeBody(raw, &delIn); err != nil {
				return
			}
			if err = versionMatches(record, delIn.ExpectedVersion); err != nil {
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
		record = personalResource{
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
		if err = versionMatches(record, input.ExpectedVersion); err != nil {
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
		if st.Projects[targetProjectID] == nil || projectRole(st, userID, targetProjectID) == "" {
			err = missing()
			return
		}
		if !editable(projectRole(st, userID, targetProjectID)) {
			err = problem(403, "FORBIDDEN", "Your project role cannot create or move shared cloud skills.")
			return
		}
		if record.Version > 0 && record.ProjectID == "" {
			for _, op := range st.ResourceSync {
				if op.Operation.ResourceID == record.ID {
					err = conflict("Disable machine sync records before moving a personal skill into a project.")
					return
				}
			}
		}
	}
	record.ProjectID = targetProjectID
	projectID = targetProjectID
	if binding := record.StorageBinding; binding != nil {
		var volume StorageVolume
		volume, err = s.storage.authorizedVolume(st, assetAccess{userID: userID}, binding.VolumeID, true)
		if err != nil {
			return
		}
		if volume.ProjectID != targetProjectID {
			err = invalid("The storage-backed skill must remain in its volume's scope.")
			return
		}
	}

	var entries []SkillFileEntry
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
		entries, inferredFolder, err = parseUploadedSkillZip(zipBytes)
		if err != nil {
			return
		}
	} else {
		if len(input.Files) == 0 || len(input.Files) > maxCloudSkillFiles {
			err = invalid("Provide 1..64 files in the cloud skill package (including SKILL.md).")
			return
		}
		seen := map[string]cloudSkillPathEntry{}
		var totalBytes int64
		for _, f := range input.Files {
			rel := strings.TrimSpace(f.Path)
			if strings.EqualFold(rel, "skill.md") {
				rel = "SKILL.md"
			}
			if !validCloudSkillFilePath(rel) {
				err = invalid(fmt.Sprintf("Invalid or unsafe skill file path: %q.", f.Path))
				return
			}
			if !addCloudSkillPath(seen, rel) {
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
				isText = isLikelyUTF8Text(data)
			} else {
				err = invalid(fmt.Sprintf("File %q requires content or contentBase64.", rel))
				return
			}
			totalBytes += int64(len(data))
			if totalBytes > maxCloudSkillBundleBytes {
				err = problem(413, "RESOURCE_TOO_LARGE", "Cloud skill package exceeds the 8 MiB limit.")
				return
			}
			execFlag := defaultExecutablePath(rel)
			if f.Executable != nil {
				execFlag = *f.Executable
			}
			entries = append(entries, SkillFileEntry{
				Path:       rel,
				Size:       int64(len(data)),
				SHA256:     digest(data),
				Executable: execFlag,
				IsText:     isText,
				raw:        data,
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
	if mainIdx < 0 || !entries[mainIdx].IsText || strings.TrimSpace(string(entries[mainIdx].raw)) == "" {
		err = invalid("Cloud skills require a non-empty UTF-8 SKILL.md entry file.")
		return
	}

	fmName, fmDesc, _ := parseSkillFrontmatter(string(entries[mainIdx].raw))
	slug := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(input.Slug), "$"))
	if slug == "" {
		slug = normalizeCloudSkillSlugCandidate(fmName)
	}
	if slug == "" {
		slug = normalizeCloudSkillSlugCandidate(input.Name)
	}
	if slug == "" {
		slug = normalizeCloudSkillSlugCandidate(inferredFolder)
	}
	if !validCloudSkillSlug(slug) {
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

	desc := sanitizeSingleLineDescription(input.Description)
	if desc == "" {
		desc = sanitizeSingleLineDescription(fmDesc)
	}
	if desc == "" {
		desc = displayName
	}

	// Synchronize SKILL.md frontmatter with canonical slug & description
	syncedMD := ensureSkillFrontmatter(string(entries[mainIdx].raw), slug, desc)
	entries[mainIdx].raw = []byte(syncedMD)
	entries[mainIdx].Content = syncedMD
	entries[mainIdx].Size = int64(len(entries[mainIdx].raw))
	entries[mainIdx].SHA256 = digest(entries[mainIdx].raw)

	// Enforce unique $slug within the same scope (Personal of OwnerID, or ProjectID)
	for existingID, existing := range next.Records {
		if existingID == record.ID || !isCloudSkillRecord(existing) {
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
			if rawEx, rErr := s.resources.readBlob(existing); rErr == nil {
				exSlug, _, _ = inferRecordSkillMeta(existing, rawEx)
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

	summaries := make([]SkillFileSummary, 0, len(entries))
	var totalUncompressed int64
	for _, e := range entries {
		totalUncompressed += e.Size
		summaries = append(summaries, SkillFileSummary{
			Path:       e.Path,
			Size:       e.Size,
			SHA256:     e.SHA256,
			Executable: e.Executable,
			IsText:     e.IsText,
		})
	}
	if totalUncompressed > maxCloudSkillBundleBytes {
		err = problem(413, "RESOURCE_TOO_LARGE", "Cloud skill package exceeds the 8 MiB limit.")
		return
	}

	useBundle := len(entries) > 1 || entries[0].Executable || record.ProjectID != "" || int64(len(entries[0].raw)) > s.resources.limits.MaxConfigurationBytes
	var blobBytes []byte
	if useBundle {
		blobBytes, err = buildDeterministicSkillTarGz(entries)
		if err != nil {
			return
		}
	} else {
		blobBytes = entries[0].raw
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

	if record.StorageBinding == nil {
		err = s.checkResourceQuota(*next, record)
	}
	if err != nil {
		return
	}
	if record.StorageBinding != nil {
		if err = s.writeStorageSkillEntries(r.Context(), record, entries); err != nil {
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
		if err = s.resources.writeBlob(newBlob, blobBytes); err != nil {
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
	summary := s.cloudSkillSummaryWithEntries(st, userID, record, entries)
	for i := range entries {
		if entries[i].IsText {
			entries[i].Content = string(entries[i].raw)
		} else {
			entries[i].ContentBase64 = base64.StdEncoding.EncodeToString(entries[i].raw)
		}
	}
	summary["files"] = entries
	return status, map[string]any{"skill": summary}, projectID, newBlob, retiredBlob, nil
}

func isMentionLeadBoundary(r rune) bool {
	return unicode.IsSpace(r) || strings.ContainsRune(`([{"'“‘<`, r)
}

func isMentionTrailBoundary(r rune) bool {
	return unicode.IsSpace(r) || strings.ContainsRune(`.,;:!?)]}"'”’>，。；：！？）】》、`, r)
}

func extractCloudSkillMentionsFromText(text string) []string {
	var slugs []string
	seen := map[string]bool{}
	runes := []rune(text)
	for i := 0; i < len(runes); i++ {
		if runes[i] != '$' {
			continue
		}
		if i > 0 && !isMentionLeadBoundary(runes[i-1]) {
			continue
		}
		j := i + 1
		for j < len(runes) {
			ch := runes[j]
			if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' {
				j++
			} else {
				break
			}
		}
		if j == i+1 || j < len(runes) && !isMentionTrailBoundary(runes[j]) {
			continue
		}
		slug := string(runes[i+1 : j])
		if validCloudSkillSlug(slug) && !seen[slug] {
			seen[slug] = true
			slugs = append(slugs, slug)
			if len(slugs) >= maxCloudSkillsPerPrompt {
				break
			}
		}
		i = j - 1
	}
	return slugs
}

func (s *Server) buildCloudSkillArchiveBytes(record personalResource) ([]byte, []SkillFileEntry, string, string, error) {
	entries, err := s.readSkillEntries(record)
	if err != nil {
		return nil, nil, "", "", err
	}
	return s.buildCloudSkillArchiveFromEntries(record, entries)
}

func (s *Server) buildCloudSkillArchiveFromEntries(record personalResource, entries []SkillFileEntry) ([]byte, []SkillFileEntry, string, string, error) {
	var main []byte
	remaining := int64(maxCloudSkillBundleBytes)
	const originPlaceholder = "{{platform.origin}}"
	origin := s.auth.publicOrigin
	for i := range entries {
		entry := &entries[i]
		size := int64(len(entry.raw))
		if origin != "" && entry.IsText {
			count := strings.Count(entry.Content, originPlaceholder)
			size += int64(count) * int64(len(origin)-len(originPlaceholder))
			if count > 0 && size <= remaining {
				entry.Content = strings.ReplaceAll(entry.Content, originPlaceholder, origin)
				entry.raw = []byte(entry.Content)
				entry.Size = size
				entry.SHA256 = digest(entry.raw)
			}
		}
		if size > remaining {
			return nil, nil, "", "", errors.New("cloud skill exceeds the expanded package size limit")
		}
		remaining -= size
		if entry.Path == "SKILL.md" {
			main = entry.raw
		}
	}
	if len(main) == 0 {
		return nil, nil, "", "", errors.New("SKILL.md is missing or empty")
	}
	slug, desc, _ := inferRecordSkillMeta(record, main)
	if record.StorageBinding != nil {
		_, currentDescription, _ := parseSkillFrontmatter(string(main))
		if currentDescription != "" {
			desc = currentDescription
		}
	}
	archiveBytes, err := buildDeterministicSkillTarGz(entries)
	if err != nil {
		return nil, nil, "", "", err
	}
	return archiveBytes, entries, slug, desc, nil
}

type cloudSkillSource struct {
	userID string
	text   string
	ids    []string
}

// Callers lock the Controller state before the resource state.
func (s *Server) resolveMessageCloudSkills(st *state, record *sessionRecord, sources []cloudSkillSource) ([]CloudSkillCommandItem, map[string]string, error) {
	if !slices.ContainsFunc(sources, func(source cloudSkillSource) bool {
		return len(source.ids) != 0 || source.userID != "" && strings.Contains(source.text, "$")
	}) {
		return nil, nil, nil
	}
	var selectedRecords []personalResource
	seenID := map[string]bool{}
	var bySender map[string]map[string]personalResource

	s.resources.mu.Lock()
	defer s.resources.mu.Unlock()
	for _, source := range sources {
		if source.userID == "" {
			if len(source.ids) > 0 {
				return nil, nil, problem(403, "ACCOUNT_REQUIRED", "Sign in to invoke cloud skills.")
			}
			continue
		}
		seenSlug := map[string]bool{}
		for _, rawID := range source.ids {
			id := strings.TrimPrefix(strings.TrimSpace(rawID), "cloud_skill:")
			if !safeID(id) {
				return nil, nil, invalid("Invalid cloudSkillId.")
			}
			rec, ok := s.resources.state.Records[id]
			if !ok || !s.canReadCloudSkill(st, source.userID, rec) {
				return nil, nil, problem(404, "CLOUD_SKILL_NOT_FOUND", "A selected cloud skill does not exist or you do not have access to it.")
			}
			if rec.ProjectID != "" && rec.ProjectID != record.Session.ProjectID {
				return nil, nil, problem(403, "CLOUD_SKILL_SCOPE_MISMATCH", "Project cloud skills can only be invoked inside their own project sessions.")
			}
			slug, _, _ := s.cloudSkillRecordMeta(rec)
			seenSlug[slug] = true
			if !seenID[id] {
				seenID[id] = true
				selectedRecords = append(selectedRecords, rec)
			}
		}
		mentions := extractCloudSkillMentionsFromText(source.text)
		if len(mentions) > 0 && (len(sources) != 1 || len(selectedRecords) < maxCloudSkillsPerPrompt) {
			if bySender == nil {
				bySender = make(map[string]map[string]personalResource)
			}
			index, ok := bySender[source.userID]
			if !ok {
				index = s.cloudSkillsBySlug(st, source.userID, record.Session.ProjectID)
				bySender[source.userID] = index
			}
			for _, slug := range mentions {
				if rec, ok := index[slug]; ok && !seenSlug[slug] && !seenID[rec.ID] {
					seenID[rec.ID] = true
					selectedRecords = append(selectedRecords, rec)
				}
				if len(sources) == 1 && len(selectedRecords) == maxCloudSkillsPerPrompt {
					break
				}
			}
		}
		if len(selectedRecords) > maxCloudSkillsPerPrompt {
			return nil, nil, problem(422, "CLOUD_SKILL_LIMIT", "At most 16 distinct cloud skills can be dispatched together. Remove some queued messages from the session inbox.")
		}
	}
	if len(selectedRecords) == 0 {
		return nil, nil, nil
	}

	items := make([]CloudSkillCommandItem, 0, len(selectedRecords))
	inlineFallbacks := map[string]string{}
	for _, rec := range selectedRecords {
		archiveBytes, entries, slug, desc, err := s.buildCloudSkillArchiveBytes(rec)
		if err != nil {
			return nil, nil, problem(500, "CLOUD_SKILL_UNAVAILABLE", "Unable to package referenced cloud skill.")
		}
		summaries := make([]SkillFileSummary, 0, len(entries))
		for _, e := range entries {
			summaries = append(summaries, SkillFileSummary{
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
		items = append(items, CloudSkillCommandItem{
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

func inlineCloudSkillFallbackPrompt(items []CloudSkillCommandItem, inlineMD map[string]string) string {
	if len(items) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("<cloud_skills>\n")
	b.WriteString("The user explicitly invoked the following AI Builder Cloud Skill(s) via `$slug` for this turn:\n")
	for _, item := range items {
		md := inlineMD[item.ID]
		fmt.Fprintf(&b, "<cloud_skill slug=%q name=%q>\n%s\n</cloud_skill>\n", item.Slug, item.Name, strings.TrimSpace(md))
	}
	b.WriteString("</cloud_skills>\n\n")
	return b.String()
}

func commandCloudSkill(raw any, skillID string) (CloudSkillCommandItem, bool) {
	switch list := raw.(type) {
	case []CloudSkillCommandItem:
		for _, item := range list {
			if item.ID == skillID {
				return item, true
			}
		}
	case []any:
		for _, v := range list {
			if m, ok := v.(map[string]any); ok && m["id"] == skillID {
				hash, _ := m["archiveHash"].(string)
				size, _ := m["archiveSize"].(float64)
				project, _ := m["projectId"].(string)
				return CloudSkillCommandItem{ID: skillID, ArchiveHash: hash, ArchiveSize: int64(size), ProjectID: project}, true
			}
		}
	}
	return CloudSkillCommandItem{}, false
}

func (s *Server) commandCloudSkillHTTP(w http.ResponseWriter, r *http.Request) {
	s.store.mu.Lock()
	releaseControl := sync.OnceFunc(s.store.mu.Unlock)
	defer releaseControl()
	st := &s.store.state

	var command *commandRecord
	for _, c := range st.Commands {
		if c.Command.ID == r.PathValue("commandId") {
			command = c
			break
		}
	}
	if command == nil {
		writeError(w, missing())
		return
	}
	r.SetPathValue("id", command.Command.MachineID)
	if err := s.authorize(st, r, "node"); err != nil {
		writeError(w, err)
		return
	}
	m := st.Machines[command.Command.MachineID]
	skillID := r.PathValue("skillId")
	selected, referenced := commandCloudSkill(command.Command.Payload["cloudSkills"], skillID)
	if !safeID(skillID) || command.Retired || m == nil || command.InstanceID != m.Machine.InstanceID || command.Command.Type != "message" || !referenced {
		writeError(w, missing())
		return
	}

	s.resources.mu.Lock()
	releaseResources := sync.OnceFunc(s.resources.mu.Unlock)
	release := func() { releaseResources(); releaseControl() }
	defer release()
	w = &resourceResponseWriter{ResponseWriter: w, release: release}

	rec, ok := s.resources.state.Records[skillID]
	if !ok || !isCloudSkillRecord(rec) || rec.ProjectID != selected.ProjectID {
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

func (s *Server) runtimeCloudSkillsHTTP(w http.ResponseWriter, r *http.Request) {
	s.store.mu.Lock()
	releaseControl := sync.OnceFunc(s.store.mu.Unlock)
	defer releaseControl()
	st := &s.store.state
	if err := s.authorize(st, r, "runtime"); err != nil {
		writeError(w, err)
		return
	}
	if err := s.authorizeRuntimeRequest(st, r); err != nil {
		writeError(w, err)
		return
	}
	session := runtimeSource(st, r).Session
	w.Header().Set("Cache-Control", "private, no-store")

	s.resources.mu.Lock()
	releaseResources := sync.OnceFunc(s.resources.mu.Unlock)
	defer releaseResources()
	w = &resourceResponseWriter{ResponseWriter: w, release: func() {
		releaseResources()
		releaseControl()
	}}

	selector := r.PathValue("slugOrId")
	if selector == "" {
		type skill struct {
			ID             string                    `json:"id"`
			Slug           string                    `json:"slug"`
			Name           string                    `json:"name"`
			Description    string                    `json:"description"`
			Scope          string                    `json:"scope"`
			FileCount      int                       `json:"fileCount"`
			HasScripts     bool                      `json:"hasScripts"`
			StorageBinding *CloudSkillStorageBinding `json:"storageBinding,omitempty"`
			ArchiveHash    string                    `json:"archiveHash,omitempty"`
		}
		items := []skill{}
		for _, id := range sortedKeys(s.resources.state.Records) {
			rec := s.resources.state.Records[id]
			if !s.inCloudSkillScope(st, session.OwnerID, session.ProjectID, rec) {
				continue
			}
			slug, desc, files := s.cloudSkillRecordMeta(rec)
			var archiveHash string
			if rec.StorageBinding != nil {
				archive, entries, _, liveDescription, err := s.buildCloudSkillArchiveBytes(rec)
				if err != nil {
					continue
				}
				archiveHash = digest(archive)
				files, _ = summarizeStorageSkill(entries)
				desc = liveDescription
			}
			scope := "personal"
			if rec.ProjectID != "" {
				scope = "project"
			}
			items = append(items, skill{rec.ID, slug, rec.Name, desc, scope, max(1, len(files)), cloudSkillHasScripts(files), rec.StorageBinding, archiveHash})
		}
		writeJSON(w, http.StatusOK, map[string]any{"skills": items})
		return
	}
	if !safeID(selector) {
		writeError(w, missing())
		return
	}
	rec, ok := s.resources.state.Records[selector]
	if !ok && validCloudSkillSlug(selector) {
		rec, ok = s.cloudSkillsBySlug(st, session.OwnerID, session.ProjectID)[selector]
	}
	if !ok || !s.inCloudSkillScope(st, session.OwnerID, session.ProjectID, rec) {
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
