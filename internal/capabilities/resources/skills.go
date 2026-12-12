package resources

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ai-builder/controller/internal/contract"
)

const (
	MaxSkillBundleBytes  = 8 << 20 // 8 MiB total uncompressed package content
	MaxSkillArchiveBytes = MaxSkillBundleBytes + (1 << 20)
	MaxSkillZipBytes     = 8 << 20 // 8 MiB uploaded .zip archive
	MaxSkillFiles        = 64
	MaxSkillsPerPrompt   = 16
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
	Raw           []byte `json:"-"`
}

func ValidSkillSlug(slug string) bool {
	return len(slug) >= 1 && len(slug) <= 64 && cloudSkillSlugPattern.MatchString(slug)
}

func NormalizeSkillSlug(raw string) string {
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

func ValidSkillPath(rel string) bool {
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
type SkillPaths map[string]cloudSkillPathEntry

func (seen SkillPaths) Add(rel string) bool {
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

func ParseSkillFrontmatter(md string) (name, description, body string) {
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

func SkillDescription(desc string) string {
	collapsed := strings.Join(strings.Fields(strings.ReplaceAll(strings.ReplaceAll(desc, "\r", " "), "\n", " ")), " ")
	if utf8.RuneCountInString(collapsed) > 1024 {
		runes := []rune(collapsed)
		collapsed = string(runes[:1024])
	}
	return collapsed
}

func EnsureSkillFrontmatter(md, slug, description string) string {
	_, parsedDesc, body := ParseSkillFrontmatter(md)
	if description == "" {
		description = parsedDesc
	}
	cleanDesc := SkillDescription(description)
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

func IsSkillText(data []byte) bool {
	if len(data) == 0 {
		return true
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return false
	}
	return utf8.Valid(data)
}

func DefaultSkillExecutable(relPath string) bool {
	lower := strings.ToLower(relPath)
	return strings.HasPrefix(lower, "scripts/") && (strings.HasSuffix(lower, ".sh") || strings.HasSuffix(lower, ".py") || strings.HasSuffix(lower, ".pl") || strings.HasSuffix(lower, ".rb") || !strings.Contains(path.Base(lower), "."))
}

func BuildSkillTarGz(entries []SkillFileEntry) ([]byte, error) {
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
			Size:     int64(len(entry.Raw)),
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
		if _, err := tw.Write(entry.Raw); err != nil {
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

func UnpackSkillTarGz(raw []byte) ([]SkillFileEntry, error) {
	gzr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	defer gzr.Close()
	tr := tar.NewReader(gzr)
	seen := SkillPaths{}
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
		if !ValidSkillPath(cleanPath) || !seen.Add(cleanPath) {
			return nil, errors.New("invalid path in skill bundle")
		}
		if len(entries) >= MaxSkillFiles {
			return nil, errors.New("skill bundle exceeds maximum file count")
		}
		if hdr.Size < 0 || total+hdr.Size > MaxSkillBundleBytes {
			return nil, errors.New("skill bundle exceeds maximum byte size")
		}
		data, err := io.ReadAll(io.LimitReader(tr, MaxSkillBundleBytes-total+1))
		if err != nil {
			return nil, err
		}
		total += int64(len(data))
		if total > MaxSkillBundleBytes {
			return nil, errors.New("skill bundle exceeds maximum byte size")
		}
		isText := IsSkillText(data)
		entry := SkillFileEntry{
			Path:       cleanPath,
			Size:       int64(len(data)),
			SHA256:     digest(data),
			Executable: hdr.Mode&0o111 != 0,
			IsText:     isText,
			Raw:        data,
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

func BuildSkillZip(slug string, entries []SkillFileEntry) ([]byte, error) {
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
		if _, err := w.Write(entry.Raw); err != nil {
			_ = zw.Close()
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func ParseSkillZip(zipBytes []byte) ([]SkillFileEntry, string, error) {
	if int64(len(zipBytes)) > MaxSkillZipBytes {
		return nil, "", contract.NewProblem(413, "RESOURCE_TOO_LARGE", "Uploaded .zip archive exceeds the 8 MiB limit.")
	}
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return nil, "", invalidSkill("Uploaded file is not a valid .zip archive.")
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
			return nil, "", invalidSkill("Only regular files are permitted in skill archives.")
		}
		clean := strings.ReplaceAll(zf.Name, "\\", "/")
		if clean == "" || strings.HasPrefix(clean, "__MACOSX/") || strings.HasSuffix(clean, "/.DS_Store") || clean == ".DS_Store" {
			continue
		}
		for _, segment := range strings.Split(clean, "/") {
			if !ValidSkillPath(segment) {
				return nil, "", invalidSkill(fmt.Sprintf("Invalid or unsafe file path in archive: %q.", clean))
			}
		}
		rc, err := zf.Open()
		if err != nil {
			return nil, "", invalidSkill("Unable to read entry inside .zip archive.")
		}
		data, readErr := io.ReadAll(io.LimitReader(rc, MaxSkillBundleBytes-totalBytes+1))
		_ = rc.Close()
		if readErr != nil {
			return nil, "", invalidSkill("Unable to decompress entry inside .zip archive.")
		}
		totalBytes += int64(len(data))
		if totalBytes > MaxSkillBundleBytes {
			return nil, "", contract.NewProblem(413, "RESOURCE_TOO_LARGE", "Uncompressed skill files exceed the 8 MiB package limit.")
		}
		rawItems = append(rawItems, rawZipItem{
			rel:  clean,
			exec: zf.Mode()&0o111 != 0,
			data: data,
		})
		if len(rawItems) > MaxSkillFiles {
			return nil, "", invalidSkill("A skill package can contain at most 64 files.")
		}
	}
	if len(rawItems) == 0 {
		return nil, "", invalidSkill("The .zip archive contains no files.")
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

	seen := SkillPaths{}
	var entries []SkillFileEntry
	foundMain := false
	for _, item := range rawItems {
		rel := item.rel
		if strings.EqualFold(rel, "skill.md") {
			rel = "SKILL.md"
		}
		if !ValidSkillPath(rel) {
			return nil, "", invalidSkill(fmt.Sprintf("Invalid or unsafe file path in archive: %q.", rel))
		}
		if !seen.Add(rel) {
			return nil, "", invalidSkill(fmt.Sprintf("Conflicting file path in archive: %q.", rel))
		}
		if rel == "SKILL.md" {
			foundMain = true
			if !IsSkillText(item.data) || strings.TrimSpace(string(item.data)) == "" {
				return nil, "", invalidSkill("SKILL.md must be non-empty UTF-8 Markdown text.")
			}
		}
		isText := IsSkillText(item.data)
		entry := SkillFileEntry{
			Path:       rel,
			Size:       int64(len(item.data)),
			SHA256:     digest(item.data),
			Executable: item.exec || DefaultSkillExecutable(rel),
			IsText:     isText,
			Raw:        item.data,
		}
		if isText {
			entry.Content = string(item.data)
		} else {
			entry.ContentBase64 = base64.StdEncoding.EncodeToString(item.data)
		}
		entries = append(entries, entry)
	}
	if !foundMain {
		return nil, "", invalidSkill("Skill package must contain a root SKILL.md file.")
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

func invalidSkill(message string) error {
	return contract.NewProblem(400, "INVALID_ARGUMENT", message)
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
