package resources

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"unicode"
)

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

func InferSkillMeta(record Record, rawBlob []byte) (slug, desc string, files []SkillFileSummary) {
	slug = record.SkillSlug
	desc = record.Description
	files = record.SkillFiles
	if !record.SkillBundle && len(rawBlob) > 0 {
		fmName, fmDesc, _ := ParseSkillFrontmatter(string(rawBlob))
		if slug == "" {
			if ValidSkillSlug(fmName) {
				slug = fmName
			} else {
				slug = NormalizeSkillSlug(fmName)
			}
		}
		if desc == "" && fmDesc != "" {
			desc = SkillDescription(fmDesc)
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
		slug = NormalizeSkillSlug(record.Name)
	}
	if slug == "" {
		slug = "skill-" + strings.TrimPrefix(record.ID, "resource_")
		if len(slug) > 24 {
			slug = slug[:24]
		}
	}
	return slug, desc, files
}

func PrimaryMarkdown(record Record, raw []byte) (string, error) {
	if !record.SkillBundle {
		return string(raw), nil
	}
	entries, err := UnpackSkillTarGz(raw)
	if err != nil {
		return "", err
	}
	for _, entry := range entries {
		if entry.Path == "SKILL.md" {
			return string(entry.Raw), nil
		}
	}
	return "", errors.New("SKILL.md missing from skill bundle")
}

func SkillHasScripts(files []SkillFileSummary) bool {
	return slices.ContainsFunc(files, func(f SkillFileSummary) bool {
		return f.Executable || strings.HasPrefix(strings.ToLower(f.Path), "scripts/")
	})
}

func isMentionLeadBoundary(r rune) bool {
	return unicode.IsSpace(r) || strings.ContainsRune(`([{"'“‘<`, r)
}

func isMentionTrailBoundary(r rune) bool {
	return unicode.IsSpace(r) || strings.ContainsRune(`.,;:!?)]}"'”’>，。；：！？）】》、`, r)
}

func SkillMentions(text string) []string {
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
		if ValidSkillSlug(slug) && !seen[slug] {
			seen[slug] = true
			slugs = append(slugs, slug)
			if len(slugs) >= MaxSkillsPerPrompt {
				break
			}
		}
		i = j - 1
	}
	return slugs
}

type SkillSource struct {
	UserID string
	Text   string
	IDs    []string
}

func InlineSkillPrompt(items []CloudSkillCommandItem, inlineMD map[string]string) string {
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

func CommandSkill(raw any, skillID string) (CloudSkillCommandItem, bool) {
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

func SummarizeSkill(entries []SkillFileEntry) ([]SkillFileSummary, string) {
	files := make([]SkillFileSummary, 0, len(entries))
	var description string
	for _, e := range entries {
		files = append(files, SkillFileSummary{Path: e.Path, Size: e.Size, SHA256: e.SHA256, Executable: e.Executable, IsText: e.IsText})
		if e.Path == "SKILL.md" {
			_, description, _ = ParseSkillFrontmatter(string(e.Raw))
		}
	}
	return files, description
}

type AssetUpload struct {
	Name          string `json:"name"`
	ContentBase64 string `json:"contentBase64"`
	SessionID     string `json:"sessionId,omitempty"`
	ProjectID     string `json:"projectId,omitempty"`
}

func AssetMediaType(raw []byte) string { return http.DetectContentType(raw) }

func BuildSkillArchive(record Record, entries []SkillFileEntry, origin string) ([]byte, []SkillFileEntry, string, string, error) {
	var main []byte
	remaining := int64(MaxSkillBundleBytes)
	const originPlaceholder = "{{platform.origin}}"
	for i := range entries {
		entry := &entries[i]
		size := int64(len(entry.Raw))
		if origin != "" && entry.IsText {
			count := strings.Count(entry.Content, originPlaceholder)
			size += int64(count) * int64(len(origin)-len(originPlaceholder))
			if count > 0 && size <= remaining {
				entry.Content = strings.ReplaceAll(entry.Content, originPlaceholder, origin)
				entry.Raw = []byte(entry.Content)
				entry.Size = size
				entry.SHA256 = digest(entry.Raw)
			}
		}
		if size > remaining {
			return nil, nil, "", "", errors.New("cloud skill exceeds the expanded package size limit")
		}
		remaining -= size
		if entry.Path == "SKILL.md" {
			main = entry.Raw
		}
	}
	if len(main) == 0 {
		return nil, nil, "", "", errors.New("SKILL.md is missing or empty")
	}
	slug, desc, _ := InferSkillMeta(record, main)
	if record.StorageBinding != nil {
		_, currentDescription, _ := ParseSkillFrontmatter(string(main))
		if currentDescription != "" {
			desc = currentDescription
		}
	}
	archiveBytes, err := BuildSkillTarGz(entries)
	if err != nil {
		return nil, nil, "", "", err
	}
	return archiveBytes, entries, slug, desc, nil
}
