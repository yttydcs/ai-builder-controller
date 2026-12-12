package resources

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

//go:embed official_skills/manifest.json official_skills/skills/kb-curator/SKILL.md
var embeddedOfficialSkillsFS embed.FS

const maxOfficialManifestBytes = 256 << 10
const maxOfficialSkillsCount = 64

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

type OfficialSkillSnapshot struct {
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

func buildOfficialSnapshot(item officialSkillManifestItem, readFile func(rel string) ([]byte, error)) (OfficialSkillSnapshot, error) {
	key := strings.TrimSpace(item.Key)
	if key == "" || len(key) > 96 || !utf8.ValidString(key) || strings.ContainsFunc(key, unicode.IsControl) {
		return OfficialSkillSnapshot{}, fmt.Errorf("invalid official skill key %q", item.Key)
	}
	slug := NormalizeSkillSlug(item.Slug)
	if !ValidSkillSlug(slug) {
		return OfficialSkillSnapshot{}, fmt.Errorf("invalid official skill slug %q", item.Slug)
	}
	relDir := path.Clean(strings.Trim(strings.TrimSpace(item.Path), "/"))
	if relDir == "" || relDir == "." || strings.HasPrefix(relDir, "..") || strings.ContainsRune(relDir, '\\') {
		return OfficialSkillSnapshot{}, fmt.Errorf("invalid official skill path %q", item.Path)
	}
	files := item.Files
	if len(files) == 0 {
		files = []string{"SKILL.md"}
	}
	if len(files) > MaxSkillFiles {
		return OfficialSkillSnapshot{}, fmt.Errorf("too many files in official skill %q", slug)
	}
	var entries []SkillFileEntry
	var total int64
	hasEntry := false
	for _, rawRel := range files {
		rel := strings.TrimSpace(rawRel)
		if strings.EqualFold(rel, "skill.md") {
			rel = "SKILL.md"
		}
		if !ValidSkillPath(rel) {
			return OfficialSkillSnapshot{}, fmt.Errorf("invalid file path %q in official skill %q", rawRel, slug)
		}
		data, err := readFile(path.Join(relDir, rel))
		if err != nil {
			return OfficialSkillSnapshot{}, err
		}
		total += int64(len(data))
		if total > MaxSkillBundleBytes {
			return OfficialSkillSnapshot{}, fmt.Errorf("official skill %q exceeds bundle size limit", slug)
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
			Raw:    data,
		})
	}
	if !hasEntry {
		return OfficialSkillSnapshot{}, fmt.Errorf("official skill %q missing SKILL.md", slug)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })

	var entryMarkdown string
	for _, e := range entries {
		if e.Path == "SKILL.md" {
			entryMarkdown = string(e.Raw)
			break
		}
	}
	_, fmDesc, _ := ParseSkillFrontmatter(entryMarkdown)
	desc := strings.TrimSpace(item.Description)
	if desc == "" {
		desc = fmDesc
	}
	name := strings.TrimSpace(item.Name)
	if name == "" {
		name = slug
	}
	// Ensure frontmatter aligns with slug/desc cleanly.
	syncedMD := EnsureSkillFrontmatter(entryMarkdown, slug, desc)
	for i := range entries {
		if entries[i].Path == "SKILL.md" {
			entries[i].Raw = []byte(syncedMD)
			entries[i].Size = int64(len(entries[i].Raw))
			entries[i].SHA256 = digest(entries[i].Raw)
		}
	}

	useBundle := len(entries) > 1 || (len(entries) == 1 && (entries[0].Path != "SKILL.md" || entries[0].Executable || !entries[0].IsText))
	var blobBytes []byte
	var err error
	if useBundle {
		blobBytes, err = BuildSkillTarGz(entries)
		if err != nil {
			return OfficialSkillSnapshot{}, err
		}
	} else {
		blobBytes = entries[0].Raw
	}

	summaries := make([]SkillFileSummary, len(entries))
	for i, e := range entries {
		summaries[i] = SkillFileSummary{Path: e.Path, Size: e.Size, SHA256: e.SHA256, Executable: e.Executable, IsText: e.IsText}
	}
	defaultSync := true
	if item.DefaultSyncToNode != nil {
		defaultSync = *item.DefaultSyncToNode
	}
	return OfficialSkillSnapshot{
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

func LoadEmbeddedOfficialSkills() ([]OfficialSkillSnapshot, error) {
	raw, err := embeddedOfficialSkillsFS.ReadFile("official_skills/manifest.json")
	if err != nil {
		return nil, err
	}
	return loadOfficialSkills(raw, func(rel string) ([]byte, error) {
		return embeddedOfficialSkillsFS.ReadFile(path.Join("official_skills", rel))
	})
}

func FetchOfficialSkills(ctx context.Context, rawBase string, client *http.Client) ([]OfficialSkillSnapshot, error) {
	if rawBase == "" {
		return nil, errors.New("official skills raw base URL is not configured")
	}
	fetch := func(rel string, maxBytes int64) ([]byte, error) {
		target := rawBase + "/" + strings.TrimLeft(rel, "/")
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "ai-builder-controller/official-skills")
		resp, err := client.Do(req)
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
	return loadOfficialSkills(rawManifest, func(rel string) ([]byte, error) {
		return fetch(rel, MaxSkillBundleBytes)
	})
}

func loadOfficialSkills(raw []byte, readFile func(string) ([]byte, error)) ([]OfficialSkillSnapshot, error) {
	var manifest officialSkillManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return nil, fmt.Errorf("parse official manifest: %w", err)
	}
	if manifest.Version != 1 || len(manifest.Skills) == 0 || len(manifest.Skills) > maxOfficialSkillsCount {
		return nil, errors.New("unsupported official skills manifest version or size")
	}
	seenKeys := map[string]bool{}
	seenSlugs := map[string]bool{}
	out := make([]OfficialSkillSnapshot, 0, len(manifest.Skills))
	for _, item := range manifest.Skills {
		snap, err := buildOfficialSnapshot(item, readFile)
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
	return out, nil
}
