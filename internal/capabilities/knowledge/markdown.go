package knowledge

import (
	"regexp"
	"strings"
	"unicode"

	"github.com/ai-builder/controller/internal/contract"
)

const (
	MaxHeadings                 = 64
	MaxLinks                    = 64
	memoryMaxMarkdownFieldRunes = 200
)

func MarkdownField(value string) string {
	runes := 0
	for i := range value {
		if runes == memoryMaxMarkdownFieldRunes {
			return strings.Clone(strings.TrimSpace(value[:i]))
		}
		runes++
	}
	return value
}

type memoryFence struct {
	marker byte
	length int
}

// skip reports whether the line belongs to fenced code, including its delimiters.
func (f *memoryFence) skip(line string) bool {
	trimmed := strings.TrimLeft(line, " ")
	if len(line)-len(trimmed) <= 3 && len(trimmed) > 0 && (trimmed[0] == 0x60 || trimmed[0] == '~') {
		marker := trimmed[0]
		length := 0
		for length < len(trimmed) && trimmed[length] == marker {
			length++
		}
		rest := trimmed[length:]
		if f.length > 0 {
			if marker == f.marker && length >= f.length && strings.TrimSpace(rest) == "" {
				*f = memoryFence{}
			}
			return true
		}
		if length >= 3 && (marker != 0x60 || !strings.ContainsRune(rest, rune(marker))) {
			*f = memoryFence{marker, length}
			return true
		}
	}
	return f.length > 0
}

func memoryHeadingSlug(value string) string {
	var slug strings.Builder
	separator := false
	for _, r := range Fold(value) {
		if unicode.IsLetter(r) || unicode.IsNumber(r) || unicode.IsMark(r) {
			if separator && slug.Len() > 0 {
				slug.WriteByte('-')
			}
			slug.WriteRune(r)
			separator = false
		} else {
			separator = true
		}
	}
	return slug.String()
}

// scanMemoryHeadings visits heading boundaries, including empty ATX headings.
// The outline filters these out, but they still end sections.
func scanMemoryHeadings(markdown string, visit func(MemoryHeading, int) bool) {
	var fence memoryFence
	offset := 0
	paragraphStart, paragraphLine := -1, 0
	for n, line := range strings.Split(markdown, "\n") {
		start := offset
		offset += len(line) + 1
		if fence.skip(line) {
			paragraphStart = -1
			continue
		}
		line = strings.TrimSuffix(line, "\r")
		trimmed := strings.TrimLeft(line, " ")
		if len(line)-len(trimmed) > 3 || strings.HasPrefix(trimmed, "\t") {
			paragraphStart = -1
			continue
		}
		if level := memorySetextLevel(trimmed); level != 0 {
			if paragraphStart >= 0 {
				text := strings.Join(strings.Fields(markdown[paragraphStart:start]), " ")
				if text != "" && !visit(MemoryHeading{Level: level, Text: text, Line: paragraphLine}, paragraphStart) {
					return
				}
			}
			paragraphStart = -1
			continue
		}
		heading := strings.TrimLeft(trimmed, "#")
		level := len(trimmed) - len(heading)
		atx := level >= 1 && level <= 6 && (heading == "" || heading[0] == ' ' || heading[0] == '\t')
		if !atx {
			if trimmed == "" || memoryParagraphBreak.MatchString(trimmed) {
				paragraphStart = -1
			} else if paragraphStart < 0 {
				paragraphStart, paragraphLine = start, n+1
			}
			continue
		}
		paragraphStart = -1
		if level > 3 {
			continue
		}
		heading = strings.TrimRight(heading, " \t")
		if bare := strings.TrimRight(heading, "#"); bare != heading && len(bare) > 0 && (bare[len(bare)-1] == ' ' || bare[len(bare)-1] == '\t') {
			heading = bare
		}
		text := strings.TrimSpace(heading)
		if !visit(MemoryHeading{Level: level, Text: text, Line: n + 1}, start) {
			return
		}
	}
}

var memoryParagraphBreak = regexp.MustCompile(`^(?:>|[-+*][ \t]|[0-9]{1,9}[.)][ \t]|(?:\*[ \t]*){3,}$|(?:_[ \t]*){3,}$)`)

func memorySetextLevel(line string) int {
	line = strings.TrimRight(line, " \t")
	if line == "" {
		return 0
	}
	switch line[0] {
	case '=':
		if strings.Trim(line, "=") == "" {
			return 1
		}
	case '-':
		if strings.Trim(line, "-") == "" {
			return 2
		}
	}
	return 0
}

func Headings(markdown string) []MemoryHeading {
	var headings []MemoryHeading
	scanMemoryHeadings(markdown, func(heading MemoryHeading, _ int) bool {
		if heading.Text == "" {
			return true
		}
		heading.Slug = MarkdownField(memoryHeadingSlug(heading.Text))
		heading.Text = MarkdownField(heading.Text)
		headings = append(headings, heading)
		return len(headings) < MaxHeadings
	})
	return headings
}

func Section(markdown, section string) (string, bool) {
	section = strings.TrimSpace(section)
	if section == "" {
		return "", false
	}
	start, end, level := -1, len(markdown), 0
	scanMemoryHeadings(markdown, func(heading MemoryHeading, offset int) bool {
		if start >= 0 && heading.Level <= level {
			end = offset
			return false
		}
		if start < 0 && memorySectionMatches(heading.Text, section) {
			start, level = offset, heading.Level
		}
		return true
	})
	if start < 0 {
		return "", false
	}
	return markdown[start:end], true
}

func memorySectionMatches(text, section string) bool {
	if strings.EqualFold(text, section) || strings.EqualFold(MarkdownField(text), section) {
		return true
	}
	slug := memoryHeadingSlug(text)
	return strings.EqualFold(slug, section) || strings.EqualFold(MarkdownField(slug), section)
}

type ParsedLink struct {
	MemoryLinkRef
	WikiTitle string
}

var (
	memoryLinkPattern = regexp.MustCompile(`\[\[([^\[\]|\r\n\x00]+)(?:\|([^\[\]\r\n\x00]*))?\]\]|\[((?:\\[^\r\n]|[^\\\[\]\r\n])*)\]\(aib://([a-z_]+)/([^()\r\n\x00]*)\)`)
	memoryLabelEscape = regexp.MustCompile(`\\[[:punct:]]`)
)

func memoryLinkLabel(label, masked string) string {
	escapes := memoryLabelEscape.FindAllStringIndex(masked, -1)
	if len(escapes) == 0 {
		return strings.TrimSpace(label)
	}
	var text strings.Builder
	start := 0
	for _, escape := range escapes {
		text.WriteString(label[start:escape[0]])
		text.WriteByte(label[escape[0]+1])
		start = escape[1]
	}
	text.WriteString(label[start:])
	return strings.TrimSpace(text.String())
}

func memoryMarkdownEscaped(value string, start int) bool {
	i := start
	for i > 0 && value[i-1] == '\\' {
		i--
	}
	return (start-i)%2 != 0
}

// maskMemoryCodeSpans retains offsets while hiding matched backtick runs.
// An unmatched opener is ordinary text. Inside code, backslashes are literal.
func maskMemoryCodeSpans(markdown string) string {
	type tickRun struct{ start, end, next int }
	var runs []tickRun
	for i := 0; i < len(markdown); {
		if markdown[i] != 0x60 {
			i++
			continue
		}
		start := i
		for i < len(markdown) && markdown[i] == 0x60 {
			i++
		}
		runs = append(runs, tickRun{start, i, -1})
	}
	nextByLength := map[int]int{}
	for i := len(runs) - 1; i >= 0; i-- {
		run := &runs[i]
		length := run.end - run.start
		if next, ok := nextByLength[length]; ok {
			run.next = next
		}
		nextByLength[length] = i
	}
	var masked []byte
	for i := 0; i < len(runs); i++ {
		run := runs[i]
		if run.next < 0 || memoryMarkdownEscaped(markdown, run.start) {
			continue
		}
		if masked == nil {
			masked = []byte(markdown)
		}
		clear(masked[run.start:runs[run.next].end])
		i = run.next
	}
	if masked != nil {
		return string(masked)
	}
	return markdown
}

func Links(markdown string) []ParsedLink {
	var links []ParsedLink
	type linkKey struct{ kind, id, title string }
	seen := map[linkKey]bool{}
	var fence memoryFence
	var block strings.Builder
	flush := func() {
		original := block.String()
		value := maskMemoryCodeSpans(original)
		block.Reset()
		for offset := 0; offset < len(value) && len(links) < MaxLinks; {
			match := memoryLinkPattern.FindStringSubmatchIndex(value[offset:])
			if match == nil {
				break
			}
			start := offset + match[0]
			part := func(index int) string {
				from, to := match[2*index], match[2*index+1]
				if from < 0 {
					return ""
				}
				return original[offset+from : offset+to]
			}
			link := ParsedLink{MemoryLinkRef: MemoryLinkRef{Kind: "memory"}}
			if match[2] >= 0 {
				target := strings.TrimSpace(part(1))
				link.Label = strings.TrimSpace(part(2))
				if link.Label == "" {
					link.Label = target
				}
				if ValidItemID(target) {
					link.TargetID = target
				} else {
					link.WikiTitle = Fold(target)
				}
			} else {
				from, to := offset+match[6], offset+match[7]
				link.Label = memoryLinkLabel(original[from:to], value[from:to])
				link.Kind, link.TargetID = part(4), part(5)
			}
			offset += match[1]
			if memoryMarkdownEscaped(original, start) || link.TargetID == "" && link.WikiTitle == "" ||
				link.TargetID != "" && !validMemoryLinkTarget(link.Kind, link.TargetID) {
				continue
			}
			key := linkKey{link.Kind, link.TargetID, link.WikiTitle}
			if !seen[key] {
				link.Label = MarkdownField(link.Label)
				links = append(links, link)
				seen[key] = true
			}
		}
	}
	for _, line := range strings.Split(markdown, "\n") {
		if fence.skip(line) || strings.TrimSpace(line) == "" {
			flush()
			if len(links) == MaxLinks {
				return links
			}
			continue
		}
		block.WriteString(line)
		block.WriteByte('\n')
	}
	flush()
	return links
}

func validMemoryLinkTarget(kind, id string) bool {
	if id == "" || strings.Contains(id, "..") || strings.ContainsFunc(id, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) {
		return false
	}
	switch kind {
	case "memory":
		return ValidItemID(id)
	case "table":
		return strings.HasPrefix(id, "tbl_") && contract.EntityID(id).Valid() && contract.EntityID(strings.TrimPrefix(id, "tbl_")).Valid()
	case "file", "drive_file", "script", "script_run", "session":
		return true
	default:
		return false
	}
}

type MemoryHeading struct {
	Level int    `json:"level"`
	Text  string `json:"text"`
	Slug  string `json:"slug"`
	Line  int    `json:"line"`
}

type MemoryLinkRef struct {
	Kind         string `json:"kind"`
	TargetID     string `json:"targetId"`
	Label        string `json:"label"`
	Resolved     bool   `json:"resolved"`
	Title        string `json:"title,omitempty"`
	Summary      string `json:"summary,omitempty"`
	FromWikilink bool   `json:"fromWikilink,omitempty"`
}

func ValidItemID(id string) bool {
	return strings.HasPrefix(id, "mem_") && contract.EntityID(id).Valid() && contract.EntityID(strings.TrimPrefix(id, "mem_")).Valid()
}
