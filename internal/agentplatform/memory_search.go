package agentplatform

import (
	"encoding/json"
	"math"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Deterministic BM25 parameters from the shared-memory contract.
const (
	memoryBM25K1        = 1.2
	memoryBM25B         = 0.75
	memoryTitleBoost    = 1.5
	memoryTagBoost      = 2.0
	memoryAliasBoost    = 2.2
	memoryLiteralTitle  = 2.0
	memoryLiteralBody   = 1.0
	memoryMinLiteralLen = 1
)

// memoryEnglishStopWords is the small fixed stop-word list of
// memoryEnglishStopWords is the small fixed stop-word list of
// unicode-fold-han2-stop-v1. It only applies to Latin/digit tokens.
var memoryEnglishStopWords = map[string]bool{
	"a": true, "about": true, "after": true, "all": true, "also": true, "an": true, "and": true, "any": true, "are": true, "as": true, "at": true,
	"be": true, "been": true, "before": true, "between": true, "but": true, "by": true, "can": true, "could": true, "did": true, "do": true, "does": true,
	"each": true, "for": true, "from": true, "has": true, "have": true, "how": true, "i": true, "if": true, "in": true, "into": true, "is": true, "it": true,
	"its": true, "just": true, "may": true, "me": true, "might": true, "more": true, "most": true, "must": true, "my": true, "no": true, "not": true,
	"of": true, "off": true, "on": true, "only": true, "or": true, "other": true, "our": true, "out": true, "over": true, "own": true, "same": true,
	"should": true, "so": true, "some": true, "such": true, "than": true, "that": true, "the": true, "their": true, "then": true, "there": true,
	"these": true, "this": true, "to": true, "under": true, "up": true, "very": true, "was": true, "we": true, "were": true, "what": true, "when": true,
	"which": true, "will": true, "with": true, "would": true, "yes": true, "you": true, "your": true,
}

type memoryDoc struct {
	ID       string
	Title    string
	BodyTF   map[string]int
	TitleTF  map[string]int
	AliasTF  map[string]int
	Aliases  []string
	AliasLen int
	Tags     map[string]bool
	BodyLen  int
	TitleLen int
}

type memorySearchIndex struct {
	docs         map[string]*memoryDoc
	postings     map[string]map[string]bool
	totalBodyLen int
}

func newMemorySearchIndex() *memorySearchIndex {
	return &memorySearchIndex{docs: map[string]*memoryDoc{}, postings: map[string]map[string]bool{}}
}

func (x *memorySearchIndex) upsert(record memoryItemRecord, content string) {
	x.remove(record.ID)
	doc := &memoryDoc{ID: record.ID, Title: record.Title, BodyTF: map[string]int{}, TitleTF: map[string]int{}, AliasTF: map[string]int{}, Tags: map[string]bool{}}
	titleTokens, titleLen := memoryTokenizeDocument(record.Title)
	doc.TitleLen = titleLen
	for _, token := range titleTokens {
		doc.TitleTF[token]++
	}
	// The body keeps real term frequency and true document length so BM25 is
	// driven by how often a term actually appears, not by mere presence.
	bodyTokens, bodyLen := memoryTokenizeDocument(record.Summary + "\n" + strings.Join(record.Tags, "\n") + "\n" + content)
	doc.BodyLen = bodyLen
	for _, token := range bodyTokens {
		doc.BodyTF[token]++
	}
	for _, tag := range record.Tags {
		doc.Tags[tag] = true
	}
	for _, alias := range record.Aliases {
		doc.Aliases = append(doc.Aliases, memoryFoldString(alias))
		tokens, length := memoryTokenizeDocument(alias)
		doc.AliasLen += length
		for _, token := range tokens {
			doc.AliasTF[token]++
		}
	}
	x.docs[doc.ID] = doc
	x.totalBodyLen += doc.BodyLen
	for term := range doc.BodyTF {
		x.link(term, doc.ID)
	}
	for term := range doc.TitleTF {
		x.link(term, doc.ID)
	}
	for term := range doc.AliasTF {
		x.link(term, doc.ID)
	}
}

func (x *memorySearchIndex) link(term, id string) {
	set := x.postings[term]
	if set == nil {
		set = map[string]bool{}
		x.postings[term] = set
	}
	set[id] = true
}

func (x *memorySearchIndex) remove(id string) {
	doc, ok := x.docs[id]
	if !ok {
		return
	}
	delete(x.docs, id)
	x.totalBodyLen -= doc.BodyLen
	for term := range doc.BodyTF {
		x.unlink(term, id)
	}
	for term := range doc.TitleTF {
		x.unlink(term, id)
	}
	for term := range doc.AliasTF {
		x.unlink(term, id)
	}
}

func (x *memorySearchIndex) unlink(term, id string) {
	set := x.postings[term]
	if set == nil {
		return
	}
	delete(set, id)
	if len(set) == 0 {
		delete(x.postings, term)
	}
}

// reset rebuilds the whole index; used after a manifest reload.
func (x *memorySearchIndex) reset() {
	x.docs = map[string]*memoryDoc{}
	x.postings = map[string]map[string]bool{}
	x.totalBodyLen = 0
}

type memoryScored struct {
	ID        string
	Score     float64
	MatchedBy []string
}

func addMatch(list []string, value string) []string {
	for _, existing := range list {
		if existing == value {
			return list
		}
	}
	return append(list, value)
}

// score ranks the allowed documents with BM25, title/tag boosts and a literal
// case-insensitive substring fallback.
func (x *memorySearchIndex) score(query string, allowed map[string]bool, content map[string]string) []memoryScored {
	terms := memoryTokenizeQuery(query)
	literal := memoryFoldString(strings.TrimSpace(query))
	if len(terms) == 0 && utf8.RuneCountInString(literal) < memoryMinLiteralLen {
		return nil
	}
	candidates := 0
	for id := range allowed {
		if _, ok := x.docs[id]; ok {
			candidates++
		}
	}
	if candidates == 0 {
		return nil
	}
	// Document frequency is measured inside the permitted scope so scoring is
	// stable regardless of unrelated tenants stored in the same manifest.
	df := make(map[string]int, len(terms))
	for _, term := range terms {
		for id := range x.postings[term] {
			if allowed[id] {
				df[term]++
			}
		}
	}
	n := float64(candidates)
	avgBody := 0.0
	if candidates > 0 && x.totalBodyLen > 0 {
		length := 0
		for id := range allowed {
			if doc, ok := x.docs[id]; ok {
				length += doc.BodyLen
			}
		}
		avgBody = float64(length) / n
	}
	results := make([]memoryScored, 0, candidates)
	for id, doc := range x.docs {
		if !allowed[id] {
			continue
		}
		bodyLen := math.Max(1, float64(doc.BodyLen))
		titleLen := math.Max(1, float64(doc.TitleLen))
		avgTitle := avgBody
		score := 0.0
		var matched []string
		for _, term := range terms {
			if df[term] == 0 {
				continue
			}
			idf := math.Log(1 + (n-float64(df[term])+0.5)/(float64(df[term])+0.5))
			if tf := doc.BodyTF[term]; tf > 0 {
				denom := float64(tf) + memoryBM25K1*(1-memoryBM25B+memoryBM25B*bodyLen/math.Max(1, avgBody))
				score += idf * float64(tf) * (memoryBM25K1 + 1) / denom
				matched = addMatch(matched, "bm25")
			}
			if tf := doc.TitleTF[term]; tf > 0 {
				denom := float64(tf) + memoryBM25K1*(1-memoryBM25B+memoryBM25B*titleLen/math.Max(1, avgTitle))
				score += memoryTitleBoost * idf * float64(tf) * (memoryBM25K1 + 1) / denom
				matched = addMatch(matched, "title")
			}
			if tf := doc.AliasTF[term]; tf > 0 {
				denom := float64(tf) + memoryBM25K1*(1-memoryBM25B+memoryBM25B*float64(doc.AliasLen)/math.Max(1, avgBody))
				score += memoryAliasBoost * idf * float64(tf) * (memoryBM25K1 + 1) / denom
				matched = addMatch(matched, "alias")
			}
			if doc.Tags[term] {
				score += memoryTagBoost
				matched = addMatch(matched, "tag")
			}
		}
		body := content[id]
		if literal != "" {
			for _, alias := range doc.Aliases {
				if strings.Contains(alias, literal) {
					score += memoryAliasBoost
					matched = addMatch(addMatch(matched, "alias"), "literal")
					break
				}
			}
			if strings.Contains(memoryFoldString(doc.Title), literal) {
				score += memoryLiteralTitle
				matched = addMatch(matched, "literal")
			} else if strings.Contains(memoryFoldString(body), literal) {
				score += memoryLiteralBody
				matched = addMatch(matched, "literal")
			}
		}
		if score <= 0 {
			continue
		}
		results = append(results, memoryScored{ID: id, Score: score, MatchedBy: matched})
	}
	sort.Slice(results, func(i, j int) bool {
		if results[i].Score != results[j].Score {
			return results[i].Score > results[j].Score
		}
		return results[i].ID < results[j].ID
	})
	return results
}

// memoryFoldString applies the full unicode-fold-han2-stop-v1 normalization
// (fullwidth ASCII/punctuation/ideographic space, Latin ligature expansion and
// Unicode lowercase) for matching and tokenization.
func memoryFoldString(value string) string {
	value = memoryLatinLigatures.Replace(value)
	runes := make([]rune, 0, len(value))
	for _, r := range value {
		runes = append(runes, memoryFoldRune(r))
	}
	return string(runes)
}

var memoryLatinLigatures = strings.NewReplacer("ﬀ", "ff", "ﬁ", "fi", "ﬂ", "fl", "ﬃ", "ffi", "ﬄ", "ffl")

// memoryFoldWithMap applies the exact same unicode-fold-han2-stop-v1 folding as
// memoryFoldString while recording, for every emitted folded rune, the rune
// index in the original string that produced it. This keeps snippet offsets
// exact even when ligatures such as "ﬁ" expand into multiple runes ("fi").
func memoryFoldWithMap(value string) ([]rune, []int) {
	folded := make([]rune, 0, len(value))
	origins := make([]int, 0, len(value))
	origin := 0
	for _, r := range value {
		switch r {
		case 'ﬀ':
			folded = append(folded, 'f', 'f')
			origins = append(origins, origin, origin)
		case 'ﬁ':
			folded = append(folded, 'f', 'i')
			origins = append(origins, origin, origin)
		case 'ﬂ':
			folded = append(folded, 'f', 'l')
			origins = append(origins, origin, origin)
		case 'ﬃ':
			folded = append(folded, 'f', 'f', 'i')
			origins = append(origins, origin, origin, origin)
		case 'ﬄ':
			folded = append(folded, 'f', 'f', 'l')
			origins = append(origins, origin, origin, origin)
		default:
			folded = append(folded, memoryFoldRune(r))
			origins = append(origins, origin)
		}
		origin++
	}
	return folded, origins
}

func memoryFoldRune(r rune) rune {
	switch {
	case r == '\u3000':
		return ' '
	case r >= '\uFF01' && r <= '\uFF5E':
		return r - 0xFEE0
	}
	return unicode.ToLower(r)
}

// memoryTokenizeDocument implements unicode-fold-han2-stop-v1 for indexed text:
// Han runs become overlapping 2-grams (a single Han character stays whole),
// Latin/digit runs are lowercased with snake_case and camelCase sub-tokens, and a
// fixed English stop-word list is dropped. Repeated terms are preserved so true
// term frequency and document length can be measured; the sub-tokens of one
// identifier count as a single word position.
func memoryTokenizeDocument(value string) ([]string, int) {
	var out []string
	position := 0
	add := func(token string) bool {
		if !memoryAcceptToken(token) {
			return false
		}
		out = append(out, token)
		return true
	}
	var han, word []rune
	flushHan := func() {
		if len(han) == 1 {
			if add(string(han)) {
				position++
			}
		} else {
			for i := 0; i+1 < len(han); i++ {
				if add(string(han[i : i+2])) {
					position++
				}
			}
		}
		han = han[:0]
	}
	flushWord := func() {
		if len(word) == 0 {
			return
		}
		raw := string(word)
		word = word[:0]
		counted := false
		for _, token := range splitIdentifierTokens(raw) {
			if add(token) {
				counted = true
			}
		}
		if counted {
			position++
		}
	}
	for _, r := range value {
		switch {
		case unicode.Is(unicode.Han, r):
			flushWord()
			han = append(han, r)
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			flushHan()
			word = append(word, r)
		default:
			flushHan()
			flushWord()
		}
	}
	flushHan()
	flushWord()
	return out, position
}

// memoryTokenizeQuery deduplicates the query terms produced by document
// tokenization, so repeating a word in a query does not change its ranking.
func memoryTokenizeQuery(value string) []string {
	tokens, _ := memoryTokenizeDocument(value)
	out := make([]string, 0, len(tokens))
	seen := map[string]bool{}
	for _, token := range tokens {
		if seen[token] {
			continue
		}
		seen[token] = true
		out = append(out, token)
	}
	return out
}

func memoryAcceptToken(token string) bool {
	if token == "" {
		return false
	}
	runes := []rune(token)
	if len(runes) == 1 {
		if unicode.IsDigit(runes[0]) {
			return true
		}
		if unicode.Is(unicode.Han, runes[0]) {
			return true
		}
		return false
	}
	return !memoryEnglishStopWords[token]
}

// splitIdentifierTokens emits the whole folded identifier plus distinct
// snake_case and camelCase parts, e.g. ResourceSync -> resourcesync, resource,
// sync, while deduplicating within a single identifier occurrence so a plain
// word such as "needle" contributes TF=1 rather than TF=2.
func splitIdentifierTokens(raw string) []string {
	out := make([]string, 0, 4)
	seen := map[string]bool{}
	emit := func(value string) {
		folded := memoryFoldString(value)
		if folded == "" || seen[folded] {
			return
		}
		seen[folded] = true
		out = append(out, folded)
	}
	emit(raw)
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
		return !(unicode.IsLetter(r) || unicode.IsDigit(r))
	}) {
		runes := []rune(part)
		start := 0
		for i := 1; i < len(runes); i++ {
			current, previous := runes[i], runes[i-1]
			nextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if unicode.IsUpper(current) && (unicode.IsLower(previous) || unicode.IsDigit(previous) || unicode.IsUpper(previous) && nextLower) {
				emit(string(runes[start:i]))
				start = i
			}
		}
		if start < len(runes) {
			emit(string(runes[start:]))
		}
	}
	return out
}

// memorySnippet returns a bounded excerpt (<= 400 runes including ellipses)
// centered around the first matched term or literal position.
func memorySnippet(content, query string) string {
	runes := []rune(content)
	if len(runes) == 0 {
		return ""
	}
	folded, origins := memoryFoldWithMap(content)
	start := memoryMatchIndex(folded, origins, query)
	if start < 0 {
		start = 0
	}
	begin := start - memorySnippetRunes/3
	if begin < 0 {
		begin = 0
	}
	end := begin + memorySnippetRunes
	if end > len(runes) {
		end = len(runes)
		begin = end - memorySnippetRunes
		if begin < 0 {
			begin = 0
		}
	}
	prefix, suffix := begin > 0, end < len(runes)
	if prefix {
		begin++
	}
	if suffix {
		end--
	}
	if begin > end {
		begin = end
	}
	text := collapseWhitespace(string(runes[begin:end]))
	if prefix {
		text = "…" + text
	}
	if suffix {
		text += "…"
	}
	return text
}

func memoryMatchIndex(folded []rune, origins []int, query string) int {
	needle := []rune(memoryFoldString(strings.TrimSpace(query)))
	if len(needle) > 0 {
		if index := runesIndex(folded, needle); index >= 0 && index < len(origins) {
			return origins[index]
		}
	}
	best := -1
	for _, token := range memoryTokenizeQuery(query) {
		index := runesIndex(folded, []rune(token))
		if index >= 0 && index < len(origins) {
			orig := origins[index]
			if best < 0 || orig < best {
				best = orig
			}
		}
	}
	return best
}

func runesIndex(haystack, needle []rune) int {
	if len(needle) == 0 || len(needle) > len(haystack) {
		return -1
	}
	for i := 0; i+len(needle) <= len(haystack); i++ {
		match := true
		for j := range needle {
			if haystack[i+j] != needle[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

func collapseWhitespace(value string) string {
	var builder strings.Builder
	builder.Grow(len(value))
	pendingSpace := false
	for _, r := range value {
		if unicode.IsSpace(r) {
			pendingSpace = builder.Len() > 0
			continue
		}
		if pendingSpace {
			builder.WriteByte(' ')
			pendingSpace = false
		}
		builder.WriteRune(r)
	}
	return builder.String()
}

// memoryJSONSize returns the serialized size of a complete response payload, or
// -1 when it cannot be encoded (which is always treated as over budget).
func memoryJSONSize(payload any) int {
	raw, err := json.Marshal(payload)
	if err != nil {
		return -1
	}
	return len(raw)
}

// reindex re-tokenizes only the items that changed since the last commit.
func (s *memoryStore) reindex(previous, next memoryState) {
	graphDirty := s.graph == nil || len(previous.Items) != len(next.Items)
	for id, item := range next.Items {
		old, existed := previous.Items[id]
		if existed && old.Version == item.Version && old.Hash == item.Hash && old.Title == item.Title &&
			old.Summary == item.Summary && old.Status == item.Status && old.ParentID == item.ParentID &&
			old.SortOrder == item.SortOrder && old.Pinned == item.Pinned && old.UpdatedAt.Equal(item.UpdatedAt) &&
			tagsEqual(old.Tags, item.Tags) && tagsEqual(old.Aliases, item.Aliases) {
			continue
		}
		graphDirty = true
		s.index.upsert(item, s.content[id])
	}
	for id := range previous.Items {
		if _, ok := next.Items[id]; !ok {
			s.index.remove(id)
		}
	}
	if graphDirty {
		s.graph = buildMemoryGraph(next.Items, s.content, s.graph)
	}
}

func (s *memoryStore) reindexAll() {
	s.graph = buildMemoryGraph(s.state.Items, s.content, s.graph)
	s.index.reset()
	for _, item := range s.state.Items {
		s.index.upsert(item, s.content[item.ID])
	}
}

func tagsEqual(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}
