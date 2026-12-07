package agentplatform

import (
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	memoryMaxDepth      = 6
	memoryMaxDetailRefs = 50
)

func validMemoryItemID(id string) bool {
	return strings.HasPrefix(id, "mem_") && safeID(id) && safeID(strings.TrimPrefix(id, "mem_"))
}

func memoryAliases(values []string) ([]string, error) {
	if len(values) > 16 {
		return nil, invalid("At most 16 aliases are allowed per memory item.")
	}
	aliases := make([]string, 0, len(values))
	seen := make(map[string]bool, len(values))
	for _, raw := range values {
		if strings.ContainsFunc(raw, unicode.IsControl) {
			return nil, invalid("Memory aliases must not contain control characters.")
		}
		alias := strings.TrimSpace(raw)
		if !utf8.ValidString(alias) || alias == "" || utf8.RuneCountInString(alias) > 60 {
			return nil, invalid("Memory aliases must be 1..60 characters after trimming.")
		}
		key := memoryFoldString(alias)
		if !seen[key] {
			aliases = append(aliases, alias)
			seen[key] = true
		}
	}
	return aliases, nil
}

func memoryPartition(item memoryItemRecord) string {
	return memoryScopeKey(item.Scope, item.ProjectID, item.OwnerID, item.LibraryID)
}

func validateMemoryAncestry(items map[string]memoryItemRecord, item memoryItemRecord) error {
	var seen [memoryMaxDepth]string
	partition := memoryPartition(item)
	for depth := 1; item.ParentID != ""; depth++ {
		seen[depth-1] = item.ID
		id := item.ParentID
		if slices.Contains(seen[:depth], id) {
			return invalid("parentId would create a memory hierarchy cycle.")
		}
		if !validMemoryItemID(id) {
			return invalid("parentId must be a mem_ identifier.")
		}
		parent, ok := items[id]
		if !ok || memoryPartition(parent) != partition {
			return invalid("parentId must identify a memory item in the same scope.")
		}
		if depth == memoryMaxDepth {
			return invalid("Memory hierarchies may contain at most 6 levels.")
		}
		item = parent
	}
	return nil
}

type memoryGraphBody struct {
	hash     string
	headings []MemoryHeading
	links    []memoryParsedLink
}

type memoryGraphIndex struct {
	bodies    map[string]memoryGraphBody
	children  map[string][]string
	titles    map[string]map[string]string
	outLinks  map[string][]MemoryLinkRef
	backlinks map[string][]string
}

func buildMemoryGraph(items map[string]memoryItemRecord, content map[string]string, previous *memoryGraphIndex) *memoryGraphIndex {
	g := &memoryGraphIndex{
		bodies:   make(map[string]memoryGraphBody, len(items)),
		children: map[string][]string{}, titles: map[string]map[string]string{},
		outLinks: map[string][]MemoryLinkRef{}, backlinks: map[string][]string{},
	}
	for id, item := range items {
		var body memoryGraphBody
		if previous != nil {
			body = previous.bodies[id]
		}
		if body.hash != item.Hash || body.hash == "" {
			body = memoryGraphBody{item.Hash, extractMemoryHeadings(content[id]), parseMemoryLinks(content[id])}
		}
		g.bodies[id] = body
		if item.ParentID != "" {
			g.children[item.ParentID] = append(g.children[item.ParentID], id)
		}
		if item.Status == "active" {
			partition := memoryPartition(item)
			titles := g.titles[partition]
			if titles == nil {
				titles = map[string]string{}
				g.titles[partition] = titles
			}
			title := memoryFoldString(item.Title)
			if old := titles[title]; old == "" || id < old {
				titles[title] = id
			}
		}
	}
	for _, ids := range g.children {
		sortMemoryIDs(ids, items)
	}
	for id, item := range items {
		links := g.resolveLinks(item, g.bodies[id].links)
		if len(links) == 0 {
			continue
		}
		g.outLinks[id] = links
		if item.Status == "active" {
			for _, link := range links {
				if _, exists := items[link.TargetID]; link.Kind == "memory" && exists {
					g.backlinks[link.TargetID] = append(g.backlinks[link.TargetID], id)
				}
			}
		}
	}
	for _, ids := range g.backlinks {
		sortMemoryIDs(ids, items)
	}
	return g
}

func (g *memoryGraphIndex) resolveLinks(item memoryItemRecord, parsed []memoryParsedLink) []MemoryLinkRef {
	var links []MemoryLinkRef
	type targetKey struct{ kind, id string }
	seen := map[targetKey]bool{}
	titles := g.titles[memoryPartition(item)]
	for _, candidate := range parsed {
		link := candidate.MemoryLinkRef
		if candidate.wikiTitle != "" {
			link.TargetID = titles[candidate.wikiTitle]
			link.FromWikilink = true
		}
		if link.Kind == "memory" && link.TargetID == item.ID {
			continue
		}
		if link.TargetID != "" {
			key := targetKey{link.Kind, link.TargetID}
			if seen[key] {
				continue
			}
			seen[key] = true
		}
		// Syntactically valid platform references can be opened by kind and ID.
		// Memory targets are resolved separately using the request's access.
		link.Resolved = link.Kind != "memory"
		links = append(links, link)
	}
	return links
}

func memoryItemLess(leftPinned, rightPinned bool, leftOrder, rightOrder int, leftUpdated, rightUpdated time.Time, leftID, rightID string) bool {
	if leftPinned != rightPinned {
		return leftPinned
	}
	if leftOrder != rightOrder {
		return leftOrder < rightOrder
	}
	if !leftUpdated.Equal(rightUpdated) {
		return leftUpdated.After(rightUpdated)
	}
	return leftID < rightID
}

func sortMemoryIDs(ids []string, items map[string]memoryItemRecord) {
	sort.Slice(ids, func(i, j int) bool {
		left, right := items[ids[i]], items[ids[j]]
		return memoryItemLess(left.Pinned, right.Pinned, left.SortOrder, right.SortOrder, left.UpdatedAt, right.UpdatedAt, left.ID, right.ID)
	})
}

func (g *memoryGraphIndex) descendants(root string) map[string]bool {
	ids := map[string]bool{}
	var add func(string)
	add = func(id string) {
		ids[id] = true
		for _, child := range g.children[id] {
			add(child)
		}
	}
	add(root)
	return ids
}

// Every graph projection checks the current request's access.
type memoryGraphView struct {
	graph  *memoryGraphIndex
	items  map[string]memoryItemRecord
	access *memoryAccess
}

func (s *memoryStore) graphView(access *memoryAccess) memoryGraphView {
	return memoryGraphView{s.graph, s.state.Items, access}
}

func (v memoryGraphView) readable(id string) (memoryItemRecord, bool) {
	item, ok := v.items[id]
	return item, ok && v.access.canRead(item)
}

func (v memoryGraphView) subtree(root string) (map[string]bool, error) {
	if root == "" {
		return nil, nil
	}
	if !validMemoryItemID(root) {
		return nil, invalid("The subtree root must be a mem_ identifier.")
	}
	if _, ok := v.readable(root); !ok {
		return nil, missing()
	}
	return v.graph.descendants(root), nil
}

func (v memoryGraphView) readableParent(id string) string {
	if _, ok := v.readable(id); ok {
		return id
	}
	return ""
}

func (v memoryGraphView) childCount(id string) int {
	count := 0
	for _, child := range v.graph.children[id] {
		if item, ok := v.readable(child); ok && item.Status == "active" {
			count++
		}
	}
	return count
}

func (v memoryGraphView) summary(item memoryItemRecord, headings bool) MemoryItemSummary {
	summary := memorySummary(item)
	v.enrichSummary(&summary, v.graph.outLinks[item.ID])
	if headings {
		summary.Headings = v.graph.bodies[item.ID].headings
	}
	return summary
}

func (v memoryGraphView) enrichSummary(summary *MemoryItemSummary, links []MemoryLinkRef) {
	summary.ParentID = v.readableParent(summary.ParentID)
	summary.ChildCount = v.childCount(summary.ID)
	for _, link := range links {
		// Non-memory links are authored references. Their existence is never probed.
		if _, ok := v.readable(link.TargetID); link.Kind != "memory" || ok {
			summary.LinkCount++
		}
	}
	for _, source := range v.graph.backlinks[summary.ID] {
		if _, ok := v.readable(source); ok {
			summary.BacklinkCount++
		}
	}
}

func (v memoryGraphView) node(item memoryItemRecord) MemoryNodeRef {
	return MemoryNodeRef{
		ID: item.ID, Scope: item.Scope, ProjectID: item.ProjectID, LibraryID: item.LibraryID,
		ParentID: v.readableParent(item.ParentID), Title: item.Title, Summary: item.Summary, ChildCount: v.childCount(item.ID),
	}
}

func (v memoryGraphView) detail(item memoryItemRecord, content string, includeSources bool) MemoryItemDetail {
	return v.enrichDetail(memoryDetail(item, content, includeSources), v.graph.bodies[item.ID].headings, v.graph.outLinks[item.ID])
}

func (v memoryGraphView) enrichDetail(detail MemoryItemDetail, headings []MemoryHeading, links []MemoryLinkRef) MemoryItemDetail {
	detail.Headings = headings
	v.enrichSummary(&detail.MemoryItemSummary, links)
	for id := detail.ParentID; id != "" && id != detail.ID; {
		parent, ok := v.readable(id)
		if !ok {
			break
		}
		detail.Ancestors = append(detail.Ancestors, v.node(parent))
		id = parent.ParentID
	}
	slices.Reverse(detail.Ancestors)
	for _, id := range v.graph.children[detail.ID] {
		if item, ok := v.readable(id); ok && item.Status == "active" {
			detail.Children = append(detail.Children, v.node(item))
			if len(detail.Children) == memoryMaxDetailRefs {
				break
			}
		}
	}
	for _, id := range v.graph.backlinks[detail.ID] {
		if item, ok := v.readable(id); ok {
			detail.Backlinks = append(detail.Backlinks, v.node(item))
			if len(detail.Backlinks) == memoryMaxDetailRefs {
				break
			}
		}
	}
	for _, link := range links {
		if link.Kind == "memory" {
			if target, ok := v.readable(link.TargetID); ok {
				link.Resolved, link.Title, link.Summary = true, target.Title, target.Summary
			}
		}
		detail.Links = append(detail.Links, link)
	}
	return detail
}

func (v memoryGraphView) relatedHits(hits []MemorySearchHit, budget int) ([]MemoryRelatedHit, bool) {
	type neighbor struct {
		relation string
		viaIDs   []string
	}
	inHits := make(map[string]bool, len(hits))
	for _, hit := range hits {
		inHits[hit.Item.ID] = true
	}
	var order []string
	neighbors := map[string]neighbor{}
	add := func(id, relation, source string) {
		item, ok := v.readable(id)
		if !ok || item.Status != "active" || inHits[id] {
			return
		}
		related, found := neighbors[id]
		if !found {
			order = append(order, id)
		} else if related.relation != relation {
			// Prefer outgoing links and keep only the paths for that direction.
			if relation == "incoming" {
				return
			}
			related.viaIDs = nil
		}
		related.relation = relation
		related.viaIDs = append(related.viaIDs, source)
		neighbors[id] = related
	}
	for _, hit := range hits {
		id := hit.Item.ID
		for _, link := range v.graph.outLinks[id] {
			if link.Kind == "memory" {
				add(link.TargetID, "outgoing", id)
			}
		}
		for _, source := range v.graph.backlinks[id] {
			add(source, "incoming", id)
		}
	}
	result := []MemoryRelatedHit{}
	for _, id := range order {
		related := neighbors[id]
		hit := MemoryRelatedHit{Item: v.summary(v.items[id], false), Relation: related.relation, ViaIDs: related.viaIDs}
		size := memoryJSONSize(hit)
		if len(result) > 0 {
			size++
		}
		if size > budget {
			return result, true
		}
		budget -= size
		result = append(result, hit)
	}
	return result, false
}
