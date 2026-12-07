package agentplatform

import (
	"net/http"
	"strings"
)

type memoryTreeQuery struct {
	LibraryID       string `json:"libraryId,omitempty"`
	ProjectID       string `json:"projectId,omitempty"`
	RootID          string `json:"rootId,omitempty"`
	Tag             string `json:"tag,omitempty"`
	IncludeGlobal   *bool  `json:"includeGlobal,omitempty"`
	IncludeHeadings bool   `json:"includeHeadings,omitempty"`
	Depth           *int   `json:"depth,omitempty"`
	BudgetBytes     *int   `json:"budgetBytes,omitempty"`
}

func parseMemoryTreeQuery(r *http.Request) (memoryTreeQuery, error) {
	query, err := memoryQuery(r, "libraryId", "projectId", "includeGlobal", "rootId", "depth", "tag", "includeHeadings", "budgetBytes")
	if err != nil {
		return memoryTreeQuery{}, err
	}
	result := memoryTreeQuery{
		LibraryID: query.Get("libraryId"), ProjectID: query.Get("projectId"),
		RootID: query.Get("rootId"), Tag: query.Get("tag"),
	}
	includeGlobal, err := memoryBool(query.Get("includeGlobal"), true)
	if err != nil {
		return result, err
	}
	result.IncludeGlobal = &includeGlobal
	result.IncludeHeadings, err = memoryBool(query.Get("includeHeadings"), false)
	if err != nil {
		return result, err
	}
	depth, err := memoryInt(query, "depth", memoryMaxDepth, 1, 8)
	if err != nil {
		return result, err
	}
	result.Depth = &depth
	budget, err := memoryInt(query, "budgetBytes", 32768, memoryIndexBudgetMin, memoryIndexBudgetMax)
	result.BudgetBytes = &budget
	return result, err
}

type memoryTreeResponse struct {
	Nodes        []MemoryTreeNode `json:"nodes"`
	TotalMatched int              `json:"totalMatched"`
	Truncated    bool             `json:"truncated"`
}

func (s *Server) memoryTreePayload(access *memoryAccess, query memoryTreeQuery) (any, error) {
	if err := memoryRecallTarget(query.ProjectID, query.LibraryID); err != nil {
		return nil, err
	}
	view := s.memories.graphView(access)
	subtree, err := view.subtree(query.RootID)
	if err != nil {
		return nil, err
	}
	includeGlobal := query.IncludeGlobal == nil || *query.IncludeGlobal
	depth, budget := memoryMaxDepth, 32768
	if query.Depth != nil {
		depth = *query.Depth
		if depth < 1 || depth > 8 {
			return nil, invalid("depth must be between 1 and 8.")
		}
	}
	if query.BudgetBytes != nil {
		budget = *query.BudgetBytes
		if budget < memoryIndexBudgetMin || budget > memoryIndexBudgetMax {
			return nil, invalid("budgetBytes must be between 1024 and 65536.")
		}
	}
	if query.LibraryID != "" {
		if err := access.explicitScope("library", "", query.LibraryID); err != nil {
			return nil, err
		}
	}
	if query.ProjectID != "" {
		if err := access.explicitScope("project", query.ProjectID); err != nil {
			return nil, err
		}
	}
	tag := strings.TrimSpace(query.Tag)
	if tag != "" {
		tags, err := memoryTags([]string{tag})
		if err != nil {
			return nil, err
		}
		tag = tags[0]
	}
	matched := map[string]bool{}
	for id, item := range view.items {
		if item.Status != "active" || !access.canRead(item) || subtree != nil && !subtree[id] {
			continue
		}
		inGlobal := item.Scope == "global" && includeGlobal
		inProject := item.Scope == "project" && query.ProjectID != "" && item.ProjectID == query.ProjectID
		inLibrary := item.Scope == "library" && (query.LibraryID != "" && item.LibraryID == query.LibraryID ||
			query.ProjectID != "" && containsMemoryLibrary(access.projectLibraries[query.ProjectID], item.LibraryID))
		subtreeScope := subtree != nil && query.ProjectID == "" && query.LibraryID == "" && item.Scope != "global"
		if !inGlobal && !inProject && !inLibrary && !subtreeScope {
			continue
		}
		if tag == "" || memoryHasTag(item.Tags, tag) {
			matched[id] = true
		}
	}
	children := map[string][]string{}
	for id := range matched {
		parent := view.items[id].ParentID
		if !matched[parent] {
			parent = ""
		}
		children[parent] = append(children[parent], id)
	}
	for _, ids := range children {
		sortMemoryIDs(ids, view.items)
	}
	result := memoryTreeResponse{Nodes: []MemoryTreeNode{}, TotalMatched: len(matched)}
	remaining := budget - memoryJSONSize(result)
	shown := 0
	outOfBudget := false
	var build func(string, int) []MemoryTreeNode
	build = func(parent string, levels int) []MemoryTreeNode {
		nodes := []MemoryTreeNode{}
		if levels == 0 {
			return nodes
		}
		for _, id := range children[parent] {
			node := MemoryTreeNode{MemoryItemSummary: view.summary(view.items[id], query.IncludeHeadings), Children: []MemoryTreeNode{}}
			// Each serialized node already includes its empty children array.
			// Filling that array only adds the child objects and their commas.
			size := memoryJSONSize(node)
			if len(nodes) > 0 {
				size++
			}
			if size > remaining {
				outOfBudget = true
				break
			}
			remaining -= size
			shown++
			node.Children = build(id, levels-1)
			nodes = append(nodes, node)
			if outOfBudget {
				break
			}
		}
		return nodes
	}
	result.Nodes = build("", depth)
	result.Truncated = shown < result.TotalMatched
	return result, nil
}
