package knowledge

import (
	"encoding/json"
)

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
		s.index.Upsert(SearchDocument{ID: item.ID, Title: item.Title, Summary: item.Summary, Tags: item.Tags, Aliases: item.Aliases}, s.content[id])
	}
	for id := range previous.Items {
		if _, ok := next.Items[id]; !ok {
			s.index.Remove(id)
		}
	}
	if graphDirty {
		s.graph = buildMemoryGraph(next.Items, s.content, s.graph)
	}
}

func (s *memoryStore) reindexAll() {
	s.graph = buildMemoryGraph(s.state.Items, s.content, s.graph)
	s.index.Reset()
	for _, item := range s.state.Items {
		s.index.Upsert(SearchDocument{ID: item.ID, Title: item.Title, Summary: item.Summary, Tags: item.Tags, Aliases: item.Aliases}, s.content[item.ID])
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
