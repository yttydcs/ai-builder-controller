package knowledge

import (
	"fmt"
	"testing"
	"time"
)

func TestMemoryRepositoryValidatesGraphMetadata(t *testing.T) {
	state := emptyMemoryState()
	now := time.Now()
	root := ItemRecord{ID: "mem_root", Scope: "global", Status: "active", OwnerID: "user_owner", CreatedBy: "user_owner", UpdatedBy: "user_owner",
		Title: "Example", Summary: "Example summary", Version: 1, Size: 1, Hash: digest([]byte("x")), BlobID: "blob_x", CreatedAt: now, UpdatedAt: now}
	state.Items[root.ID] = root
	last := root.ID
	for i := 1; i < MaxTreeDepth; i++ {
		child := root
		child.ID = fmt.Sprintf("mem_child%d", i)
		child.ParentID = last
		state.Items[child.ID] = child
		last = child.ID
	}
	other := root
	other.ID = "mem_other"
	state.Items[other.ID] = other
	store := memoryStore{state: state, limits: DefaultLimits()}
	for _, tc := range []struct {
		parent  string
		aliases []string
		order   int
		valid   bool
	}{
		{"", nil, MinSortOrder, true}, {"", nil, MaxSortOrder, true},
		{"", nil, MinSortOrder - 1, false}, {"", nil, MaxSortOrder + 1, false},
		{"", []string{"Example", "EXAMPLE"}, 0, false},
		{other.ID, nil, 0, false}, {last, nil, 0, false}, {"mem_missing", nil, 0, false}, {"tbl_example", nil, 0, false},
	} {
		updated := root
		updated.ParentID, updated.Aliases, updated.SortOrder = tc.parent, tc.aliases, tc.order
		state.Items[root.ID] = updated
		if err := store.validate(); (err == nil) != tc.valid {
			t.Errorf("metadata parent=%q aliases=%v sortOrder=%d: %v", tc.parent, tc.aliases, tc.order, err)
		}
	}
}

func TestMemoryGraphReusesUnchangedMarkdownAfterRename(t *testing.T) {
	id := "mem_target"
	item := ItemRecord{ID: id, Title: "Target", Scope: "global", Status: "active", OwnerID: "user_owner", Hash: "same"}
	items := map[string]ItemRecord{id: item}
	content := map[string]string{id: "# Heading"}
	previous := buildMemoryGraph(items, content, nil)
	item.Title = "Renamed Target"
	items[id] = item
	next := buildMemoryGraph(items, content, previous)
	if &previous.bodies[id].headings[0] != &next.bodies[id].headings[0] {
		t.Fatal("unchanged Markdown was parsed again")
	}
}

func TestMemoryTagComparison(t *testing.T) {
	if tagsEqual([]string{"a", "b"}, []string{"a"}) {
		t.Fatal("shorter tag list must not compare equal")
	}
	if tagsEqual([]string{"a"}, []string{"a", "b"}) {
		t.Fatal("longer tag list must not compare equal")
	}
	if !tagsEqual(nil, []string{}) {
		t.Fatal("nil and empty tag lists are equal")
	}
	if !tagsEqual([]string{"a", "b"}, []string{"a", "b"}) {
		t.Fatal("identical tag lists must compare equal")
	}
}
