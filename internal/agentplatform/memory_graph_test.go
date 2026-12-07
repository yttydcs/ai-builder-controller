package agentplatform

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

const graphItemsPath = "/api/v1/memory/items"

func graphRequest(t *testing.T, client *accountClient, method, path string, body any, wanted int) map[string]any {
	t.Helper()
	status, response := client.request(method, path, body)
	expect(t, status, wanted, response)
	return response
}

func graphTree(t *testing.T, client *accountClient, query string, budget int) memoryTreeResponse {
	t.Helper()
	status, raw, _ := memoryAccountRaw(t, client, "GET", "/api/v1/memory/tree?"+query, nil)
	if status != 200 || len(raw) > budget {
		t.Fatalf("tree status=%d, size=%d: %s", status, len(raw), raw)
	}
	var tree memoryTreeResponse
	if err := json.Unmarshal(raw, &tree); err != nil {
		t.Fatal(err)
	}
	return tree
}

func TestMemoryGraphHierarchyLifecycle(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "graph-hierarchy@example.com", "bootstrap", "")
	create := func(title, content string, fields map[string]any) map[string]any {
		t.Helper()
		return memoryCreated(t, owner, memoryItemBody("global", "", title, "Example summary", content, fields))
	}
	root := create("Root", "# Operations", nil)["id"].(string)
	middle := create("Middle", "Example content", map[string]any{"parentId": root})["id"].(string)
	moving := create("Moving", "Example content", map[string]any{
		"parentId": middle, "sortOrder": -9, "aliases": []string{"  Example Alias ", "EXAMPLE ALIAS"}, "tags": []string{"example"},
	})
	id := moving["id"].(string)
	if moving["parentId"] != middle || moving["sortOrder"] != float64(-9) || !reflect.DeepEqual(moving["aliases"], []any{"Example Alias"}) {
		t.Fatal(moving)
	}
	ancestors := moving["ancestors"].([]any)
	if len(ancestors) != 2 || ancestors[0].(map[string]any)["id"] != root || ancestors[1].(map[string]any)["id"] != middle {
		t.Fatal(ancestors)
	}
	early := create("Early", "Example content", map[string]any{"parentId": root, "sortOrder": -10})["id"].(string)
	pinned := create("Pinned", "Example content", map[string]any{"parentId": root, "sortOrder": 100, "pinned": true})["id"].(string)
	read := func(id string) map[string]any {
		return graphRequest(t, owner, "GET", graphItemsPath+"/"+id, nil, 200)["item"].(map[string]any)
	}
	update := func(id, title, content string, version int, fields map[string]any, status int) map[string]any {
		t.Helper()
		body := memoryUpdateBody(title, "Example summary", content, version)
		if id == moving["id"] {
			body["tags"] = []string{"example"}
		}
		for key, value := range fields {
			body[key] = value
		}
		return graphRequest(t, owner, "POST", graphItemsPath+"/"+id, body, status)
	}
	updated := update(id, "Moving updated", "Example content", 1, nil, 200)["item"].(map[string]any)
	if updated["version"] != float64(2) || updated["parentId"] != middle || updated["sortOrder"] != float64(-9) ||
		!reflect.DeepEqual(updated["aliases"], []any{"Example Alias"}) {
		t.Fatal(updated)
	}
	update(root, "Root", "# Operations", 1, map[string]any{"parentId": id}, 400)
	update(id, "Moving updated", "Example content", 2, map[string]any{"parentId": id}, 400)
	update(id, "Moving updated", "Example content", 2, map[string]any{"parentId": "../example"}, 400)
	update(id, "Moving updated", "Example content", 2, map[string]any{"parentId": "mem_missing"}, 400)
	project := owner.project("Example project")
	graphRequest(t, owner, "POST", graphItemsPath, memoryItemBody("project", project, "Cross partition", "Example summary", "Example content", map[string]any{"parentId": root}), 400)
	for _, aliases := range [][]string{{""}, {"example\talias"}, {strings.Repeat("a", 61)}, make([]string, 17)} {
		update(id, "Moving updated", "Example content", 2, map[string]any{"aliases": aliases}, 400)
	}

	tree := graphTree(t, owner, "rootId="+root+"&includeHeadings=true", 32768)
	if tree.TotalMatched != 5 || tree.Truncated || len(tree.Nodes) != 1 {
		t.Fatal(tree)
	}
	node := tree.Nodes[0]
	if len(node.Headings) != 1 || node.Headings[0].Slug != "operations" || node.ChildCount != 3 || len(node.Children) != 3 ||
		node.Children[0].ID != pinned || node.Children[1].ID != early || node.Children[2].ID != middle {
		t.Fatal(node)
	}
	shallow := graphTree(t, owner, "rootId="+root+"&depth=1", 32768)
	if !shallow.Truncated || len(shallow.Nodes) != 1 || len(shallow.Nodes[0].Children) != 0 || shallow.TotalMatched != 5 {
		t.Fatal(shallow)
	}
	filtered := graphTree(t, owner, "rootId="+root+"&tag=EXAMPLE", 32768)
	if filtered.TotalMatched != 1 || len(filtered.Nodes) != 1 || filtered.Nodes[0].ID != id {
		t.Fatal(filtered)
	}
	for _, query := range []string{"depth=0", "depth=9", "budgetBytes=1023", "budgetBytes=65537", "includeHeadings=maybe", "unexpected=1", "rootId=tbl_example"} {
		graphRequest(t, owner, "GET", "/api/v1/memory/tree?"+query, nil, 400)
	}

	graphRequest(t, owner, "POST", graphItemsPath+"/"+middle+"/delete", map[string]any{"expectedVersion": 1}, 200)
	if read(middle)["parentId"] != root || read(id)["parentId"] != middle {
		t.Fatal("archiving changed a parent ID")
	}
	forest := graphTree(t, owner, "", 32768)
	if forest.TotalMatched != 4 || len(forest.Nodes) != 2 {
		t.Fatalf("active child was dropped with its archived parent: %#v", forest)
	}
	graphRequest(t, owner, "POST", graphItemsPath+"/"+middle+"/delete", map[string]any{"expectedVersion": 2, "permanent": true}, 200)
	reparented := read(id)
	if reparented["parentId"] != root || reparented["version"] != float64(3) {
		t.Fatal(reparented)
	}
	update(id, "Moving updated", "Example content", 2, nil, 409)
	f.restart()
	item := read(id)
	if item["parentId"] != root || item["sortOrder"] != float64(-9) || !reflect.DeepEqual(item["aliases"], []any{"Example Alias"}) ||
		len(item["ancestors"].([]any)) != 1 {
		t.Fatal(item)
	}
	cleared := update(id, "Moving updated", "Example content", 3, map[string]any{"parentId": "", "aliases": []string{}, "sortOrder": 0}, 200)["item"].(map[string]any)
	if cleared["parentId"] != nil || cleared["sortOrder"] != nil || cleared["aliases"] != nil || cleared["version"] != float64(4) {
		t.Fatal(cleared)
	}
}

func TestMemoryGraphDepthAndManifestValidation(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "graph-depth@example.com", "bootstrap", "")
	create := func(title, parent string) string {
		t.Helper()
		return memoryCreated(t, owner, memoryItemBody("global", "", title, "Example summary", "Example content", map[string]any{"parentId": parent}))["id"].(string)
	}
	root := create("Root", "")
	last := root
	for i := 2; i <= memoryMaxDepth; i++ {
		last = create("Level "+strconv.Itoa(i), last)
	}
	graphRequest(t, owner, "POST", graphItemsPath, memoryItemBody("global", "", "Too deep", "Example summary", "Example content", map[string]any{"parentId": last}), 400)
	newRoot := create("Another root", "")
	update := memoryUpdateBody("Root", "Example summary", "Example content", 1)
	update["parentId"] = newRoot
	graphRequest(t, owner, "POST", graphItemsPath+"/"+root, update, 400)
	update["parentId"] = last
	graphRequest(t, owner, "POST", graphItemsPath+"/"+root, update, 400)

	store := f.server.memories
	store.mu.Lock()
	defer store.mu.Unlock()
	for _, badParent := range []string{newRoot, last, "mem_missing", "tbl_example"} {
		state := cloneMemoryState(store.state)
		item := state.Items[root]
		item.ParentID = badParent
		state.Items[root] = item
		copyStore := memoryStore{state: state, limits: store.limits, cipher: store.cipher}
		if err := copyStore.validate(); err == nil {
			t.Fatalf("manifest accepted invalid parent %q", badParent)
		}
	}
	state := cloneMemoryState(store.state)
	item := state.Items[root]
	item.Aliases = []string{"Example", "EXAMPLE"}
	state.Items[root] = item
	copyStore := memoryStore{state: state, limits: store.limits, cipher: store.cipher}
	if err := copyStore.validate(); err == nil {
		t.Fatal("manifest accepted duplicate aliases")
	}
	legacyJSON := memoryManifestRaw(t, f)
	if bytes.Contains(legacyJSON, []byte(`"aliases"`)) || bytes.Contains(legacyJSON, []byte(`"sortOrder"`)) {
		t.Fatal("absent optional fields should be omitted from the manifest")
	}
}

func TestMemoryMarkdownHeadingsAndSections(t *testing.T) {
	markdown := "# Overview #\r\n" +
		"```md\r\n## Hidden\r\n```\r\n" +
		"  ## Deploy & verify ##\r\ntext\r\n### Notes\r\nmore\r\n" +
		"~~~~\r\n~~~\r\n# Hidden too\r\n~~~~\r\n" +
		"## Done\r\n## Deploy & verify\r\n#### Higher number\r\n"
	want := []MemoryHeading{
		{Level: 1, Text: "Overview", Slug: "overview", Line: 1},
		{Level: 2, Text: "Deploy & verify", Slug: "deploy-verify", Line: 5},
		{Level: 3, Text: "Notes", Slug: "notes", Line: 7},
		{Level: 2, Text: "Done", Slug: "done", Line: 13},
		{Level: 2, Text: "Deploy & verify", Slug: "deploy-verify", Line: 14},
	}
	if got := extractMemoryHeadings(markdown); !reflect.DeepEqual(got, want) {
		t.Fatalf("headings=%#v, want %#v", got, want)
	}
	for _, name := range []string{"  DEPLOY & VERIFY  ", "deploy-verify"} {
		section, matched := extractMemorySection(markdown, name)
		if !matched || section != markdown[strings.Index(markdown, "  ## Deploy"):strings.Index(markdown, "## Done")] {
			t.Fatalf("section=%q, matched=%v", section, matched)
		}
	}
	for _, name := range []string{"", "Hidden", "Deploy", "Higher number"} {
		if section, matched := extractMemorySection(markdown, name); section != "" || matched {
			t.Fatalf("%q matched %q", name, section)
		}
	}
	many := strings.Repeat("# Example\n", 70) + "# At the end\n"
	if got := extractMemoryHeadings(many); len(got) != memoryMaxHeadings {
		t.Fatal(len(got))
	}
	if section, matched := extractMemorySection(many, "at-the-end"); !matched || section != "# At the end\n" {
		t.Fatal(section, matched)
	}
	underlined := "Operations\n==========\n\nDeploy notes\n------------\nSteps\n## Next\n"
	section, matched := extractMemorySection(underlined, "deploy-notes")
	if !matched || section != "Deploy notes\n------------\nSteps\n" {
		t.Fatal(section, matched)
	}
}

func TestMemoryMarkdownSkipsEmptyHeadings(t *testing.T) {
	markdown := "#\n##   ###\n### \t\n\u00a0\n====\n# Real heading\nBody\n"
	want := []MemoryHeading{{Level: 1, Text: "Real heading", Slug: "real-heading", Line: 6}}
	if headings := extractMemoryHeadings(markdown); !reflect.DeepEqual(headings, want) {
		t.Fatalf("headings=%#v, want %#v", headings, want)
	}
}

func TestMemoryMarkdownEmptyHeadingsEndSections(t *testing.T) {
	intro := "# Intro\r\nOverview\r\n##   ###\r\nStill in Intro\r\n"
	markdown := intro + "#\r\nUntitled section\r\n# Next\r\n"
	if section, matched := extractMemorySection(markdown, "Intro"); !matched || section != intro {
		t.Fatalf("section=%q, matched=%v", section, matched)
	}
	want := []MemoryHeading{
		{Level: 1, Text: "Intro", Slug: "intro", Line: 1},
		{Level: 1, Text: "Next", Slug: "next", Line: 7},
	}
	if headings := extractMemoryHeadings(markdown); !reflect.DeepEqual(headings, want) {
		t.Fatalf("headings=%#v, want %#v", headings, want)
	}
}

func TestMemoryMarkdownBoundsMetadataWithoutChangingSectionLookup(t *testing.T) {
	prefix := strings.Repeat("\u754c", 200)
	title := prefix + "\u7d42"
	slug := strings.Repeat("\u754c", 200) + "-tail"
	body := "# " + prefix + " tail\n[" + title + "](aib://table/tbl_example) [[mem_target|" + title + "]]\n"
	headings := extractMemoryHeadings(body)
	if len(headings) != 1 || headings[0].Text != prefix || headings[0].Slug != prefix {
		t.Fatal(headings)
	}
	links := parseMemoryLinks(body)
	if len(links) != 2 || links[0].Label != prefix || links[1].Label != prefix {
		t.Fatal(links)
	}
	for _, selector := range []string{prefix, prefix + " tail", slug} {
		if section, matched := extractMemorySection(body, selector); !matched || section != body {
			t.Fatalf("selector %q: matched=%v, section length=%d", selector, matched, len(section))
		}
	}
}

func TestMemoryMarkdownLinkParsing(t *testing.T) {
	body := "[memory](aib://memory/mem_root) [table](aib://table/tbl_example) " +
		"[file](aib://file/file_example) [drive](aib://drive_file/drive_example) " +
		"[script](aib://script/script_example) [run](aib://script_run/run_example) [session](aib://session/session_example)\n" +
		"[[mem_root|duplicate]] [[mem_child]] [[mem_other|Label]] [[Example Title]] [[example title|duplicate]] [[Unknown|Custom]]\n" +
		"`[[Inline hidden]]` `` ` [hidden](aib://file/file_hidden)\n[[Multiline hidden]] ``\n" +
		"```markdown\n[[Fenced hidden]]\n```\n~~~\n[[Tilde hidden]]\n~~~\n" +
		"[bad](aib://file/../example) [bad](aib://file/ bad) [bad](aib://table/mem_root) " +
		"[bad](aib://memory/other_id) [bad](aib://session/) [bad](aib://unknown/example) \\[[Escaped]]"
	got := parseMemoryLinks(body)
	if len(got) != 11 {
		t.Fatalf("links=%#v", got)
	}
	for i, kind := range []string{"memory", "table", "file", "drive_file", "script", "script_run", "session"} {
		if got[i].Kind != kind || got[i].TargetID == "" {
			t.Fatal(got[i])
		}
	}
	if got[7].TargetID != "mem_child" || got[7].Label != "mem_child" || got[8].TargetID != "mem_other" || got[8].Label != "Label" ||
		got[9].wikiTitle != "example title" || got[10].wikiTitle != "unknown" || got[10].Label != "Custom" {
		t.Fatal(got)
	}
	var many strings.Builder
	for i := range 70 {
		fmt.Fprintf(&many, "[[mem_example%d]]\n", i)
	}
	if links := parseMemoryLinks(many.String()); len(links) != memoryMaxLinks {
		t.Fatal(len(links))
	}
	if links := parseMemoryLinks("[Run `example`](aib://script/script_example)"); len(links) != 1 || links[0].Label != "Run `example`" {
		t.Fatal(links)
	}
}

func TestMemoryGraphSectionsOverHTTP(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "graph-section@example.com", "bootstrap", "")
	body := "# Overview\nStart\n## Deploy notes\nExample steps\n### More\nDetails\n## Next\nFinish"
	id := memoryCreated(t, owner, memoryItemBody("global", "", "Example", "Example summary", body, nil))["id"].(string)
	want := "## Deploy notes\nExample steps\n### More\nDetails\n"
	out := graphRequest(t, owner, "GET", graphItemsPath+"/"+id+"?section="+url.QueryEscape(" DEPLOY NOTES "), nil, 200)
	if out["section"] != " DEPLOY NOTES " || out["sectionMatched"] != true || out["item"].(map[string]any)["content"] != want ||
		len(out["item"].(map[string]any)["headings"].([]any)) != 4 {
		t.Fatal(out)
	}
	out = graphRequest(t, owner, "GET", graphItemsPath+"/"+id+"?section=missing", nil, 200)
	if out["sectionMatched"] != false || out["item"].(map[string]any)["content"] != "" {
		t.Fatal(out)
	}
	graphRequest(t, owner, "GET", graphItemsPath+"/"+id+"?unexpected=1", nil, 400)
	out = graphRequest(t, owner, "POST", graphItemsPath+"/batch-read", map[string]any{"ids": []string{id}, "section": "deploy-notes"}, 200)
	if out["sectionMatched"] != true || out["items"].([]any)[0].(map[string]any)["content"] != want {
		t.Fatal(out)
	}
	graphRequest(t, owner, "POST", graphItemsPath+"/batch-read", map[string]any{"ids": []string{id, "mem_missing"}, "section": "deploy-notes"}, 400)
}

func TestMemoryGraphDirectReadKeepsMaximumBodyWithinBudget(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "graph-direct-budget@example.org", "bootstrap", "")
	var body strings.Builder
	const linkTotal = 64
	for i := range linkTotal {
		prefix, suffix := "# [", fmt.Sprintf("](aib://table/tbl_example%d)\n", i)
		lineBytes := (defaultMemoryLimits().MaxContentBytes - body.Len()) / (linkTotal - i)
		body.WriteString(prefix + strings.Repeat("<", lineBytes-len(prefix)-len(suffix)) + suffix)
	}
	markdown := body.String()
	created := memoryCreated(t, owner, memoryItemBody("global", "", "Budget example", "Example hint", markdown, nil))
	id := created["id"].(string)
	if size := memoryJSONSize(map[string]any{"item": created}); size <= memoryReadBudgetDef {
		t.Fatalf("fixture needs to force metadata trimming, got %d bytes", size)
	}
	status, raw, _ := memoryAccountRaw(t, owner, "GET", graphItemsPath+"/"+id, nil)
	if status != 200 || len(raw) > memoryReadBudgetDef {
		t.Fatalf("direct read status=%d, size=%d, budget=%d", status, len(raw), memoryReadBudgetDef)
	}
	var response struct {
		Item MemoryItemDetail `json:"item"`
	}
	if err := json.Unmarshal(raw, &response); err != nil {
		t.Fatal(err)
	}
	detail := response.Item
	if detail.Content != markdown || detail.LinkCount != linkTotal || len(detail.Links) != 0 || len(detail.Headings) != linkTotal {
		t.Fatalf("content bytes=%d, link count=%d, links=%d, headings=%d", len(detail.Content), detail.LinkCount, len(detail.Links), len(detail.Headings))
	}
}

func TestMemoryGraphDirectReadPreservesSectionWhenEchoExceedsBudget(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "graph-direct-section@example.org", "bootstrap", "")
	title := strings.Repeat("<", defaultMemoryLimits().MaxContentBytes-3)
	body := "# " + title + "\n"
	id := memoryCreated(t, owner, memoryItemBody("global", "", "Section example", "Example hint", body, nil))["id"].(string)
	status, raw, _ := memoryAccountRaw(t, owner, "GET", graphItemsPath+"/"+id+"?section="+url.QueryEscape(title), nil)
	if status != 200 || len(raw) > memoryReadBudgetDef {
		t.Fatalf("section read status=%d, size=%d, budget=%d", status, len(raw), memoryReadBudgetDef)
	}
	response := memoryDecode(t, raw)
	if response["sectionMatched"] != true || response["section"] != strings.Repeat("<", 200) ||
		response["item"].(map[string]any)["content"] != body {
		t.Fatal("the full section was not matched and preserved within budget")
	}
}

func TestMemoryMarkdownUnescapesPlatformLinkLabels(t *testing.T) {
	markdown := `[ A \[B\] \\ \! ](aib://memory/mem_example) [literal \q](aib://table/tbl_example)` +
		" [code `\\[\\]`](aib://script/script_example)" +
		` [escaped close\](aib://memory/mem_ignored)`
	links := parseMemoryLinks(markdown)
	want := []MemoryLinkRef{
		{Kind: "memory", TargetID: "mem_example", Label: `A [B] \ !`},
		{Kind: "table", TargetID: "tbl_example", Label: `literal \q`},
		{Kind: "script", TargetID: "script_example", Label: "code `\\[\\]`"},
	}
	if len(links) != len(want) {
		t.Fatalf("links=%#v", links)
	}
	for i, link := range links {
		if link.MemoryLinkRef != want[i] {
			t.Errorf("link %d = %#v, want %#v", i, link, want[i])
		}
	}
}

func TestMemoryGraphPlatformLinkDTOs(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "graph-link-dtos@example.org", "bootstrap", "")
	target := memoryCreated(t, owner, memoryItemBody("global", "", "Target", "Example target", "Example contents", nil))["id"].(string)
	kinds := []string{"memory", "table", "file", "drive_file", "script", "script_run", "session"}
	ids := []string{target, "tbl_example", "file_example", "drive_example", "script_example", "run_example", "session_example"}
	var body strings.Builder
	for i, kind := range kinds {
		fmt.Fprintf(&body, "[Example](aib://%s/%s)\n", kind, ids[i])
	}
	item := memoryCreated(t, owner, memoryItemBody("global", "", "Source", "Example source", body.String(), nil))
	links := item["links"].([]any)
	if len(links) != len(kinds) || item["linkCount"] != float64(len(kinds)) {
		t.Fatal(item)
	}
	for i, value := range links {
		link := value.(map[string]any)
		if link["kind"] != kinds[i] || link["targetId"] != ids[i] || link["label"] != "Example" || link["resolved"] != true {
			t.Fatal(link)
		}
		if i > 0 && (link["title"] != nil || link["summary"] != nil) {
			t.Fatal("unexpected metadata on an authored resource link", link)
		}
	}
}

func TestMemoryGraphSortOrderBounds(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "graph-sort@example.org", "bootstrap", "")
	valid := func(order int) map[string]any {
		return memoryItemBody("global", "", "Sort example", "Example hint", "Example body", map[string]any{"sortOrder": order})
	}
	item := memoryCreated(t, owner, valid(memoryMinSortOrder))
	id := item["id"].(string)
	if item["sortOrder"] != float64(memoryMinSortOrder) {
		t.Fatal(item)
	}
	update := memoryUpdateBody("Sort example", "Example hint", "Example body", 1)
	for _, order := range []int64{memoryMinSortOrder - 1, memoryMaxSortOrder + 1, 9007199254740992} {
		create := valid(0)
		create["sortOrder"] = order
		graphRequest(t, owner, "POST", graphItemsPath, create, 400)
		update["sortOrder"] = order
		graphRequest(t, owner, "POST", graphItemsPath+"/"+id, update, 400)
	}
	update["sortOrder"] = memoryMaxSortOrder
	item = graphRequest(t, owner, "POST", graphItemsPath+"/"+id, update, 200)["item"].(map[string]any)
	if item["sortOrder"] != float64(memoryMaxSortOrder) || item["version"] != float64(2) {
		t.Fatal(item)
	}

	store := f.server.memories
	store.mu.Lock()
	defer store.mu.Unlock()
	state := cloneMemoryState(store.state)
	record := state.Items[id]
	copyStore := memoryStore{state: state, limits: store.limits, cipher: store.cipher}
	for _, order := range []int{memoryMinSortOrder, memoryMaxSortOrder, memoryMinSortOrder - 1, memoryMaxSortOrder + 1} {
		record.SortOrder = order
		state.Items[id] = record
		wantValid := order >= memoryMinSortOrder && order <= memoryMaxSortOrder
		if err := copyStore.validate(); (err == nil) != wantValid {
			t.Errorf("manifest sortOrder %d: %v", order, err)
		}
	}
}

func TestMemoryGraphReadCapsRefsAndKeepsBodyWithinBudget(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "graph-fan-out@example.org", "bootstrap", "")
	create := func(title, body string, fields map[string]any) string {
		t.Helper()
		return memoryCreated(t, owner, memoryItemBody("global", "", title, "Example hint", body, fields))["id"].(string)
	}
	parent := create("Parent", "Example body", nil)
	body := "# " + strings.Repeat("<", 140) + "\n[Example \\[table\\]](aib://table/tbl_example)\n"
	root := create("Root", body, map[string]any{"parentId": parent})
	const totalRefs = 53
	wantIDs := make([]string, 0, totalRefs)
	for i := range totalRefs {
		id := create(fmt.Sprintf("Child %d", i), "[["+root+"]]", map[string]any{"parentId": root, "sortOrder": i})
		wantIDs = append(wantIDs, id)
	}
	status, raw, _ := memoryAccountRaw(t, owner, "GET", graphItemsPath+"/"+root, nil)
	if status != 200 {
		t.Fatalf("detail status=%d", status)
	}
	var read struct {
		Item MemoryItemDetail `json:"item"`
	}
	if err := json.Unmarshal(raw, &read); err != nil {
		t.Fatal(err)
	}
	detail := read.Item
	if detail.ChildCount != totalRefs || detail.BacklinkCount != totalRefs || len(detail.Children) != 50 || len(detail.Backlinks) != 50 {
		t.Fatalf("children = %d/%d, backlinks = %d/%d", len(detail.Children), detail.ChildCount, len(detail.Backlinks), detail.BacklinkCount)
	}
	for i := range detail.Children {
		if detail.Children[i].ID != wantIDs[i] || detail.Backlinks[i].ID != wantIDs[i] {
			t.Fatalf("graph order changed at %d", i)
		}
	}
	if len(detail.Links) != 1 || len(detail.Headings) != 1 || len(detail.Ancestors) != 1 {
		t.Fatal("expected optional graph metadata in the unbudgeted detail")
	}
	detail.Backlinks, detail.Children, detail.Links, detail.Headings, detail.Ancestors = nil, nil, nil, nil, nil
	budget := memoryJSONSize(map[string]any{"items": []MemoryItemDetail{detail}, "missingIds": []string{}, "truncated": true})
	if budget < memoryReadBudgetMin {
		t.Fatalf("fixture body plus envelope is too small: %d", budget)
	}
	input := map[string]any{"ids": []string{root}, "budgetBytes": budget}
	assertBody := func(raw []byte) {
		t.Helper()
		var result struct {
			Items     []MemoryItemDetail `json:"items"`
			Truncated bool               `json:"truncated"`
		}
		if err := json.Unmarshal(raw, &result); err != nil {
			t.Fatal(err)
		}
		if len(raw) > budget || !result.Truncated || len(result.Items) != 1 {
			t.Fatalf("read returned %d items in %d bytes, budget=%d, truncated=%v", len(result.Items), len(raw), budget, result.Truncated)
		}
		if !reflect.DeepEqual(result.Items[0], detail) || result.Items[0].Content != body {
			t.Fatalf("unexpected budgeted item: %#v", result.Items[0])
		}
	}
	status, raw, _ = memoryAccountRaw(t, owner, "POST", graphItemsPath+"/batch-read", input)
	if status != 200 {
		t.Fatalf("batch read status=%d: %s", status, raw)
	}
	assertBody(raw)

	_, secret := owner.memoryToken(map[string]any{"name": "Example MCP", "mode": "read", "allScopes": true})
	status, response := memoryTokenCall(t, f, secret, "POST", "/api/v1/mcp/memory", map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": "memory_read", "arguments": input},
	})
	expect(t, status, 200, response)
	result, ok := response["result"].(map[string]any)
	if !ok || result["isError"] != false {
		t.Fatal(response)
	}
	raw, err := json.Marshal(result["structuredContent"])
	if err != nil {
		t.Fatal(err)
	}
	assertBody(raw)
}

func TestMemoryGraphMarksLocalTitleWikilinkAlongsideCrossProjectLink(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "graph-wikilink@example.org", "bootstrap", "")
	localProject, otherProject := owner.project("Local example"), owner.project("Other example")
	create := func(project, title, body string) string {
		t.Helper()
		return memoryCreated(t, owner, memoryItemBody("project", project, title, "Example hint", body, nil))["id"].(string)
	}
	local := create(localProject, "Ops", "Local example body")
	other := create(otherProject, "Ops", "Cross-project example body")
	source := create(localProject, "Index", "[Ops](aib://memory/"+other+") [[Ops]]")

	response := graphRequest(t, owner, "GET", graphItemsPath+"/"+source, nil, 200)
	links := response["item"].(map[string]any)["links"].([]any)
	want := []any{
		map[string]any{"kind": "memory", "targetId": other, "title": "Ops", "summary": "Example hint", "label": "Ops", "resolved": true},
		map[string]any{"kind": "memory", "targetId": local, "title": "Ops", "summary": "Example hint", "label": "Ops", "resolved": true, "fromWikilink": true},
	}
	if !reflect.DeepEqual(links, want) {
		t.Fatalf("links=%#v, want %#v", links, want)
	}
}

func TestMemoryGraphLinkPermissionsAndReplay(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "graph-owner@example.com", "bootstrap", "")
	shared := owner.project("Shared example")
	private := owner.project("Private example")
	email := "graph-editor@example.net"
	editor := newAccount(f, email, "register", owner.invite(shared, "editor", email))
	invite := owner.invite(private, "viewer", email)
	graphRequest(t, editor, "POST", "/api/v1/invitations/accept", map[string]any{"inviteToken": invite}, 200)

	create := func(client *accountClient, scope, project, title, body string) string {
		t.Helper()
		return memoryCreated(t, client, memoryItemBody(scope, project, title, title+" summary", body, nil))["id"].(string)
	}
	target := create(owner, "project", shared, "Shared Target", "# Heading")
	foreign := create(owner, "project", private, "Foreign Target", "Example content")
	global := create(owner, "global", "", "Account Private", "[[mem_missing]]")
	body := "[[shared target|Local]] [[" + target + "|duplicate]] [foreign](aib://memory/" + foreign +
		") [[Foreign Target|Other partition]] [global](aib://memory/" + global + ")"
	save := memoryItemBody("project", shared, "Source", "Example summary", body, nil)
	key := f.key()
	status, result := editor.withKey("POST", graphItemsPath, save, key)
	expect(t, status, 201, result)
	item := result["item"].(map[string]any)
	source := item["id"].(string)
	links := item["links"].([]any)
	if len(links) != 4 || item["linkCount"] != float64(2) ||
		links[0].(map[string]any)["title"] != "Shared Target" || links[1].(map[string]any)["title"] != "Foreign Target" ||
		links[2].(map[string]any)["targetId"] != "" || links[2].(map[string]any)["resolved"] != false ||
		links[3].(map[string]any)["resolved"] != false || links[3].(map[string]any)["title"] != nil {
		t.Fatal(item)
	}
	create(owner, "project", private, "Foreign source", "[["+target+"]]")
	create(owner, "global", "", "Other-account source", "[["+target+"]]")
	update := memoryUpdateBody("Source", "Example summary", body+" [Self](aib://memory/"+source+")", 1)
	updated := graphRequest(t, editor, "POST", graphItemsPath+"/"+source, update, 200)["item"].(map[string]any)
	if len(updated["links"].([]any)) != 4 {
		t.Fatal(updated)
	}
	graphRequest(t, owner, "POST", "/api/v1/projects/"+private+"/members/"+editor.userID+"/remove", map[string]any{}, 200)
	status, replay := editor.withKey("POST", graphItemsPath, save, key)
	expect(t, status, 201, replay)
	item = replay["item"].(map[string]any)
	links = item["links"].([]any)
	if item["version"] != float64(1) || item["content"] != body || item["linkCount"] != float64(1) ||
		links[1].(map[string]any)["targetId"] != foreign || links[1].(map[string]any)["resolved"] != false ||
		links[1].(map[string]any)["title"] != nil || links[1].(map[string]any)["summary"] != nil {
		t.Fatal(replay)
	}
	targetItem := graphRequest(t, editor, "GET", graphItemsPath+"/"+target, nil, 200)["item"].(map[string]any)
	if targetItem["backlinkCount"] != float64(1) || len(targetItem["backlinks"].([]any)) != 1 ||
		targetItem["backlinks"].([]any)[0].(map[string]any)["id"] != source {
		t.Fatal(targetItem)
	}
	for _, path := range []string{graphItemsPath + "?scope=project&projectId=" + shared, "/api/v1/memory/index?projectId=" + shared, "/api/v1/memory/tree?projectId=" + shared} {
		out := graphRequest(t, editor, "GET", path, nil, 200)
		key := "items"
		if strings.Contains(path, "/tree") {
			key = "nodes"
		}
		rows := out[key].([]any)
		if len(rows) != 2 {
			t.Fatal(out)
		}
		for _, row := range rows {
			summary := row.(map[string]any)
			if summary["id"] == source && summary["linkCount"] != float64(1) ||
				summary["id"] == target && summary["backlinkCount"] != float64(1) ||
				summary["headings"] != nil {
				t.Fatal(summary)
			}
		}
	}
	graphRequest(t, editor, "GET", "/api/v1/memory/tree?rootId="+foreign, nil, 404)
	graphRequest(t, editor, "POST", "/api/v1/memory/search", map[string]any{"subtreeId": foreign, "query": "Example"}, 404)
	graphRequest(t, editor, "POST", "/api/v1/memory/search", map[string]any{"subtreeId": "mem_missing", "query": "Example"}, 404)
	search := graphRequest(t, editor, "POST", "/api/v1/memory/search", map[string]any{"projectId": shared, "query": "Source", "expandLinks": 1}, 200)
	related := search["related"].([]any)
	if len(related) != 1 || related[0].(map[string]any)["item"].(map[string]any)["id"] != target {
		t.Fatal(search)
	}

	// A metadata-only update keeps the cached Markdown projection. Renaming the
	// target still recomputes the title-based edge against the current catalog.
	before := f.server.memories.graph.bodies[target].headings
	rename := memoryUpdateBody("Renamed Target", "Shared Target summary", "# Heading", 1)
	graphRequest(t, owner, "POST", graphItemsPath+"/"+target, rename, 200)
	after := f.server.memories.graph.bodies[target].headings
	if &before[0] != &after[0] {
		t.Fatal("unchanged Markdown was parsed again")
	}
	item = graphRequest(t, editor, "GET", graphItemsPath+"/"+source, nil, 200)["item"].(map[string]any)
	links = item["links"].([]any)
	if len(links) != 5 || links[0].(map[string]any)["targetId"] != "" || links[1].(map[string]any)["title"] != "Renamed Target" {
		t.Fatal(item)
	}

	update = memoryUpdateBody("Source", "Example summary", body, 2)
	update["status"] = "archived"
	graphRequest(t, editor, "POST", graphItemsPath+"/"+source, update, 200)
	item = graphRequest(t, editor, "GET", graphItemsPath+"/"+target, nil, 200)["item"].(map[string]any)
	if item["backlinkCount"] != nil || item["backlinks"] != nil {
		t.Fatal(item)
	}
}

func TestMemoryGraphSearchAliasesSubtreeAndBudget(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "graph-search@example.org", "bootstrap", "")
	project := owner.project("Search project")
	create := func(title, body string, fields map[string]any) string {
		t.Helper()
		return memoryCreated(t, owner, memoryItemBody("project", project, title, "Example hint", body, fields))["id"].(string)
	}
	root := create("Root", "# Guide", nil)
	otherBranch := create("Other branch", "spectrometer", nil)
	secondHop := create("Second hop", "Unrelated", nil)
	outgoing := create("Outgoing", "[["+secondHop+"]]", nil)
	first := create("First", "[["+outgoing+"]]", map[string]any{"parentId": root, "aliases": []string{"Spectrometer"}})
	second := create("Second", "spectrometer [["+outgoing+"]]", map[string]any{"parentId": root})
	incoming := create("Incoming", "[["+first+"]]", nil)
	archived := create("Archived", "[["+first+"]]", nil)
	graphRequest(t, owner, "POST", graphItemsPath+"/"+archived+"/delete", map[string]any{"expectedVersion": 1}, 200)
	graphRequest(t, owner, "POST", "/api/v1/memory/search", map[string]any{"query": "spectrometer", "expandLinks": -1}, 400)
	graphRequest(t, owner, "POST", "/api/v1/memory/search", map[string]any{"query": "spectrometer", "expandLinks": 2}, 400)
	graphRequest(t, owner, "POST", "/api/v1/memory/search", map[string]any{"query": "spectrometer", "subtreeId": "tbl_example"}, 400)
	input := map[string]any{"query": "SPECTROMETER", "subtreeId": root, "expandLinks": 1}
	result := graphRequest(t, owner, "POST", "/api/v1/memory/search", input, 200)
	hits := result["hits"].([]any)
	if len(hits) != 2 || hits[0].(map[string]any)["item"].(map[string]any)["id"] != first ||
		hits[1].(map[string]any)["item"].(map[string]any)["id"] != second ||
		!reflect.DeepEqual(hits[0].(map[string]any)["matchedBy"], []any{"alias", "literal"}) {
		t.Fatal(hits)
	}
	neighbors := result["related"].([]any)
	if len(neighbors) != 2 {
		t.Fatal(result)
	}
	for index, want := range []struct {
		id, direction string
		via           []any
	}{{outgoing, "outgoing", []any{first, second}}, {incoming, "incoming", []any{first}}} {
		hit := neighbors[index].(map[string]any)
		if hit["item"].(map[string]any)["id"] != want.id || hit["relation"] != want.direction || !reflect.DeepEqual(hit["viaIds"], want.via) {
			t.Fatal(neighbors)
		}
	}
	input["budgetBytes"] = 1024
	status, raw, _ := memoryAccountRaw(t, owner, "POST", "/api/v1/memory/search", input)
	if status != 200 || len(raw) > 1024 || memoryDecode(t, raw)["truncated"] != true {
		t.Fatalf("search status=%d, size=%d: %s", status, len(raw), raw)
	}
	bounded := graphTree(t, owner, "projectId="+project+"&budgetBytes=1024&includeHeadings=true", 1024)
	if !bounded.Truncated || bounded.TotalMatched != 7 || len(bounded.Nodes) == 0 {
		t.Fatal(bounded)
	}
	update := memoryUpdateBody("First", "Example hint", "[["+outgoing+"]]", 1)
	update["aliases"] = []string{"Microscope"}
	graphRequest(t, owner, "POST", graphItemsPath+"/"+first, update, 200)
	result = graphRequest(t, owner, "POST", "/api/v1/memory/search", map[string]any{"query": "spectrometer", "projectId": project}, 200)
	hits = result["hits"].([]any)
	if len(hits) != 2 {
		t.Fatal(result)
	}
	got := map[string]bool{}
	for _, value := range hits {
		got[value.(map[string]any)["item"].(map[string]any)["id"].(string)] = true
	}
	if !got[second] || !got[otherBranch] || result["related"] != nil {
		t.Fatal(result)
	}
	result = graphRequest(t, owner, "POST", "/api/v1/memory/search", map[string]any{"query": "microscope", "subtreeId": root}, 200)
	hits = result["hits"].([]any)
	if len(hits) != 1 || hits[0].(map[string]any)["item"].(map[string]any)["id"] != first {
		t.Fatal(result)
	}
}

func TestMemoryGraphSearchDeduplicatesBidirectionalNeighbors(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "graph-bidirectional@example.org", "bootstrap", "")
	create := func(title, body string, fields map[string]any) string {
		t.Helper()
		return memoryCreated(t, owner, memoryItemBody("global", "", title, "Example hint", body, fields))["id"].(string)
	}
	first := create("Spectrometer primary", "Example body", nil)
	both := create("Bidirectional", "[["+first+"]]", nil)
	laterOutgoing := create("Shared bridge", "[["+first+"]]", nil)
	onlyIncoming := create("Incoming only", "[["+first+"]]", nil)
	second := create("Secondary", "[["+both+"]] [["+laterOutgoing+"]]", map[string]any{"aliases": []string{"spectrometer"}})
	update := memoryUpdateBody("Spectrometer primary", "Example hint", "[["+both+"]]", 1)
	update["aliases"] = []string{"spectrometer"}
	graphRequest(t, owner, "POST", graphItemsPath+"/"+first, update, 200)

	response := graphRequest(t, owner, "POST", "/api/v1/memory/search", map[string]any{"query": "spectrometer", "expandLinks": 1}, 200)
	hits := response["hits"].([]any)
	if len(hits) != 2 || hits[0].(map[string]any)["item"].(map[string]any)["id"] != first ||
		hits[1].(map[string]any)["item"].(map[string]any)["id"] != second {
		t.Fatal(hits)
	}
	type relation struct {
		kind string
		via  []any
	}
	related := response["related"].([]any)
	if len(related) != 3 {
		t.Fatal(related)
	}
	got := map[string]relation{}
	for _, value := range related {
		hit := value.(map[string]any)
		id := hit["item"].(map[string]any)["id"].(string)
		got[id] = relation{hit["relation"].(string), hit["viaIds"].([]any)}
	}
	want := map[string]relation{
		both:          {"outgoing", []any{first, second}},
		laterOutgoing: {"outgoing", []any{second}},
		onlyIncoming:  {"incoming", []any{first}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("related=%#v, want %#v", got, want)
	}
}

func TestMemoryGraphMCPTools(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "graph-mcp@example.org", "bootstrap", "")
	_, secret := owner.memoryToken(map[string]any{"name": "Example MCP", "mode": "write", "allScopes": true})
	call := func(name string, arguments map[string]any) map[string]any {
		t.Helper()
		status, envelope := memoryTokenCall(t, f, secret, "POST", "/api/v1/mcp/memory", map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": name, "arguments": arguments},
		})
		expect(t, status, 200, envelope)
		return envelope
	}
	success := func(name string, arguments map[string]any) map[string]any {
		t.Helper()
		envelope := call(name, arguments)
		result, ok := envelope["result"].(map[string]any)
		if !ok || result["isError"] != false {
			t.Fatalf("%s failed: %v", name, envelope)
		}
		return result["structuredContent"].(map[string]any)
	}
	rootItem := success("memory_save", map[string]any{
		"scope": "global", "title": "Root", "summary": "Example hint", "content": "# Guide", "sortOrder": memoryMinSortOrder,
	})["item"].(map[string]any)
	root := rootItem["id"].(string)
	if rootItem["sortOrder"] != float64(memoryMinSortOrder) {
		t.Fatal(rootItem)
	}
	saved := success("memory_save", map[string]any{
		"scope": "global", "title": "Child", "summary": "Example hint", "content": "# Deploy\nExample\n# Next",
		"parentId": root, "sortOrder": memoryMaxSortOrder, "aliases": []string{"Needle"},
	})["item"].(map[string]any)
	child := saved["id"].(string)
	if saved["parentId"] != root || saved["sortOrder"] != float64(memoryMaxSortOrder) || !reflect.DeepEqual(saved["aliases"], []any{"Needle"}) || len(saved["ancestors"].([]any)) != 1 {
		t.Fatal(saved)
	}
	tree := success("memory_tree", map[string]any{"rootId": root, "depth": 2, "includeHeadings": true, "budgetBytes": 4096})
	node := tree["nodes"].([]any)[0].(map[string]any)
	if tree["totalMatched"] != float64(2) || node["id"] != root || len(node["headings"].([]any)) != 1 || len(node["children"].([]any)) != 1 {
		t.Fatal(tree)
	}
	read := success("memory_read", map[string]any{"id": child, "section": "deploy"})
	if read["sectionMatched"] != true || read["items"].([]any)[0].(map[string]any)["content"] != "# Deploy\nExample\n" {
		t.Fatal(read)
	}
	search := success("memory_search", map[string]any{"query": "Needle", "subtreeId": root, "expandLinks": 1})
	if len(search["hits"].([]any)) != 1 || len(search["related"].([]any)) != 0 {
		t.Fatal(search)
	}
	for _, tc := range []struct {
		name string
		args map[string]any
	}{
		{"memory_tree", map[string]any{"depth": 0}},
		{"memory_tree", map[string]any{"budgetBytes": 0}},
		{"memory_search", map[string]any{"query": "Needle", "expandLinks": 2}},
		{"memory_read", map[string]any{"ids": []string{root, child}, "section": "Deploy"}},
		{"memory_save", map[string]any{"scope": "global", "title": "Invalid minimum", "summary": "Example hint", "content": "# Guide", "sortOrder": memoryMinSortOrder - 1}},
		{"memory_save", map[string]any{"scope": "global", "id": root, "expectedVersion": 1, "title": "Invalid maximum", "summary": "Example hint", "content": "# Guide", "sortOrder": memoryMaxSortOrder + 1}},
		{"memory_save", map[string]any{"scope": "global", "title": "Unsafe number", "summary": "Example hint", "content": "# Guide", "sortOrder": int64(9007199254740992)}},
	} {
		response := call(tc.name, tc.args)
		if response["error"] == nil || response["error"].(map[string]any)["code"] != float64(-32602) {
			t.Fatal(tc, response)
		}
	}
}
