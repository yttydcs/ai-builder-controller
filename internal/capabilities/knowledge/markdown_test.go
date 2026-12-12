package knowledge

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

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
	if got := Headings(markdown); !reflect.DeepEqual(got, want) {
		t.Fatalf("headings=%#v, want %#v", got, want)
	}
	for _, name := range []string{"  DEPLOY & VERIFY  ", "deploy-verify"} {
		section, matched := Section(markdown, name)
		if !matched || section != markdown[strings.Index(markdown, "  ## Deploy"):strings.Index(markdown, "## Done")] {
			t.Fatalf("section=%q, matched=%v", section, matched)
		}
	}
	for _, name := range []string{"", "Hidden", "Deploy", "Higher number"} {
		if section, matched := Section(markdown, name); section != "" || matched {
			t.Fatalf("%q matched %q", name, section)
		}
	}
	many := strings.Repeat("# Example\n", 70) + "# At the end\n"
	if got := Headings(many); len(got) != MaxHeadings {
		t.Fatal(len(got))
	}
	if section, matched := Section(many, "at-the-end"); !matched || section != "# At the end\n" {
		t.Fatal(section, matched)
	}
	underlined := "Operations\n==========\n\nDeploy notes\n------------\nSteps\n## Next\n"
	section, matched := Section(underlined, "deploy-notes")
	if !matched || section != "Deploy notes\n------------\nSteps\n" {
		t.Fatal(section, matched)
	}
}

func TestMemoryMarkdownSkipsEmptyHeadings(t *testing.T) {
	markdown := "#\n##   ###\n### \t\n\u00a0\n====\n# Real heading\nBody\n"
	want := []MemoryHeading{{Level: 1, Text: "Real heading", Slug: "real-heading", Line: 6}}
	if headings := Headings(markdown); !reflect.DeepEqual(headings, want) {
		t.Fatalf("headings=%#v, want %#v", headings, want)
	}
}

func TestMemoryMarkdownEmptyHeadingsEndSections(t *testing.T) {
	intro := "# Intro\r\nOverview\r\n##   ###\r\nStill in Intro\r\n"
	markdown := intro + "#\r\nUntitled section\r\n# Next\r\n"
	if section, matched := Section(markdown, "Intro"); !matched || section != intro {
		t.Fatalf("section=%q, matched=%v", section, matched)
	}
	want := []MemoryHeading{
		{Level: 1, Text: "Intro", Slug: "intro", Line: 1},
		{Level: 1, Text: "Next", Slug: "next", Line: 7},
	}
	if headings := Headings(markdown); !reflect.DeepEqual(headings, want) {
		t.Fatalf("headings=%#v, want %#v", headings, want)
	}
}

func TestMemoryMarkdownBoundsMetadataWithoutChangingSectionLookup(t *testing.T) {
	prefix := strings.Repeat("\u754c", 200)
	title := prefix + "\u7d42"
	slug := strings.Repeat("\u754c", 200) + "-tail"
	body := "# " + prefix + " tail\n[" + title + "](aib://table/tbl_example) [[mem_target|" + title + "]]\n"
	headings := Headings(body)
	if len(headings) != 1 || headings[0].Text != prefix || headings[0].Slug != prefix {
		t.Fatal(headings)
	}
	links := Links(body)
	if len(links) != 2 || links[0].Label != prefix || links[1].Label != prefix {
		t.Fatal(links)
	}
	for _, selector := range []string{prefix, prefix + " tail", slug} {
		if section, matched := Section(body, selector); !matched || section != body {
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
	got := Links(body)
	if len(got) != 11 {
		t.Fatalf("links=%#v", got)
	}
	for i, kind := range []string{"memory", "table", "file", "drive_file", "script", "script_run", "session"} {
		if got[i].Kind != kind || got[i].TargetID == "" {
			t.Fatal(got[i])
		}
	}
	if got[7].TargetID != "mem_child" || got[7].Label != "mem_child" || got[8].TargetID != "mem_other" || got[8].Label != "Label" ||
		got[9].WikiTitle != "example title" || got[10].WikiTitle != "unknown" || got[10].Label != "Custom" {
		t.Fatal(got)
	}
	var many strings.Builder
	for i := range 70 {
		fmt.Fprintf(&many, "[[mem_example%d]]\n", i)
	}
	if links := Links(many.String()); len(links) != MaxLinks {
		t.Fatal(len(links))
	}
	if links := Links("[Run `example`](aib://script/script_example)"); len(links) != 1 || links[0].Label != "Run `example`" {
		t.Fatal(links)
	}
}

func TestMemoryMarkdownUnescapesPlatformLinkLabels(t *testing.T) {
	markdown := `[ A \[B\] \\ \! ](aib://memory/mem_example) [literal \q](aib://table/tbl_example)` +
		" [code `\\[\\]`](aib://script/script_example)" +
		` [escaped close\](aib://memory/mem_ignored)`
	links := Links(markdown)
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
