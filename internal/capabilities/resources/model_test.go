package resources

import (
	"testing"
)

func TestCloneAccountResourcesCopiesCloudSkillFiles(t *testing.T) {
	original := State{Records: map[string]Record{
		"resource_skill": {SkillFiles: []SkillFileSummary{{Path: "SKILL.md"}}},
	}}
	copied := CloneState(original)
	copied.Records["resource_skill"].SkillFiles[0].Path = "changed"
	if original.Records["resource_skill"].SkillFiles[0].Path != "SKILL.md" {
		t.Fatal("cloned skill files share the original backing array")
	}
}
