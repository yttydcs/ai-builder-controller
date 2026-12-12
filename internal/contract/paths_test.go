package contract

import "testing"

func TestTargetOSPathsDoNotDependOnControllerHost(t *testing.T) {
	cases := []struct {
		os        string
		root      string
		candidate string
		allowed   bool
	}{
		{"windows", `D:\repos`, `d:\REPOS\team\project`, true},
		{"windows", `D:\repos`, `D:/repos/team`, true},
		{"windows", `D:\repos`, `D:\repos-other`, false},
		{"windows", `D:\repos`, `D:\repos\..\secret`, false},
		{"windows", `D:\repos`, `D:repos\project`, false},
		{"windows", `D:\repos`, `/repos/project`, false},
		{"windows", `D:\repos`, `D:\repos\file:stream`, false},
		{"windows", `D:\repos`, `\\server\share\repos`, false},
		{"linux", "/srv/repos", "/srv/repos/project", true},
		{"linux", "/srv/repos", "/srv/Repos/project", false},
		{"linux", "/srv/repos", "/srv/repos-other", false},
		{"linux", "/srv/repos", "/srv/repos/../secret", false},
		{"linux", "/srv/repos", `D:\repos`, false},
		{"linux", "/", "/srv/repos", true},
	}
	for _, test := range cases {
		t.Run(test.os+"/"+test.candidate, func(t *testing.T) {
			if got := MachinePathWithin(test.candidate, test.root, test.os == "windows"); got != test.allowed {
				t.Fatalf("MachinePathWithin=%v want=%v", got, test.allowed)
			}
		})
	}
}
