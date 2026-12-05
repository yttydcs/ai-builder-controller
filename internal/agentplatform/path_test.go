package agentplatform

import "testing"

func TestTargetOSPathsDoNotDependOnControllerHost(t *testing.T) {
	cases := []struct {
		os        string
		roots     []string
		candidate string
		allowed   bool
	}{
		{"windows", []string{`D:\repos`}, `d:\REPOS\team\project`, true},
		{"windows", []string{`D:\repos`}, `D:/repos/team`, true},
		{"windows", []string{`D:\repos`}, `D:\repos-other`, false},
		{"windows", []string{`D:\repos`}, `D:\repos\..\secret`, false},
		{"windows", []string{`D:\repos`}, `D:repos\project`, false},
		{"windows", []string{`D:\repos`}, `/repos/project`, false},
		{"windows", []string{`D:\repos`}, `D:\repos\file:stream`, false},
		{"windows", []string{`D:\repos`}, `\\server\share\repos`, false},
		{"linux", []string{"/srv/repos"}, "/srv/repos/project", true},
		{"linux", []string{"/srv/repos"}, "/srv/Repos/project", false},
		{"linux", []string{"/srv/repos"}, "/srv/repos-other", false},
		{"linux", []string{"/srv/repos"}, "/srv/repos/../secret", false},
		{"linux", []string{"/srv/repos"}, `D:\repos`, false},
		{"linux", []string{"/"}, "/srv/repos", true},
	}
	for _, test := range cases {
		t.Run(test.os+"/"+test.candidate, func(t *testing.T) {
			if got := pathAllowed(test.candidate, Machine{OS: test.os, Roots: test.roots}); got != test.allowed {
				t.Fatalf("pathAllowed=%v want=%v", got, test.allowed)
			}
		})
	}
}
