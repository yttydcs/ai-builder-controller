package kernel

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// Real local Git. Agent and script delivery stay in-process.
type treeFixture struct {
	t                *testing.T
	repo, root, base string
	dispatch         GitDispatch
	agent            AgentDispatch
	retryDir         string
	fake
}

func (g *treeFixture) git(dir string, args ...string) string {
	g.t.Helper()
	out, e := exec.CommandContext(g.t.Context(), "git", append([]string{"-C", dir}, args...)...).CombinedOutput()
	if e != nil {
		g.t.Fatalf("git %v: %s %v", args, out, e)
	}
	return strings.TrimSpace(string(out))
}
func newTreeFixture(t *testing.T) *treeFixture {
	g := &treeFixture{t: t, repo: t.TempDir(), root: filepath.Join(t.TempDir(), "root")}
	g.git(g.repo, "init", "-b", "main")
	g.git(g.repo, "config", "user.name", "fixture")
	g.git(g.repo, "config", "user.email", "fixture@example.invalid")
	g.base = g.git(g.repo, "commit-tree", g.git(g.repo, "write-tree"), "-m", "base")
	g.git(g.repo, "update-ref", "HEAD", g.base)
	return g
}
func (g *treeFixture) OpenTx(ctx context.Context, tx pgx.Tx, d AgentDispatch) (ExecutionBinding, error) {
	g.agent = d
	return g.fake.OpenTx(ctx, tx, d)
}
func (g *treeFixture) change(c Case, file string) string {
	dir := filepath.Join(g.t.TempDir(), "child")
	g.git(g.repo, "worktree", "add", "--detach", dir, c.BaseCommit)
	if c.MergeConflict != nil {
		g.retryDir = dir
		resolved := g.git(g.repo, "show", c.BaseCommit+":first") + "\n" + g.git(g.repo, "show", c.MergeConflict.Candidate+":first") + "\n"
		check(g.t, os.WriteFile(filepath.Join(dir, "first"), []byte(resolved), 0600))
		g.git(dir, "add", "first")
	}
	check(g.t, os.WriteFile(filepath.Join(dir, file), []byte(c.ID+"\n"), 0600))
	g.git(dir, "add", file)
	head := g.git(dir, "commit-tree", g.git(dir, "write-tree"), "-p", c.BaseCommit, "-m", c.ID)
	g.git(dir, "reset", "--soft", head)
	return head
}
func (g *treeFixture) EnqueueTx(_ context.Context, _ pgx.Tx, d GitDispatch) (ExecutionBinding, error) {
	g.dispatch = d
	return ExecutionBinding{d.ExecutionRef, "merge"}, nil
}
func (g *treeFixture) Result(_ context.Context, b ExecutionBinding) (GitObservation, error) {
	d := g.dispatch
	if d.ExecutionRef != b.ExecutionRef || g.git(g.root, "rev-parse", "HEAD") != d.ExpectedHead {
		g.t.Fatal("stale merge")
	}
	out, e := exec.CommandContext(g.t.Context(), "git", "-C", g.root, "merge", "--no-ff", "--no-commit", d.Candidate).CombinedOutput()
	if e != nil {
		if g.git(g.root, "ls-files", "-u") == "" {
			g.t.Fatal(e, string(out))
		}
		files := g.git(g.root, "diff", "--name-only", "--diff-filter=U")
		g.git(g.root, "merge", "--abort")
		return GitObservation{Done: true, ConflictFiles: strings.Split(files, "\n"), Head: d.ExpectedHead}, nil
	}
	head := g.git(g.root, "commit-tree", g.git(g.root, "write-tree"), "-p", d.ExpectedHead, "-p", d.Candidate, "-m", "integrate")
	g.git(g.root, "reset", "--merge", head)
	return GitObservation{Done: true, Head: head}, nil
}

type verifiedTree struct {
	fake
	git    *treeFixture
	parent string
}

func (v verifiedTree) Result(ctx context.Context, b ExecutionBinding) (ScriptObservation, error) {
	o, e := v.fake.Result(ctx, b)
	g := v.git
	if b.Attempt == 2 {
		g.git(g.retryDir, "diff", "--check", g.agent.StartCommit, "HEAD")
		files := g.git(g.retryDir, "diff", "--name-only", g.agent.StartCommit, "HEAD")
		if files != "first\nsecond" {
			g.t.Fatal("resolution missing", files)
		}
		o.Diff = &GitDiff{g.agent.StartCommit, g.git(g.retryDir, "rev-parse", "HEAD"), digest([]byte(files)), strings.Split(files, "\n"), true, true}
	}
	if b.CaseID == v.parent {
		files := g.git(g.root, "diff", "--name-only", g.base, "HEAD")
		if files != "first\nsecond\nthird" || g.git(g.root, "status", "--porcelain") != "" {
			g.t.Fatal("incomplete integration", files)
		}
		o.Diff = &GitDiff{g.base, g.git(g.root, "rev-parse", "HEAD"), digest([]byte(files)), strings.Split(files, "\n"), true, true}
	}
	return o, e
}
