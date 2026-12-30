package bash_sandboxed

import (
	"path/filepath"
	"testing"

	"github.com/gartnera/lite-sandbox/config"
	"github.com/gartnera/lite-sandbox/internal/gitworktree/gitworktreetest"
)

func TestSandbox_WorktreeParentPath_FlagOff(t *testing.T) {
	repo := gitworktreetest.InitRepo(t)
	wt := filepath.Join(filepath.Dir(repo), "wt")
	gitworktreetest.Git(t, repo, "worktree", "add", "-b", "feature", wt)

	s := NewSandbox() // flag defaults to false
	if got := s.WorktreeParentPath(wt); got != "" {
		t.Errorf("expected empty when flag is disabled, got %q", got)
	}
}

func TestSandbox_WorktreeParentPath_FlagOn(t *testing.T) {
	repo := gitworktreetest.InitRepo(t)
	wt := filepath.Join(filepath.Dir(repo), "wt")
	gitworktreetest.Git(t, repo, "worktree", "add", "-b", "feature", wt)

	s := newTestSandboxWithGitConfig(&config.GitConfig{
		AllowWorktreeParent: boolPtr(true),
	})
	got := s.WorktreeParentPath(wt)
	wantResolved, _ := filepath.EvalSymlinks(repo)
	gotResolved, _ := filepath.EvalSymlinks(got)
	if gotResolved != wantResolved {
		t.Errorf("expected %q, got %q", wantResolved, gotResolved)
	}
}

func TestSandbox_WorktreeParentPath_MainWorktree(t *testing.T) {
	repo := gitworktreetest.InitRepo(t)
	s := newTestSandboxWithGitConfig(&config.GitConfig{
		AllowWorktreeParent: boolPtr(true),
	})
	if got := s.WorktreeParentPath(repo); got != "" {
		t.Errorf("expected empty for main worktree, got %q", got)
	}
}
