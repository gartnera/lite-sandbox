package bash_sandboxed

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"mvdan.cc/sh/v3/syntax"
)

// dotDotFixture builds a project with a symlink, up, to a directory outside it
// (outside/inner), beside which outside/secret lives: up/../secret is
// outside/secret to the kernel, though it cleans to the project's ./secret.
// cl links to the project's .claude/skills, so cl/../x is .claude/x.
func dotDotFixture(t *testing.T) (proj, outside string) {
	t.Helper()
	tmp, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	proj = filepath.Join(tmp, "proj")
	outside = filepath.Join(tmp, "outside")
	for _, d := range []string{filepath.Join(proj, "sub"), filepath.Join(proj, ".claude", "skills"), filepath.Join(outside, "inner")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{filepath.Join(outside, "secret"), filepath.Join(proj, "a.txt")} {
		if err := os.WriteFile(f, []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(outside, "inner"), filepath.Join(proj, "up")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(proj, ".claude", "skills"), filepath.Join(proj, "cl")); err != nil {
		t.Fatal(err)
	}
	// hk links to .git/hooks, and rf to .git/refs, so rf/.. is .git.
	for _, d := range []string{".git/hooks", ".git/refs"} {
		if err := os.MkdirAll(filepath.Join(proj, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(".git/hooks", filepath.Join(proj, "hk")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(".git/refs", filepath.Join(proj, "rf")); err != nil {
		t.Fatal(err)
	}
	return proj, outside
}

func TestResolvedForms(t *testing.T) {
	proj, outside := dotDotFixture(t)
	tests := []struct {
		path string
		want []string
	}{
		{"up/../secret", []string{filepath.Join(proj, "secret"), filepath.Join(outside, "secret")}},
		{proj + "/up/../secret", []string{filepath.Join(proj, "secret"), filepath.Join(outside, "secret")}},
		{"up/../missing/../secret", []string{filepath.Join(proj, "secret"), filepath.Join(outside, "secret")}},
		{"up/secret", []string{filepath.Join(outside, "inner", "secret")}},
		{"sub/../a.txt", []string{filepath.Join(proj, "a.txt")}},
		{"a.txt", []string{filepath.Join(proj, "a.txt")}},
	}
	for _, tt := range tests {
		if got := ResolvedForms(tt.path, proj); !slices.Equal(got, tt.want) {
			t.Errorf("ResolvedForms(%q) = %q, want %q", tt.path, got, tt.want)
		}
	}
	// From a working directory that is itself a symlink, the kernel takes
	// ../secret from the directory the link names.
	if got, want := ResolvedForms("../secret", filepath.Join(proj, "up")), []string{filepath.Join(proj, "secret"), filepath.Join(outside, "secret")}; !slices.Equal(got, want) {
		t.Errorf("ResolvedForms(../secret) from up = %q, want %q", got, want)
	}
	// With no working directory, a relative path has only ResolvePath's form.
	if got := ResolvedForms("up/../secret", ""); len(got) != 1 {
		t.Errorf("ResolvedForms(up/../secret) from \"\" = %q, want one form", got)
	}
}

func TestTextDir(t *testing.T) {
	for p, want := range map[string]string{
		"a":         ".",
		"a/b":       "a",
		"up/../f":   "up/..",
		"/a":        "/",
		"/":         "/",
		"a/b/":      "a/b",
		"./copy/":   "./copy",
		"/x/up/../": "/x/up/..",
	} {
		if got := textDir(p); got != want {
			t.Errorf("textDir(%q) = %q, want %q", p, got, want)
		}
	}
}

// TestDotDotAfterSymlinkStatic checks that a ".." after a symlink is checked
// as the parent of the link's target, which is what the kernel opens, as well
// as the path it cleans to: in arguments, redirects, agent configuration, and
// the directories tar -C and git -C join a path to (git's writes are held to
// agent configuration only; see commandSpec.targetsConfinedElsewhere).
func TestDotDotAfterSymlinkStatic(t *testing.T) {
	proj, _ := dotDotFixture(t)
	refused := []struct{ cmd, want string }{
		{"cat up/../secret", "outside allowed directories"},
		{"cat " + proj + "/up/../secret", "outside allowed directories"},
		{"cat < up/../secret", "outside allowed directories"},
		{"cat < " + proj + "/up/../secret", "outside allowed directories"},
		{"echo x > " + proj + "/up/../planted", "outside allowed directories"},
		{"cp a.txt up/../planted", "outside allowed directories"},
		{"tar -cf a.tar -C up/.. secret", "outside allowed directories"},
		{"git -C cl/.. rm x", "configuration"},
		{"touch cl/../x", "configuration"},
		{"git --work-tree hk checkout HEAD -- pre-commit", "inside .git"},
		{"git --work-tree=rf/.. checkout HEAD -- hooks/pre-commit", ".git"},
		{"git -C rf/.. status", "inside .git"},
		{"git -C sub --work-tree ../hk status", "inside .git"},
	}
	for _, tt := range refused {
		t.Run("refused/"+tt.cmd, func(t *testing.T) {
			f, err := ParseBash(tt.cmd)
			if err != nil {
				t.Fatal(err)
			}
			err = validateFileForTest(f, proj)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("expected an error containing %q, got %v", tt.want, err)
			}
		})
	}
	allowed := []string{
		"cat sub/../a.txt",
		"cat " + proj + "/sub/../a.txt",
		"echo x > sub/../b.txt",
		"cp a.txt sub/../c.txt",
		"tar -cf a.tar -C sub/.. a.txt",
		"git -C sub status",
		"git --work-tree sub/.. status",
	}
	for _, cmd := range allowed {
		t.Run("allowed/"+cmd, func(t *testing.T) {
			f, err := ParseBash(cmd)
			if err != nil {
				t.Fatal(err)
			}
			if err := validateFileForTest(f, proj); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

// validateFileForTest runs the static path and redirect checks over f.
func validateFileForTest(f *syntax.File, workDir string) error {
	if err := validatePaths(f, workDir, []string{workDir}, []string{workDir}); err != nil {
		return err
	}
	return validateRedirectPaths(f, workDir, []string{workDir}, []string{workDir})
}

// TestGitWorkTreeIntoDotGitRuntime checks, end to end, that git can't be
// pointed at .git/hooks through a symlink to check a hook out there.
func TestGitWorkTreeIntoDotGitRuntime(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	proj, _ := dotDotFixture(t)
	if err := os.RemoveAll(filepath.Join(proj, ".git")); err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) {
		c := exec.Command("git", args...)
		c.Dir = proj
		c.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	git("init", "-q")
	if err := os.WriteFile(filepath.Join(proj, "pre-commit"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	git("add", "pre-commit")
	git("commit", "-qm", "x")
	for _, cmd := range []string{
		`W=hk; git --work-tree "$W" checkout HEAD -- pre-commit`,
		`W=rf/..; git --work-tree "$W/hooks" checkout HEAD -- pre-commit`,
	} {
		_, err := NewSandbox().Execute(context.Background(), cmd, proj, []string{proj}, []string{proj})
		if err == nil || !strings.Contains(err.Error(), ".git") {
			t.Errorf("%s: expected a .git refusal, got %v", cmd, err)
		}
		if _, err := os.Stat(filepath.Join(proj, ".git", "hooks", "pre-commit")); err == nil {
			t.Fatalf("%s: .git/hooks/pre-commit was written", cmd)
		}
	}
}

// TestDotDotAfterSymlinkRuntime checks the runtime check, which sees a path
// only once the shell expands it.
func TestDotDotAfterSymlinkRuntime(t *testing.T) {
	proj, outside := dotDotFixture(t)
	run := func(cmd string) (string, error) {
		return NewSandbox().Execute(context.Background(), cmd, proj, []string{proj}, []string{proj})
	}
	if _, err := run(`F=up/../secret; cat "$F"`); err == nil || !strings.Contains(err.Error(), "outside allowed directories") {
		t.Errorf("cat through up/..: expected a boundary error, got %v", err)
	}
	if _, err := run(`D=` + proj + `/up/..; echo x > "$D/planted"`); err == nil || !strings.Contains(err.Error(), "outside allowed directories") {
		t.Errorf("redirect through up/..: expected a boundary error, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(outside, "planted")); !os.IsNotExist(err) {
		t.Errorf("outside/planted was created (stat: %v)", err)
	}
	if _, err := run(`F=cl/../x; touch "$F"`); err == nil || !strings.Contains(err.Error(), "configuration") {
		t.Errorf("touch through cl/..: expected an agent-configuration error, got %v", err)
	}
	if out, err := run(`F=sub/../a.txt; cat "$F"`); err != nil || out != "x\n" {
		t.Errorf("cat sub/../a.txt: got %q, %v", out, err)
	}
}
