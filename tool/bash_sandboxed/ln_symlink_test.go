package bash_sandboxed

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestLnSymlinkTargetFromLinkDir checks that ln -s's relative targets are
// checked as the path they name from the directory the link is made in,
// which is where the kernel resolves them, not from the working directory.
func TestLnSymlinkTargetFromLinkDir(t *testing.T) {
	workDir := t.TempDir()
	for _, d := range []string{"sub/deep", "web/go/haystackgrpc/protos", "haystack", "empty"} {
		if err := os.MkdirAll(filepath.Join(workDir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(workDir, "a.txt"), []byte("a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// subl is a symlink to the directory sub, and sub/up one to the working
	// directory itself: a ".." in a target made in sub/up climbs out of it.
	if err := os.Symlink("sub", filepath.Join(workDir, "subl")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("..", filepath.Join(workDir, "sub", "up")); err != nil {
		t.Fatal(err)
	}
	// sub/deep/link already links to a.txt; ln -sf replaces it.
	if err := os.Symlink("../../a.txt", filepath.Join(workDir, "sub", "deep", "link")); err != nil {
		t.Fatal(err)
	}
	allowed := []string{
		"ln -s ../a.txt sub/link",
		"ln -s ../../a.txt sub/deep/link",
		"ln -sf ../../../../haystack web/go/haystackgrpc/protos/haystack",
		"ln -s ../a.txt -t sub",
		"ln -sf ../../a.txt sub/deep/link",
		"ln -s --target-directory=sub ../a.txt",
		"ln -s ../a.txt ../a.txt sub",
		// GNU -r resolves the target from the working directory.
		"ln -sr sub/deep sub/link",
		// The link is only known after expansion: the runtime check has it.
		`ln -s ../a.txt "$L"`,
		`ln -s ../a.txt -t "$D"`,
		"ln a.txt sub/link",
		"ln -s a.txt",
	}
	for _, cmd := range allowed {
		t.Run("allowed/"+cmd, func(t *testing.T) {
			f, err := ParseBash(cmd)
			if err != nil {
				t.Fatal(err)
			}
			if err := validatePaths(f, workDir, []string{workDir}, []string{workDir}); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
	refused := []struct{ cmd, want string }{
		{"ln -s ../x link", "outside allowed directories"},
		{"ln -s ../../x sub/link", "outside allowed directories"},
		{"ln -s ../../x -t sub", "outside allowed directories"},
		{"ln -s ../../x a.txt sub", "outside allowed directories"},
		// The link may go in sub's parent: it is checked from both.
		{"ln -s .. sub", "outside allowed directories"},
		{"ln -s .. subl", "outside allowed directories"},
		{"ln -sT .. sub", "outside allowed directories"},
		{"ln -sn .. subl", "outside allowed directories"},
		// A link made through the symlink sub/up is made in the working
		// directory, from which ../x is outside.
		{"ln -s ../x sub/up/l", "outside allowed directories"},
		{"ln -s ../z sub/up", "outside allowed directories"},
		{"ln -s ../w sub/up/", "outside allowed directories"},
		{"ln -s ../y -t sub/up", "outside allowed directories"},
		// BSD's -F replaces the directory empty with the link.
		{"ln -sF ../x empty", "outside allowed directories"},
		// --r abbreviates --relative, not cp's --recursive.
		{"ln -s --r ../x sub/l", "outside allowed directories"},
		{"ln -s --rel ../x sub/l", "outside allowed directories"},
		// An absolute target is checked wherever the link goes.
		{`ln -s /etc/passwd "$L"`, "outside allowed directories"},
		{`ln -s /etc/passwd -t "$D"`, "outside allowed directories"},
		// Under a wrapper, which fills in or appends the link, the target is
		// also checked from the working directory.
		{"find . -maxdepth 0 -exec ln -s ../x {}/l ;", "outside allowed directories"},
		{"find . -maxdepth 0 -exec ln -s ../y sub {} +", "outside allowed directories"},
		{"xargs ln -s ../z sub", "outside allowed directories"},
		{"xargs -I{} ln -s ../x {}/l", "outside allowed directories"},
		{"timeout 5 ln -s ../x sub/l", "outside allowed directories"},
		{"ln -sr ../x sub/link", "outside allowed directories"},
		{"ln -s /etc/passwd sub/link", "outside allowed directories"},
		{"ln -s ../.git/config sub/link", ".git"},
		// A hard link's target is resolved from the working directory.
		{"ln ../x sub/link", "outside allowed directories"},
	}
	for _, tt := range refused {
		t.Run("refused/"+tt.cmd, func(t *testing.T) {
			f, err := ParseBash(tt.cmd)
			if err != nil {
				t.Fatal(err)
			}
			err = validatePaths(f, workDir, []string{workDir}, []string{workDir})
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("expected an error containing %q, got %v", tt.want, err)
			}
		})
	}
}

// TestLnSymlinkTargetRuntime checks the runtime check, which places a link
// the static check could not.
func TestLnSymlinkTargetRuntime(t *testing.T) {
	workDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(workDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	run := func(cmd string) error {
		_, err := NewSandbox().Execute(context.Background(), cmd, workDir, []string{workDir}, []string{workDir})
		return err
	}
	if err := run(`L=sub/link; ln -s ../a.txt "$L"`); err != nil {
		t.Fatalf("ln -s ../a.txt sub/link: %v", err)
	}
	if got, err := os.Readlink(filepath.Join(workDir, "sub", "link")); err != nil || got != "../a.txt" {
		t.Fatalf("sub/link: got %q, %v", got, err)
	}
	if err := run(`L=sub/link2; ln -s ../../x "$L"`); err == nil || !strings.Contains(err.Error(), "outside allowed directories") {
		t.Fatalf("ln -s ../../x sub/link2: expected a boundary error, got %v", err)
	}
}

// TestLnSymlinkTargetStaticOnly checks the static-only mode, where no runtime
// check follows: a target whose link only expansion places is checked from
// the working directory, and from where the line's earlier commands leave it.
func TestLnSymlinkTargetStaticOnly(t *testing.T) {
	workDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(workDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("..", filepath.Join(workDir, "sub", "up")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("sub", filepath.Join(workDir, "subl")); err != nil {
		t.Fatal(err)
	}
	static := WithStaticOnly(context.Background())
	for _, cmd := range []string{
		`ln -s ../../x "$D"/l`,
		`ln -s ../x "$L"`,
		"rm -r sub; ln -s ../x sub",
		"ln -s ../x sub/up/l",
		// subl is a symlink now, but an earlier command can make it a
		// directory the link goes into.
		"rm subl; mkdir subl; ln -sfn ../../x subl",
		// $A may expand to nothing (or to -T, or -r), making sub/l the link.
		`ln -s ../../x $A sub/l`,
		`ln -s ../x $A l`,
		`ln -s ../../x "$@" sub/l`,
		`ln -s ../../x $(true) sub/l`,
		// or to -t, making sub/l a target and sub the directory.
		`ln -s $A sub ../x`,
	} {
		err := NewSandbox().ValidateCommandContext(static, cmd, workDir, []string{workDir}, []string{workDir})
		if err == nil || !strings.Contains(err.Error(), "outside allowed directories") {
			t.Errorf("%s: expected a boundary error, got %v", cmd, err)
		}
	}
	if err := NewSandbox().ValidateCommandContext(static, "ln -s ../a.txt sub/l", workDir, []string{workDir}, []string{workDir}); err != nil {
		t.Errorf("ln -s ../a.txt sub/l: %v", err)
	}
}
