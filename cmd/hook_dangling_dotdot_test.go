package cmd

import (
	"os"
	"path/filepath"
	"testing"
)

// TestDanglingSymlinkWriteDenialDotDot checks that the dangling-symlink denial
// looks at the kernel's reading of a ".." after a symlink too: up/../dl is
// w/dl, a dangling link, though the path cleans to ./dl, which doesn't exist.
func TestDanglingSymlinkWriteDenialDotDot(t *testing.T) {
	isolateConfig(t)
	tmp, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cwd := filepath.Join(tmp, "cwd")
	for _, d := range []string{filepath.Join(cwd, "sub"), filepath.Join(tmp, "w", "inner")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(tmp, "w", "inner"), filepath.Join(cwd, "up")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(tmp, "w", "missing"), filepath.Join(tmp, "w", "dl")); err != nil {
		t.Fatal(err)
	}
	if d := danglingSymlinkWriteDenial(cwd, "write", "up/../dl"); d == nil {
		t.Error("up/../dl: expected a denial")
	}
	if d := danglingSymlinkWriteDenial(cwd, "write", filepath.Join(cwd, "up")+"/../dl"); d == nil {
		t.Error("absolute up/../dl: expected a denial")
	}
	if d := danglingSymlinkWriteDenial(cwd, "write", "sub/../x"); d != nil {
		t.Errorf("sub/../x: unexpected denial: %s", d.HookSpecificOutput.PermissionDecisionReason)
	}
}
