package cmd

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// TestOpencodeMediaOutputsDotDot checks that the media tools' sibling outputs
// are listed in both readings of a ".." after a symlink: out/up/../clip.mp4
// is out/a/clip.mp4 to the kernel and out/clip.mp4 cleaned, and a symlink at
// either's clip-1.mp4 must reach the boundary check.
func TestOpencodeMediaOutputsDotDot(t *testing.T) {
	cwd, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(cwd, "out")
	if err := os.MkdirAll(filepath.Join(out, "a", "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(out, "a", "b"), filepath.Join(out, "up")); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{filepath.Join(out, "clip-1.mp4"), filepath.Join(out, "a", "clip-2.mp4")} {
		if err := os.Symlink("/outside/x", f); err != nil {
			t.Fatal(err)
		}
	}
	got := opencodeMediaOutputs(cwd, []string{"out/up/../clip.mp4"})
	for _, want := range []string{out + "/clip-1.mp4", out + "/up/../clip-2.mp4"} {
		if !slices.Contains(got, want) {
			t.Errorf("opencodeMediaOutputs = %q, missing %q", got, want)
		}
	}
}
