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
	for _, d := range []string{"sub/deep", "web/go/haystackgrpc/protos", "haystack"} {
		if err := os.MkdirAll(filepath.Join(workDir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(workDir, "a.txt"), []byte("a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// subl is a symlink to the directory sub.
	if err := os.Symlink("sub", filepath.Join(workDir, "subl")); err != nil {
		t.Fatal(err)
	}
	allowed := []string{
		"ln -s ../a.txt sub/link",
		"ln -s ../../a.txt sub/deep/link",
		"ln -sf ../../../../haystack web/go/haystackgrpc/protos/haystack",
		// sub is a directory, so the link is sub/.., named from sub.
		"ln -s .. sub",
		"ln -s .. subl",
		"ln -s ../a.txt -t sub",
		"ln -s --target-directory=sub ../a.txt",
		"ln -s ../a.txt ../a.txt sub",
		// GNU -r resolves the target from the working directory.
		"ln -sr sub/deep sub/link",
		// The link is only known after expansion: the runtime check has it.
		`ln -s ../a.txt "$L"`,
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
		// With -T, or -n through a symlink, sub is the link, made in ".".
		{"ln -sT .. sub", "outside allowed directories"},
		{"ln -sn .. subl", "outside allowed directories"},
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
