package incusproxy

import (
	"os"
	"path/filepath"
	"testing"
)

// TestDiskSourceDotDotAfterSymlink checks a host-path disk source's ".." in
// both readings: after a symlink it names the parent of the link's target.
func TestDiskSourceDotDotAfterSymlink(t *testing.T) {
	tmp, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	proj := filepath.Join(tmp, "proj")
	for _, d := range []string{filepath.Join(proj, "sub"), filepath.Join(tmp, "outside", "inner")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(tmp, "outside", "inner"), filepath.Join(proj, "up")); err != nil {
		t.Fatal(err)
	}
	p := &Policy{AllowPrivileged: true, WorkDir: proj, ReadPaths: []string{proj}, WritePaths: []string{proj}}
	disk := func(src string) map[string]string {
		return map[string]string{"type": "disk", "source": src, "path": "/h"}
	}
	if err := p.checkDisk("h", disk(proj+"/up/../inner"), false); err == nil {
		t.Error("a source through up/.. (outside/inner) was allowed")
	}
	if err := p.checkDisk("h", disk(proj+"/sub/../sub"), false); err != nil {
		t.Errorf("a source through sub/..: %v", err)
	}
}
