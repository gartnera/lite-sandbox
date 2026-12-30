package bash_sandboxed

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gartnera/lite-sandbox/config"
)

var updateWrapperGolden = flag.Bool("update-wrapper-golden", false, "rewrite testdata/wrapper_layers.golden")

// TestWrapperChainsGolden pins how every layer that walks a wrapper chain
// (validation in allowlist and denylist mode, unwrapWrapperArgs, and
// no_sandbox routing) reads the command lines in
// testdata/wrapper_layers.corpus: nested wrappers, xargs replace strings
// (-I, -J, -i, --replace), find -exec and -execdir with {}, fd -x, xcrun,
// env assignments, and chains around maxBashDepth. A change to what any of
// them accepts, refuses, or routes shows up as a diff of
// testdata/wrapper_layers.golden; regenerate it with
// go test -run TestWrapperChainsGolden -update-wrapper-golden.
func TestWrapperChainsGolden(t *testing.T) {
	corpus, err := os.ReadFile(filepath.Join("testdata", "wrapper_layers.corpus"))
	if err != nil {
		t.Fatal(err)
	}
	// The root's symlinks are resolved (macOS's /var is /private/var), so
	// the paths in messages are the ones $ROOT stands for.
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	workDir := filepath.Join(root, "wd")
	if err := os.Mkdir(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "x.sh"), []byte("echo hi\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "x"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	paths := []string{workDir}
	allow := NewSandbox()
	allow.updateConfig(&config.Config{
		UnsandboxedCommands: []string{"curl", "./x.sh"},
		Profiles:            []config.ProfileEntry{{Name: "xcode"}},
	}, workDir)
	deny, _ := newDenySandbox(t, config.ModeDenylist, workDir, config.Config{})
	clean := func(err error) string {
		if err == nil {
			return "ok"
		}
		// The config command a boundary refusal suggests (boundaryFix)
		// depends on the host: CI's macOS runner suggests none for these
		// temporary paths. The refusal itself does not.
		msg, _, _ := strings.Cut(err.Error(), "; if it is needed, the user can allow it with")
		return strings.ReplaceAll(msg, root, "$ROOT")
	}
	var out strings.Builder
	// A command line names files outside the working directory under
	// $ROOT, never the host's own (/bin/cat resolves differently per
	// system).
	for _, cmd := range strings.Split(strings.TrimSpace(string(corpus)), "\n") {
		line := cmd
		cmd = strings.ReplaceAll(cmd, "$ROOT", root)
		fmt.Fprintf(&out, "allow  %s\n\t%s\n", line, clean(allow.ValidateCommand(cmd, workDir, paths, paths)))
		fmt.Fprintf(&out, "deny   %s\n\t%s\n", line, clean(deny.ValidateCommand(cmd, workDir, paths, paths)))
		// The argv a wrapper would exec: the corpus's last pipeline stage,
		// split on blanks.
		stages := strings.Split(cmd, "|")
		argv := strings.Fields(stages[len(stages)-1])
		fmt.Fprintf(&out, "unwrap %s\n", strings.ReplaceAll(fmt.Sprintf("%q", unwrapWrapperArgs(argv)), root, "$ROOT"))
		fmt.Fprintf(&out, "route  %v\n", allow.execIsUnsandboxedIn(func() string { return workDir }, argv))
	}
	golden := filepath.Join("testdata", "wrapper_layers.golden")
	if *updateWrapperGolden {
		if err := os.WriteFile(golden, []byte(out.String()), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != string(want) {
		gl, wl := strings.Split(got, "\n"), strings.Split(string(want), "\n")
		for i := 0; i < max(len(gl), len(wl)); i++ {
			var g, w string
			if i < len(gl) {
				g = gl[i]
			}
			if i < len(wl) {
				w = wl[i]
			}
			if g != w {
				t.Errorf("line %d:\n got  %s\n want %s", i+1, g, w)
			}
		}
	}
}
