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
	root := t.TempDir()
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
		return strings.ReplaceAll(err.Error(), root, "$ROOT")
	}
	var out strings.Builder
	for _, cmd := range strings.Split(strings.TrimSpace(string(corpus)), "\n") {
		fmt.Fprintf(&out, "allow  %s\n\t%s\n", cmd, clean(allow.ValidateCommand(cmd, workDir, paths, paths)))
		fmt.Fprintf(&out, "deny   %s\n\t%s\n", cmd, clean(deny.ValidateCommand(cmd, workDir, paths, paths)))
		// The argv a wrapper would exec: the corpus's last pipeline stage,
		// split on blanks.
		stages := strings.Split(cmd, "|")
		argv := strings.Fields(stages[len(stages)-1])
		fmt.Fprintf(&out, "unwrap %q\n", unwrapWrapperArgs(argv))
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
