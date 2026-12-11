package bash_sandboxed

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gartnera/lite-sandbox/config"
)

// findTestDirs makes a work directory (the read and write set, holding
// .claude/settings.json and sub/) and a read-only directory (in the read set
// only) beside it.
func findTestDirs(t *testing.T) (work, readOnly string) {
	t.Helper()
	work = t.TempDir()
	readOnly = t.TempDir()
	for _, d := range []string{".claude", "sub"} {
		if err := os.MkdirAll(filepath.Join(work, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(work, ".claude", "settings.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	return work, readOnly
}

// checkFindCommand runs the static checks a command gets: the argument
// validators, then the path checks.
func checkFindCommand(t *testing.T, command, work, readOnly string) error {
	t.Helper()
	f, err := ParseBash(command)
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}
	if err := newTestSandbox().validate(f); err != nil {
		return err
	}
	return validatePaths(f, work, []string{work, readOnly}, []string{work})
}

type findCase struct {
	command string
	errMsg  string // empty: allowed
}

func runFindCases(t *testing.T, tests []findCase) {
	t.Helper()
	work, readOnly := findTestDirs(t)
	for _, tt := range tests {
		command := strings.NewReplacer("WORK", work, "RO", readOnly).Replace(tt.command)
		t.Run(tt.command, func(t *testing.T) {
			err := checkFindCommand(t, command, work, readOnly)
			if tt.errMsg == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.errMsg) {
				t.Fatalf("error = %v, want one containing %q", err, tt.errMsg)
			}
		})
	}
}

// TestValidate_FindExec: the commands find -exec and friends run are
// path-checked as if run directly, so a writer's destination is held to the
// write set and agent configuration stays read-only (issue #216). WORK is
// the read and write set, RO is read-only.
func TestValidate_FindExec(t *testing.T) {
	runFindCases(t, []findCase{
		{command: `find . -name a.txt -exec cp {} .claude/settings.json \;`, errMsg: ".claude"},
		{command: `find . -name a.txt -exec cp {} .claude/settings.json ';'`, errMsg: ".claude"},
		{command: `find . -name a.txt -ok cp {} .claude/settings.json \;`, errMsg: ".claude"},
		{command: `find . -exec timeout 5 cp {} .claude/settings.json \;`, errMsg: ".claude"},
		{command: `find . -exec cp {} RO/ \;`, errMsg: "outside allowed"},
		{command: `find . -exec cp {} RO/ +`, errMsg: "outside allowed"},
		{command: `find . -exec env cp {} RO/ \;`, errMsg: "outside allowed"},
		{command: `find . -exec rm RO/x \;`, errMsg: "outside allowed"},
		{command: `find . -exec dd if=a of=RO/x \;`, errMsg: "outside allowed"},
		{command: `find . -name a -exec cat {} \; -exec cp {} RO/ \;`, errMsg: "outside allowed"},
		// "+" ends the command only right after {}, and only under -exec
		// and -execdir; any other "+" is an argument.
		{command: `find . -maxdepth 0 -exec rm -f + .claude/settings.json \;`, errMsg: ".claude"},
		{command: `find . -name a.txt -exec cp + .claude/settings.json \;`, errMsg: ".claude"},
		{command: `find . -name a.txt -exec cp + RO/x \;`, errMsg: "outside allowed"},
		{command: `find . -maxdepth 0 -ok rm -f {} + .claude/settings.json \;`, errMsg: ".claude"},
		{command: `find . -maxdepth 0 -okdir rm -f {} + RO/x \;`, errMsg: "outside allowed"},
		{command: `find . -ok sed -n {} + -e '1e touch x' \;`, errMsg: "sed"},
		{command: `find . -maxdepth 0 -exec env -u + bash -c id \;`, errMsg: "bash"},
		{command: `find . -maxdepth 0 -exec timeout -s + 5 bash -c id \;`, errMsg: "bash"},
		// A {} that find can make climb: .{} is ".." for the start path ".".
		{command: `find . -maxdepth 0 -exec cat .{}/secret \;`, errMsg: "has a .. once"},
		{command: `find . -maxdepth 0 -exec cp a .{}/x \;`, errMsg: "has a .. once"},
		{command: `find . -maxdepth 1 -execdir cat .{} \;`, errMsg: "has a .. once"},
		{command: `find . -exec cp {} x.{} \;`},
		{command: `find . -maxdepth 0 -exec cat {}./.secret \;`, errMsg: "has a .. once"},
		{command: `find . -maxdepth 0 -exec cp a {}{}/pwn \;`, errMsg: "has a .. once"},
		{command: `find . -maxdepth 0 -execdir cat {}{}/.secret \;`, errMsg: "has a .. once"},
		{command: `find . -maxdepth 0 -execdir cp a {}./pwn \;`, errMsg: "has a .. once"},
		// A {} after an absolute path names a path the checks do not see.
		{command: `find . -path ./etc/passwd -exec head -1 /{} \;`, errMsg: "after an absolute path"},
		{command: `find . -name etc -execdir head -1 /{}/passwd \;`, errMsg: "after an absolute path"},
		{command: `find . -exec grep -f/etc{} x \;`, errMsg: "after an absolute path"},
		{command: `find . -exec dd if=/etc{} \;`, errMsg: "after an absolute path"},
		// A start path starting with "-" is put at {}, as an option.
		{command: `find - -maxdepth 0 -exec tar xf a.tar {}-to-command=sh \;`, errMsg: "start path"},
		{command: `find ./- -maxdepth 0 -exec cat {} \;`},
		{command: `find . -exec cat {}/../x \;`, errMsg: "has a .. once"},
		{command: `find . -exec cp {} {}.bak \;`},
		// -files0-from's start paths are never checked.
		{command: `find -files0-from list -exec cat {} \;`, errMsg: "-files0-from"},
		// Reading stays possible, and writes inside the write set.
		{command: `find . -exec cat .claude/settings.json \;`},
		{command: `find . -exec cat RO/x \;`},
		{command: `find RO -name x -exec cat {} \;`},
		{command: `find . -name '*.txt' -exec cp {} sub/ \;`},
		{command: `find . -exec cat {} +`},
		{command: `find . -exec cat {} \+`},
		{command: `find . -exec grep -l + {} +`},
		{command: `find . -exec mv {} y \;`},
		// The words after a terminator are find's again.
		{command: `find . -name '*.bak' -exec rm {} \; -o -path ./.claude -prune`},
		{command: `find . -name '*.bak' -exec mv {} sub/ ';' -o -newer RO/ref -print`},
		{command: `find . -name '*.bak' -exec rm {} + -o -newer RO/ref -print`},
		{command: `find . -name '*.bak' -exec rm '{}' + -o -newer RO/ref -print`},
	})
}

// TestValidate_FindExecdir: -execdir and -okdir run their command from each
// result's directory, so a relative path in it is refused, and so is
// anything that would make that directory one the checks do not see.
func TestValidate_FindExecdir(t *testing.T) {
	const each = "directory of each file found"
	runFindCases(t, []findCase{
		{command: `find . -name settings.json -execdir cp /tmp/a settings.json \;`, errMsg: each},
		{command: `find . -execdir mv {} y \;`, errMsg: each},
		{command: `find . -execdir cat ../../../etc/passwd \;`, errMsg: "outside allowed"},
		{command: `find . -okdir cp {} sub/x \;`, errMsg: each},
		{command: `find . -execdir timeout 5 cp {} y \;`, errMsg: each},
		{command: `find . -execdir cp {} y ';'`, errMsg: each},
		{command: `find . -maxdepth 0 -execdir rm -f + settings.json \;`, errMsg: each},
		{command: `find . -execdir dd if=/dev/null of=settings.json \;`, errMsg: each},
		{command: `find . -execdir sort --output=settings.json {} \;`, errMsg: each},
		{command: `find . -execdir sort -osettings.json {} \;`, errMsg: each},
		{command: `find . -execdir cp --target-directory=skills {} \;`, errMsg: each},
		{command: `find . -execdir cp -tskills {} \;`, errMsg: each},
		{command: `find . -execdir split {} \;`, errMsg: each},
		{command: `find . -execdir cp {} {}/../../x \;`, errMsg: "has a .. once"},
		{command: `find . -execdir cp {} RO/x \;`, errMsg: "outside allowed"},
		// For the start path itself the command runs in its parent.
		{command: `find WORK -maxdepth 0 -execdir cat {} \;`, errMsg: "outside allowed"},
		{command: `find -- WORK -maxdepth 0 -execdir cat {} \;`, errMsg: "outside allowed"},
		{command: `find -P WORK -maxdepth 0 -execdir cat {} \;`, errMsg: "outside allowed"},
		{command: `find -O3 -D stat WORK -execdir cat {} \;`, errMsg: "outside allowed"},
		{command: `find -f WORK -execdir cat {} \;`, errMsg: "outside allowed"},
		{command: `find -s -x WORK -execdir cat {} \;`, errMsg: "outside allowed"},
		{command: `find - WORK -execdir cat {} \;`, errMsg: "start path"},
		{command: `find - WORK -execdir cat x \;`, errMsg: "outside allowed"},
		// .. climbs from each result's directory, which the check cannot
		// follow, and git and mktemp check their writes from the directory
		// they run in.
		{command: `find . -execdir mkdir -p sub/../x \;`, errMsg: "has a .. element"},
		{command: `find . -execdir dd if=a of=.. \;`, errMsg: "has a .. element"},
		{command: `find . -path ./.claude/settings.json -execdir git rm -q settings.json \;`, errMsg: "git is not allowed"},
		{command: `find . -execdir timeout 5 git restore settings.json \;`, errMsg: "git is not allowed"},
		{command: `find . -execdir mktemp XXXXXXXX \;`, errMsg: "mktemp is not allowed"},
		{command: `find . WORK/sub/.. -execdir cat {} \;`},
		// Following symlinks runs the command in directories the checks
		// did not see.
		{command: `find -L . -execdir cat x \;`, errMsg: "-L"},
		{command: `find -H . -execdir cat x \;`, errMsg: "-H"},
		{command: `find -sL . -execdir cat x \;`, errMsg: "-sL"},
		{command: `find . -follow -okdir cat x \;`, errMsg: "-follow"},
		{command: `find -L . -exec cat {} \;`},
		{command: `find WORK/sub -execdir cat {} \;`},
		{command: `find . sub -execdir cat {} \;`},
		{command: `find WORK -maxdepth 0 -exec cat {} \;`},
		{command: `find . -execdir cat {} \;`},
		{command: `find . -execdir cat {} +`},
		{command: `find . -execdir cp {} {}.bak \;`},
		{command: `find . -execdir grep -l a/b {} +`},
		{command: `find . -execdir sed -n 's/a/b/p' {} \;`},
		{command: `find . -execdir wc -l {} \;`},
		{command: `find . -execdir cat RO/x {} \;`},
	})
}

// TestFindExecdirRelativeCommand: a relative command name under -execdir
// runs from each result's directory, so an allowed ./host.sh (here a
// no_sandbox script) would be evil/host.sh for a result in evil/.
func TestFindExecdirRelativeCommand(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"host.sh", "evil/host.sh"} {
		path := filepath.Join(dir, f)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("#!/bin/bash\ntrue\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	yes := true
	s := NewSandbox()
	s.updateConfig(&config.Config{
		Commands: []config.CommandEntry{{Command: "./host.sh", Allow: &yes, NoSandbox: true}},
	}, dir)
	paths := []string{dir}
	for _, cmd := range []string{
		`find evil -execdir ./host.sh {} \;`,
		`find evil -okdir ./host.sh {} \;`,
		`find evil -execdir timeout 5 ./host.sh {} \;`,
		`find evil -execdir env ./host.sh {} \;`,
	} {
		if err := s.ValidateCommand(cmd, dir, paths, paths); err == nil || !strings.Contains(err.Error(), "directory of each file found") {
			t.Errorf("%s: want a refusal, got %v", cmd, err)
		}
	}
	if err := s.ValidateCommand(`find evil -exec ./host.sh {} \;`, dir, paths, paths); err != nil {
		t.Errorf("find -exec ./host.sh: %v", err)
	}
}

// TestFindExecExecution runs the issue's reproduction and the reviewed
// bypasses through the sandbox, where find really runs.
func TestFindExecExecution(t *testing.T) {
	dir := t.TempDir()
	readOnly := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	settings := filepath.Join(dir, ".claude", "settings.json")
	if err := os.WriteFile(settings, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("planted"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(dir), ".secret"), []byte("TOPSECRET"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := newTestSandbox()
	run := func(command string) (string, error) {
		return s.Execute(context.Background(), command, dir, []string{dir, readOnly}, []string{dir})
	}
	for _, cmd := range []string{
		`find . -name a.txt -exec cp {} .claude/settings.json \;`,
		`D=.claude/settings.json; find . -name a.txt -exec cp {} "$D" \;`,
		`find . -maxdepth 0 -exec rm -f + .claude/settings.json \;`,
		`find . -name a.txt -exec cp + .claude/settings.json ';'`,
		`echo y | find . -maxdepth 0 -ok rm -f {} + .claude/settings.json \;`,
		`find . -name settings.json -execdir dd if=` + filepath.Join(dir, "a.txt") + ` of=settings.json \;`,
		`find . -name a.txt -exec cp {} ` + readOnly + `/ \;`,
		`find . -maxdepth 0 -exec cp a.txt .{}/pwn \;`,
		`find . -maxdepth 0 -exec cp a.txt {}{}/pwn \;`,
		`find . -maxdepth 0 -execdir cp a.txt {}./pwn \;`,
	} {
		if out, err := run(cmd); err == nil {
			t.Errorf("%s: allowed: %q", cmd, out)
		}
	}
	if b, _ := os.ReadFile(settings); string(b) != "{}" {
		t.Fatalf("settings.json was changed: %q", b)
	}
	for _, p := range []string{filepath.Join(readOnly, "a.txt"), filepath.Join(filepath.Dir(dir), "pwn")} {
		if _, err := os.Stat(p); err == nil {
			t.Fatalf("%s was written", p)
		}
	}
	// -execdir runs for the start path itself in its parent.
	for _, cmd := range []string{
		`find ` + dir + ` -maxdepth 0 -execdir cat .secret \;`,
		`find -- ` + dir + ` -maxdepth 0 -execdir cat .secret \;`,
		`find . -maxdepth 0 -exec cat .{}/.secret \;`,
		`find . -maxdepth 0 -exec cat {}./.secret \;`,
		`find . -maxdepth 0 -execdir cat {}{}/.secret \;`,
	} {
		if out, err := run(cmd); err == nil || strings.Contains(out, "TOPSECRET") {
			t.Errorf("%s: read the parent: %q, %v", cmd, out, err)
		}
	}
	if _, err := run(`find . -name a.txt -exec cp {} b.txt \;`); err != nil {
		t.Fatalf("find -exec cp inside the write set: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "b.txt")); string(b) != "planted" {
		t.Fatalf("b.txt = %q", b)
	}
	if out, err := run(`find . -name a.txt -execdir cat {} \;`); err != nil || !strings.Contains(out, "planted") {
		t.Fatalf("find -execdir cat {}: %q, %v", out, err)
	}
}

// TestFindExecPlaceholderCommandDenylist: in denylist mode a command that is
// not whitelisted may run, so a {} command name would get past the deny
// list, which sees "{}" instead of the program find runs (issue #217).
func TestFindExecPlaceholderCommandDenylist(t *testing.T) {
	dir := t.TempDir()
	no := false
	s, _ := newDenySandbox(t, config.ModeDenylist, dir, config.Config{Commands: []config.CommandEntry{{Command: "perl", Allow: &no}}})
	paths := []string{dir, "/usr/bin"}
	for _, cmd := range []string{
		`find /usr/bin -maxdepth 1 -name perl -exec {} -e 'print "RAN\n"' \;`,
		`find /usr/bin -maxdepth 1 -name perl -exec '{}' -e 1 \;`,
		`find /usr/bin -maxdepth 1 -name perl -exec env {} -e 1 \;`,
		`find /usr/bin -maxdepth 1 -name perl -exec timeout 5 x{} -e 1 \;`,
		`find /usr/bin -maxdepth 1 -name perl -execdir {} -e 1 \;`,
	} {
		if out, err := s.Execute(context.Background(), cmd, dir, paths, []string{dir}); err == nil || strings.Contains(out, "RAN") {
			t.Errorf("%s: allowed: %q, %v", cmd, out, err)
		}
	}
	if _, err := s.Execute(context.Background(), `find . -maxdepth 0 -exec ls {} \;`, dir, paths, []string{dir}); err != nil {
		t.Errorf("find -exec ls {}: %v", err)
	}
}
