package bash_sandboxed

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gartnera/lite-sandbox/config"
)

// TestValidatePaths_FindExec: the commands find -exec and friends run are
// path-checked as if run directly, so a writer's destination is held to the
// write set and agent configuration stays read-only (issue #216).
func TestValidatePaths_FindExec(t *testing.T) {
	work := t.TempDir()
	readOnly := t.TempDir()
	if err := os.MkdirAll(filepath.Join(work, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, ".claude", "settings.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		command string
		blocked bool
	}{
		{command: `find . -name a.txt -exec cp {} .claude/settings.json \;`, blocked: true},
		{command: `find . -name a.txt -exec cp {} .claude/settings.json ';'`, blocked: true},
		{command: `find . -name a.txt -ok cp {} .claude/settings.json \;`, blocked: true},
		{command: `find . -exec timeout 5 cp {} .claude/settings.json \;`, blocked: true},
		{command: `find . -exec cp {} ` + readOnly + `/ \;`, blocked: true},
		{command: `find . -exec cp {} ` + readOnly + `/ +`, blocked: true},
		{command: `find . -exec env cp {} ` + readOnly + `/ \;`, blocked: true},
		{command: `find . -execdir cp {} ` + readOnly + `/ \;`, blocked: true},
		{command: `find . -exec rm ` + readOnly + `/x \;`, blocked: true},
		{command: `find . -name a -exec cat {} \; -exec cp {} ` + readOnly + `/ \;`, blocked: true},
		// "+" ends the command only right after {}; any other "+" is an
		// argument, and the command runs on to the ";".
		{command: `find . -maxdepth 0 -exec rm -f + .claude/settings.json \;`, blocked: true},
		{command: `find . -name a.txt -exec cp + .claude/settings.json \;`, blocked: true},
		{command: `find . -name a.txt -exec cp + ` + readOnly + `/x \;`, blocked: true},
		// -execdir runs for a start path in its parent, which must be
		// readable.
		{command: `find ` + work + ` -maxdepth 0 -execdir cat {} \;`, blocked: true},
		{command: `find -L ` + work + ` -maxdepth 0 -okdir ls \;`, blocked: true},
		{command: `find ` + work + `/sub -execdir cat {} \;`},
		{command: `find . sub -execdir cat {} \;`},
		{command: `find ` + work + ` -maxdepth 0 -exec cat {} \;`},
		// The words after a terminator are find's again.
		{command: `find . -name '*.bak' -exec rm {} \; -o -path ./.claude -prune`},
		{command: `find . -name '*.bak' -exec mv {} out/ ';' -o -newer ` + readOnly + `/ref -print`},
		{command: `find . -name '*.bak' -exec rm {} + -o -newer ` + readOnly + `/ref -print`},
		// Reading stays possible, and writes inside the write set.
		{command: `find . -exec cat .claude/settings.json \;`},
		{command: `find . -exec cat ` + readOnly + `/x \;`},
		{command: `find ` + readOnly + ` -name x -exec cat {} \;`},
		{command: `find . -name '*.txt' -exec cp {} out/ \;`},
		{command: `find . -name '*.txt' -exec cp {} {}.bak \;`},
	}
	for _, tt := range tests {
		t.Run(tt.command, func(t *testing.T) {
			f, err := ParseBash(tt.command)
			if err != nil {
				t.Fatalf("parse error: %v", err)
			}
			err = validatePaths(f, work, []string{work, readOnly}, []string{work})
			if tt.blocked && err == nil {
				t.Fatal("expected a path error")
			}
			if !tt.blocked && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

// TestValidate_FindExecdirRelativePaths: -execdir and -okdir run their
// command from each result's directory, so a relative path in it is refused.
func TestValidate_FindExecdirRelativePaths(t *testing.T) {
	tests := []struct {
		command string
		blocked bool
	}{
		{command: `find . -name settings.json -execdir cp /tmp/a settings.json \;`, blocked: true},
		{command: `find . -execdir mv {} y \;`, blocked: true},
		{command: `find . -execdir cat ../../../etc/passwd \;`, blocked: true},
		{command: `find . -execdir cp {} {}/../../x \;`, blocked: true},
		{command: `find . -okdir cp {} sub/x \;`, blocked: true},
		{command: `find . -execdir timeout 5 cp {} y \;`, blocked: true},
		{command: `find . -execdir cp {} y ';'`, blocked: true},
		{command: `find . -maxdepth 0 -execdir rm -f + settings.json \;`, blocked: true},
		{command: `find . -execdir cat {} \;`},
		{command: `find . -execdir cp {} {}.bak \;`},
		{command: `find . -execdir grep -l a/b {} +`},
		{command: `find . -execdir sed -n 's/a/b/p' {} \;`},
		{command: `find . -execdir wc -l {} \;`},
		// -exec runs from the working directory, where its paths are checked.
		{command: `find . -exec mv {} y \;`},
	}
	for _, tt := range tests {
		t.Run(tt.command, func(t *testing.T) {
			f, err := ParseBash(tt.command)
			if err != nil {
				t.Fatalf("parse error: %v", err)
			}
			err = newTestSandbox().validate(f)
			if tt.blocked && (err == nil || !strings.Contains(err.Error(), "relative path")) {
				t.Fatalf("error = %v, want a relative path error", err)
			}
			if !tt.blocked && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

// TestValidate_FindPlusNotTerminator: a "+" that does not follow {} is an
// argument of the -exec command, so the whole command is validated.
func TestValidate_FindPlusNotTerminator(t *testing.T) {
	for _, cmd := range []string{
		`find . -maxdepth 0 -exec env -u + bash -c id \;`,
		`find . -maxdepth 0 -exec env -u '+' bash -c id \;`,
		`find . -maxdepth 0 -exec timeout -s + 5 bash -c id \;`,
		`find . -exec cat + {} \; -exec perl -e 1 \;`,
	} {
		f, err := ParseBash(cmd)
		if err != nil {
			t.Fatalf("parse error: %v", err)
		}
		if err := newTestSandbox().validate(f); err == nil {
			t.Errorf("%s: want a refusal", cmd)
		}
	}
	for _, cmd := range []string{
		`find . -exec cat {} +`,
		`find . -exec cat {} \+`,
		`find . -exec grep -l + {} +`,
		`find . -exec cat {} + -o -name x -print`,
	} {
		f, err := ParseBash(cmd)
		if err != nil {
			t.Fatalf("parse error: %v", err)
		}
		if err := newTestSandbox().validate(f); err != nil {
			t.Errorf("%s: %v", cmd, err)
		}
	}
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
		if err := s.ValidateCommand(cmd, dir, paths, paths); err == nil || !strings.Contains(err.Error(), "relative path") {
			t.Errorf("%s: want a relative path refusal, got %v", cmd, err)
		}
	}
	if err := s.ValidateCommand(`find evil -exec ./host.sh {} \;`, dir, paths, paths); err != nil {
		t.Errorf("find -exec ./host.sh: %v", err)
	}
}

// TestFindExecExecution runs the issue's reproduction through the sandbox:
// find -exec may not write agent configuration, nor outside the write set.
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
	s := newTestSandbox()
	run := func(command string) error {
		_, err := s.Execute(context.Background(), command, dir, []string{dir, readOnly}, []string{dir})
		return err
	}
	if err := run(`find . -name a.txt -exec cp {} .claude/settings.json \;`); err == nil {
		t.Fatal("find -exec cp into .claude was allowed")
	}
	if err := run(`D=.claude/settings.json; find . -name a.txt -exec cp {} "$D" \;`); err == nil {
		t.Fatal("find -exec cp into .claude via a variable was allowed")
	}
	if err := run(`find . -maxdepth 0 -exec rm -f + .claude/settings.json \;`); err == nil {
		t.Fatal("find -exec rm -f + .claude/settings.json was allowed")
	}
	if err := run(`find . -name a.txt -exec cp + .claude/settings.json ';'`); err == nil {
		t.Fatal("find -exec cp + into .claude was allowed")
	}
	if b, _ := os.ReadFile(settings); string(b) != "{}" {
		t.Fatalf("settings.json was overwritten: %q", b)
	}
	if err := run(`find . -name a.txt -exec cp {} ` + readOnly + `/ \;`); err == nil {
		t.Fatal("find -exec cp outside the write set was allowed")
	}
	if _, err := os.Stat(filepath.Join(readOnly, "a.txt")); err == nil {
		t.Fatal("a.txt was copied outside the write set")
	}
	// -execdir runs for the start path itself in its parent.
	if err := os.WriteFile(filepath.Join(filepath.Dir(dir), ".secret"), []byte("TOPSECRET"), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := s.Execute(context.Background(), `find `+dir+` -maxdepth 0 -execdir cat .secret \;`, dir, []string{dir}, []string{dir}); err == nil || strings.Contains(out, "TOPSECRET") {
		t.Fatalf("find -execdir read the start path's parent: %q, %v", out, err)
	}
	if err := run(`find . -name a.txt -exec cp {} b.txt \;`); err != nil {
		t.Fatalf("find -exec cp inside the write set: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "b.txt")); string(b) != "planted" {
		t.Fatalf("b.txt = %q", b)
	}
}
