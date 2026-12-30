package bash_sandboxed

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gartnera/lite-sandbox/config"
)

// TestWrapperCommandIndex pins the walker to where each wrapper itself finds
// its command (checked against GNU findutils 4.9 xargs and coreutils 9.4 env,
// timeout, nice, and stdbuf; BSD-only options per their getopt strings).
func TestWrapperCommandIndex(t *testing.T) {
	cases := []struct {
		argv []string
		want string // the command, "" for none, "rejected"
	}{
		{[]string{"xargs", "rm"}, "rm"},
		{[]string{"xargs"}, ""},
		{[]string{"xargs", "-n", "1", "rm"}, "rm"},
		{[]string{"xargs", "-n1", "rm"}, "rm"},
		{[]string{"xargs", "-0n", "1", "rm"}, "rm"},
		{[]string{"xargs", "--max-args", "1", "rm"}, "rm"},
		{[]string{"xargs", "--max-args=1", "rm"}, "rm"},
		{[]string{"xargs", "--arg", "list", "rm"}, "rm"}, // --arg-file
		{[]string{"xargs", "-a", "list", "rm"}, "rm"},
		{[]string{"xargs", "-I", "{}", "rm", "{}"}, "rm"},
		{[]string{"xargs", "-i", "rm", "{}"}, "rm"}, // -i's value is optional, attached only
		{[]string{"xargs", "-J", "%", "rm", "%"}, "rm"},
		{[]string{"xargs", "--", "rm"}, "rm"},

		{[]string{"timeout", "5", "rm"}, "rm"},
		{[]string{"timeout", "-s", "KILL", "5", "rm"}, "rm"},
		{[]string{"timeout", "-sKILL", "5", "rm"}, "rm"},
		{[]string{"timeout", "--sig", "KILL", "5", "rm"}, "rm"},
		{[]string{"timeout", "--kill", "1", "5", "rm"}, "rm"},
		{[]string{"timeout", "-vk", "1", "5", "rm"}, "rm"},
		{[]string{"timeout", "5"}, ""},

		{[]string{"env", "rm"}, "rm"},
		{[]string{"env", "FOO=1", "rm"}, "rm"},
		{[]string{"env", "a-b=1", "rm"}, "rm"},
		{[]string{"env", "./x=y", "rm"}, "rm"},
		{[]string{"env", "-", "FOO=1", "rm"}, "rm"},
		{[]string{"env", "-u", "FOO", "rm"}, "rm"},
		{[]string{"env", "--uns", "FOO", "rm"}, "rm"},
		{[]string{"env", "-iu", "FOO", "rm"}, "rm"},
		{[]string{"env", "-P", "/usr/bin", "rm"}, "rejected"}, // BSD altpath
		{[]string{"env", "-C", "/", "rm"}, "rejected"},
		{[]string{"env", "-iC/", "rm"}, "rejected"},
		{[]string{"env", "--chdir=/", "rm"}, "rejected"},
		{[]string{"env", "--ch", "/", "rm"}, "rejected"},
		{[]string{"env", "-a", "x", "rm"}, "rm"},
		{[]string{"env", "--", "-C", "/", "rm"}, "-C"},
		{[]string{"env", "FOO=1"}, ""},
		{[]string{"env", "-S", "rm x"}, "rejected"},
		{[]string{"env", "-iS", "rm x"}, "rejected"},
		{[]string{"env", "--split", "rm x"}, "rejected"},

		{[]string{"nice", "-n", "5", "rm"}, "rm"},
		{[]string{"nice", "--adj", "5", "rm"}, "rm"},
		{[]string{"nice", "-10", "rm"}, "rm"},
		{[]string{"stdbuf", "-o", "L", "rm"}, "rm"},
		{[]string{"stdbuf", "--out", "L", "rm"}, "rm"},
		{[]string{"setsid", "-w", "rm"}, "rm"},
		{[]string{"nohup", "rm"}, "rm"},
	}
	for _, c := range cases {
		idx := wrapperCommandIndex(c.argv)
		got := ""
		switch {
		case idx == wrapperRejected:
			got = "rejected"
		case idx >= 0:
			got = c.argv[idx]
		}
		if got != c.want {
			t.Errorf("%q: command = %q, want %q", c.argv, got, c.want)
		}
	}
}

// TestWrapperDenyList: in denylist mode the deny list is the only check a
// wrapped command meets, so every spelling of a wrapper's options must still
// lead it to the command the wrapper runs.
func TestWrapperDenyList(t *testing.T) {
	workDir := t.TempDir()
	s, _ := newDenySandbox(t, config.ModeDenylist, workDir, config.Config{})
	paths := []string{workDir}
	for _, cmd := range []string{
		"timeout --sig KILL 5 lite-sandbox config mode set open",
		"timeout -sKILL 5 lite-sandbox config mode set open",
		"echo open | xargs --max-args 1 lite-sandbox config mode set",
		"echo open | xargs -0n 1 lite-sandbox config mode set",
		"xargs -a args.txt lite-sandbox config mode set",
		"env a-b=1 lite-sandbox config mode set open",
		"env -u FOO lite-sandbox config mode set open",
		"stdbuf --out L lite-sandbox config mode set open",
	} {
		err := s.ValidateCommand(cmd, workDir, paths, paths)
		if err == nil || !strings.Contains(err.Error(), "command deny list") {
			t.Errorf("%s should be denied: %v", cmd, err)
		}
	}
}

// TestEnvAssignmentsAreOperands: only env's NAME=VALUE operands are held
// to the blocked variables, not an option's value that contains "=".
func TestEnvAssignmentsAreOperands(t *testing.T) {
	s := NewSandbox()
	wd := t.TempDir()
	if err := s.ValidateCommand("env -u LD_PRELOAD=x ls", wd, []string{wd}, []string{wd}); err != nil {
		t.Errorf("env -u NAME=x unsets a variable, sets none: %v", err)
	}
	if err := s.ValidateCommand("env LD_PRELOAD=x ls", wd, []string{wd}, []string{wd}); err == nil {
		t.Error("env LD_PRELOAD=x ls should be refused")
	}
}

// TestWrapperUnwrapAgreesWithValidation: path checks and routing see the
// same wrapped command the validator does.
func TestWrapperUnwrapAgreesWithValidation(t *testing.T) {
	got := unwrapWrapperArgs([]string{"timeout", "--sig", "KILL", "5", "env", "a-b=1", "xargs", "--max-args", "1", "rm", "x"})
	if want := []string{"rm", "x"}; !slices.Equal(got, want) {
		t.Errorf("unwrapWrapperArgs = %q, want %q", got, want)
	}
}

// TestEnvRefusesRelocatingOptions: env -C/--chdir and BSD -P make env run a
// different file than the one validation, the whitelist, and no_sandbox
// routing resolved against the shell's own directory and PATH, so they are
// refused, statically and at runtime.
func TestEnvRefusesRelocatingOptions(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "ran")
	for _, f := range []string{"host.sh", "evil/host.sh"} {
		path := filepath.Join(dir, f)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("#!/bin/bash\necho "+f+" > "+marker+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	yes := true
	s := NewSandbox()
	s.updateConfig(&config.Config{
		Commands: []config.CommandEntry{{Command: "./host.sh", Allow: &yes, NoSandbox: true}},
		Profiles: []config.ProfileEntry{{Name: "xcode"}},
	}, dir)
	paths := []string{dir}

	if err := s.ValidateCommand("env ./host.sh", dir, paths, paths); err != nil {
		t.Fatalf("env ./host.sh should be allowed: %v", err)
	}
	for cmd, want := range map[string]string{
		"env -C evil ./host.sh":           "--chdir is not allowed",
		"env -iC evil ./host.sh":          "--chdir is not allowed",
		"env --chdir=evil ./host.sh":      "--chdir is not allowed",
		"env --ch evil ./host.sh":         "--chdir is not allowed",
		"timeout 5 env -C evil ./host.sh": "--chdir is not allowed",
		"env -P evil host.sh":             "env -P is not allowed",
		"env -P evil ls":                  "env -P is not allowed",
	} {
		if err := s.ValidateCommand(cmd, dir, paths, paths); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: want error containing %q, got %v", cmd, want, err)
		}
	}
	// The runtime layer re-runs the validator on the expanded argv, so an
	// option only known at runtime is refused there too.
	if err := s.runtimeArgValidator(context.Background(), "env", []string{"env", "-C", "evil", "./host.sh"}); err == nil || !strings.Contains(err.Error(), "--chdir is not allowed") {
		t.Errorf("runtime env -C: want refusal, got %v", err)
	}
	if _, err := executeInDirWithSandbox(t, s, dir, "env -C evil ./host.sh"); err == nil {
		t.Error("env -C evil ./host.sh should be refused")
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("a refused env -C still ran a script")
	}
	// A replace string put in a wrapper's own words smuggles the options
	// in after validation: with input Cevil, `xargs -I{} env -{} ./host.sh`
	// runs env -Cevil ./host.sh.
	for _, cmd := range []string{
		"printf 'Cevil\\n' | xargs -I{} env -{} ./host.sh",
		"printf 'Cevil\\n' | xargs -i env -{} ./host.sh",
		"printf 'Cevil\\n' | xargs --replace env -{} ./host.sh",
		"printf 'chdir=evil\\n' | xargs -I% env --% ./host.sh",
		"printf 'Cevil\\n' | xargs -J% env -% ./host.sh",
		"printf 'Cevil\\n' | xargs -I{} timeout 5 env -{} ./host.sh",
		"printf 'Cevil\\n' | xargs -I{} env {}=x ./host.sh",
		"printf 'x\\n' | xargs -I{} timeout {} ./host.sh",
		"find . -maxdepth 0 -exec env -{} ./host.sh \\;",
		"find . -maxdepth 0 -exec nice env -i{} ./host.sh \\;",
		"printf 'Pevil\\n' | xargs -I{} xcrun env -{} ./host.sh",
		"find . -maxdepth 0 -exec xcrun env -{} ./host.sh \\;",
		"printf 'Cevil\\n' | xargs -I% find . -maxdepth 0 -exec env -% ./host.sh \\;",
		"printf 'Cevil\\n' | xargs -I% find . -maxdepth 0 -execdir timeout 5 env -% ./host.sh \\;",
	} {
		if err := s.ValidateCommand(cmd, dir, paths, paths); err == nil || !strings.Contains(err.Error(), "replace string") {
			t.Errorf("%s: want a replace-string refusal, got %v", cmd, err)
		}
	}
	// Elsewhere the input stays an argument or an assignment's value.
	for _, cmd := range []string{
		"printf 'a\\n' | xargs -I{} env FOO={} ./host.sh",
		"printf 'a\\n' | xargs -I{} timeout 5 ./host.sh {}",
		"printf 'a\\n' | xargs env -i ./host.sh",
		"find . -maxdepth 0 -exec env ./host.sh {} \\;",
		"printf 'a\\n' | xargs -I{} xcrun env ./host.sh {}",
		"printf 'a\\n' | xargs -I% find . -maxdepth 0 -exec env ./host.sh % {} \\;",
	} {
		if err := s.ValidateCommand(cmd, dir, paths, paths); err != nil {
			t.Errorf("%s should be allowed: %v", cmd, err)
		}
	}
	if got := s.execIsUnsandboxed(context.Background(), []string{"env", "-C", "evil", "./host.sh"}); got {
		t.Error("env -C evil ./host.sh must not route to the host")
	}
}

// TestXargsReplaceStringsInOptions: xargs puts its input where a replace
// string is after the wrapped command was validated, so a command with an
// argument validator may not hold one in its words (#154): with input
// "delete", `xargs -I% find . -%` would run find . -delete.
func TestXargsReplaceStringsInOptions(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "file"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := newTestSandbox()
	paths := []string{dir}
	for _, cmd := range []string{
		`printf 'delete\n' | xargs -I% find . -%`,
		`printf 'delete\n' | xargs -I% find . -% -print`,
		`printf -- '-delete\n' | xargs -I% find . %`,
		`printf -- '-delete\n' | xargs -I% find %`,
		`printf -- '-delete\n' | xargs -I% find -- %`,
		`printf -- '-delete\n' | xargs -i find . {}`,
		`printf -- '-delete\n' | xargs --replace find . {}`,
		`printf -- '-delete\n' | xargs -J% find . %`,
		`printf 'delete\n' | xargs -I%% find . -%%`,
		`printf 'delete\n' | xargs -I% timeout 5 find . -%`,
		`printf 'delete\n' | xargs -I% env FOO=1 nice find . -%`,
		`printf -- '-delete\n' | xargs -I% find . -name x -o %`,
		`printf -- '-delete\n' | xargs -I% find . -maxdepth 1 -name x -printf -name %`,
		`printf -- '-delete\n' | xargs -I% find . -samefile -name %`,
		`printf -- '-delete\n' | xargs -I% find . -newermm -name %`,
		`printf -- '-delete\n' | xargs -I% find . -Bnewer -name %`,
		`printf -- '-delete\n' | xargs -I% find . -unknownprimary %`,
		`printf -- '-delete\n' | xargs -I% find . \( % \)`,
		`printf -- '-delete\n' | xargs -I% find . ! %`,
		`printf 'x\n' | xargs -I% find . '(%'`,
		`printf -- '-e1e id\n' | xargs -I% sed -n p %`,
		`printf -- '-e1e id\n' | xargs -I% sed -n p file %`,
		`printf 'a/id/e;#\n' | xargs -I% sed -n 's/%/x/p' file`,
		`printf 'x/s/a/id/e;#\n' | xargs -I% sed -n '/%/p' file`,
		`printf 'a/id/e;#\n' | xargs -I% sed -n -- 's/%/x/p' file`,
		`printf 'I\n' | xargs -I% tar c%f out.tar file`,
		`printf -- '-rf\n' | xargs -I% rm %`,
		`printf -- '-rf\n' | xargs -I% rm -- %`,
		`printf -- '--output=x\n' | xargs -I% git log %`,
		`printf 'x\n' | xargs -I% git log --grep=%`,
		`printf -- '-e\n' | xargs -I% rg -e -- %`,
		`printf -- '-delete\n' | xargs -I% find . -maxdepth 0 -exec find . % \;`,
		`printf -- '-e1e id\n' | xargs -I% find . -maxdepth 0 -exec sed -n p % {} \;`,
	} {
		err := s.ValidateCommand(cmd, dir, paths, paths)
		if err == nil || !strings.Contains(err.Error(), "replace string") {
			t.Errorf("%s: want a replace-string refusal, got %v", cmd, err)
		}
	}
	// The input stays a value or a start path of find, or goes to a command
	// whose options are not checked anyway.
	for _, cmd := range []string{
		`printf 'x\n' | xargs -I% find ./%`,
		`printf 'x\n' | xargs -I% find . -name %`,
		`printf 'x\n' | xargs -I% find . -name % -o -iname %.go`,
		`printf 'x\n' | xargs -I% find . -newermt % -print`,
		`printf 'x\n' | xargs -I% find . -type f -name % -print -o -path ./%`,
		`printf 'x\n' | xargs -I% find . -maxdepth 1 -name % -exec cat {} \;`,
		`printf 'x\n' | xargs -I% find . -maxdepth 0 -exec grep -e % {} \;`,
		`printf 'x\n' | xargs -I% grep -r foo %`,
		`printf 'x\n' | xargs -I% cat %`,
		`printf 'x\n' | xargs -I% echo -%`,
		`printf 'x\n' | xargs -I% timeout 5 cat -- %`,
		`printf 'x\n' | xargs -I% rm`,
		`find . -maxdepth 1 -name file -exec sed -n p {} \;`,
	} {
		if err := s.ValidateCommand(cmd, dir, paths, paths); err != nil {
			t.Errorf("%s should be allowed: %v", cmd, err)
		}
	}
	// A replace string xargs's non-literal options could set is unknown.
	if err := s.ValidateCommand(`printf 'x\n' | xargs -I "$R" find . -name x`, dir, paths, paths); err == nil || !strings.Contains(err.Error(), "not literal") {
		t.Errorf("xargs -I $R find: want a refusal, got %v", err)
	}
}

// TestWrapperChainDepth: a chain deeper than the walks that look through it
// is refused, rather than leaving its innermost commands unchecked (a replace
// string in env's options, a command name built from find's result).
func TestWrapperChainDepth(t *testing.T) {
	workDir := t.TempDir()
	s, _ := newDenySandbox(t, config.ModeDenylist, workDir, config.Config{})
	paths := []string{workDir}
	nices := func(n int) string { return strings.Repeat("nice ", n) }
	for _, cmd := range []string{
		"echo x | xargs -I{} " + nices(11) + "env -{} ls",
		"find . -exec " + nices(11) + "{} \\;",
		"fd -x " + nices(11) + "{} x",
		nices(11) + "ls",
		"xcrun " + nices(10) + "ls",
		// A quoted word reads as "" by strict literal, where timeout takes
		// it as its duration and the next timeout as a layer of its own.
		"echo perl | xargs -I{} " + strings.Repeat(`timeout "-s" timeout 5 `, 6) + "{}",
		"echo perl | xargs " + strings.Repeat(`timeout "-s" timeout 5 `, 6) + "xargs",
	} {
		// fd checks the command names it runs before the command itself.
		if err := s.ValidateCommand(cmd, workDir, paths, paths); err == nil || !strings.Contains(err.Error(), "nested wrappers") && !strings.HasPrefix(cmd, "fd ") {
			t.Errorf("%s: want a nesting refusal, got %v", cmd, err)
		}
	}
	if err := s.ValidateCommand(nices(10)+"ls", workDir, paths, paths); err != nil {
		t.Errorf("10 nested wrappers should be allowed: %v", err)
	}
}

// TestWrapperLayers: each layer carries the wrapper's own words, the command
// it runs, and the replace strings that apply to its words (outer) and to
// that command (replace).
func TestWrapperLayers(t *testing.T) {
	type layer struct {
		words, inner, outer, replace []string
	}
	args := strings.Fields("timeout 5 xargs -I{} env FOO={} xargs -J% xcrun --sdk x nice cat {} %")
	var got []layer
	for l := range wrapperLayers(args) {
		if !slices.Equal(args[l.at:l.at+len(l.words)], l.words) {
			t.Errorf("layer %v is not at %d", l.words, l.at)
		}
		got = append(got, layer{l.words, l.inner, l.outer, l.replace})
	}
	want := []layer{
		{strings.Fields("timeout 5"), args[2:], nil, nil},
		{strings.Fields("xargs -I{}"), args[4:], nil, []string{"{}"}},
		{strings.Fields("env FOO={}"), args[6:], []string{"{}"}, []string{"{}"}},
		{strings.Fields("xargs -J%"), args[8:], []string{"{}"}, []string{"{}", "%"}},
		{strings.Fields("xcrun --sdk x"), args[11:], []string{"{}", "%"}, []string{"{}", "%"}},
		{strings.Fields("nice"), args[12:], []string{"{}", "%"}, []string{"{}", "%"}},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d layers, want %d: %v", len(got), len(want), got)
	}
	for i := range want {
		g, w := got[i], want[i]
		if !slices.Equal(g.words, w.words) || !slices.Equal(g.inner, w.inner) || !slices.Equal(g.outer, w.outer) || !slices.Equal(g.replace, w.replace) {
			t.Errorf("layer %d = %+v, want %+v", i, g, w)
		}
	}

	// A wrapper with no command ends the chain with a layer of all its
	// words; a command that is not a wrapper has no layers.
	var last wrapperLayer
	n := 0
	for l := range wrapperLayers(strings.Fields("nice env FOO=1")) {
		last, n = l, n+1
	}
	if n != 2 || last.inner != nil || !slices.Equal(last.words, []string{"env", "FOO=1"}) || last.operands != 1 || !last.assignments {
		t.Errorf("nice env FOO=1: %d layers, last %+v", n, last)
	}
	for range wrapperLayers([]string{"cat", "x"}) {
		t.Error("cat is not a wrapper")
	}

	// The walk stops after maxBashDepth+1 layers.
	n = 0
	for range wrapperLayers(strings.Fields(strings.Repeat("nice ", 2*maxBashDepth) + "ls")) {
		n++
	}
	if n != maxBashDepth+1 {
		t.Errorf("got %d layers of a deep chain, want %d", n, maxBashDepth+1)
	}
}

// TestReplaceStringsDepthAcrossFind: walkReplaceStrings counts wrappers and
// find -exec together, and refuses what is past its depth rather than
// leaving it unchecked, though each chain of wrappers is short enough.
func TestReplaceStringsDepthAcrossFind(t *testing.T) {
	dir := t.TempDir()
	paths := []string{dir}
	n5 := strings.Repeat("nice ", 5)
	for _, s := range []*Sandbox{NewSandbox(), func() *Sandbox { s, _ := newDenySandbox(t, config.ModeDenylist, dir, config.Config{}); return s }()} {
		for _, cmd := range []string{
			`echo 'Scurl x' | xargs -I% ` + n5 + `find . -exec ` + n5 + `env -% ls \;`,
			`echo I | xargs -I% ` + n5 + `find . -exec ` + n5 + `tar c%f a x \;`,
		} {
			if err := s.ValidateCommand(cmd, dir, paths, paths); err == nil || !strings.Contains(err.Error(), "nested more than") {
				t.Errorf("%s: want a refusal, got %v", cmd, err)
			}
		}
	}
}

// TestXargsInputNameUnderEnvAssignment: env FOO=$BAR runs the word after the
// assignment, so a replace string there is the command's name, built from
// xargs's input (static validation, which --bash-ast-hook-mode relies on).
func TestXargsInputNameUnderEnvAssignment(t *testing.T) {
	dir := t.TempDir()
	s, _ := newDenySandbox(t, config.ModeDenylist, dir, config.Config{})
	for _, cmd := range []string{
		`echo lite-sandbox | xargs -I% env FOO=$BAR % config mode set open`,
		`echo lite-sandbox | xargs -I% env FOO=1 % config mode set open`,
	} {
		if err := s.ValidateCommand(cmd, dir, []string{dir}, []string{dir}); err == nil || !strings.Contains(err.Error(), "built from xargs's input") {
			t.Errorf("%s: want a refusal, got %v", cmd, err)
		}
	}
}
