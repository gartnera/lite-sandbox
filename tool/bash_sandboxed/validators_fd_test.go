package bash_sandboxed

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gartnera/lite-sandbox/config"
)

// TestParseFd checks parseFd against how fd 9 and 10 (clap) read these
// command lines, as observed by running fd with -x echo.
func TestParseFd(t *testing.T) {
	type execWant struct {
		start, end int    // -1, -1 when attached
		cmd        string // the attached command
	}
	tests := []struct {
		argv     []string
		operands []int
		execs    []execWant
	}{
		{argv: []string{"fd", "-e", "go", "pat", "src"}, operands: []int{3, 4}},
		// The command runs to ";", which ends it; fd's options resume after.
		{argv: []string{"fd", "pat", "-x", "echo", "X", ";", "sub"}, operands: []int{1, 6}, execs: []execWant{{3, 5, ""}}},
		// "--" and option-like words belong to the command.
		{argv: []string{"fd", "pat", "-x", "echo", "--", "-H", "X"}, operands: []int{1}, execs: []execWant{{3, 7, ""}}},
		// Clustered: -H, then -x takes the next word.
		{argv: []string{"fd", "pat", "-Hx", "echo", "X"}, operands: []int{1}, execs: []execWant{{3, 5, ""}}},
		// Attached: the command is that one word; the rest are fd's.
		{argv: []string{"fd", "pat", "-xecho", "X"}, operands: []int{1, 3}, execs: []execWant{{-1, -1, "echo"}}},
		{argv: []string{"fd", "pat", "--exec=echo", "X"}, operands: []int{1, 3}, execs: []execWant{{-1, -1, "echo"}}},
		{argv: []string{"fd", "pat", "-x=echo", "X"}, operands: []int{1, 3}, execs: []execWant{{-1, -1, "echo"}}},
		// Several commands.
		{argv: []string{"fd", "pat", "-x", "echo", ";", "--exec", "cat", "{}", ";", "dir"}, operands: []int{1, 9}, execs: []execWant{{3, 4, ""}, {6, 8, ""}}},
		{argv: []string{"fd", "pat", "-X", "wc", "-l"}, operands: []int{1}, execs: []execWant{{3, 5, ""}}},
		// --and takes a value starting with "-": -x is its pattern there.
		{argv: []string{"fd", "--and", "-x", "pat"}, operands: []int{3}},
		// After "--" -x is the pattern.
		{argv: []string{"fd", "--", "-x", "echo"}, operands: []int{2, 3}},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.argv, " "), func(t *testing.T) {
			p := parseFd(tt.argv)
			if !slices.Equal(p.operands, tt.operands) {
				t.Errorf("operands = %v, want %v", p.operands, tt.operands)
			}
			if len(p.execs) != len(tt.execs) {
				t.Fatalf("execs = %+v, want %+v", p.execs, tt.execs)
			}
			for i, e := range p.execs {
				w := tt.execs[i]
				if e.start < 0 {
					if w.start >= 0 || fdAttachedCommand(tt.argv, e.opt) != w.cmd {
						t.Errorf("exec %d: attached %q, want %+v", i, fdAttachedCommand(tt.argv, e.opt), w)
					}
					continue
				}
				if e.start != w.start || e.end != w.end {
					t.Errorf("exec %d: [%d,%d), want [%d,%d)", i, e.start, e.end, w.start, w.end)
				}
			}
		})
	}
}

// TestFdHasPlaceholder follows fd's own template tests (src/exec, src/fmt).
func TestFdHasPlaceholder(t *testing.T) {
	for arg, want := range map[string]bool{
		"{}": true, "{/}": true, "{//}": true, "{.}": true, "{/.}": true,
		"{.}.png": true, "{/.}.ext": true, "{{{},end}": true, "x{}y": true,
		"": false, "echo": false, "{{}}": false, "{{": false, "}}": false,
		"{}}": false, "{.}}": false, "{x}": false, "{": false,
	} {
		if got := fdHasPlaceholder(arg); got != want {
			t.Errorf("fdHasPlaceholder(%q) = %v, want %v", arg, got, want)
		}
	}
}

func TestValidate_Fd(t *testing.T) {
	tests := []struct {
		command string
		errMsg  string // empty: allowed
	}{
		{command: `fd`},
		{command: `fd -e go`},
		{command: `fd -H -t f '\.go$' src`},
		{command: `fdfind -e go`},
		{command: `fd -e txt -x cat`},
		{command: `fd -e txt -x cat {} \; -H`},
		{command: `fd -e txt -x grep -l pattern`},
		{command: `fd -e txt -X wc -l`},
		{command: `fd -e txt --exec=cat`},
		{command: `fd -e txt -xcat`},
		{command: `fd -e txt -x cp {} {.}.bak`},
		{command: `fd --and -x pat`},
		{command: `fd -- -x`},
		{command: `fd -l`},
		{command: `fd --list-details -t f`},
		{command: `fd -x perl`, errMsg: `fd -x: command "perl" is not allowed`},
		{command: `fd --exec perl`, errMsg: `fd --exec: command "perl" is not allowed`},
		{command: `fd -X curl`, errMsg: `command "curl" is not allowed`},
		{command: `fd --exec-batch=curl`, errMsg: `command "curl" is not allowed`},
		{command: `fd -xperl`, errMsg: `command "perl" is not allowed`},
		{command: `fd -x=perl`, errMsg: `command "perl" is not allowed`},
		{command: `fd -Hxperl`, errMsg: `command "perl" is not allowed`},
		{command: `fd -Hx perl`, errMsg: `command "perl" is not allowed`},
		{command: `fd -x cat \; -x perl`, errMsg: `command "perl" is not allowed`},
		{command: `fd -x cat ';' -X perl`, errMsg: `command "perl" is not allowed`},
		{command: `fd -x`, errMsg: `fd -x has no command to execute`},
		{command: `fd -x \;`, errMsg: `fd -x has no command to execute`},
		{command: `fd --exec=`, errMsg: `fd --exec has no command to execute`},
		{command: `fd -x $CMD`, errMsg: `dynamic command names are not allowed`},
		{command: `fd -x sh -c id`, errMsg: `not allowed as a wrapped subcommand`},
		{command: `fd -x bash -c id`, errMsg: `not allowed as a wrapped subcommand`},
		{command: `fd -x python3`, errMsg: `not allowed as a wrapped subcommand`},
		{command: `fd -x eval echo`, errMsg: `not allowed as a wrapped subcommand`},
		// The command's own validator applies.
		{command: `fd -x find . -delete`, errMsg: `find flag "-delete" is not allowed`},
		{command: `fd -x fd -x perl`, errMsg: `command "perl" is not allowed`},
		// fd appends {} to a command without a placeholder, so a wrapper
		// with no command of its own would run the result as its command.
		{command: `fd -x env`, errMsg: `command name "{}" is built from the files fd finds`},
		{command: `fd -x timeout 5`, errMsg: `command name "{}" is built from the files fd finds`},
		{command: `fd -x {/} -e 1`, errMsg: `command name "{/}" is built from the files fd finds`},
		{command: `fd -x env FOO=1 nice ./{/}`, errMsg: `command name "./{/}" is built from the files fd finds`},
		// A result is put in the words after the command's validator saw
		// them, and may start with "-": {/} and {/.} are bare names, {.}
		// drops fd's "./" (a file named --to-command=x.txt gives
		// --to-command=x), old fd adds none, and --strip-cwd-prefix and
		// --path-separator drop or rewrite it. So no placeholder may be in
		// a word of a command with an argument validator.
		{command: `fd -x rm`, errMsg: `holds a replace string`},
		{command: `fd -x rm {}`, errMsg: `holds a replace string`},
		{command: `fd . src -X rm`, errMsg: `holds a replace string`},
		{command: `fd -e txt -x tar -xf a.tar {.}.x`, errMsg: `holds a replace string`},
		{command: `fd -e txt -X tar -xf a.tar {.}.x`, errMsg: `holds a replace string`},
		{command: `fd -x sed -n p {//}`, errMsg: `holds a replace string`},
		{command: `fd -x cp {} {.}.bak`}, // cp has no argument validator
		{command: `fd -x cat {/}`},
		{command: `fd -x cp {} out/{/.}.bak`},
		{command: `fd -x timeout 5 cat {/.}.txt`},
		{command: `fd to-command -X tar -xf a.tar {/}`, errMsg: `holds a replace string`},
		{command: `fd -x rm out/{/.}.bak`, errMsg: `holds a replace string`},
		{command: `fd -x timeout 5 rm {/}`, errMsg: `holds a replace string`},
		{command: `fd '^-xperl$' -x fd 'evil\.pl$' {/}`, errMsg: `holds a replace string`},
		{command: `fd --strip-cwd-prefix to-command -X tar -xf a.tar`, errMsg: `holds a replace string`},
		// fd unescapes {{ and }} in every word, so the command is checked
		// as fd runs it: xargs's replace string here is {x}, which reaches
		// sed's script.
		{command: `fd -e txt -x xargs -a list -I{{x}} sed -n {x}`, errMsg: `holds a replace string`},
		{command: `fd -x xargs -a list -I{{x}} env {x} -e 1`, errMsg: `command "{x}" is not allowed`},
		{command: `fd -x printf '{{x}}\n'`},
		// {//} is "." for a result in the search path itself, so a ".."
		// after a placeholder climbs a level more than the path checks see.
		{command: `fd a.txt -x cat {//}/../secret`, errMsg: `has a .. after a placeholder`},
		{command: `fd a.txt -x cp {} {//}/../pwned`, errMsg: `has a .. after a placeholder`},
		{command: `fd -x cat {}..bak`},
		// {.} and {/.} are ".." for a file named "...txt", so as a whole
		// path element they climb where the path checks see a name.
		{command: `fd -H -d1 -F ...txt -x cat {/.}/{/.}/{/.}/etc/passwd`, errMsg: `has {/.} as a whole path element`},
		{command: `fd -x cat {.}/{.}/x`, errMsg: `has {.} as a whole path element`},
		{command: `fd -x chmod 777 {/.}`, errMsg: `has {/.} as a whole path element`},
		{command: `fd -X cat out/{.}`, errMsg: `has {.} as a whole path element`},
		{command: `fd -x cat {.}.png x{/.} {/.}y/z`},
		// --path-separator joins each result's parts with any text.
		{command: `fd key --path-separator=/../../etc/ -x cat`, errMsg: `fd --path-separator with -x, -X, or -l is not allowed`},
		{command: `fd key --path-separator x -X head`, errMsg: `fd --path-separator with -x, -X, or -l is not allowed`},
		{command: `fd --path-separator=- -l`, errMsg: `fd --path-separator with -x, -X, or -l is not allowed`},
		{command: `fd --path-separator=-`},
		// Under a search path with .. a result can climb ({//}/{//}).
		{command: `fd x .. -x cat {//}/{//}/secret`, errMsg: `fd search path ".." with -x is not allowed`},
		{command: `fd x --search-path=sub/../.. -X cat`, errMsg: `fd search path "sub/../.." with -X is not allowed`},
		{command: `fd x .. -l`},
		{command: `fd x sub /abs -x cat`},
		{command: `fd --strip-cwd-prefix -x cat`},
		// -C moves the command too: ./build.sh would be another file.
		{command: `fd -C sub pat`},
		{command: `fd -C sub -x ./build.sh`, errMsg: `fd -C/--base-directory with -x is not allowed`},
		{command: `fd --base-directory=sub -X cat`, errMsg: `fd -C/--base-directory with -X is not allowed`},
		// A placeholder in a wrapper's words could become its option.
		{command: `fd -x env -{} cat`, errMsg: `holds a replace string before the command env runs`},
		{command: `fd -x timeout {/} cat {}`, errMsg: `holds a replace string before the command timeout runs`},
		{command: `fd -x xargs -a{.} cat`, errMsg: `holds a replace string before the command xargs runs`},
		// Under find -exec and xargs fd is validated as a wrapped command.
		{command: `find . -exec fd -x perl \;`, errMsg: `command "perl" is not allowed`},
		{command: `xargs fd -x perl`, errMsg: `command "perl" is not allowed`},
		{command: `xargs -I% fd % -x cat`, errMsg: `holds a replace string`},
	}
	for _, tt := range tests {
		t.Run(tt.command, func(t *testing.T) {
			f, err := ParseBash(tt.command)
			if err != nil {
				t.Fatalf("parse error: %v", err)
			}
			err = newTestSandbox().validate(f)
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

// TestFdTemplate: fd runs each word unescaped (src/exec's tests).
func TestFdTemplate(t *testing.T) {
	for arg, want := range map[string]string{
		"{{}}": "{}", "{{": "{", "}}": "}", "{.}}": "{.}", "{{x}}": "{x}", "a}}b": "a}b",
		"{{{},end}": "{{},end}", "{}": "{}", "{/.}.ext": "{/.}.ext", "plain": "plain",
	} {
		if got, _ := fdTemplate(arg); got != want {
			t.Errorf("fdTemplate(%q) = %q, want %q", arg, got, want)
		}
	}
}

// TestValidate_FdListDetails: -l runs ls, which the deny list applies to.
func TestValidate_FdListDetails(t *testing.T) {
	workDir := t.TempDir()
	s := newTestSandbox()
	s.updateConfig(&config.Config{Commands: []config.CommandEntry{{Command: "ls", Allow: boolPtr(false)}}}, workDir)
	for _, cmd := range []string{`fd -l`, `fdfind --list-details -t f`, `fd -Hl`} {
		err := s.ValidateCommand(cmd, workDir, []string{workDir}, []string{workDir})
		if err == nil || !strings.Contains(err.Error(), `denied by the command deny list entry "ls"`) {
			t.Errorf("%s: error = %v, want the ls deny entry", cmd, err)
		}
	}
	if err := s.ValidateCommand(`fd -t f`, workDir, []string{workDir}, []string{workDir}); err != nil {
		t.Errorf("fd -t f: %v", err)
	}
}

// TestValidate_FdDenylist: outside allowlist mode a command that is not
// whitelisted runs, so a command name built from fd's results would get past
// the deny list.
func TestValidate_FdDenylist(t *testing.T) {
	workDir := t.TempDir()
	s, _ := newModeSandbox(t, config.ModeDenylist, workDir)
	s.updateConfig(&config.Config{Mode: string(config.ModeDenylist), Commands: []config.CommandEntry{{Command: "perl", Allow: boolPtr(false)}}}, workDir)
	for cmd, want := range map[string]string{
		`fd '^perl$' -x {/} -e 1`:     `command name "{/}" is built`,
		`fd '^perl$' -x env {/} -e 1`: `command name "{/}" is built`,
		`fd -x perl -e 1`:             `perl`,
		`fd -e txt -x wc -l`:          ``,
		`fd '^-xperl$' -x fd x {/}`:   `holds a replace string`,
	} {
		err := s.ValidateCommand(cmd, workDir, []string{workDir}, []string{workDir})
		if want == "" {
			if err != nil {
				t.Errorf("%s: %v", cmd, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error = %v, want one containing %q", cmd, err, want)
		}
	}
}

func TestValidatePaths_Fd(t *testing.T) {
	work := t.TempDir()
	outside := t.TempDir()
	for _, d := range []string{"a/b", "sub"} {
		if err := os.MkdirAll(filepath.Join(work, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	secret := filepath.Join(outside, "secret")
	if err := os.WriteFile(secret, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	deep := filepath.Join(work, "a", "b")
	tests := []struct {
		command string
		workDir string // default work
		blocked bool
	}{
		{command: `fd . sub`},
		{command: `fd pat ` + outside, blocked: true},
		{command: `fd pat sub ` + outside, blocked: true},
		{command: `fd --search-path ` + outside, blocked: true},
		{command: `fd --search-path=` + outside, blocked: true},
		{command: `fd --ignore-file ` + secret, blocked: true},
		{command: `fd --ignore-file=` + secret, blocked: true},
		// The pattern and the other options' values are not paths.
		{command: `fd ` + secret},
		{command: `fd -E ` + secret},
		{command: `fd -E` + secret},
		{command: `fd --format ` + secret},
		{command: `fd --and ` + secret},
		// -C, and what fd resolves from it.
		{command: `fd -C sub pat`},
		{command: `fd -C ` + outside, blocked: true},
		{command: `fd -C` + outside, blocked: true},
		{command: `fd -C=` + outside, blocked: true},
		{command: `fd --base-directory ` + outside, blocked: true},
		{command: `fd -C .. . ../..`, workDir: deep, blocked: true},
		{command: `fd -C .. --search-path ../..`, workDir: deep, blocked: true},
		{command: `fd -C .. --ignore-file ../../x`, workDir: deep, blocked: true},
		{command: `fd -C .. -x cat ../../x`, workDir: deep, blocked: true},
		{command: `fd . ../..`, workDir: deep},
		// The commands -x and -X run are checked as if run directly.
		{command: `fd -x cat {} ` + secret, blocked: true},
		{command: `fd -x cat ` + secret, blocked: true},
		{command: `fd -X cat ` + secret, blocked: true},
		{command: `fd --exec=` + secret},
		{command: `fd -x rm`},
		{command: `fd -x cp {} {.}.bak`},
		{command: `fd -x rm ` + secret, blocked: true},
		{command: `fd -x cp {} ` + outside + `/`, blocked: true},
		{command: `fd -x timeout 5 rm ` + secret, blocked: true},
		{command: `fd -x cat \; sub`},
		{command: `fd -x cat \; pat ` + outside, blocked: true},
	}
	for _, tt := range tests {
		t.Run(tt.command, func(t *testing.T) {
			f, err := ParseBash(tt.command)
			if err != nil {
				t.Fatalf("parse error: %v", err)
			}
			dir := tt.workDir
			if dir == "" {
				dir = work
			}
			err = validatePaths(f, dir, []string{work}, []string{work})
			if tt.blocked && err == nil {
				t.Fatal("expected a path error")
			}
			if !tt.blocked && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

// TestFdExecution runs the real fd, where it is installed, under the
// sandbox's runtime checks.
func TestFdExecution(t *testing.T) {
	name := ""
	for _, n := range []string{"fd", "fdfind"} {
		if _, err := exec.LookPath(n); err == nil {
			name = n
			break
		}
	}
	if name == "" {
		t.Skip("fd is not installed")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("hello fd\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := executeInDir(t, dir, name+" -e txt")
	if err != nil || !strings.Contains(out, "a.txt") {
		t.Fatalf("%s -e txt: %q, %v", name, out, err)
	}
	out, err = executeInDir(t, dir, name+" -e txt -x cat")
	if err != nil || !strings.Contains(out, "hello fd") {
		t.Fatalf("%s -x cat: %q, %v", name, out, err)
	}
	if _, err := executeInDir(t, dir, name+" -e txt -x perl -e 1"); err == nil || !strings.Contains(err.Error(), `"perl" is not allowed`) {
		t.Fatalf("%s -x perl: %v", name, err)
	}
	if _, err := executeInDir(t, dir, "X=-xperl; "+name+" -e txt $X"); err == nil || !strings.Contains(err.Error(), `"perl" is not allowed`) {
		t.Fatalf("%s $X with X=-xperl: %v", name, err)
	}
	// A file named -xperl, put by {/} into a nested fd's options, would
	// make it run perl.
	if err := os.WriteFile(filepath.Join(dir, "-xperl"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := executeInDir(t, dir, name+" '^-xperl$' -x "+name+" 'a\\.txt$' {/}"); err == nil || !strings.Contains(err.Error(), "holds a replace string") {
		t.Fatalf("%s -x %s {/}: %q, %v", name, name, out, err)
	}
	// {/.} of a file named ...txt is "..", so {/.}/{/.}/x would climb out.
	if err := os.WriteFile(filepath.Join(dir, "...txt"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := executeInDir(t, dir, name+" -H -d1 -F ...txt -x cat {/.}/{/.}/etc/passwd"); err == nil || !strings.Contains(err.Error(), "whole path element") {
		t.Fatalf("%s -x cat {/.}/{/.}/etc/passwd: %q, %v", name, out, err)
	}
	if out, err := executeInDir(t, dir, name+" -d1 '^a.txt$' --path-separator=/../../../../etc/ -x cat"); err == nil || !strings.Contains(err.Error(), "--path-separator") {
		t.Fatalf("%s --path-separator -x cat: %q, %v", name, out, err)
	}
	// {.} drops the "./" in front of -xperl.txt, so {.}.y is -xperl.y.
	if err := os.WriteFile(filepath.Join(dir, "-xperl.txt"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := executeInDir(t, dir, name+" '^-xperl\\.txt$' -x "+name+" 'a\\.txt$' {.}.y"); err == nil || !strings.Contains(err.Error(), "holds a replace string") {
		t.Fatalf("%s -x %s {.}: %q, %v", name, name, out, err)
	}
}
