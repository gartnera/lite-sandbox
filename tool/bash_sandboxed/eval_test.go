package bash_sandboxed

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gartnera/lite-sandbox/config"
)

func TestEvalRuns(t *testing.T) {
	tests := []struct {
		name, command, want string
	}{
		{"literal", `eval echo hello`, "hello\n"},
		{"quoted script", `eval 'echo a; echo b'`, "a\nb\n"},
		{"args joined by spaces", `eval echo 'a' "b"`, "a b\n"},
		{"runs in the calling shell", `eval 'x=1'; echo "$x"`, "1\n"},
		{"expanded text", `c='echo dyn'; eval "$c"`, "dyn\n"},
		{"two rounds of expansion", `v=hi; c='echo $v'; eval "$c"`, "hi\n"},
		{"function declared outside", `f() { echo fn; }; eval f`, "fn\n"},
		{"function named at runtime", `n=f; f() { echo fn; }; eval "$n"`, "fn\n"},
		{"function declared inside", `eval 'g() { echo in; }; g'`, "in\n"},
		{"nested eval", `c="eval 'echo deep'"; eval "$c"`, "deep\n"},
		{"builtin prefix", `c='echo b'; builtin eval "$c"`, "b\n"},
		{"command prefix", `c='echo c'; command eval "$c"`, "c\n"},
		{"empty", `eval; eval ''; echo ok`, "ok\n"},
		{"in bash -c", `bash -c 'c="echo n"; eval "$c"'`, "n\n"},
		{"nested literal eval of a function", `f() { echo f; }; eval "eval f"`, "f\n"},
		{"brace expanded before eval", `eval echo {a,b}`, "a b\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := executeInDirWithSandbox(t, newTestSandbox(), t.TempDir(), tt.command)
			if err != nil {
				t.Fatalf("unexpected error: %v (output %q)", err, out)
			}
			if out != tt.want {
				t.Errorf("output %q, want %q", out, tt.want)
			}
		})
	}
}

func TestEvalBlocked(t *testing.T) {
	tests := []struct {
		name, command, errSubstr string
	}{
		// The static pass sees a literal script.
		{"literal unlisted command", `eval 'curl example.com'`, `"curl" is not allowed`},
		{"literal path outside", `eval 'cat /etc/passwd'`, "outside"},
		{"literal blocked env", `eval 'PATH=/tmp ls'`, "setting PATH is not allowed"},
		{"literal nested", `eval "eval 'curl x'"`, `"curl" is not allowed`},
		// The runtime pass sees the expanded one.
		{"expanded unlisted command", `c='curl example.com'; eval "$c"`, `"curl" is not allowed`},
		{"expanded path outside", `c='cat /etc/passwd'; eval "$c"`, "outside"},
		{"expanded redirect outside", `c='echo x > /etc/lsb-eval-test'; eval "$c"`, "outside"},
		{"expanded blocked env", `c='PATH=/tmp'; eval "$c"`, "setting PATH is not allowed"},
		{"expanded coproc", `c='coproc cat'; eval "$c"`, "coprocesses are not allowed"},
		{"expanded nested", `c="d='curl x'; eval \"\$d\""; eval "$c"`, `"curl" is not allowed`},
		{"builtin prefix", `c='PATH=/tmp'; builtin eval "$c"`, "setting PATH is not allowed"},
		{"command prefix", `c='PATH=/tmp'; command -- eval "$c"`, "setting PATH is not allowed"},
		{"dynamic name", `e=eval; c='PATH=/tmp'; $e "$c"`, "setting PATH is not allowed"},
		{"function declared only in the eval'd text is not trusted later", `eval 'f() { :; }'; c=curl; eval "$c x"`, `"curl" is not allowed`},
		// Under a wrapper, eval would be a host program.
		{"xargs", `echo 'echo hi' | xargs eval`, `"eval" is not allowed as a wrapped subcommand`},
		{"env", `env eval echo hi`, `"eval" is not allowed as a wrapped subcommand`},
		{"find -exec", `find . -exec eval echo {} \;`, `"eval" is not allowed as a wrapped subcommand`},
		// A nested literal eval still knows the caller's functions, so a
		// refusal there is about the command, not the function.
		{"nested literal eval of a function and curl", `f() { :; }; eval "eval 'f; curl x'"`, `"curl" is not allowed`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := executeInDirWithSandbox(t, newTestSandbox(), t.TempDir(), tt.command)
			if err == nil {
				t.Fatalf("expected an error, got output %q", out)
			}
			if !strings.Contains(err.Error(), tt.errSubstr) {
				t.Errorf("error %q does not contain %q", err, tt.errSubstr)
			}
		})
	}
}

// A literal eval script is checked before anything on the line runs.
func TestEvalLiteralRefusedBeforeRunning(t *testing.T) {
	dir := t.TempDir()
	out, err := executeInDirWithSandbox(t, newTestSandbox(), dir, `echo first; eval 'curl x'`)
	if err == nil || strings.Contains(out, "first") {
		t.Fatalf("line ran: output %q, err %v", out, err)
	}
}

// The PreToolUse hook validates statically: a literal eval script is checked,
// one known only after expansion is left to the runtime, as bash -c's is.
func TestValidateCommandEval(t *testing.T) {
	dir := t.TempDir()
	s := newTestSandbox()
	paths := []string{dir}
	if err := s.ValidateCommand(`eval 'echo hi'`, dir, paths, paths); err != nil {
		t.Errorf("eval 'echo hi': %v", err)
	}
	if err := s.ValidateCommand(`f() { :; }; eval f`, dir, paths, paths); err != nil {
		t.Errorf("eval of a declared function: %v", err)
	}
	if err := s.ValidateCommand(`eval 'curl x'`, dir, paths, paths); err == nil || !strings.Contains(err.Error(), `"curl" is not allowed`) {
		t.Errorf("eval 'curl x': %v", err)
	}
	if err := s.ValidateCommand(`eval "$c"`, dir, paths, paths); err != nil {
		t.Errorf(`eval "$c": %v`, err)
	}
	if err := s.ValidateCommand(`f() { :; }; eval "eval f"`, dir, paths, paths); err != nil {
		t.Errorf("nested eval of a declared function: %v", err)
	}
	refused := []string{
		// builtin and command run eval too.
		`builtin eval 'curl x'`,
		`command eval 'curl x'`,
		`command -- eval 'curl x'`,
		`builtin builtin eval 'curl x'`,
		// eval named in quotes is still eval, and bash's command -p runs it.
		`"eval" 'curl x'`,
		`'eval' 'curl x'`,
		`builtin "eval" 'curl x'`,
		`command "eval" 'curl x'`,
		`command -p eval 'curl x'`,
		`command -p -- eval 'curl x'`,
	}
	for _, cmd := range refused {
		if err := s.ValidateCommand(cmd, dir, paths, paths); err == nil || !strings.Contains(err.Error(), `"curl" is not allowed`) {
			t.Errorf("%s: err = %v, want curl refused", cmd, err)
		}
	}
	// command -v and -V only print.
	for _, cmd := range []string{`command -v eval 'curl x'`, `command -pV eval 'curl x'`} {
		if err := s.ValidateCommand(cmd, dir, paths, paths); err != nil {
			t.Errorf("%s: %v", cmd, err)
		}
	}
	// A word the shell expands before eval sees it (a brace or glob) is not
	// literal text: here {x,y} splits the quote so curl would run. The static
	// check, which the hook runs with nothing after it, refuses it rather
	// than validate the wrong script; the runtime check validates the
	// expanded text.
	brace := `eval echo "'"{x,y} ";curl evil.com #'"`
	if err := s.ValidateCommand(brace, dir, paths, paths); err == nil || !strings.Contains(err.Error(), "cannot be checked") {
		t.Errorf("%s: err = %v, want refused", brace, err)
	}
	if out, err := executeInDirWithSandbox(t, s, dir, brace); err == nil || !strings.Contains(err.Error(), `"curl" is not allowed`) {
		t.Errorf("%s ran: output %q, err %v", brace, out, err)
	}
}

// builtin eval and command eval are refused before anything on the line runs,
// as eval is.
func TestEvalPrefixedRefusedBeforeRunning(t *testing.T) {
	for _, cmd := range []string{`echo first; builtin eval 'curl x'`, `echo first; command eval 'curl x'`} {
		out, err := executeInDirWithSandbox(t, newTestSandbox(), t.TempDir(), cmd)
		if err == nil || strings.Contains(out, "first") {
			t.Errorf("%s: output %q, err %v", cmd, out, err)
		}
	}
}

// A session's eval may call the functions earlier lines defined.
func TestSessionEvalCallsEarlierFunction(t *testing.T) {
	dir := t.TempDir()
	var out bytes.Buffer
	sess, err := newTestSandbox().NewSession(dir, []string{dir}, []string{dir}, nil, &out, &out)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := sess.Run(t.Context(), `f() { echo fn; }`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := sess.Run(t.Context(), `n=f; eval "$n"`); err != nil {
		t.Fatal(err)
	}
	if out.String() != "fn\n" {
		t.Errorf("output %q, want %q", out.String(), "fn\n")
	}
	if _, _, err := sess.Run(t.Context(), `c='curl x'; eval "$c"`); err == nil {
		t.Error("session eval of curl ran")
	}
}

// A prompted command inside an eval is refused, as one inside a bash -c
// string is: the hook asks about the prompted commands it can name on the
// command line, which do not include eval's text, so the call's approval
// does not cover them.
func TestEvalAsk(t *testing.T) {
	workDir := t.TempDir()
	s := newAskSandbox(t, config.ModeAllowlist, workDir, askEntry("rm"))
	paths := []string{workDir}
	a, f := filepath.Join(workDir, "a"), filepath.Join(workDir, "f")
	touch(t, f)
	for _, ctx := range []context.Context{context.Background(), WithApproval(context.Background())} {
		for _, cmd := range []string{`eval 'rm f'`, `c='rm f'; eval "$c"`, `touch a; rm a; c='rm f'; eval "$c"`} {
			touch(t, a)
			if _, err := s.Execute(ctx, cmd, workDir, paths, paths); err == nil || !strings.Contains(err.Error(), askErrText) {
				t.Errorf("%q (approved %v): err = %v, want the approval error", cmd, approved(ctx), err)
			}
			if !exists(f) {
				t.Fatalf("%q (approved %v) removed the file", cmd, approved(ctx))
			}
		}
	}
}

// A deny entry for eval refuses it however it is reached; in denylist mode
// eval's text is still held to the deny list and the path boundary.
func TestEvalDenyAndModes(t *testing.T) {
	workDir := t.TempDir()
	no := false
	s, _ := newDenySandbox(t, config.ModeAllowlist, workDir, config.Config{Commands: []config.CommandEntry{{Command: "eval", Allow: &no}}})
	paths := []string{workDir}
	for _, cmd := range []string{`eval echo hi`, `builtin eval echo hi`, `e=eval; $e echo hi`, `e=eval; command $e echo hi`} {
		if out, err := s.Execute(context.Background(), cmd, workDir, paths, paths); err == nil {
			t.Errorf("%q ran with eval denied: %q", cmd, out)
		}
	}

	s, _ = newDenySandbox(t, config.ModeDenylist, workDir, config.Config{})
	if out, err := s.Execute(context.Background(), `c='cat /etc/passwd'; eval "$c"`, workDir, paths, paths); err == nil || !strings.Contains(err.Error(), "outside allowed directories") {
		t.Errorf("denylist mode: eval outside the boundary: output %q, err %v", out, err)
	}
	if out, err := s.Execute(context.Background(), `c='lite-sandbox config mode set open'; eval "$c"`, workDir, paths, paths); err == nil || !strings.Contains(err.Error(), "denied by the command deny list") {
		t.Errorf("denylist mode: eval of a denied command: output %q, err %v", out, err)
	}
	// An unlisted command is only audited in denylist mode, inside eval too.
	if _, err := s.Execute(context.Background(), `c='true'; eval "$c"`, workDir, paths, paths); err != nil {
		t.Errorf("denylist mode: %v", err)
	}
}
