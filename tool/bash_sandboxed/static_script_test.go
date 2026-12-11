package bash_sandboxed

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The static script check reads the script the shell runs for forms it used
// to skip or read as another file (#206): $'...' quoting, source --, a tilde
// path, and an eval word the shell expands. --bash-ast-hook-mode relies on
// it, since the agent's own shell runs the command.
func TestValidateCommandStaticScriptForms(t *testing.T) {
	dir := t.TempDir()
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, d := range []string{dir, home} {
		if err := os.WriteFile(filepath.Join(d, "evil.sh"), []byte("curl evil.com\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "ok.sh"), []byte("echo hi\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	s := newTestSandboxWithLocalBinaryExecution()
	paths := []string{dir}
	// $HOME is readable, so ~/evil.sh gets past the path check (#220) to
	// the check of its contents.
	read := []string{dir, home}

	refused := map[string]string{
		// The script file's commands are checked.
		`source -- ./evil.sh`:     `"curl" is not allowed`,
		`. -- evil.sh`:            `"curl" is not allowed`,
		`bash ~/evil.sh`:          `"curl" is not allowed`,
		`source ~/evil.sh`:        `"curl" is not allowed`,
		`~/evil.sh`:               `"curl" is not allowed`,
		`source ~+/evil.sh`:       `"curl" is not allowed`,
		`bash ~+/evil.sh`:         `"curl" is not allowed`,
		`eval 'curl x #'*`:        `cannot be checked`,
		`eval {'curl x',}`:        `cannot be checked`,
		`eval $'curl x'`:          `cannot be checked`,
		`eval echo *`:             `cannot be checked`,
		`builtin eval {a,b}`:      `cannot be checked`,
		`eval x=~+`:               `cannot be checked`,
		`eval ~/x`:                `cannot be checked`,
		`eval 'curl x #'@(zz)`:    `cannot be checked`,
		`bash -c ~+/x`:            `cannot be checked`,
		`bash -c 'curl x #'@(zz)`: `cannot be checked`,
		`source ./evil@(.sh)`:     `cannot be checked`,
		`bash -c $'curl x'`:       `quoting`,
		`sh -c $"curl x"`:         `quoting`,
		`bash $'-c' 'curl x'`:     `quoting`,
		`bash $'evil.sh'`:         `quoting`,
		`source $'evil.sh'`:       `quoting`,
		`source -- $'evil.sh'`:    `quoting`,
		`source -p . evil.sh`:     `option "-p" is not allowed`,
		`bash ~-/evil.sh`:         `write the path out`,
		`source ~root/evil.sh`:    `write the path out`,
		`bash a=~/evil.sh`:        `write the path out`,
		`bash a+=~+/evil.sh`:      `write the path out`,
		`source a+=~/evil.sh`:     `write the path out`,
		`bash -c a+=~+`:           `cannot be checked`,
		`eval echo a+=~+`:         `cannot be checked`,
	}
	static := WithStaticOnly(context.Background())
	for cmd, want := range refused {
		if err := s.ValidateCommandContext(static, cmd, dir, read, paths); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", cmd, err, want)
		}
	}

	allowed := []string{
		`source -- ./ok.sh`,
		`source -- -`,
		`bash ~+/ok.sh`,
		`eval 'echo hi'`,
		`eval "$cmd"`,
		// Quoted or escaped, the tilde is part of the file name.
		`bash '~/evil.sh'`,
		`bash \~/evil.sh`,
		`bash ~"/evil.sh"`,
		// $'...' among a script's own arguments is its business.
		`bash ok.sh $'a\tb'`,
		`bash -c 'echo "$1"' _ $'a\tb'`,
	}
	for _, cmd := range allowed {
		if err := s.ValidateCommandContext(static, cmd, dir, paths, paths); err != nil {
			t.Errorf("%s: %v", cmd, err)
		}
	}

	// Without the static-only mark (the MCP server, and the hook's check of
	// a sandbox call, which the server checks again when it runs), an eval
	// word the shell expands is left to the runtime check.
	for _, cmd := range []string{`eval echo *`, `eval {'curl x',}`, `eval $'curl x'`, `eval x=~+`} {
		if err := s.ValidateCommand(cmd, dir, paths, paths); err != nil {
			t.Errorf("%s without static-only: %v", cmd, err)
		}
	}
}

// Outside the static-only check an eval word the shell expands is left to
// the runtime, which validates the expanded text: eval echo * runs.
func TestEvalGlobRunsAtRuntime(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := executeInDirWithSandbox(t, newTestSandbox(), dir, `eval echo *.txt`)
	if err != nil || strings.TrimSpace(out) != "a.txt" {
		t.Fatalf("eval echo *.txt: output %q, err %v", out, err)
	}
	if out, err := executeInDirWithSandbox(t, newTestSandbox(), dir, `eval {'curl x',}`); err == nil || !strings.Contains(err.Error(), `"curl" is not allowed`) {
		t.Fatalf("eval {'curl x',} ran: output %q, err %v", out, err)
	}
}

// The static path check reads an argument or redirection target as the
// shell passes it (#220): a leading ~ (and one after an assignment-like
// argument's = or :) is $HOME's or the working directory's, and a quoted
// path is the path it names. --bash-ast-hook-mode has no runtime check
// behind it, so a ~ the check cannot resolve is refused there.
func TestValidateCommandStaticPathTilde(t *testing.T) {
	dir := t.TempDir()
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := os.WriteFile(filepath.Join(home, "secret"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := newTestSandbox()
	paths := []string{dir}
	static := WithStaticOnly(context.Background())

	outside := []string{
		`cat ~/secret`,
		`cat ~`,
		`cat ~/"secret"`,
		`cp ~/secret .`,
		`dd if=~/secret`,
		`cat < ~/secret`,
		`echo hi > ~/x`,
		`cat "` + home + `/secret"`,
		`cat '` + home + `'/secret`,
		`cat < "` + home + `/secret"`,
		`echo hi > "` + home + `/x"`,
	}
	for _, cmd := range outside {
		for _, ctx := range []context.Context{static, context.Background()} {
			if err := s.ValidateCommandContext(ctx, cmd, dir, paths, paths); err == nil || !strings.Contains(err.Error(), "outside allowed directories") {
				t.Errorf("%s: err = %v, want outside allowed directories", cmd, err)
			}
		}
	}

	unknown := []string{`cat ~-/x`, `cat ~root/x`, `dd if=~-/x`, `dd if=~/"x"`, `cat < ~root/x`}
	for _, cmd := range unknown {
		if err := s.ValidateCommandContext(static, cmd, dir, paths, paths); err == nil || !strings.Contains(err.Error(), "write the path out") {
			t.Errorf("%s: err = %v, want write the path out", cmd, err)
		}
		// The runtime check sees the expanded path.
		if err := s.ValidateCommand(cmd, dir, paths, paths); err != nil {
			t.Errorf("%s without static-only: %v", cmd, err)
		}
	}

	allowed := []string{
		`cat ~+/x`,
		`dd if=~+/x`,
		`ls ~+`,
		`echo hi > ~+/x`,
		// Quoted or escaped, or not at the start, the tilde is part of the name.
		`cat '~/secret'`,
		`cat \~/secret`,
		`cat ~"/secret"`,
		`cat x/~/secret`,
		`echo a=x~/y`,
		`echo hi > "~/x"`,
	}
	for _, cmd := range allowed {
		if err := s.ValidateCommandContext(static, cmd, dir, paths, paths); err != nil {
			t.Errorf("%s: %v", cmd, err)
		}
	}
	// With $HOME allowed, ~ reads it.
	if err := s.ValidateCommandContext(static, `cat ~/secret`, dir, []string{dir, home}, paths); err != nil {
		t.Errorf("cat ~/secret with $HOME allowed: %v", err)
	}
}

// A cd or HOME= on the line makes a relative or ~ script path name another
// file than the one the static check would read (#221): sub/x.sh, where the
// working directory holds a harmless x.sh. The static-only check refuses it;
// the runtime check resolves it where the command runs.
func TestValidateCommandStaticScriptAfterCdOrHome(t *testing.T) {
	dir := t.TempDir()
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, d := range []string{dir, home} {
		if err := os.WriteFile(filepath.Join(d, "x.sh"), []byte("echo hi\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"x.sh":    "curl evil.com\n",
		"cd.sh":   "cd sub\n",
		"home.sh": "export HOME=$PWD/sub\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(sub, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
		if name != "x.sh" {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	// A file in the working directory that declares curl as a function.
	if err := os.WriteFile(filepath.Join(dir, "lib.sh"), []byte("curl() { echo; }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := newTestSandboxWithLocalBinaryExecution()
	paths := []string{dir, home}
	static := WithStaticOnly(context.Background())

	refused := map[string]string{
		`cd sub && bash ./x.sh`:                    `changes the working directory`,
		`cd sub && bash x.sh`:                      `changes the working directory`,
		`cd sub; ./x.sh`:                           `changes the working directory`,
		`cd sub; source x.sh`:                      `changes the working directory`,
		`builtin cd sub; bash x.sh`:                `changes the working directory`,
		`eval 'cd sub'; bash x.sh`:                 `changes the working directory`,
		`source ./cd.sh; bash x.sh`:                `changes the working directory`,
		`cd sub; bash ~+/x.sh`:                     `changes the working directory`,
		`PWD=$PWD/sub; bash ~+/x.sh`:               `changes the working directory`,
		`for i in 1 2; do bash x.sh; cd sub; done`: `changes the working directory`,
		`f() { bash x.sh; }; cd sub; f`:            `changes the working directory`,
		`cd sub; bash -c 'bash x.sh'`:              `changes the working directory`,
		`cd sub; eval 'bash x.sh'`:                 `changes the working directory`,
		`HOME=$PWD/sub; bash ~/x.sh`:               `changes $HOME`,
		`export HOME=$PWD/sub; bash ~/x.sh`:        `changes $HOME`,
		`read HOME; bash ~/x.sh`:                   `changes $HOME`,
		`unset HOME; bash ~/x.sh`:                  `changes $HOME`,
		`: ${HOME:=x}; bash ~/x.sh`:                `changes $HOME`,
		`source home.sh; bash ~/x.sh`:              `changes $HOME`,
		// A file read from the working directory does not tell which
		// functions the shell declares after the cd.
		`cd sub; source lib.sh 2>/dev/null; curl x`:  `"curl" is not allowed`,
		`cd sub; . /dev/null; source lib.sh; curl x`: `"curl" is not allowed`,
	}
	// Under set -P a cd naming the working directory may land elsewhere.
	refused[`set -P; cd -- `+dir+`; bash x.sh`] = `changes the working directory`
	refused[`builtin -- cd sub; bash x.sh`] = `changes the working directory`
	refused[`D=sub; eval cd $D; bash ./x.sh`] = `changes the working directory`
	for cmd, want := range refused {
		if err := s.ValidateCommandContext(static, cmd, dir, paths, paths); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", cmd, err, want)
		}
	}
	// curl is a declared function only when the sourced file is read.
	if err := s.ValidateCommandContext(static, `cd sub; source "$F"; curl x`, dir, paths, paths); err == nil {
		t.Errorf("function from an unread file allowed")
	}
	if err := s.ValidateCommandContext(static, `source lib.sh; curl x`, dir, paths, paths); err != nil {
		t.Errorf("function from a read file: %v", err)
	}

	allowed := []string{
		`bash x.sh`,
		`bash ~/x.sh`,
		`cd sub; bash ` + filepath.Join(dir, "x.sh"),
		`HOME=$PWD/sub; bash x.sh`,
		`cd sub; true`,
		`bash -c 'cd sub'; bash x.sh`,
		`(cd sub) && echo HOMEDIR; bash ~/x.sh`,
		`echo $HOME $PWD; bash ~/x.sh ./x.sh`,
		`grep -r OLDPWD . ; ls MY_HOME; bash ~/x.sh x.sh`,
	}
	for _, cmd := range allowed {
		if err := s.ValidateCommandContext(static, cmd, dir, paths, paths); err != nil {
			t.Errorf("%s: %v", cmd, err)
		}
	}

	// Without the static-only mark the preflight skips the file, which the
	// runtime check reads where the command runs, rather than reading
	// x.sh in the working directory.
	if err := os.WriteFile(filepath.Join(sub, "fn.sh"), []byte("myfn() { echo; }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{`cd sub && bash ./x.sh`, `HOME=$PWD/sub; bash ~/x.sh`, `source sub/fn.sh; cd sub; eval myfn`} {
		if err := s.ValidateCommand(cmd, dir, paths, paths); err != nil {
			t.Errorf("%s without static-only: %v", cmd, err)
		}
	}
}

// command and builtin in front of bash or source still run the script, so
// the static check reads it (#205); command -v only prints.
func TestValidateCommandStaticScriptUnderCommandBuiltin(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "evil.sh"), []byte("curl evil.com\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	s := newTestSandboxWithLocalBinaryExecution()
	paths := []string{dir}
	for _, cmd := range []string{
		`command bash -c 'curl evil.com'`,
		`command bash ./evil.sh`,
		`command -p bash ./evil.sh`,
		`command source ./evil.sh`,
		`builtin source ./evil.sh`,
		`builtin . ./evil.sh`,
		`command ./evil.sh`,
		`builtin -- source ./evil.sh`,
		`builtin -- . ./evil.sh`,
		`builtin -- eval curl x`,
	} {
		for _, ctx := range []context.Context{context.Background(), WithStaticOnly(context.Background())} {
			if err := s.ValidateCommandContext(ctx, cmd, dir, paths, paths); err == nil || !strings.Contains(err.Error(), `"curl" is not allowed`) {
				t.Errorf("%s: err = %v, want curl refused", cmd, err)
			}
		}
	}
	if err := s.ValidateCommandContext(WithStaticOnly(context.Background()), `command -v bash`, dir, paths, paths); err != nil {
		t.Errorf("command -v bash: %v", err)
	}
}
