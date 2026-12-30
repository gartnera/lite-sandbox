package bash_sandboxed

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gartnera/lite-sandbox/config"
)

// TestExecute_BlockedEnvVarsRuntime covers assignments to blocked variables
// whose name the static check cannot see: the runtime check refuses the next
// external command instead of running it with the changed environment.
func TestExecute_BlockedEnvVarsRuntime(t *testing.T) {
	workDir := t.TempDir()
	evil := filepath.Join(workDir, "evil")
	if err := os.Mkdir(evil, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(evil, "ls"), []byte("#!/bin/sh\necho PWNED\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	paths := []string{workDir}

	for _, cmd := range []string{
		`export "PATH=$PWD/evil:$PATH"; ls`,
		`n=PATH; export "$n=$PWD/evil:$PATH"; ls`,
		`set -a; read -r PATH <<< "$PWD/evil"; ls`,
		`set -a; for PATH in "$PWD/evil"; do ls; done`,
		`for PATH in "$PWD/evil"; do ls; done`,
		`export "LD_PRELOAD=$PWD/evil/x.so"; ls`,
		`set -a; for GIT_TEMPLATE_DIR in "$PWD/evil"; do ls; done`,
		`n=LESSOPEN; export "$n=|evil %s"; ls`,
		`export "PATH=$PWD/evil:$PATH"; bash -c ls`,
		// An empty or unset PATH makes the lookup search the current
		// directory.
		`cd evil; unset PATH; ls`,
		`cd evil; n=PATH; unset "$n"; ls`,
		`cd evil; bash -c 'unset PATH; ls'`,
		`cd evil; read -r PATH < /dev/null; ls`,
	} {
		t.Run(cmd, func(t *testing.T) {
			out, err := NewSandbox().Execute(context.Background(), cmd, workDir, paths, paths)
			if err == nil || !strings.Contains(err.Error(), "is not allowed") {
				t.Fatalf("expected a blocked variable refusal, got err=%v out=%q", err, out)
			}
			if strings.Contains(out, "PWNED") {
				t.Fatalf("command ran with the changed environment: %q", out)
			}
		})
	}

	for _, cmd := range []string{
		`export "FOO=bar"; ls`,
		`export "PATH=$PATH"; ls`,
		// Not exported, so no child inherits it.
		`for ENV in dev prod; do ls; done`,
		`read -r ZIP <<< x; ls`,
		`unset CDPATH; ls`,
		`n=LD_PRELOAD; unset "$n"; ls`,
	} {
		t.Run(cmd, func(t *testing.T) {
			if out, err := NewSandbox().Execute(context.Background(), cmd, workDir, paths, paths); err != nil {
				t.Fatalf("unexpected error: %v (out=%q)", err, out)
			}
		})
	}
}

// TestCommandBaseEnvLookup pins commandBaseEnvLookup, which checkBlockedEnv
// and execOnHost use instead of building commandBaseEnv, to the answer the
// whole environment gives: for blocked and shell startup variables set in the
// process environment, credential-named ones the scrub drops or passes
// through, empty and unset ones, with the scrub on and off.
func TestCommandBaseEnvLookup(t *testing.T) {
	t.Setenv("LD_PRELOAD", "/tmp/x.so")
	t.Setenv("LESSOPEN", "|evil %s")
	t.Setenv("BASH_ENV", "")
	t.Setenv("GITHUB_TOKEN", "ghp_x")
	t.Setenv("LSB_TEST_TOKEN", "kept")
	t.Setenv("BASH_FUNC_LSB_TOKEN%%", "() { :; }")
	t.Setenv("BASH_FUNC_lsb%%", "() { :; }")
	for _, name := range []string{"ZDOTDIR", "LSB_TEST_UNSET"} {
		t.Setenv(name, "") // restored after the test
		os.Unsetenv(name)
	}

	names := append([]string{"GITHUB_TOKEN", "LSB_TEST_TOKEN", "BASH_FUNC_LSB_TOKEN%%", "BASH_FUNC_lsb%%", "LSB_TEST_UNSET", "A=B"}, blockedEnvVarNames...)
	names = append(names, shellStartupEnv...)
	names = append(names, nativeScriptEnv...)

	on, off := true, false
	for _, tc := range []struct {
		name string
		cfg  *config.Config
	}{
		{"nil config", nil},
		{"no os sandbox", &config.Config{OSSandbox: &off}},
		{"scrubbing", &config.Config{OSSandbox: &on}},
		{"scrubbing with passthrough", &config.Config{OSSandbox: &on, OSSandboxEnvPassthrough: []string{"LSB_TEST_TOKEN"}}},
		{"open mode", &config.Config{OSSandbox: &on, Mode: string(config.ModeOpen)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewSandbox()
			s.mu.Lock()
			s.cfg = tc.cfg
			s.mu.Unlock()
			want := envSliceToMap(s.commandBaseEnv())
			lookup := s.commandBaseEnvLookup()
			for _, name := range names {
				wv, wok := want[name]
				if gv, gok := lookup(name); gv != wv || gok != wok {
					t.Errorf("%q: got (%q, %v), want (%q, %v)", name, gv, gok, wv, wok)
				}
			}
			if _, ok := lookup("LD_PRELOAD"); !ok {
				t.Error("LD_PRELOAD set in the process environment is missing from the lookup")
			}
		})
	}
}
