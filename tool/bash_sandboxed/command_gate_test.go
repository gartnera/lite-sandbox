package bash_sandboxed

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gartnera/lite-sandbox/config"
)

var updateGolden = flag.Bool("update", false, "rewrite testdata golden files")

// TestCommandGate_Pinned pins what the command gate — deny list, ask entries,
// the whitelist and the local-binary gate — decides in each pass that runs
// it, for each mode and local_binary_execution setting:
//
//   - hook:        ValidateCommandContext, the static pass as the hook runs it;
//   - hook-static: the same under WithStaticOnly (--bash-ast-hook-mode);
//   - exec:        Execute of the command as written (static, then runtime);
//   - dynamic:     Execute with the command name behind a variable, which the
//     static pass defers, so only the runtime handlers gate it.
//
// Each line records the gate's audit findings (layer, rule, blocked) in
// order, and whether the call failed on a gate refusal. Audit records are
// written for advisory findings too, so the line shows what each pass
// checked, not only what it enforced. Run with -update to rewrite the golden
// file after an intended change.
func TestCommandGate_Pinned(t *testing.T) {
	no, yes := false, true
	entries := []config.CommandEntry{
		{Command: "frobnicate", Allow: &no},
		{Command: "ls secret", Allow: &no},
		{Command: "asker", Ask: true},
		{Command: "cat", Ask: true},
		{Command: "both x", Allow: &no},
		{Command: "both", Ask: true},
		{Command: "eval", Allow: &no},
		{Command: "type", Ask: true},
		// Names no machine has installed, so a pass that runs them does
		// nothing but fail to find them.
		{Command: "zzfvm", Allow: &yes},
		{Command: "zzpnpx prettier", Allow: &yes},
		{Command: "./allowed.sh", Allow: &yes},
		{Command: "./trusted.sh", Allow: &yes},
		{Command: "./gradlew build", Allow: &yes},
	}
	cases := []string{
		"frobnicate x",      // denied, not whitelisted
		"ls secret",         // denied subcommand of a whitelisted command
		"ls",                // whitelisted
		"unknowncmd",        // not allowed
		"asker",             // ask entry, not whitelisted
		"cat f",             // ask entry on a whitelisted command
		"both x",            // denied and ask: the deny list comes first
		"zzfvm x",           // bare extra_commands entry
		"zzpnpx prettier .", // restricted entry, matching
		"zzpnpx eslint .",   // restricted entry, not matching
		"zzpnpx",            // restricted entry, no positional
		"./run.sh",          // script path, not allowed by name
		"./allowed.sh",      // script path a bare allow names
		"./gradlew build",   // script path a restricted allow names
		"./gradlew clean",   // ... and one it does not
		"./trusted.sh",      // a trusted script running gated commands
		"pkill -0 nomatch",  // in-process signal command
		"jobs",              // job-control builtin
		"umask",             // job-control builtin
		"shopt",             // builtin, not whitelisted
		"eval :",            // denied builtin
		"builtin eval :",    // ... run by builtin
		"command eval :",    // ... run by command
		"type ls",           // ask entry on a whitelisted builtin
		"f() { :; }; f",     // declared function
		"unknowncmd() { :; }; unknowncmd",
	}
	modes := []config.Mode{config.ModeAllowlist, config.ModeDenylist, config.ModeOpen}

	var out strings.Builder
	for _, mode := range modes {
		for _, lbe := range []bool{false, true} {
			for _, approve := range []bool{false, true} {
				for _, cmd := range cases {
					for _, pass := range []string{"hook", "hook-static", "exec", "dynamic"} {
						line := runGateCase(t, mode, lbe, approve, entries, cmd, pass)
						fmt.Fprintf(&out, "%s lbe=%v approved=%v %-11s %-34q %s\n", mode, lbe, approve, pass, cmd, line)
					}
				}
			}
		}
	}

	golden := filepath.Join("testdata", "command_gate.golden")
	if *updateGolden {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(golden, []byte(out.String()), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("read golden (run with -update to create it): %v", err)
	}
	if got := out.String(); got != string(want) {
		gotLines, wantLines := strings.Split(got, "\n"), strings.Split(string(want), "\n")
		for i := 0; i < len(gotLines) || i < len(wantLines); i++ {
			var g, w string
			if i < len(gotLines) {
				g = gotLines[i]
			}
			if i < len(wantLines) {
				w = wantLines[i]
			}
			if g != w {
				t.Errorf("line %d:\n got: %s\nwant: %s", i+1, g, w)
			}
		}
	}
}

// gateRules are the rules the command gate reports under.
var gateRules = map[string]bool{
	string(ruleCommandDenylist):  true,
	string(ruleCommandAsk):       true,
	string(ruleCommandWhitelist): true,
	string(ruleLocalBinary):      true,
}

func runGateCase(t *testing.T, mode config.Mode, lbe, approve bool, entries []config.CommandEntry, cmd, pass string) string {
	t.Helper()
	workDir := t.TempDir()
	lbeOn := lbe
	s, logPath := newDenySandbox(t, mode, workDir, config.Config{
		Commands:             entries,
		LocalBinaryExecution: &config.LocalBinaryExecutionConfig{Enabled: &lbeOn},
	})
	for name, body := range map[string]string{
		"run.sh":     ":",
		"allowed.sh": ":",
		"gradlew":    ":",
		"trusted.sh": "frobnicate x; asker; unknowncmd; ./run.sh",
	} {
		if err := os.WriteFile(filepath.Join(workDir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	touch(t, filepath.Join(workDir, "f"))
	ctx := context.Background()
	if approve {
		ctx = WithApproval(ctx)
	}
	paths := []string{workDir}
	var err error
	switch pass {
	case "hook":
		err = s.ValidateCommandContext(ctx, cmd, workDir, paths, paths)
	case "hook-static":
		err = s.ValidateCommandContext(WithStaticOnly(ctx), cmd, workDir, paths, paths)
	case "exec":
		_, err = s.Execute(ctx, cmd, workDir, paths, paths)
	case "dynamic":
		// The name behind a variable: the static pass cannot name it.
		dyn := cmd
		if i := strings.LastIndex(cmd, "; "); i >= 0 {
			dyn = cmd[:i+2] + dynName(cmd[i+2:])
		} else {
			dyn = dynName(cmd)
		}
		_, err = s.Execute(ctx, dyn, workDir, paths, paths)
	}
	var findings []string
	for _, r := range readAudit(t, logPath) {
		if !gateRules[r.Rule] {
			continue
		}
		f := r.Layer + "/" + r.Rule
		if r.Blocked {
			f += "!"
		}
		findings = append(findings, f)
	}
	refused := "-"
	if err != nil {
		for _, frag := range []string{"is not allowed", "is denied by", "needs the user's approval", "direct execution of"} {
			if strings.Contains(err.Error(), frag) {
				refused = "REFUSED"
				break
			}
		}
	}
	if len(findings) == 0 {
		findings = []string{"none"}
	}
	return refused + " " + strings.Join(findings, ",")
}

// dynName rewrites "name args" as `c=name; "$c" args`.
func dynName(cmd string) string {
	name, rest, _ := strings.Cut(cmd, " ")
	if rest != "" {
		rest = " " + rest
	}
	return fmt.Sprintf("c=%s; \"$c\"%s", name, rest)
}
