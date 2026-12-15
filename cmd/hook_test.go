package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/gartnera/lite-sandbox/internal/hook"
)

// isolateConfig points config.Load() at a non-existent file so tests run
// against an empty config (cwd-only boundaries) regardless of the host's real
// lite-sandbox config. It also pins TMPDIR to the world-shared /tmp so that
// systemTempPath() (which auto-grants a *per-user* $TMPDIR such as macOS's
// /var/folders/.../T) returns nothing: otherwise t.TempDir()-based "outside"
// paths would fall inside the granted per-user temp dir and defeat the
// boundary these tests exercise. t.TempDir() consequently roots under /tmp,
// matching the Linux default.
func isolateConfig(t *testing.T) {
	t.Helper()
	t.Setenv("TMPDIR", "/tmp")
	t.Setenv("LITE_SANDBOX_CONFIG", filepath.Join(t.TempDir(), "nonexistent.yaml"))
}

func TestEvaluatePathPolicy(t *testing.T) {
	isolateConfig(t)
	cwd := t.TempDir()
	outside := t.TempDir()

	tests := []struct {
		name      string
		event     *hook.Event
		wantDeny  bool
		wantAllow bool
		wantInMsg string
	}{
		{
			name: "read inside cwd defers",
			event: &hook.Event{
				ToolName:  hook.ToolRead,
				CWD:       cwd,
				ToolInput: &hook.ReadInput{FilePath: filepath.Join(cwd, "a.txt")},
			},
		},
		{
			name: "read outside is denied",
			event: &hook.Event{
				ToolName:  hook.ToolRead,
				CWD:       cwd,
				ToolInput: &hook.ReadInput{FilePath: filepath.Join(outside, "secret.txt")},
			},
			wantDeny:  true,
			wantInMsg: "readable",
		},
		{
			name: "relative read inside cwd defers",
			event: &hook.Event{
				ToolName:  hook.ToolRead,
				CWD:       cwd,
				ToolInput: &hook.ReadInput{FilePath: "nested/a.txt"},
			},
		},
		{
			name: "relative traversal outside is denied",
			event: &hook.Event{
				ToolName:  hook.ToolRead,
				CWD:       cwd,
				ToolInput: &hook.ReadInput{FilePath: "../../etc/passwd"},
			},
			wantDeny:  true,
			wantInMsg: "readable",
		},
		{
			name: "write inside cwd is allowed",
			event: &hook.Event{
				ToolName:  hook.ToolWrite,
				CWD:       cwd,
				ToolInput: &hook.WriteInput{FilePath: filepath.Join(cwd, "out.txt"), Content: "hi"},
			},
			wantAllow: true,
		},
		{
			name: "write outside is denied",
			event: &hook.Event{
				ToolName:  hook.ToolWrite,
				CWD:       cwd,
				ToolInput: &hook.WriteInput{FilePath: filepath.Join(outside, "out.txt")},
			},
			wantDeny:  true,
			wantInMsg: "writable",
		},
		{
			name: "edit outside is denied",
			event: &hook.Event{
				ToolName:  hook.ToolEdit,
				CWD:       cwd,
				ToolInput: &hook.EditInput{FilePath: filepath.Join(outside, "f.go")},
			},
			wantDeny:  true,
			wantInMsg: "writable",
		},
		{
			name: "notebook edit outside is denied",
			event: &hook.Event{
				ToolName:  hook.ToolNotebook,
				CWD:       cwd,
				ToolInput: &hook.NotebookEditInput{NotebookPath: filepath.Join(outside, "n.ipynb")},
			},
			wantDeny:  true,
			wantInMsg: "writable",
		},
		{
			name: "glob without path defers",
			event: &hook.Event{
				ToolName:  hook.ToolGlob,
				CWD:       cwd,
				ToolInput: &hook.GlobInput{Pattern: "**/*.go"},
			},
		},
		{
			name: "grep with outside path is denied",
			event: &hook.Event{
				ToolName:  hook.ToolGrep,
				CWD:       cwd,
				ToolInput: &hook.GrepInput{Pattern: "secret", Path: outside},
			},
			wantDeny:  true,
			wantInMsg: "readable",
		},
		{
			name: "apply_patch inside cwd defers",
			event: &hook.Event{
				ToolName: hook.ToolApplyPatch,
				CWD:      cwd,
				ToolInput: &hook.ApplyPatchInput{
					Command: "*** Begin Patch\n*** Update File: nested/a.txt\n@@\n-old\n+new\n*** End Patch",
				},
			},
		},
		{
			name: "apply_patch adding file outside is denied",
			event: &hook.Event{
				ToolName: hook.ToolApplyPatch,
				CWD:      cwd,
				ToolInput: &hook.ApplyPatchInput{
					Command: "*** Begin Patch\n*** Add File: " + filepath.Join(outside, "evil.txt") + "\n+pwned\n*** End Patch",
				},
			},
			wantDeny:  true,
			wantInMsg: "writable",
		},
		{
			name: "apply_patch mixed in/out is denied",
			event: &hook.Event{
				ToolName: hook.ToolApplyPatch,
				CWD:      cwd,
				ToolInput: &hook.ApplyPatchInput{
					Command: "*** Begin Patch\n*** Update File: ok.txt\n*** Delete File: " + filepath.Join(outside, "gone.txt") + "\n*** End Patch",
				},
			},
			wantDeny:  true,
			wantInMsg: "writable",
		},
		{
			name: "apply_patch with no visible targets defers",
			event: &hook.Event{
				ToolName:  hook.ToolApplyPatch,
				CWD:       cwd,
				ToolInput: &hook.ApplyPatchInput{Command: "not a real patch"},
			},
		},
		{
			name: "apply_patch writing into .git is denied",
			event: &hook.Event{
				ToolName: hook.ToolApplyPatch,
				CWD:      cwd,
				ToolInput: &hook.ApplyPatchInput{
					Command: "*** Begin Patch\n*** Add File: .git/hooks/pre-commit\n+#!/bin/sh\n*** End Patch",
				},
			},
			wantDeny:  true,
			wantInMsg: ".git",
		},
		{
			name: "edit into .git is denied",
			event: &hook.Event{
				ToolName:  hook.ToolEdit,
				CWD:       cwd,
				ToolInput: &hook.EditInput{FilePath: filepath.Join(cwd, ".git", "config")},
			},
			wantDeny:  true,
			wantInMsg: ".git",
		},
		{
			name: "write into the project's .claude defers to Claude Code",
			event: &hook.Event{
				ToolName:  hook.ToolWrite,
				CWD:       cwd,
				ToolInput: &hook.WriteInput{FilePath: filepath.Join(cwd, ".claude", "settings.json")},
			},
		},
		{
			name: "edit into an outside .claude defers to Claude Code",
			event: &hook.Event{
				ToolName:  hook.ToolEdit,
				CWD:       cwd,
				ToolInput: &hook.EditInput{FilePath: filepath.Join(outside, ".claude", "CLAUDE.md")},
			},
		},
		{
			name: "read from an outside .claude defers to Claude Code",
			event: &hook.Event{
				ToolName:  hook.ToolRead,
				CWD:       cwd,
				ToolInput: &hook.ReadInput{FilePath: filepath.Join(outside, ".claude", "settings.json")},
			},
		},
		{
			name: "write into an outside .claude/worktrees is denied",
			event: &hook.Event{
				ToolName:  hook.ToolWrite,
				CWD:       cwd,
				ToolInput: &hook.WriteInput{FilePath: filepath.Join(outside, ".claude", "worktrees", "feat", "a.go")},
			},
			wantDeny:  true,
			wantInMsg: "writable",
		},
		{
			name: "apply_patch into an outside .claude is denied",
			event: &hook.Event{
				ToolName: hook.ToolApplyPatch,
				CWD:      cwd,
				ToolInput: &hook.ApplyPatchInput{
					Command: "*** Begin Patch\n*** Add File: " + filepath.Join(outside, ".claude", "settings.json") + "\n+{}\n*** End Patch",
				},
			},
			wantDeny:  true,
			wantInMsg: "writable",
		},
		{
			name: "unmodeled tool defers",
			event: &hook.Event{
				ToolName: "WebFetch",
				CWD:      cwd,
				ToolInput: &hook.WebFetchInput{
					URL: "https://example.com",
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := evaluatePathPolicy(tt.event)
			if tt.wantDeny {
				if got == nil {
					t.Fatalf("expected deny decision, got nil (defer)")
				}
				if got.HookSpecificOutput.PermissionDecision != hook.DecisionDeny {
					t.Fatalf("expected deny, got %q", got.HookSpecificOutput.PermissionDecision)
				}
				if !strings.Contains(got.HookSpecificOutput.PermissionDecisionReason, tt.wantInMsg) {
					t.Errorf("reason %q does not contain %q", got.HookSpecificOutput.PermissionDecisionReason, tt.wantInMsg)
				}
			} else if tt.wantAllow {
				if got == nil || got.HookSpecificOutput.PermissionDecision != hook.DecisionAllow {
					t.Fatalf("expected allow, got %+v", got)
				}
			} else if got != nil {
				t.Fatalf("expected defer (nil), got %q: %s", got.HookSpecificOutput.PermissionDecision, got.HookSpecificOutput.PermissionDecisionReason)
			}
		})
	}
}

// TestEvaluatePathPolicyAgentConfig covers file-tool writes into another
// agent's configuration inside the project: Claude Code is asked about them
// (it can prompt), Codex, which can't, is denied, and .claude itself stays
// with Claude Code's own protected-path prompt.
func TestEvaluatePathPolicyAgentConfig(t *testing.T) {
	isolateConfig(t)
	cwd := t.TempDir()
	patch := func(path string) *hook.ApplyPatchInput {
		return &hook.ApplyPatchInput{Command: "*** Begin Patch\n*** Add File: " + path + "\n+x\n*** End Patch"}
	}
	tests := []struct {
		name  string
		event *hook.Event
		want  hook.PermissionDecision // "" for defer
	}{
		{"claude write opencode.json asks", &hook.Event{ToolName: hook.ToolWrite, CWD: cwd, ToolInput: &hook.WriteInput{FilePath: filepath.Join(cwd, "opencode.json")}}, hook.DecisionAsk},
		{"claude edit .opencode plugin asks", &hook.Event{ToolName: hook.ToolEdit, CWD: cwd, ToolInput: &hook.EditInput{FilePath: filepath.Join(cwd, ".opencode", "plugin", "x.ts")}}, hook.DecisionAsk},
		{"claude write .claude defers", &hook.Event{ToolName: hook.ToolWrite, CWD: cwd, ToolInput: &hook.WriteInput{FilePath: filepath.Join(cwd, ".claude", "settings.json")}}, ""},
		{"claude write AGENTS.md is allowed", &hook.Event{ToolName: hook.ToolWrite, CWD: cwd, ToolInput: &hook.WriteInput{FilePath: filepath.Join(cwd, "AGENTS.md")}}, hook.DecisionAllow},
		{"claude read opencode.json defers", &hook.Event{ToolName: hook.ToolRead, CWD: cwd, ToolInput: &hook.ReadInput{FilePath: filepath.Join(cwd, "opencode.json")}}, ""},
		{"codex apply_patch .codex/config.toml denied", &hook.Event{ToolName: hook.ToolApplyPatch, CWD: cwd, TurnID: "t", ToolInput: patch(".codex/config.toml")}, hook.DecisionDeny},
		{"codex apply_patch crushrc denied", &hook.Event{ToolName: hook.ToolApplyPatch, CWD: cwd, TurnID: "t", ToolInput: patch("crushrc")}, hook.DecisionDeny},
		{"codex apply_patch .claude denied", &hook.Event{ToolName: hook.ToolApplyPatch, CWD: cwd, TurnID: "t", ToolInput: patch(".claude/settings.json")}, hook.DecisionDeny},
		{"codex apply_patch main.go defers", &hook.Event{ToolName: hook.ToolApplyPatch, CWD: cwd, TurnID: "t", ToolInput: patch("main.go")}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := evaluatePathPolicy(tt.event)
			if tt.want == "" {
				if got != nil {
					t.Fatalf("expected defer, got %q: %s", got.HookSpecificOutput.PermissionDecision, got.HookSpecificOutput.PermissionDecisionReason)
				}
				return
			}
			if got == nil || got.HookSpecificOutput.PermissionDecision != tt.want {
				t.Fatalf("expected %q, got %+v", tt.want, got)
			}
			if tt.want != hook.DecisionAllow && !strings.Contains(got.HookSpecificOutput.PermissionDecisionReason, "agent") {
				t.Errorf("reason %q does not name agent configuration", got.HookSpecificOutput.PermissionDecisionReason)
			}
		})
	}
}

// TestEvaluatePathPolicyClaudeDir covers the .claude special case: Claude
// Code's file tools on a path that resolves into .claude defer to Claude
// Code's own protected-path prompt, except where that would loosen the hook —
// a symlink merely named .claude, a write into .git, the agent's credentials.
func TestEvaluatePathPolicyClaudeDir(t *testing.T) {
	isolateConfig(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	cwd := t.TempDir()
	outside := t.TempDir()
	for _, d := range []string{filepath.Join(home, ".claude"), filepath.Join(outside, "secrets"), filepath.Join(outside, ".claude", ".git")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// A cloned repo's .claude pointing at a directory outside the boundary.
	if err := os.Symlink(filepath.Join(outside, "secrets"), filepath.Join(cwd, ".claude")); err != nil {
		t.Fatal(err)
	}
	// A link inside ~/.claude to a directory outside: a ".." after it is
	// outside too, though the path cleans to one in ~/.claude.
	if err := os.Symlink(filepath.Join(outside, "secrets"), filepath.Join(home, ".claude", "out")); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name     string
		input    hook.ToolInput
		tool     string
		wantDeny bool
	}{
		{"edit ~/.claude settings defers", &hook.EditInput{FilePath: filepath.Join(home, ".claude", "settings.json")}, hook.ToolEdit, false},
		{"read ~/.claude settings defers", &hook.ReadInput{FilePath: filepath.Join(home, ".claude", "settings.json")}, hook.ToolRead, false},
		{"read ~/.claude credentials is denied", &hook.ReadInput{FilePath: filepath.Join(home, ".claude", ".credentials.json")}, hook.ToolRead, true},
		{"read through a symlink named .claude is denied", &hook.ReadInput{FilePath: filepath.Join(cwd, ".claude", "id_rsa")}, hook.ToolRead, true},
		{"read of the parent of a link's target under ~/.claude is denied", &hook.ReadInput{FilePath: filepath.Join(home, ".claude", "out") + "/../id_rsa"}, hook.ToolRead, true},
		{"write into .git under .claude is denied", &hook.WriteInput{FilePath: filepath.Join(outside, ".claude", ".git", "config")}, hook.ToolWrite, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := evaluatePathPolicy(&hook.Event{ToolName: tt.tool, CWD: cwd, ToolInput: tt.input})
			if tt.wantDeny && (got == nil || got.HookSpecificOutput.PermissionDecision != hook.DecisionDeny) {
				t.Fatalf("expected deny, got %+v", got)
			}
			if !tt.wantDeny && got != nil {
				t.Fatalf("expected defer (nil), got %s", got.HookSpecificOutput.PermissionDecisionReason)
			}
		})
	}
}

// TestEvaluatePathPolicyClaudePathCleanup checks Claude Code file-tool paths
// that Claude Code trims and ~-expands before opening (hook.ClaudeModelPath):
// they are judged as the file Claude Code opens, not as a name under cwd.
func TestEvaluatePathPolicyClaudePathCleanup(t *testing.T) {
	isolateConfig(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	cwd := t.TempDir()
	outside := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name     string
		input    hook.ToolInput
		tool     string
		wantDeny bool
	}{
		{"read ~/.aws/credentials is denied", &hook.ReadInput{FilePath: "~/.aws/credentials"}, hook.ToolRead, true},
		{"read ~ is denied", &hook.ReadInput{FilePath: "~"}, hook.ToolRead, true},
		{"read with a leading space outside is denied", &hook.ReadInput{FilePath: " " + filepath.Join(outside, "secret")}, hook.ToolRead, true},
		{"read with a trailing line separator outside is denied", &hook.ReadInput{FilePath: filepath.Join(outside, "secret") + "\u2028"}, hook.ToolRead, true},
		{"read with a leading BOM outside is denied", &hook.ReadInput{FilePath: "\uFEFF" + filepath.Join(outside, "secret")}, hook.ToolRead, true},
		{"read ~/.claude credentials is denied", &hook.ReadInput{FilePath: "~/.claude/.credentials.json"}, hook.ToolRead, true},
		{"read ~/.claude settings defers", &hook.ReadInput{FilePath: "~/.claude/settings.json"}, hook.ToolRead, false},
		{"glob in ~ is denied", &hook.GlobInput{Pattern: "**/*", Path: "~/"}, hook.ToolGlob, true},
		{"glob with an absolute pattern outside is denied", &hook.GlobInput{Pattern: filepath.Join(outside, "host*")}, hook.ToolGlob, true},
		{"glob with a literal absolute pattern outside is denied", &hook.GlobInput{Pattern: filepath.Join(outside, "hosts")}, hook.ToolGlob, true},
		{"glob with an absolute pattern outside and a path inside is denied", &hook.GlobInput{Pattern: filepath.Join(outside, "**", "*"), Path: cwd}, hook.ToolGlob, true},
		{"glob with a ~ pattern is denied", &hook.GlobInput{Pattern: "~/.ssh/*"}, hook.ToolGlob, true},
		{"glob with a / pattern is denied", &hook.GlobInput{Pattern: "/*"}, hook.ToolGlob, true},
		{"glob with an absolute pattern inside cwd defers", &hook.GlobInput{Pattern: filepath.Join(cwd, "**", "*.go")}, hook.ToolGlob, false},
		{"glob with an absolute pattern in ~/.claude is denied", &hook.GlobInput{Pattern: filepath.Join(home, ".claude", "projects", "*")}, hook.ToolGlob, true},
		{"glob with a literal absolute pattern ending in / is judged by its parent", &hook.GlobInput{Pattern: cwd + "/"}, hook.ToolGlob, true},
		{"glob with a relative pattern defers", &hook.GlobInput{Pattern: "src/**/*.go"}, hook.ToolGlob, false},
		{"grep in ~/.ssh is denied", &hook.GrepInput{Pattern: "BEGIN", Path: " ~/.ssh"}, hook.ToolGrep, true},
		{"write to ~/.bashrc is denied", &hook.WriteInput{FilePath: "~/.bashrc"}, hook.ToolWrite, true},
		{"edit with a leading tab outside is denied", &hook.EditInput{FilePath: "\t" + filepath.Join(outside, "f")}, hook.ToolEdit, true},
		{"notebook edit under ~ is denied", &hook.NotebookEditInput{NotebookPath: "~/nb.ipynb"}, hook.ToolNotebook, true},
		{"read with a leading space inside cwd defers", &hook.ReadInput{FilePath: " " + filepath.Join(cwd, "a.txt")}, hook.ToolRead, false},
		{"relative read with surrounding space defers", &hook.ReadInput{FilePath: " a.txt\n"}, hook.ToolRead, false},
		{"relative ~user path stays under cwd and defers", &hook.ReadInput{FilePath: "~user/a.txt"}, hook.ToolRead, false},
		{"read of a name under cwd/~ defers", &hook.ReadInput{FilePath: filepath.Join(cwd, "~", "a.txt")}, hook.ToolRead, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := evaluatePathPolicy(&hook.Event{ToolName: tt.tool, CWD: cwd, ToolInput: tt.input})
			if tt.wantDeny && (got == nil || got.HookSpecificOutput.PermissionDecision != hook.DecisionDeny) {
				t.Fatalf("expected deny, got %+v", got)
			}
			if !tt.wantDeny && got != nil {
				t.Fatalf("expected defer (nil), got %s", got.HookSpecificOutput.PermissionDecisionReason)
			}
		})
	}

	// A denial names the file Claude Code opens, not <cwd>/~/....
	got := evaluatePathPolicy(&hook.Event{ToolName: hook.ToolRead, CWD: cwd, ToolInput: &hook.ReadInput{FilePath: "~/.aws/credentials"}})
	if want := filepath.Join(home, ".aws", "credentials"); got == nil || !strings.Contains(got.HookSpecificOutput.PermissionDecisionReason, want) {
		t.Fatalf("expected a denial naming %s, got %+v", want, got)
	}
}

// TestRunHookDenyOutput verifies the end-to-end stdin→stdout contract: a
// boundary-violating event yields a deny decision document, and an in-bounds
// event yields no output (defer).
func TestRunHookDenyOutput(t *testing.T) {
	isolateConfig(t)
	cwd := t.TempDir()
	outside := t.TempDir()

	run := func(event map[string]any) string {
		t.Helper()
		payload, err := json.Marshal(event)
		if err != nil {
			t.Fatalf("marshal event: %v", err)
		}
		var out bytes.Buffer
		c := &cobra.Command{}
		c.SetIn(bytes.NewReader(payload))
		c.SetOut(&out)
		c.SetErr(&bytes.Buffer{})
		if err := runHook(c, hookOptions{}); err != nil {
			t.Fatalf("runHook returned error: %v", err)
		}
		return out.String()
	}

	denyOut := run(map[string]any{
		"hook_event_name": "PreToolUse",
		"tool_name":       "Read",
		"cwd":             cwd,
		"tool_input":      map[string]any{"file_path": filepath.Join(outside, "secret.txt")},
	})
	if denyOut == "" {
		t.Fatal("expected deny JSON for out-of-bounds read, got empty output")
	}
	var dec hook.Decision
	if err := json.Unmarshal([]byte(denyOut), &dec); err != nil {
		t.Fatalf("decision is not valid JSON: %v\n%s", err, denyOut)
	}
	if dec.HookSpecificOutput.PermissionDecision != hook.DecisionDeny {
		t.Errorf("expected deny, got %q", dec.HookSpecificOutput.PermissionDecision)
	}

	allowOut := run(map[string]any{
		"hook_event_name": "PreToolUse",
		"tool_name":       "Read",
		"cwd":             cwd,
		"tool_input":      map[string]any{"file_path": filepath.Join(cwd, "in.txt")},
	})
	if allowOut != "" {
		t.Errorf("expected no output (defer) for in-bounds read, got: %s", allowOut)
	}
}

// TestRunHookFailOpen verifies malformed input defers rather than blocking.
func TestRunHookFailOpen(t *testing.T) {
	isolateConfig(t)
	var out bytes.Buffer
	c := &cobra.Command{}
	c.SetIn(strings.NewReader("not json"))
	c.SetOut(&out)
	c.SetErr(&bytes.Buffer{})
	if err := runHook(c, hookOptions{}); err != nil {
		t.Fatalf("runHook should fail-open, got error: %v", err)
	}
	if out.String() != "" {
		t.Errorf("expected no decision on parse failure, got: %s", out.String())
	}
}

func TestDenyBuiltinBash(t *testing.T) {
	isolateConfig(t)
	cwd := t.TempDir()

	event := &hook.Event{
		ToolName:  hook.ToolBash,
		CWD:       cwd,
		ToolInput: &hook.BashInput{Command: "ls -la"},
	}
	got := evaluate(event, hookOptions{})
	if got == nil {
		t.Fatal("expected Bash to be denied, got nil (defer)")
	}
	if got.HookSpecificOutput.PermissionDecision != hook.DecisionDeny {
		t.Fatalf("expected deny, got %q", got.HookSpecificOutput.PermissionDecision)
	}
	if !strings.Contains(got.HookSpecificOutput.PermissionDecisionReason, "mcp__lite-sandbox__bash") {
		t.Errorf("deny reason should redirect to the MCP tool, got: %s", got.HookSpecificOutput.PermissionDecisionReason)
	}
	// The model knows the command it sent; the redirect doesn't echo it.
	if reason := got.HookSpecificOutput.PermissionDecisionReason; strings.Contains(reason, "ls -la") || strings.Contains(reason, "Attempted action") {
		t.Errorf("deny reason echoes the attempted action: %s", reason)
	}

	// Bash is denied even when tool_input failed to parse (ToolInput nil).
	bare := &hook.Event{ToolName: hook.ToolBash, CWD: cwd}
	if evaluate(bare, hookOptions{}) == nil {
		t.Error("expected Bash to be denied even without parsed tool input")
	}
}

// TestBuiltinMonitor checks that Claude Code's Monitor tool, which runs its
// command with the same shell as Bash, is governed like Bash: redirected to the
// MCP tool by default, validated in --validate-bash mode. A WebSocket watch
// runs no shell and defers to Claude Code's own prompt in both.
func TestBuiltinMonitor(t *testing.T) {
	isolateConfig(t)
	cwd := t.TempDir()
	monitor := func(in *hook.MonitorInput) *hook.Event {
		return &hook.Event{ToolName: hook.ToolMonitor, CWD: cwd, ToolInput: in}
	}

	got := evaluate(monitor(&hook.MonitorInput{Command: "tail -f build.log"}), hookOptions{})
	if got == nil || got.HookSpecificOutput.PermissionDecision != hook.DecisionDeny {
		t.Fatalf("expected Monitor to be denied, got %+v", got)
	}
	reason := got.HookSpecificOutput.PermissionDecisionReason
	for _, want := range []string{"built-in Monitor tool is disabled", "background shell", "mcp__lite-sandbox__bash", "run_in_background: true", "exit once the condition"} {
		if !strings.Contains(reason, want) {
			t.Errorf("deny reason does not contain %q: %s", want, reason)
		}
	}
	// The redirect is terse: the model already knows why the sandboxed tool
	// is required.
	if strings.Contains(reason, "bypasses the sandbox") {
		t.Errorf("deny reason repeats the rationale: %s", reason)
	}
	// Nor does it echo back the command the model just sent.
	if strings.Contains(reason, "tail -f build.log") || strings.Contains(reason, "Attempted action") {
		t.Errorf("deny reason echoes the attempted action: %s", reason)
	}
	if evaluate(&hook.Event{ToolName: hook.ToolMonitor, CWD: cwd}, hookOptions{}) == nil {
		t.Error("expected Monitor to be denied even without parsed tool input")
	}

	validate := hookOptions{validateBash: true}
	got = evaluate(monitor(&hook.MonitorInput{Command: "curl https://example.com"}), validate)
	if got == nil || got.HookSpecificOutput.PermissionDecision != hook.DecisionDeny ||
		!strings.Contains(got.HookSpecificOutput.PermissionDecisionReason, "did not pass sandbox validation") {
		t.Errorf("expected a non-whitelisted Monitor command to be denied, got %+v", got)
	}
	got = evaluate(monitor(&hook.MonitorInput{Command: "ls -la"}), validate)
	if got == nil || got.HookSpecificOutput.PermissionDecision != hook.DecisionAllow {
		t.Errorf("expected a whitelisted Monitor command to be allowed, got %+v", got)
	}

	ws := monitor(&hook.MonitorInput{WS: json.RawMessage(`{"url":"wss://example.com/events"}`)})
	for _, opts := range []hookOptions{{}, validate} {
		if got := evaluate(ws, opts); got != nil {
			t.Errorf("validateBash=%v: expected a WebSocket watch to defer, got %s", opts.validateBash, got.HookSpecificOutput.PermissionDecisionReason)
		}
	}
}

// TestEvaluateMCPToolAllow verifies the sandbox's own MCP tools are allowed
// outright (bypassing the permission prompt, which subagents/skills would
// otherwise raise — anthropics/claude-code#18950), in both hook modes, while
// other servers' MCP tools defer to the normal permission flow.
func TestEvaluateMCPToolAllow(t *testing.T) {
	isolateConfig(t)
	cwd := t.TempDir()

	for _, tool := range []string{
		"mcp__lite-sandbox__bash",
		"mcp__lite-sandbox__kill_shell",
		"mcp__lite-sandbox__list_shells",
	} {
		// MCP tool inputs are unmodeled, so ToolInput is nil — the allow must
		// not depend on it.
		event := &hook.Event{ToolName: tool, CWD: cwd}
		for _, validateBash := range []bool{false, true} {
			got := evaluate(event, hookOptions{validateBash: validateBash})
			if got == nil {
				t.Fatalf("%s (validateBash=%v): expected allow decision, got nil (defer)", tool, validateBash)
			}
			if got.HookSpecificOutput.PermissionDecision != hook.DecisionAllow {
				t.Errorf("%s (validateBash=%v): expected allow, got %q", tool, validateBash, got.HookSpecificOutput.PermissionDecision)
			}
		}
	}

	// A different server's MCP tool is not ours to approve.
	other := &hook.Event{ToolName: "mcp__other-server__bash", CWD: cwd}
	if got := evaluate(other, hookOptions{}); got != nil {
		t.Errorf("expected defer (nil) for another server's MCP tool, got: %s", got.HookSpecificOutput.PermissionDecisionReason)
	}
}

func TestValidateBuiltinBash(t *testing.T) {
	isolateConfig(t)
	cwd := t.TempDir()
	outside := t.TempDir()

	// The hook validates statically (no execution), and static path validation
	// only flags absolute read paths that exist locally — so the secret must
	// exist on disk to be caught at validation time.
	secret := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secret, []byte("top secret"), 0644); err != nil {
		t.Fatalf("write secret: %v", err)
	}

	tests := []struct {
		name      string
		command   string
		wantAllow bool
		wantInMsg string // substring expected in a deny reason
	}{
		{
			name:      "whitelisted read-only command is allowed",
			command:   "ls -la",
			wantAllow: true,
		},
		{
			name:      "pipeline of read-only commands is allowed",
			command:   "cat foo.txt | grep bar | head -n 5",
			wantAllow: true,
		},
		{
			name:      "non-whitelisted command is denied",
			command:   "curl https://example.com",
			wantInMsg: "did not pass sandbox validation",
		},
		{
			name:      "read of an existing file outside the sandbox is denied",
			command:   "cat " + secret,
			wantInMsg: "did not pass sandbox validation",
		},
		{
			name:      "relative traversal outside the sandbox is denied",
			command:   "cat ../../etc/passwd",
			wantInMsg: "did not pass sandbox validation",
		},
		{
			// Nothing checks the expanded text after the hook (#206).
			name:      "eval of a word the shell expands is denied",
			command:   "eval 'curl x #'*",
			wantInMsg: "cannot be checked",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			event := &hook.Event{
				ToolName:  hook.ToolBash,
				CWD:       cwd,
				ToolInput: &hook.BashInput{Command: tt.command},
			}
			got := evaluate(event, hookOptions{validateBash: true})
			if got == nil {
				t.Fatal("expected a decision in validate-bash mode, got nil (defer)")
			}
			if tt.wantAllow {
				if got.HookSpecificOutput.PermissionDecision != hook.DecisionAllow {
					t.Fatalf("expected allow, got %q: %s", got.HookSpecificOutput.PermissionDecision, got.HookSpecificOutput.PermissionDecisionReason)
				}
				return
			}
			if got.HookSpecificOutput.PermissionDecision != hook.DecisionDeny {
				t.Fatalf("expected deny, got %q", got.HookSpecificOutput.PermissionDecision)
			}
			if !strings.Contains(got.HookSpecificOutput.PermissionDecisionReason, tt.wantInMsg) {
				t.Errorf("reason %q does not contain %q", got.HookSpecificOutput.PermissionDecisionReason, tt.wantInMsg)
			}
		})
	}

	// Without a parseable command, defer rather than guess.
	bare := &hook.Event{ToolName: hook.ToolBash, CWD: cwd}
	if got := evaluate(bare, hookOptions{validateBash: true}); got != nil {
		t.Errorf("expected defer (nil) without a command, got: %s", got.HookSpecificOutput.PermissionDecisionReason)
	}
}

func TestConfigurePermissionsToolHook(t *testing.T) {
	tmpDir := t.TempDir()
	settingsPath := filepath.Join(tmpDir, "settings.json")

	// A prior default install left Bash in the deny list.
	prior := `{"permissions":{"allow":["mcp__lite-sandbox__bash"],"deny":["Bash","WebFetch"]}}`
	if err := os.WriteFile(settingsPath, []byte(prior), 0644); err != nil {
		t.Fatalf("write settings.json: %v", err)
	}

	// install --with-tool-hook: the hook redirects Bash, so the plan drops the
	// deny that would suppress the redirect.
	plan := claudeOptions{withToolHook: true, redirectBash: true}.plan("/usr/local/bin/lite-sandbox")
	if err := configurePermissions(tmpDir, plan); err != nil {
		t.Fatalf("configurePermissions(--with-tool-hook) failed: %v", err)
	}

	data, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatalf("read settings.json: %v", err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("parse settings.json: %v", err)
	}
	var perms permissionsConfig
	if err := json.Unmarshal(raw["permissions"], &perms); err != nil {
		t.Fatalf("parse permissions: %v", err)
	}
	for _, d := range perms.Deny {
		if d == "Bash" {
			t.Error("Bash deny should be removed when the tool hook governs Bash")
		}
	}
	if !contains(strings.Join(perms.Deny, ","), "WebFetch") {
		t.Error("unrelated deny entries should be preserved")
	}
	if !contains(strings.Join(perms.Allow, ","), "mcp__lite-sandbox__bash") {
		t.Error("mcp tool should remain allowed")
	}
}

func TestConfigurePreToolUseHook(t *testing.T) {
	tmpDir := t.TempDir()
	settingsPath := filepath.Join(tmpDir, "settings.json")
	command := "/usr/local/bin/lite-sandbox hook"

	if err := configurePreToolUseHook(tmpDir, command, hookToolMatcher); err != nil {
		t.Fatalf("configurePreToolUseHook failed: %v", err)
	}

	readPre := func() []any {
		t.Helper()
		data, err := os.ReadFile(settingsPath)
		if err != nil {
			t.Fatalf("read settings.json: %v", err)
		}
		var raw map[string]any
		if err := json.Unmarshal(data, &raw); err != nil {
			t.Fatalf("parse settings.json: %v", err)
		}
		return asSlice(asMap(raw["hooks"])["PreToolUse"])
	}

	pre := readPre()
	if len(pre) != 1 {
		t.Fatalf("expected 1 PreToolUse group, got %d", len(pre))
	}
	group := asMap(pre[0])
	if asString(group["matcher"]) != hookToolMatcher {
		t.Errorf("expected matcher %q, got %q", hookToolMatcher, asString(group["matcher"]))
	}
	cmds := asSlice(group["hooks"])
	if len(cmds) != 1 || asString(asMap(cmds[0])["command"]) != command {
		t.Fatalf("expected single command %q, got %v", command, cmds)
	}

	// Idempotent: re-running with same command/matcher does not duplicate.
	if err := configurePreToolUseHook(tmpDir, command, hookToolMatcher); err != nil {
		t.Fatalf("second configurePreToolUseHook failed: %v", err)
	}
	pre = readPre()
	if len(pre) != 1 {
		t.Fatalf("expected 1 group after re-run, got %d", len(pre))
	}
	if cmds := asSlice(asMap(pre[0])["hooks"]); len(cmds) != 1 {
		t.Fatalf("expected command not duplicated, got %d", len(cmds))
	}
}

// TestReconcilePreToolUseHook verifies that switching install modes replaces the
// lite-sandbox hook entry rather than leaving a stale, conflicting one behind,
// and that unrelated hooks survive.
func TestReconcilePreToolUseHook(t *testing.T) {
	tmpDir := t.TempDir()
	settingsPath := filepath.Join(tmpDir, "settings.json")
	binPath := "/usr/local/bin/lite-sandbox"

	// An unrelated hook from another tool must always survive.
	existing := `{"hooks":{"PreToolUse":[{"matcher":"Read","hooks":[{"type":"command","command":"/other/tool guard"}]}]}}`
	if err := os.WriteFile(settingsPath, []byte(existing), 0644); err != nil {
		t.Fatalf("write settings.json: %v", err)
	}

	// lite-sandbox commands registered across the modes.
	liteCmds := func() []string {
		t.Helper()
		data, err := os.ReadFile(settingsPath)
		if err != nil {
			t.Fatalf("read settings.json: %v", err)
		}
		var raw map[string]any
		if err := json.Unmarshal(data, &raw); err != nil {
			t.Fatalf("parse settings.json: %v", err)
		}
		var got []string
		otherSurvived := false
		for _, g := range asSlice(asMap(raw["hooks"])["PreToolUse"]) {
			for _, c := range asSlice(asMap(g)["hooks"]) {
				cmd := asString(asMap(c)["command"])
				if strings.HasPrefix(cmd, binPath) {
					got = append(got, cmd)
				}
				if cmd == "/other/tool guard" {
					otherSurvived = true
				}
			}
		}
		if !otherSurvived {
			t.Error("unrelated PreToolUse hook from another tool was lost")
		}
		return got
	}

	// Install --with-tool-hook.
	if err := reconcilePreToolUseHook(tmpDir, binPath, binPath+" hook", hookToolMatcher); err != nil {
		t.Fatalf("reconcile (tool hook) failed: %v", err)
	}
	if got := liteCmds(); len(got) != 1 || got[0] != binPath+" hook" {
		t.Fatalf("expected exactly the tool hook command, got %v", got)
	}

	// Switch to --bash-ast-hook-mode: the old command must be replaced, not added to.
	if err := reconcilePreToolUseHook(tmpDir, binPath, binPath+" hook --validate-bash", bashValidateMatcher); err != nil {
		t.Fatalf("reconcile (bash hook) failed: %v", err)
	}
	if got := liteCmds(); len(got) != 1 || got[0] != binPath+" hook --validate-bash" {
		t.Fatalf("expected exactly the validate-bash command after switch, got %v", got)
	}

	// Switch to default (no hook): the lite-sandbox entry must be removed.
	if err := reconcilePreToolUseHook(tmpDir, binPath, "", hookToolMatcher); err != nil {
		t.Fatalf("reconcile (no hook) failed: %v", err)
	}
	if got := liteCmds(); len(got) != 0 {
		t.Fatalf("expected no lite-sandbox hook commands after switching to default, got %v", got)
	}
}

func TestConfigurePreToolUseHookPreservesExisting(t *testing.T) {
	tmpDir := t.TempDir()
	settingsPath := filepath.Join(tmpDir, "settings.json")

	// Existing settings: a PostToolUse hook, an unrelated PreToolUse matcher,
	// and a top-level key — all must survive.
	existing := `{
  "someOther": true,
  "hooks": {
    "PostToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "echo post"}]}],
    "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "echo pre"}]}]
  }
}`
	if err := os.WriteFile(settingsPath, []byte(existing), 0644); err != nil {
		t.Fatalf("write settings.json: %v", err)
	}

	if err := configurePreToolUseHook(tmpDir, "/bin/ls hook", hookToolMatcher); err != nil {
		t.Fatalf("configurePreToolUseHook failed: %v", err)
	}

	data, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatalf("read settings.json: %v", err)
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("parse settings.json: %v", err)
	}
	if _, ok := raw["someOther"]; !ok {
		t.Error("top-level key 'someOther' was lost")
	}
	hooks := asMap(raw["hooks"])
	if len(asSlice(hooks["PostToolUse"])) != 1 {
		t.Error("PostToolUse hook was lost")
	}
	pre := asSlice(hooks["PreToolUse"])
	if len(pre) != 2 {
		t.Fatalf("expected existing + new PreToolUse group (2), got %d", len(pre))
	}
}

// TestValidateBuiltinBash_LooserModesDefer pins the fix for auto-approving
// built-in Bash in denylist/open mode: a pass there says nothing about what
// runs (the whitelist is advisory and the built-in tool has no sandbox), so the
// hook must defer to the normal permission flow rather than allow.
func TestValidateBuiltinBash_LooserModesDefer(t *testing.T) {
	t.Setenv("TMPDIR", "/tmp")
	cwd := t.TempDir()
	for _, mode := range []string{"denylist", "open"} {
		t.Run(mode, func(t *testing.T) {
			cfgPath := filepath.Join(t.TempDir(), "config.yaml")
			t.Setenv("LITE_SANDBOX_CONFIG", cfgPath)
			if err := os.WriteFile(cfgPath, []byte("mode: "+mode+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			// Unlisted command that would have been denied in allowlist mode.
			ev := &hook.Event{ToolName: hook.ToolBash, CWD: cwd, ToolInput: &hook.BashInput{Command: "curl http://x -o fetched.sh"}}
			if d := validateBuiltinBash(ev); d != nil {
				t.Errorf("%s: expected defer (nil), got %+v", mode, d)
			}
			// A whitelisted, in-bounds command also defers: no auto-approval
			// outside allowlist mode.
			ev = &hook.Event{ToolName: hook.ToolBash, CWD: cwd, ToolInput: &hook.BashInput{Command: "ls -la"}}
			if d := validateBuiltinBash(ev); d != nil {
				t.Errorf("%s: expected defer for ls, got %+v", mode, d)
			}
			if mode == "denylist" {
				// Rules denylist enforces still deny outright.
				ev = &hook.Event{ToolName: hook.ToolBash, CWD: cwd, ToolInput: &hook.BashInput{Command: "cat /etc/passwd"}}
				if d := validateBuiltinBash(ev); d == nil || d.HookSpecificOutput.PermissionDecision != hook.DecisionDeny {
					t.Errorf("denylist: expected deny for out-of-boundary read, got %+v", d)
				}
			}
		})
	}

	// Allowlist keeps auto-approving a clean command.
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	t.Setenv("LITE_SANDBOX_CONFIG", cfgPath)
	ev := &hook.Event{ToolName: hook.ToolBash, CWD: cwd, ToolInput: &hook.BashInput{Command: "ls -la"}}
	if d := validateBuiltinBash(ev); d == nil || d.HookSpecificOutput.PermissionDecision != hook.DecisionAllow {
		t.Errorf("allowlist: expected allow, got %+v", d)
	}
}

// TestFileWriteApproval covers the allow the hook gives a Claude Code file
// tool's write that passed every check: only in allowlist and denylist mode,
// only for Claude Code outside plan mode, and never for a path sandboxed
// commands may not write or one Claude Code itself prompts before writing.
func TestFileWriteApproval(t *testing.T) {
	t.Setenv("TMPDIR", "/tmp")
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	cwd := t.TempDir()
	granted := filepath.Join(home, ".local", "state", "slack-summary")
	denied := filepath.Join(home, "frozen")
	outside := t.TempDir()
	// ~/.config is a dotfiles symlink to home/dotfiles/config, and
	// ~/.config/autostart (write-denied) doesn't exist yet.
	realCfg := filepath.Join(home, "dotfiles", "config")
	if err := os.MkdirAll(realCfg, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realCfg, filepath.Join(home, ".config")); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{granted, denied, filepath.Join(home, ".ssh"), filepath.Join(home, "bin"), filepath.Join(home, "sbin"), filepath.Join(home, ".config", "tool")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// A symlink to a non-ASCII spelling of ~/.ssh, which a case-insensitive
	// file system could fold onto the real one.
	if err := os.MkdirAll(filepath.Join(home, ".\u017fsh"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(home, ".\u017fsh"), filepath.Join(cwd, "s")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".git-credentials"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A repository's symlink to a file outside the writable paths that doesn't
	// exist yet: writing through it would create that file.
	if err := os.Symlink(filepath.Join(outside, "planted"), filepath.Join(cwd, "notes.txt")); err != nil {
		t.Fatal(err)
	}
	// A repository's symlink to a directory that doesn't exist (yet).
	if err := os.Symlink(filepath.Join(home, ".config", "nvim"), filepath.Join(cwd, "dangling")); err != nil {
		t.Fatal(err)
	}
	// A repository's symlink to a directory outside the writable paths: a
	// ".." after it names the parent of its target, outside too.
	if err := os.MkdirAll(filepath.Join(outside, "inner"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "inner"), filepath.Join(cwd, "up")); err != nil {
		t.Fatal(err)
	}
	// lite-sandbox is on PATH in ~/sbin, after ~/bin: a program planted in
	// ~/bin would run in its place outside the sandbox.
	if err := os.WriteFile(filepath.Join(home, "sbin", "lite-sandbox"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", filepath.Join(home, "bin")+string(os.PathListSeparator)+filepath.Join(home, "sbin")+string(os.PathListSeparator)+os.Getenv("PATH"))
	writeCfg := func(mode string) {
		cfgPath := filepath.Join(t.TempDir(), "config.yaml")
		t.Setenv("LITE_SANDBOX_CONFIG", cfgPath)
		cfg := "mode: " + mode + "\npaths:\n" +
			"  - path: " + home + "\n    write: true\n" +
			"  - path: " + denied + "\n    write: false\n" +
			"  - path: " + filepath.Join(home, ".config", "tool") + "\n    read: true\n    internal: true\n    commands: [tool]\n"
		if err := os.WriteFile(cfgPath, []byte(cfg), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write := func(p string) *hook.Event {
		return &hook.Event{ToolName: hook.ToolWrite, CWD: cwd, ToolInput: &hook.WriteInput{FilePath: p}}
	}
	edit := func(p string) *hook.Event {
		return &hook.Event{ToolName: hook.ToolEdit, CWD: cwd, ToolInput: &hook.EditInput{FilePath: p}}
	}
	notebook := func(p string) *hook.Event {
		return &hook.Event{ToolName: hook.ToolNotebook, CWD: cwd, ToolInput: &hook.NotebookEditInput{NotebookPath: p}}
	}
	planWrite := write(filepath.Join(granted, "state.json"))
	planWrite.PermissionMode = hook.PermissionModePlan
	// macOS approves the scratchpad, which sandboxed bash writes there too;
	// Linux gives commands a private /tmp, so it defers.
	var scratchWant hook.PermissionDecision
	if runtime.GOOS == "darwin" {
		scratchWant = hook.DecisionAllow
	}

	tests := []struct {
		name  string
		event *hook.Event
		want  hook.PermissionDecision // "" for defer
	}{
		{"write to a granted path outside the project", write(filepath.Join(granted, "state.json")), hook.DecisionAllow},
		{"edit inside the project", edit(filepath.Join(cwd, "main.go")), hook.DecisionAllow},
		{"absolute notebook edit inside the project", notebook(filepath.Join(cwd, "nb", "a.ipynb")), hook.DecisionAllow},
		{"relative notebook edit defers", notebook("nb/a.ipynb"), ""},
		{"write to a ~ path defers", write("~/.ssh/authorized_keys"), ""},
		{"write to a ~/ path in a granted directory defers", write("~/.local/bin/git"), ""},
		{"write with a leading space defers", write(" " + filepath.Join(granted, "state.json")), ""},
		{"write with a trailing newline defers", write(filepath.Join(granted, "state.json") + "\n"), ""},
		{"write to a PATH directory before lite-sandbox's defers", write(filepath.Join(home, "bin", "git")), ""},
		{"write to a PATH directory case-folded defers", write(filepath.Join(home, "BIN", "git")), ""},
		{"write to a command-scoped grant defers", write(filepath.Join(home, ".config", "tool", "token")), ""},
		{"write to a write-denied path case-folded defers", write(filepath.Join(home, "FROZEN", "f")), ""},
		{"write with a long s past a deny entry defers", write(filepath.Join(home, ".\u017fsh", "authorized_keys")), ""},
		{"write to a non-ASCII name defers", write(filepath.Join(cwd, "caf\u00e9.txt")), ""},
		{"write under the scratchpad root", write(filepath.Join(claudeScratchpadPath(), "hook-test", "x")), scratchWant},
		{"write through a dangling symlink defers", write(filepath.Join(cwd, "dangling", "init.lua")), ""},
		{"write through a dangling symlink to outside is denied", write(filepath.Join(cwd, "notes.txt")), hook.DecisionDeny},
		{"write to .pnp.js defers", write(filepath.Join(cwd, ".pnp.js")), ""},
		{"write through a symlink to a non-ASCII spelling defers", write(filepath.Join(cwd, "s", "authorized_keys")), ""},
		{"write to a missing deny dir under a symlinked ancestor defers", write(filepath.Join(realCfg, "autostart", "x.desktop")), ""},
		{"write to ~/.git-credentials defers", write(filepath.Join(home, ".git-credentials")), ""},
		{"write into an outside .claude/worktrees is allowed", write(filepath.Join(home, "repo", ".claude", "worktrees", "feat", "a.go")), hook.DecisionAllow},
		{"write outside the writable paths", write(filepath.Join(outside, "x")), hook.DecisionDeny},
		{"write into .git", write(filepath.Join(cwd, ".git", "hooks", "pre-commit")), hook.DecisionDeny},
		{"write to the parent of a symlink's target is denied", write(filepath.Join(cwd, "up") + "/../x"), hook.DecisionDeny},
		{"write with a .. element inside the project defers", write(cwd + "/sub/../main.go"), ""},
		{"write in plan mode defers", planWrite, ""},
		{"write under a write: false path defers", write(filepath.Join(denied, "f")), ""},
		{"write to a built-in write-denied path defers", write(filepath.Join(home, ".ssh", "config")), ""},
		{"write to ~/.bashrc defers", write(filepath.Join(home, ".bashrc")), ""},
		{"write to the project's .envrc defers", write(filepath.Join(cwd, ".envrc")), ""},
		{"edit in the project's .vscode defers", edit(filepath.Join(cwd, ".vscode", "tasks.json")), ""},
		{"write to the project's .mcp.json asks (agent configuration)", write(filepath.Join(cwd, ".mcp.json")), hook.DecisionAsk},
		{"write to lefthook.yml defers", write(filepath.Join(cwd, "lefthook.yml")), ""},
		{"write to ~/.config/git defers", write(filepath.Join(home, ".config", "git", "ignore")), ""},
		{"write into the project's .claude defers", write(filepath.Join(cwd, ".claude", "settings.json")), ""},
	}
	for _, mode := range []string{"allowlist", "denylist"} {
		writeCfg(mode)
		for _, tt := range tests {
			t.Run(mode+"/"+tt.name, func(t *testing.T) {
				got := evaluatePathPolicy(tt.event)
				if tt.want == "" {
					if got != nil {
						t.Fatalf("expected defer, got %q: %s", got.HookSpecificOutput.PermissionDecision, got.HookSpecificOutput.PermissionDecisionReason)
					}
					return
				}
				if got == nil || got.HookSpecificOutput.PermissionDecision != tt.want {
					t.Fatalf("expected %q, got %+v", tt.want, got)
				}
			})
		}
	}

	// A symlink inside the project resolving to a protected path defers too.
	writeCfg("allowlist")
	if err := os.Symlink(filepath.Join(home, ".config"), filepath.Join(cwd, "cfg")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".config", "git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := evaluatePathPolicy(write(filepath.Join(cwd, "cfg", "git", "config"))); got != nil {
		t.Errorf("symlink to ~/.config/git: expected defer, got %+v", got)
	}

	// The lite-sandbox binary (here, the test binary) is never approved, even
	// inside the project.
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ev := write(exe)
	ev.CWD = filepath.Dir(exe)
	if got := evaluatePathPolicy(ev); got != nil && got.HookSpecificOutput.PermissionDecision == hook.DecisionAllow {
		t.Errorf("write to the lite-sandbox binary: expected no allow, got %+v", got)
	}

	// Open mode enforces nothing, so a passing check approves nothing.
	writeCfg("open")
	for _, p := range []string{filepath.Join(cwd, "main.go"), filepath.Join(granted, "state.json")} {
		if got := evaluatePathPolicy(write(p)); got != nil {
			t.Errorf("open mode %s: expected defer, got %+v", p, got)
		}
	}
}

// TestRunHookAllowsCheckedWrite checks the stdin→stdout contract for an
// approved write: an allow decision document.
func TestRunHookAllowsCheckedWrite(t *testing.T) {
	isolateConfig(t)
	cwd := t.TempDir()
	ev := map[string]any{
		"hook_event_name": "PreToolUse",
		"tool_name":       "Write",
		"cwd":             cwd,
		"permission_mode": "acceptEdits",
		"tool_input":      map[string]any{"file_path": filepath.Join(cwd, "a.txt"), "content": "x"},
	}
	raw, _ := json.Marshal(ev)
	cmd := &cobra.Command{}
	var out bytes.Buffer
	cmd.SetIn(bytes.NewReader(raw))
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	if err := runHook(cmd, hookOptions{}); err != nil {
		t.Fatal(err)
	}
	var d hook.Decision
	if err := json.Unmarshal(out.Bytes(), &d); err != nil {
		t.Fatalf("decode %q: %v", out.String(), err)
	}
	if d.HookSpecificOutput.PermissionDecision != hook.DecisionAllow {
		t.Fatalf("expected allow, got %+v", d)
	}
}

// TestRunHookCodexDefersInsteadOfAllowing checks the hook never answers Codex
// with a bare "allow": Codex counts that as a failed hook run, which the
// installed onFailure = "block" turns into a refusal. A call the hook would
// allow for Claude Code is deferred instead, and a denial is still written.
func TestRunHookCodexDefersInsteadOfAllowing(t *testing.T) {
	isolateConfig(t)
	cwd := t.TempDir()
	run := func(command string) string {
		t.Helper()
		raw, _ := json.Marshal(map[string]any{
			"hook_event_name": "PreToolUse",
			"session_id":      "s",
			"turn_id":         "t1",
			"model":           "gpt-5.5",
			"tool_name":       "Bash",
			"cwd":             cwd,
			"tool_input":      map[string]any{"command": command},
		})
		c := &cobra.Command{}
		var out bytes.Buffer
		c.SetIn(bytes.NewReader(raw))
		c.SetOut(&out)
		c.SetErr(&bytes.Buffer{})
		if err := runHook(c, hookOptions{validateBash: true}); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	if out := run("echo hi"); out != "" {
		t.Errorf("validated command: want no output (defer), got %s", out)
	}
	var d hook.Decision
	out := run("curl https://example.com")
	if err := json.Unmarshal([]byte(out), &d); err != nil {
		t.Fatalf("decode %q: %v", out, err)
	}
	if d.HookSpecificOutput.PermissionDecision != hook.DecisionDeny {
		t.Errorf("blocked command: want deny, got %+v", d)
	}
}

func TestGlobPatternBase(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	tests := map[string]string{
		"/etc/host*":     "/etc",
		"/etc/hosts":     "/etc",
		"/etc/**/*.conf": "/etc",
		"/*":             "/",
		"/e?c/hosts":     "/",
		"/a/b/{c,d}/e":   "/a/b",
		"/a/b/[cd]/e":    "/a/b",
		"/a/b/(c)/*":     "/a/b/(c)",
		"/etc/hosts/":    "/etc",
		"/a/b/../c":      "/a/b/..",
		"/etc//":         "/",
		"/":              "/",
		`/a/b/\*c/e`:     "/a/b",
		"~/.ssh/*":       filepath.Join(home, ".ssh"),
		" /etc/*":        "/etc",
		"**/*.go":        "",
		"src/*.go":       "",
		"~user/x/*":      "",
		"":               "",
	}
	for pattern, want := range tests {
		if got := globPatternBase(pattern); got != want {
			t.Errorf("globPatternBase(%q) = %q, want %q", pattern, got, want)
		}
	}
}

// TestEvaluatePathPolicyGlobPatternDotDotAfterSymlink checks that an absolute
// Glob pattern's base is judged as the kernel resolves it: ripgrep gets the
// base as written, so a ".." after a symlink climbs from the link's target,
// not from the link's text.
func TestEvaluatePathPolicyGlobPatternDotDotAfterSymlink(t *testing.T) {
	isolateConfig(t)
	cwd := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outer", "inner")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(cwd, "a"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(cwd, "a", "l")); err != nil {
		t.Fatal(err)
	}
	// As text, <cwd>/a/l/.. is <cwd>/a; the kernel reads it as .../outer.
	pattern := filepath.Join(cwd, "a", "l") + "/../*"
	got := evaluatePathPolicy(&hook.Event{ToolName: hook.ToolGlob, CWD: cwd, ToolInput: &hook.GlobInput{Pattern: pattern}})
	if got == nil || got.HookSpecificOutput.PermissionDecision != hook.DecisionDeny {
		t.Fatalf("expected deny for %s, got %+v", pattern, got)
	}
	// Without a wildcard the base is the pattern's dirname, uncleaned, and
	// its ".." is judged the same way.
	for _, pattern := range []string{
		filepath.Join(cwd, "a", "l") + "/../hosts",
		filepath.Join(cwd, "a", "l") + "/../../outer/hosts", // cleaned: <cwd>/outer
	} {
		got := evaluatePathPolicy(&hook.Event{ToolName: hook.ToolGlob, CWD: cwd, ToolInput: &hook.GlobInput{Pattern: pattern}})
		if got == nil || got.HookSpecificOutput.PermissionDecision != hook.DecisionDeny {
			t.Fatalf("expected deny for %s, got %+v", pattern, got)
		}
	}
	// A ".." that stays inside cwd still defers.
	pattern = filepath.Join(cwd, "a") + "/../a/*"
	if got := evaluatePathPolicy(&hook.Event{ToolName: hook.ToolGlob, CWD: cwd, ToolInput: &hook.GlobInput{Pattern: pattern}}); got != nil {
		t.Fatalf("expected defer for %s, got %s", pattern, got.HookSpecificOutput.PermissionDecisionReason)
	}
}
