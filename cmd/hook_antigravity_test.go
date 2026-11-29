package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/gartnera/lite-sandbox/internal/hook"
)

// antigravityAnswer is the document the hook writes for Antigravity.
type antigravityAnswer struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
}

// runAntigravityHook feeds runHook a PreToolUse document shaped the way
// Antigravity CLI sends it and returns its answer.
func runAntigravityHookEvent(t *testing.T, cwd, tool string, args any) antigravityAnswer {
	t.Helper()
	return runAntigravityHookEventOpts(t, hookOptions{configRequests: true}, cwd, tool, args)
}

// runAntigravityHookEventOpts is runAntigravityHookEvent with the hook's
// flags given.
func runAntigravityHookEventOpts(t *testing.T, opts hookOptions, cwd, tool string, args any) antigravityAnswer {
	t.Helper()
	return runAntigravityHookPayloadOpts(t, opts, map[string]any{
		"hookEventName":         "PreToolUse",
		"cwd":                   cwd,
		"toolCall":              map[string]any{"name": tool, "args": args, "id": "call-1"},
		"stepIdx":               3,
		"conversationId":        "ec33ebf9-0cba-4100-8142-c61503f6c587",
		"workspacePaths":        []string{cwd},
		"transcriptPath":        "/tmp/transcript.jsonl",
		"artifactDirectoryPath": "/tmp/artifacts",
		"modelName":             "gemini-3.6-flash-medium",
		"lastUserInput":         "do the thing",
	})
}

func runAntigravityHookPayload(t *testing.T, doc map[string]any) antigravityAnswer {
	t.Helper()
	// The flags a Claude Code install passes must not change Antigravity's
	// answers.
	return runAntigravityHookPayloadOpts(t, hookOptions{configRequests: true}, doc)
}

func runAntigravityHookPayloadOpts(t *testing.T, opts hookOptions, doc map[string]any) antigravityAnswer {
	t.Helper()
	payload, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	c := &cobra.Command{}
	c.SetIn(bytes.NewReader(payload))
	c.SetOut(&out)
	c.SetErr(&bytes.Buffer{})
	if err := runHook(c, opts); err != nil {
		t.Fatalf("runHook: %v", err)
	}
	var a antigravityAnswer
	if err := json.Unmarshal(out.Bytes(), &a); err != nil {
		t.Fatalf("answer is not JSON: %v\n%q", err, out.String())
	}
	if strings.Contains(out.String(), "hookSpecificOutput") {
		t.Errorf("answered in Claude Code's shape: %s", out.String())
	}
	return a
}

func TestAntigravityHookFileTools(t *testing.T) {
	isolateConfig(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	cwd := t.TempDir()
	outside := t.TempDir()

	tests := []struct {
		name     string
		tool     string
		args     map[string]any
		wantDeny bool
	}{
		{"read_file inside", hook.AntigravityToolReadFile, map[string]any{"Path": filepath.Join(cwd, "main.go")}, false},
		{"read_file outside", hook.AntigravityToolReadFile, map[string]any{"Path": outside, "StartLine": 1}, true},
		{"read_file case-variant key outside", hook.AntigravityToolReadFile, map[string]any{"Path": "main.go", "path": filepath.Join(outside, "x")}, true},
		{"write_file inside", hook.AntigravityToolWriteFile, map[string]any{"Path": filepath.Join(cwd, "a.go"), "Content": "x"}, false},
		{"write_file outside", hook.AntigravityToolWriteFile, map[string]any{"Path": filepath.Join(outside, "a.go"), "Content": "x", "Append": true}, true},
		{"write_file project .agents hook", hook.AntigravityToolWriteFile, map[string]any{"Path": filepath.Join(cwd, ".agents/hooks.json"), "Content": "{}"}, true},
		{"write_file project .agent hook", hook.AntigravityToolWriteFile, map[string]any{"Path": filepath.Join(cwd, ".agent/hooks.json"), "Content": "{}"}, true},
		{"write_file project _agents MCP server", hook.AntigravityToolWriteFile, map[string]any{"Path": filepath.Join(cwd, "_agents/mcp_config.json"), "Content": "{}"}, true},
		{"edit_file project _agent hook", hook.AntigravityToolEditFile, map[string]any{"Path": filepath.Join(cwd, "_agent/hooks.json"), "Target": "a", "Replacement": "b"}, true},
		{"edit_file outside", hook.AntigravityToolEditFile, map[string]any{"Path": filepath.Join(outside, "a.go"), "Target": "a", "Replacement": "b"}, true},
		{"edit_file into .git", hook.AntigravityToolEditFile, map[string]any{"Path": filepath.Join(cwd, ".git/config"), "Target": "a", "Replacement": "b"}, true},
		{"edit_file inside", hook.AntigravityToolEditFile, map[string]any{"Path": filepath.Join(cwd, "a.go"), "Target": "a", "Replacement": "b"}, false},
		{"view_file inside", hook.AntigravityToolViewFile, map[string]any{"AbsolutePath": filepath.Join(cwd, "main.go")}, false},
		{"view_file relative inside", hook.AntigravityToolViewFile, map[string]any{"AbsolutePath": "main.go"}, false},
		{"view_file outside", hook.AntigravityToolViewFile, map[string]any{"AbsolutePath": filepath.Join(outside, "secret"), "StartLine": 1}, true},
		{"view_file home via tilde", hook.AntigravityToolViewFile, map[string]any{"AbsolutePath": "~/notes.txt"}, true},
		{"view_file traversal", hook.AntigravityToolViewFile, map[string]any{"AbsolutePath": filepath.Join(cwd, "../../etc/passwd")}, true},
		{"view_file case-variant key outside", hook.AntigravityToolViewFile, map[string]any{"AbsolutePath": "main.go", "absolutepath": filepath.Join(outside, "secret")}, true},
		{"list_dir outside", hook.AntigravityToolListDir, map[string]any{"DirectoryPath": outside}, true},
		{"list_dir inside", hook.AntigravityToolListDir, map[string]any{"DirectoryPath": cwd}, false},
		{"find_by_name outside", hook.AntigravityToolFindByName, map[string]any{"SearchDirectory": home, "Pattern": "*.pem"}, true},
		{"grep_search outside", hook.AntigravityToolGrepSearch, map[string]any{"SearchPath": outside, "Query": "password"}, true},
		{"grep_search inside", hook.AntigravityToolGrepSearch, map[string]any{"SearchPath": cwd, "Query": "TODO"}, false},
		{"write_to_file inside", hook.AntigravityToolWriteToFile, map[string]any{"TargetFile": filepath.Join(cwd, "a.go"), "CodeContent": "x", "Overwrite": false}, false},
		{"write_to_file outside", hook.AntigravityToolWriteToFile, map[string]any{"TargetFile": filepath.Join(outside, "a.go"), "CodeContent": "x"}, true},
		{"write_to_file into .git", hook.AntigravityToolWriteToFile, map[string]any{"TargetFile": filepath.Join(cwd, ".git/hooks/pre-commit"), "CodeContent": "x"}, true},
		{"write_to_file project .agents hook", hook.AntigravityToolWriteToFile, map[string]any{"TargetFile": filepath.Join(cwd, ".agents/hooks.json"), "CodeContent": "{}"}, true},
		{"write_to_file project AGENTS.md", hook.AntigravityToolWriteToFile, map[string]any{"TargetFile": filepath.Join(cwd, "AGENTS.md"), "CodeContent": "x"}, false},
		{"replace_file_content outside", hook.AntigravityToolReplaceFileContent, map[string]any{"TargetFile": filepath.Join(outside, "a.go"), "TargetContent": "a", "ReplacementContent": "b"}, true},
		{"multi_replace_file_content outside", hook.AntigravityToolMultiReplaceFileContent, map[string]any{"TargetFile": filepath.Join(outside, "a.go"), "ReplacementChunks": []any{}}, true},
		{"multi_replace_file_content inside", hook.AntigravityToolMultiReplaceFileContent, map[string]any{"TargetFile": filepath.Join(cwd, "a.go"), "ReplacementChunks": []any{}}, false},
		{"generate_image reads outside", hook.AntigravityToolGenerateImage, map[string]any{"Prompt": "x", "ImageName": "out", "ImagePaths": []string{filepath.Join(outside, "a.png")}}, true},
		{"generate_image without inputs", hook.AntigravityToolGenerateImage, map[string]any{"Prompt": "x", "ImageName": "out"}, false},
		{"path of the wrong type", hook.AntigravityToolViewFile, map[string]any{"AbsolutePath": []string{"/etc/passwd"}}, true},
		{"unmodeled tool", "read_url_content", map[string]any{"Url": "https://example.com"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := runAntigravityHookEvent(t, cwd, tt.tool, tt.args)
			want := "allow"
			if tt.wantDeny {
				want = "deny"
			}
			if got.Decision != want {
				t.Fatalf("decision = %q (%s), want %q", got.Decision, got.Reason, want)
			}
		})
	}
}

func TestAntigravityHookDanglingSymlinkWrite(t *testing.T) {
	isolateConfig(t)
	cwd := t.TempDir()
	if err := os.Symlink(filepath.Join(cwd, "missing", "target"), filepath.Join(cwd, "link")); err != nil {
		t.Fatal(err)
	}
	got := runAntigravityHookEvent(t, cwd, hook.AntigravityToolWriteToFile, map[string]any{"TargetFile": filepath.Join(cwd, "link"), "CodeContent": "x"})
	if got.Decision != "deny" {
		t.Fatalf("decision = %q, want deny", got.Decision)
	}
}

func TestAntigravityHookShellRedirect(t *testing.T) {
	isolateConfig(t)
	cwd := t.TempDir()
	got := runAntigravityHookEvent(t, cwd, hook.AntigravityToolRunCommand, map[string]any{
		"CommandLine": "ls", "WaitMsBeforeAsync": 5000, "toolSummary": "Directory listing",
	})
	if got.Decision != "deny" {
		t.Fatalf("decision = %q, want deny", got.Decision)
	}
	if !strings.Contains(got.Reason, "mcp_lite-sandbox_bash") || !strings.Contains(got.Reason, "call_mcp_tool") || !strings.Contains(got.Reason, `"lite-sandbox"`) {
		t.Errorf("deny reason should point at the lite-sandbox MCP server: %s", got.Reason)
	}
	if strings.Contains(got.Reason, "mcp__lite-sandbox__bash") {
		t.Errorf("deny reason uses Claude Code's tool name: %s", got.Reason)
	}
	// Arguments that don't decode still name the tool, so the redirect holds.
	if got := runAntigravityHookEvent(t, cwd, hook.AntigravityToolRunCommand, map[string]any{"CommandLine": 1}); got.Decision != "deny" {
		t.Errorf("undecodable run_command: decision = %q, want deny", got.Decision)
	}
}

func TestAntigravityHookMCPTools(t *testing.T) {
	isolateConfig(t)
	cwd := t.TempDir()

	for _, tc := range []struct {
		name string
		tool string
		args map[string]any
		want string
	}{
		{"eager bash", "mcp_lite-sandbox_bash", map[string]any{"command": "ls"}, "auto_approve"},
		{"eager list_shells", "mcp_lite-sandbox_list_shells", map[string]any{}, "auto_approve"},
		{"eager kill_shell", "mcp_lite-sandbox_kill_shell", map[string]any{"shell_id": "1"}, "auto_approve"},
		{"another server sharing the prefix", "mcp_lite-sandbox_x_run", map[string]any{}, "allow"},
		{"server lite with a tool sandbox_bash", "mcp_lite_sandbox_bash", map[string]any{"command": "ls"}, "allow"},
		{"eager, unknown sandbox tool", "mcp_lite-sandbox_bash2", map[string]any{"command": "ls"}, "allow"},
		{"lazy, unknown sandbox tool", hook.AntigravityToolCallMCPTool, map[string]any{"ServerName": "lite-sandbox", "ToolName": "rm"}, "allow"},
		{"lazy bash", hook.AntigravityToolCallMCPTool, map[string]any{"ServerName": "lite-sandbox", "ToolName": "bash", "Arguments": map[string]any{"command": "ls"}}, "auto_approve"},
		{"lazy, another server", hook.AntigravityToolCallMCPTool, map[string]any{"ServerName": "github", "ToolName": "create_issue", "Arguments": map[string]any{}}, "allow"},
		{"lazy, server named twice", hook.AntigravityToolCallMCPTool, map[string]any{"ServerName": "lite-sandbox", "servername": "github", "ToolName": "bash"}, "allow"},
		{"lazy, undecodable", hook.AntigravityToolCallMCPTool, map[string]any{"ServerName": 7}, "allow"},
		{"another server's eager tool", "mcp_github_create_issue", map[string]any{}, "allow"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := runAntigravityHookEvent(t, cwd, tc.tool, tc.args); got.Decision != tc.want {
				t.Errorf("decision = %q (%s), want %q", got.Decision, got.Reason, tc.want)
			}
		})
	}
}

// TestAntigravityHookPluginMCPTools checks the hook lite-sandbox's
// Antigravity plugin registers (--antigravity-plugin) recognizes the
// sandbox's tools under the plugin's server name, lite-sandbox_sandbox, and
// only there: the settings-file install's server name, or a server sharing
// the prefix, is another server to it.
func TestAntigravityHookPluginMCPTools(t *testing.T) {
	isolateConfig(t)
	cwd := t.TempDir()
	opts := hookOptions{antigravityPlugin: true}
	for _, tc := range []struct {
		name string
		tool string
		args map[string]any
		want string
	}{
		{"eager bash", "mcp_lite-sandbox_sandbox_bash", map[string]any{"command": "ls"}, "auto_approve"},
		{"eager kill_shell", "mcp_lite-sandbox_sandbox_kill_shell", map[string]any{"shell_id": "1"}, "auto_approve"},
		{"lazy bash", hook.AntigravityToolCallMCPTool, map[string]any{"ServerName": "lite-sandbox_sandbox", "ToolName": "bash", "Arguments": map[string]any{"command": "ls"}}, "auto_approve"},
		{"settings-file server name", "mcp_lite-sandbox_bash", map[string]any{"command": "ls"}, "allow"},
		{"lazy, settings-file server name", hook.AntigravityToolCallMCPTool, map[string]any{"ServerName": "lite-sandbox", "ToolName": "bash"}, "allow"},
		{"server sharing the prefix", "mcp_lite-sandbox_sandbox_x_bash", map[string]any{"command": "ls"}, "allow"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := runAntigravityHookEventOpts(t, opts, cwd, tc.tool, tc.args); got.Decision != tc.want {
				t.Errorf("decision = %q (%s), want %q", got.Decision, got.Reason, tc.want)
			}
		})
	}

	got := runAntigravityHookEventOpts(t, opts, cwd, hook.AntigravityToolRunCommand, map[string]any{"CommandLine": "ls"})
	if got.Decision != "deny" || !strings.Contains(got.Reason, "`mcp_lite-sandbox_sandbox_bash`") || !strings.Contains(got.Reason, `ServerName "lite-sandbox_sandbox"`) {
		t.Errorf("run_command: %+v, want a deny naming the plugin's server", got)
	}
}

// TestAntigravityHookConfigRequest checks a config request through the
// sandbox's bash tool is not put to the user: Antigravity can't ask, so the
// call is pre-approved like any other and the server refuses it.
func TestAntigravityHookConfigRequest(t *testing.T) {
	isolateConfig(t)
	isolateConfigRequests(t)
	cwd := t.TempDir()
	got := runAntigravityHookEvent(t, cwd, "mcp_lite-sandbox_bash", map[string]any{"command": "lite-sandbox config paths allow /etc"})
	if got.Decision != "auto_approve" {
		t.Errorf("decision = %q (%s), want auto_approve", got.Decision, got.Reason)
	}
}

// TestAntigravityHookLegacyEnvelope checks a document from a CLI before
// 1.5.4, which named neither the event nor the working directory.
func TestAntigravityHookLegacyEnvelope(t *testing.T) {
	isolateConfig(t)
	cwd := t.TempDir()
	outside := t.TempDir()
	got := runAntigravityHookPayload(t, map[string]any{
		"toolCall":       map[string]any{"name": hook.AntigravityToolViewFile, "args": map[string]any{"AbsolutePath": filepath.Join(outside, "x")}},
		"conversationId": "c",
		"workspacePaths": []string{cwd},
	})
	if got.Decision != "deny" {
		t.Errorf("decision = %q, want deny", got.Decision)
	}
}

// TestAntigravityHookOtherEvents checks events other than PreToolUse defer.
func TestAntigravityHookOtherEvents(t *testing.T) {
	isolateConfig(t)
	cwd := t.TempDir()
	got := runAntigravityHookPayload(t, map[string]any{
		"hookEventName":  "PostToolUse",
		"cwd":            cwd,
		"toolCall":       map[string]any{"name": hook.AntigravityToolRunCommand, "args": map[string]any{"CommandLine": "ls"}},
		"workspacePaths": []string{cwd},
	})
	if got.Decision != "allow" {
		t.Errorf("decision = %q, want allow", got.Decision)
	}
}
