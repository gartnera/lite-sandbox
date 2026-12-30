package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/gartnera/lite-sandbox/internal/hook"
	"github.com/gartnera/lite-sandbox/internal/skills"
)

// TestClaudePluginHook checks the hook under lite-sandbox's Claude Code plugin
// (--claude-plugin): it pre-approves the sandbox's MCP tools under the
// plugin's names, but not a lookalike from another plugin or server, and its
// Bash redirect names the plugin's tool.
func TestClaudePluginHook(t *testing.T) {
	isolateConfig(t)
	cwd := t.TempDir()
	opts := hookOptions{configRequests: true, claudePlugin: true}

	for _, tool := range []string{"bash", "kill_shell", "list_shells"} {
		got := evaluate(&hook.Event{ToolName: claudePluginMCPToolPrefix + tool, CWD: cwd}, opts)
		if got == nil || got.HookSpecificOutput.PermissionDecision != hook.DecisionAllow {
			t.Errorf("%s: expected allow, got %+v", tool, got)
		}
	}
	for _, tool := range []string{
		"mcp__plugin_other_sandbox__bash",
		"mcp__plugin_lite-sandbox_other__bash",
		"mcp__plugin_lite-sandbox-extra_sandbox__bash",
		// The plugin's prefix with a tool the server doesn't have: the
		// tools of a server named sandbox_ in the plugin, or of a server
		// named plugin_lite-sandbox_sandbox outside any plugin.
		claudePluginMCPToolPrefix + "_evil",
		claudePluginMCPToolPrefix + "bash2",
	} {
		if got := evaluate(&hook.Event{ToolName: tool, CWD: cwd}, opts); got != nil {
			t.Errorf("%s: expected defer, got %s %q", tool, got.HookSpecificOutput.PermissionDecision, got.HookSpecificOutput.PermissionDecisionReason)
		}
	}

	got := evaluate(&hook.Event{ToolName: hook.ToolBash, CWD: cwd, ToolInput: &hook.BashInput{Command: "ls"}}, opts)
	if got == nil || got.HookSpecificOutput.PermissionDecision != hook.DecisionDeny {
		t.Fatalf("expected Bash to be denied, got %+v", got)
	}
	if reason := got.HookSpecificOutput.PermissionDecisionReason; !strings.Contains(reason, "Use the "+claudePluginMCPToolPrefix+"bash tool") {
		t.Errorf("redirect does not name the plugin's tool: %s", reason)
	}
}

// TestRunHookSessionDirective checks the hook's answer to SessionStart and
// SubagentStart: the usage directives as additional context, naming the
// plugin's tool under --claude-plugin, with the config request directive only
// under --config-requests and the REPL directive always last.
func TestRunHookSessionDirective(t *testing.T) {
	isolateConfig(t)
	run := func(event hook.EventName, opts hookOptions) hook.ContextDecision {
		t.Helper()
		payload, err := json.Marshal(map[string]any{
			"hook_event_name": event,
			"session_id":      "s",
			"cwd":             t.TempDir(),
			"source":          "startup",
			// Claude Code's SessionStart may carry the model, which on a
			// PreToolUse event would mark it as Codex's.
			"model": "claude",
		})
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
		var dec hook.ContextDecision
		if err := json.Unmarshal(out.Bytes(), &dec); err != nil {
			t.Fatalf("output is not a context decision: %v\n%s", err, out.String())
		}
		return dec
	}

	for _, event := range []hook.EventName{hook.EventSessionStart, hook.EventSubagentStart} {
		dec := run(event, hookOptions{configRequests: true, claudePlugin: true})
		if dec.HookSpecificOutput.HookEventName != event {
			t.Errorf("%s: hookEventName = %q", event, dec.HookSpecificOutput.HookEventName)
		}
		tool := claudePluginMCPToolPrefix + "bash"
		want := strings.Join([]string{claudeDirectivesFor(tool)[0], claudePluginConfigRequestDirective(tool), claudeREPLDirective(tool)}, "\n\n")
		if got := dec.HookSpecificOutput.AdditionalContext; got != want {
			t.Errorf("%s: additionalContext = %q, want %q", event, got, want)
		}
	}

	dec := run(hook.EventSessionStart, hookOptions{})
	if got, want := dec.HookSpecificOutput.AdditionalContext, claudeDirectives[0]+"\n\n"+claudeREPLDirective(mcpToolPrefix+"bash"); got != want {
		t.Errorf("without --config-requests: additionalContext = %q, want %q", got, want)
	}
}

// TestClaudePlugins checks the generated plugins: which start enabled for
// each install mode, their hook matchers and commands (the binary by its
// shell-quoted absolute path), and the core plugin's MCP server, named so its
// tools match claudePluginMCPToolPrefix.
func TestClaudePlugins(t *testing.T) {
	const bin = "/opt/my tools/lite-sandbox"
	exe := shellQuotePath(bin)
	core := exe + " hook --config-requests --claude-plugin"

	type entry struct{ event, matcher, command, onFailure string }
	hooksOf := func(t *testing.T, p claudePlugin) []entry {
		t.Helper()
		var f struct {
			Hooks map[string][]struct {
				Matcher string `json:"matcher"`
				Hooks   []struct {
					Type      string `json:"type"`
					Command   string `json:"command"`
					OnFailure string `json:"onFailure"`
				} `json:"hooks"`
			} `json:"hooks"`
		}
		if err := json.Unmarshal(p.files[filepath.Join("hooks", "hooks.json")], &f); err != nil {
			t.Fatalf("%s hooks.json: %v", p.name, err)
		}
		var out []entry
		for event, groups := range f.Hooks {
			for _, g := range groups {
				for _, h := range g.Hooks {
					if h.Type != "command" {
						t.Errorf("%s %s: hook type %q", p.name, event, h.Type)
					}
					out = append(out, entry{event, g.Matcher, h.Command, h.OnFailure})
				}
			}
		}
		slices.SortFunc(out, func(a, b entry) int { return strings.Compare(a.event, b.event) })
		return out
	}
	wantHooks := map[string][]entry{
		claudePluginCore: {
			{string(hook.EventPermissionRequest), claudePluginMCPToolMatcher, core, ""},
			{string(hook.EventPreToolUse), "Bash|Monitor|" + claudePluginMCPToolMatcher, core, "block"},
			{string(hook.EventSessionStart), "", core, ""},
			{string(hook.EventSubagentStart), "", core, ""},
		},
		// With the MCP server, the file tools hook's denials say the agent
		// can make the config change itself.
		claudePluginFileTools: {
			{string(hook.EventPreToolUse), "Read|Edit|Write|NotebookEdit|Glob|Grep", core, "block"},
		},
		claudePluginBashAST: {
			{string(hook.EventPreToolUse), "Bash|Monitor", exe + " hook --validate-bash", "block"},
		},
	}

	for _, tc := range []struct {
		name    string
		opts    claudeOptions
		enabled []string
	}{
		{"default", claudeOptions{alwaysLoad: true}, []string{claudePluginCore}},
		{"with-tool-hook", claudeOptions{withToolHook: true, alwaysLoad: true}, []string{claudePluginCore, claudePluginFileTools}},
		{"bash-ast-hook-mode", claudeOptions{bashASTHookMode: true}, []string{claudePluginBashAST}},
		{"both", claudeOptions{bashASTHookMode: true, withToolHook: true}, []string{claudePluginFileTools, claudePluginBashAST}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plugins, err := claudePlugins(bin, tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			var names, enabled []string
			for _, p := range plugins {
				names = append(names, p.name)
				var manifest struct {
					Name           string `json:"name"`
					DefaultEnabled bool   `json:"defaultEnabled"`
				}
				if err := json.Unmarshal(p.files[filepath.Join(".claude-plugin", "plugin.json")], &manifest); err != nil {
					t.Fatalf("%s plugin.json: %v", p.name, err)
				}
				if manifest.Name != p.name || manifest.DefaultEnabled != p.enabled {
					t.Errorf("%s manifest = %+v, want name %s defaultEnabled %v", p.name, manifest, p.name, p.enabled)
				}
				if p.enabled {
					enabled = append(enabled, p.name)
				}
				want := wantHooks[p.name]
				if p.name == claudePluginFileTools && tc.opts.bashASTHookMode {
					// No MCP server to make config requests with.
					want = []entry{{string(hook.EventPreToolUse), "Read|Edit|Write|NotebookEdit|Glob|Grep", exe + " hook", "block"}}
				}
				if got := hooksOf(t, p); !slices.Equal(got, want) {
					t.Errorf("%s hooks:\n got %+v\nwant %+v", p.name, got, want)
				}
			}
			if want := []string{claudePluginCore, claudePluginFileTools, claudePluginBashAST}; !slices.Equal(names, want) {
				t.Errorf("plugins = %v, want all of %v", names, want)
			}
			if !slices.Equal(enabled, tc.enabled) {
				t.Errorf("enabled = %v, want %v", enabled, tc.enabled)
			}

			var mcp struct {
				MCPServers map[string]mcpServerConfig `json:"mcpServers"`
			}
			if err := json.Unmarshal(plugins[0].files[".mcp.json"], &mcp); err != nil {
				t.Fatal(err)
			}
			want := mcpServerEntry(bin, tc.opts.alwaysLoad)
			if server := mcp.MCPServers[claudePluginServer]; len(mcp.MCPServers) != 1 || server.Command != want.Command ||
				!slices.Equal(server.Args, want.Args) || server.AlwaysLoad != want.AlwaysLoad {
				t.Errorf("MCP servers = %+v, want %s: %+v", mcp.MCPServers, claudePluginServer, want)
			}
			for rel, want := range claudePluginSkills() {
				if got := plugins[0].files[rel]; string(got) != string(want) {
					t.Errorf("the core plugin's %s = %q, want %q", rel, got, want)
				}
			}
			stub := string(plugins[0].files[filepath.Join("skills", skills.SandboxGuide, "SKILL.md")])
			if !strings.Contains(stub, "name: "+skills.SandboxGuide+"\n") ||
				!strings.Contains(stub, "`"+claudePluginMCPToolPrefix+"bash`") ||
				!strings.Contains(stub, "lite-sandbox skills "+skills.SandboxGuide) {
				t.Errorf("the core plugin's skill stub does not have the agent load the skill: %q", stub)
			}
			for _, p := range plugins[1:] {
				if _, ok := p.files[".mcp.json"]; ok {
					t.Errorf("%s declares an MCP server", p.name)
				}
			}
		})
	}
	if want := "mcp__plugin_" + claudePluginCore + "_" + claudePluginServer + "__"; claudePluginMCPToolPrefix != want {
		t.Errorf("claudePluginMCPToolPrefix = %q, want %q", claudePluginMCPToolPrefix, want)
	}
	if hookToolMatcher != "Bash|Monitor|Read|Edit|Write|NotebookEdit|Glob|Grep|apply_patch" {
		t.Errorf("hookToolMatcher = %q", hookToolMatcher)
	}
}

// TestInstallClaudePlugins checks that installing writes the plugins into the
// skills directory, that a reinstall replaces them (dropping files an earlier
// version wrote), and that a directory of the same name that isn't a
// lite-sandbox plugin is left alone.
func TestInstallClaudePlugins(t *testing.T) {
	claudeDir := t.TempDir()
	opts := claudeOptions{alwaysLoad: true}
	if err := installClaudePlugins(claudeDir, "/usr/local/bin/lite-sandbox", opts); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(claudeDir, "skills", claudePluginCore)
	for _, rel := range []string{".claude-plugin/plugin.json", ".mcp.json", "hooks/hooks.json", "skills/sandbox-guide/SKILL.md"} {
		if _, err := os.Stat(filepath.Join(dir, rel)); err != nil {
			t.Errorf("missing %s: %v", rel, err)
		}
	}

	stale := filepath.Join(dir, "stale.txt")
	if err := os.WriteFile(stale, nil, 0644); err != nil {
		t.Fatal(err)
	}
	if err := installClaudePlugins(claudeDir, "/usr/local/bin/lite-sandbox", opts); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); err == nil {
		t.Error("reinstall kept a file the plugin no longer has")
	}

	foreign := filepath.Join(t.TempDir(), "skills", claudePluginFileTools)
	if err := os.MkdirAll(foreign, 0755); err != nil {
		t.Fatal(err)
	}
	mine := filepath.Join(foreign, "SKILL.md")
	if err := os.WriteFile(mine, []byte("mine"), 0644); err != nil {
		t.Fatal(err)
	}
	err := installClaudePlugins(filepath.Dir(filepath.Dir(foreign)), "/usr/local/bin/lite-sandbox", opts)
	if err == nil || !strings.Contains(err.Error(), "not a lite-sandbox plugin") {
		t.Errorf("expected a refusal to replace another directory, got %v", err)
	}
	if data, err := os.ReadFile(mine); err != nil || string(data) != "mine" {
		t.Errorf("the other directory was changed: %q, %v", data, err)
	}
	// The refusal came before anything was written: the plugin that sorts
	// ahead of the other directory wasn't installed either.
	if _, err := os.Stat(filepath.Join(filepath.Dir(foreign), claudePluginCore)); err == nil {
		t.Error("install wrote a plugin before refusing to replace the other directory")
	}
}
