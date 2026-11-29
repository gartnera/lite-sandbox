package cmd

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/gartnera/lite-sandbox/internal/hook"
	"github.com/gartnera/lite-sandbox/internal/version"
)

// lite-sandbox sets up Claude Code with plugins of its own by default: `install
// claude` writes them as skills-directory plugins, a directory holding
// .claude-plugin/plugin.json under Claude Code's skills directory
// (~/.claude/skills, or $CLAUDE_CONFIG_DIR/skills), which Claude Code loads in
// place in every session as <name>@skills-dir, with no marketplace. Each can
// be turned on or off in /plugin. The plugins are generated here rather than
// shipped as files, so their hook and MCP server commands name this binary
// by its absolute path, as the settings-file install does.
const (
	// claudePluginCore is the MCP server, the PreToolUse hook that blocks the
	// built-in Bash and Monitor with a redirect and pre-approves the sandbox
	// tools, the plan-mode PermissionRequest hook, the usage directive, and
	// the blocked-command skill: the default install.
	claudePluginCore = "lite-sandbox"
	// claudePluginFileTools confines the built-in file tools to the sandbox's
	// paths: --with-tool-hook's file tool half.
	claudePluginFileTools = "lite-sandbox-file-tools"
	// claudePluginBashAST AST-checks the built-in Bash in place, with no MCP
	// server: --bash-ast-hook-mode.
	claudePluginBashAST = "lite-sandbox-bash-ast"
)

// claudePluginServer is the core plugin's MCP server name. Claude Code names a
// plugin's MCP tools mcp__plugin_<plugin>_<server>__<tool>, so this and
// claudePluginCore make claudePluginMCPToolPrefix.
const claudePluginServer = "sandbox"

// claudePluginSkill is the core plugin's blocked-command skill.
//
//go:embed claude_plugin_skill.md
var claudePluginSkill string

// claudePlugin is one generated plugin: its name, whether it starts enabled
// (its manifest's defaultEnabled, which the user's enabledPlugins setting
// overrides), and its files by path relative to the plugin directory.
type claudePlugin struct {
	name    string
	enabled bool
	files   map[string][]byte
}

// claudePlugins renders all three plugins for the lite-sandbox binary at
// binPath. All three are always written, so each can be turned on in /plugin;
// the options decide which start enabled: the core plugin unless
// --bash-ast-hook-mode (the two are alternatives: with both on, the core
// plugin's deny wins and Bash stays blocked), the AST check in that mode, and
// the file tools with --with-tool-hook.
func claudePlugins(binPath string, o claudeOptions) ([]claudePlugin, error) {
	exe := shellQuotePath(binPath)
	coreCommand := exe + " hook --config-requests --claude-plugin"
	// The file tools hook names the config change a denial calls for; when
	// the setup includes the sandbox's MCP server, it also says the agent can
	// make that change itself as a config request, as the settings-file
	// install's hook does.
	fileToolsCommand := exe + " hook"
	if !o.bashASTHookMode {
		fileToolsCommand = coreCommand
	}
	type hookEntry struct {
		Type      string `json:"type"`
		Command   string `json:"command"`
		OnFailure string `json:"onFailure,omitempty"`
	}
	type hookGroup struct {
		Matcher string      `json:"matcher,omitempty"`
		Hooks   []hookEntry `json:"hooks"`
	}
	group := func(matcher, command string, blockOnFailure bool) []hookGroup {
		e := hookEntry{Type: "command", Command: command}
		if blockOnFailure {
			// The hook is all that stands between the model and the built-in
			// tool: one that can't start, times out, or exits with an
			// unexpected code blocks the call (Claude Code 2.1.295 and later).
			e.OnFailure = "block"
		}
		return []hookGroup{{Matcher: matcher, Hooks: []hookEntry{e}}}
	}

	specs := []struct {
		name, description string
		enabled           bool
		hooks             map[hook.EventName][]hookGroup
		mcp               bool
	}{
		{
			name: claudePluginCore,
			description: "Run every shell command through lite-sandbox's sandboxed bash tool: adds the MCP server, " +
				"blocks the built-in Bash and Monitor tools, pre-approves the sandbox tools (in subagents and plan mode " +
				"too), and puts sandbox config requests to you. Use it or lite-sandbox-bash-ast, not both.",
			enabled: !o.bashASTHookMode,
			hooks: map[hook.EventName][]hookGroup{
				// Blocks Bash and Monitor and allows the sandbox's own tools,
				// asking about config requests.
				hook.EventPreToolUse: group(bashValidateMatcher+"|"+claudePluginMCPToolMatcher, coreCommand, true),
				// Plan mode ignores the PreToolUse allow for MCP tools; this
				// answers the prompt instead (see evaluatePermissionRequest).
				hook.EventPermissionRequest: group(claudePluginMCPToolMatcher, coreCommand, false),
				// The usage directive, since a plugin can't add to CLAUDE.md.
				hook.EventSessionStart:  group("", coreCommand, false),
				hook.EventSubagentStart: group("", coreCommand, false),
			},
			mcp: true,
		},
		{
			name: claudePluginFileTools,
			description: "Confine Claude Code's built-in file tools to lite-sandbox's paths: Read, Glob and Grep to " +
				"the readable paths, Write, Edit and NotebookEdit to the writable ones; writes inside them need no prompt.",
			enabled: o.withToolHook,
			hooks: map[hook.EventName][]hookGroup{
				hook.EventPreToolUse: group(fileToolMatcher, fileToolsCommand, true),
			},
		},
		{
			name: claudePluginBashAST,
			description: "Keep Claude Code's built-in Bash tool with lite-sandbox's AST check in front of it: a command " +
				"that passes runs without a prompt, one that fails is denied. Static check only, no OS sandbox. " +
				"Use it or lite-sandbox, not both.",
			enabled: o.bashASTHookMode,
			hooks: map[hook.EventName][]hookGroup{
				hook.EventPreToolUse: group(bashValidateMatcher, exe+" hook --validate-bash", true),
			},
		},
	}

	marshal := func(v any) ([]byte, error) {
		data, err := json.MarshalIndent(v, "", "  ")
		return append(data, '\n'), err
	}
	var out []claudePlugin
	for _, s := range specs {
		p := claudePlugin{name: s.name, enabled: s.enabled, files: map[string][]byte{}}
		manifest, err := marshal(map[string]any{
			"name":           s.name,
			"version":        version.Version(),
			"description":    s.description,
			"homepage":       "https://github.com/gartnera/lite-sandbox",
			"defaultEnabled": s.enabled,
		})
		if err != nil {
			return nil, err
		}
		p.files[filepath.Join(".claude-plugin", "plugin.json")] = manifest
		hooks, err := marshal(map[string]any{"hooks": s.hooks})
		if err != nil {
			return nil, err
		}
		p.files[filepath.Join("hooks", "hooks.json")] = hooks
		if s.mcp {
			mcp, err := marshal(map[string]any{"mcpServers": map[string]mcpServerConfig{
				claudePluginServer: mcpServerEntry(binPath, o.alwaysLoad),
			}})
			if err != nil {
				return nil, err
			}
			p.files[".mcp.json"] = mcp
			p.files[filepath.Join("skills", "blocked-command", "SKILL.md")] = []byte(claudePluginSkill)
		}
		out = append(out, p)
	}
	return out, nil
}

// claudePluginsDir is where Claude Code finds skills-directory plugins: the
// skills directory of its configuration directory.
func claudePluginsDir(claudeDir string) string {
	return filepath.Join(claudeDir, "skills")
}

// checkClaudePluginDir reports whether dir/<name> can take plugin p: it
// doesn't exist, or holds a copy of p an earlier install wrote. A directory of
// that name that isn't a lite-sandbox plugin, such as a skill of the user's
// own, must be left alone.
func checkClaudePluginDir(dir string, p claudePlugin) (exists bool, err error) {
	pluginDir := filepath.Join(dir, p.name)
	if _, err := os.Lstat(pluginDir); err != nil {
		return false, nil
	}
	var manifest struct {
		Name string `json:"name"`
	}
	data, err := os.ReadFile(filepath.Join(pluginDir, ".claude-plugin", "plugin.json"))
	if err != nil || json.Unmarshal(data, &manifest) != nil || manifest.Name != p.name {
		return true, fmt.Errorf("%s exists and is not a lite-sandbox plugin; move it aside and rerun install", pluginDir)
	}
	return true, nil
}

// writeClaudePlugin writes p into dir/<name>, replacing a copy an earlier
// install wrote (so files a newer version dropped don't linger), and refusing
// to replace anything else (checkClaudePluginDir).
func writeClaudePlugin(dir string, p claudePlugin) (string, error) {
	pluginDir := filepath.Join(dir, p.name)
	exists, err := checkClaudePluginDir(dir, p)
	if err != nil {
		return "", err
	}
	if exists {
		if err := os.RemoveAll(pluginDir); err != nil {
			return "", err
		}
	}
	for rel, data := range p.files {
		path := filepath.Join(pluginDir, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			return "", err
		}
		if err := os.WriteFile(path, data, 0644); err != nil {
			return "", err
		}
	}
	return pluginDir, nil
}

// installClaudePlugins writes the plugins into Claude Code's skills directory
// under claudeDir and reports each.
func installClaudePlugins(claudeDir, binPath string, o claudeOptions) error {
	plugins, err := claudePlugins(binPath, o)
	if err != nil {
		return err
	}
	dir := claudePluginsDir(claudeDir)
	// Check every target first, so a directory that isn't ours stops the
	// install before any plugin is replaced, rather than halfway through.
	for _, p := range plugins {
		if _, err := checkClaudePluginDir(dir, p); err != nil {
			return err
		}
	}
	for _, p := range plugins {
		pluginDir, err := writeClaudePlugin(dir, p)
		if err != nil {
			return err
		}
		state := "off by default"
		if p.enabled {
			state = "on by default"
		}
		fmt.Printf("✓ Wrote plugin %s@skills-dir to %s (%s)\n", p.name, pluginDir, state)
	}
	return nil
}
