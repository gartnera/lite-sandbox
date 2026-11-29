package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2"
	"mvdan.cc/sh/v3/syntax"

	"github.com/gartnera/lite-sandbox/config"
	"github.com/gartnera/lite-sandbox/internal/hook"
	"github.com/gartnera/lite-sandbox/internal/version"
)

// grokServerName is the name lite-sandbox is registered under in Grok Build's
// config.toml ([mcp_servers.<grokServerName>]). Grok names MCP tools
// `<server>__<tool>`, so the sandbox's bash tool is lite-sandbox__bash.
const grokServerName = "lite-sandbox"

// grokUseToolHint tells the model how to reach the sandbox's bash tool. Grok
// does not list MCP tools directly: the model finds them with search_tool and
// calls them through use_tool with the qualified name.
const grokUseToolHint = "run it with the `lite-sandbox__bash` MCP tool: call `use_tool` with " +
	"`tool_name` \"lite-sandbox__bash\" and `tool_input` {\"command\": \"<the command>\"} " +
	"(add \"run_in_background\": true for long-running commands: the result names a file their output " +
	"is written to, and `lite-sandbox__list_shells` and `lite-sandbox__kill_shell` manage background shells)."

// grokRedirectHint is the short form of grokUseToolHint for the hook's deny
// reason, which Grok clips to 256 characters.
const grokRedirectHint = "Instead call use_tool with tool_name \"lite-sandbox__bash\" and tool_input {\"command\": \"<command>\"}."

// grokDirective is written to ~/.grok/rules/lite-sandbox.md, a rules file Grok
// loads into every session regardless of project or folder trust.
const grokDirective = "# lite-sandbox\n\n" +
	"For every shell command, " + grokUseToolHint + " " +
	"The built-in shell tools (`run_terminal_command`, `monitor`) are blocked and will not run. " +
	"The sandboxed tool is pre-approved and runs commands through lite-sandbox's AST validation " +
	"and filesystem path boundaries. The built-in file tools (`read_file`, `grep`, `list_dir`, " +
	"`search_replace`, `write`, ...) are confined to the same paths: reads and edits outside " +
	"the project are denied.\n"

// grokHookTimeoutSec is the timeout on the registered hook. Grok defaults
// PreToolUse hooks to 5 seconds and fails open on a timeout, so a boundary
// check that runs git or runtime detection on a cold cache must not be cut
// short.
const grokHookTimeoutSec = 30

// The permission rules live in a marker-delimited block appended to
// config.toml, like the Codex hook block: reconciling removes the old block and
// appends a fresh one, leaving the user's content untouched. The rules are
// written as [[permission.rules]] tables, which extend a [permission] table
// the user already has instead of redefining it.
const (
	grokPermissionBlockStart = "# >>> lite-sandbox permissions (managed by `lite-sandbox install grok`) — do not edit inside >>>"
	grokPermissionBlockEnd   = "# <<< lite-sandbox permissions (managed by `lite-sandbox install grok`) <<<"
)

// lite-sandbox's Grok Build plugin, which `install grok` writes by default:
// a plugin directory named grokPluginName under Grok's user plugins
// directory ($GROK_HOME/plugins), whose plugins Grok trusts automatically
// but loads only once enabled, so the install also lists it in
// [plugins].enabled in config.toml. A [plugins].disabled entry (what
// `grok plugin disable` writes) wins over that, and a reinstall leaves it.
// Grok doesn't qualify a plugin's MCP server names, so the plugin's server
// is grokServerName, under the same tool names as the settings-file
// install's.
const grokPluginName = "lite-sandbox"

// grokHome returns Grok Build's configuration directory: $GROK_HOME when set,
// otherwise ~/.grok (config.GrokHome, shared with the built-in deny lists).
func grokHome() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil && os.Getenv("GROK_HOME") == "" {
		return "", fmt.Errorf("failed to get home directory: %w", err)
	}
	return config.GrokHome(home), nil
}

func detectGrok() bool {
	if cliOnPath("grok") {
		return true
	}
	dir, err := grokHome()
	return err == nil && dirExists(dir)
}

// grokPlan is what the install flags resolve to for Grok.
type grokPlan struct {
	// configMCP registers the MCP server, auto-allows its tools, and writes the
	// usage directive. Off in --bash-ast-hook-mode.
	configMCP bool
	// validateBash AST-checks the built-in shell in the hook instead of
	// redirecting it (--bash-ast-hook-mode).
	validateBash bool
	// denyShell adds a permission rule denying the built-in shell, a backstop
	// for the hook: Grok fails open when a hook crashes or times out, but a
	// deny rule always holds. Off when the hook validates the shell in place.
	denyShell   bool
	hookCommand string
}

func grokInstallPlan(binPath string) (grokPlan, error) {
	p := grokPlan{
		configMCP:    !installBashASTHookMode,
		validateBash: installBashASTHookMode,
		denyShell:    !installBashASTHookMode,
	}
	// Grok runs a hook command with a space in it through `sh -c`, and refuses
	// to run one mentioning a $VAR it cannot resolve. A hook that cannot run
	// fails open, leaving the file tools unguarded, so the binary path is
	// shell-quoted and a path containing $ is rejected outright.
	if strings.Contains(binPath, "$") {
		return p, fmt.Errorf("the lite-sandbox binary path %q contains $, which Grok treats as a variable in hook commands; install the binary elsewhere", binPath)
	}
	quoted, err := syntax.Quote(binPath, syntax.LangPOSIX)
	if err != nil {
		return p, fmt.Errorf("cannot quote binary path %q for the Grok hook: %w", binPath, err)
	}
	p.hookCommand = quoted + " hook"
	if p.validateBash {
		p.hookCommand += " --validate-bash"
	}
	return p, nil
}

// grokHookGroups is lite-sandbox's PreToolUse hook registration, in its hook
// file or its plugin's hooks/hooks.json: command on every tool the hook
// governs, with a timeout that keeps Grok from cutting it short.
func grokHookGroups(command string) map[string]any {
	return map[string]any{
		"PreToolUse": []any{
			map[string]any{
				"matcher": hook.GrokHookMatcher,
				"hooks": []any{
					map[string]any{
						"type":    "command",
						"command": command,
						"timeout": grokHookTimeoutSec,
					},
				},
			},
		},
	}
}

// grokPlugin renders lite-sandbox's Grok Build plugin for the binary at
// binPath and the plan: the MCP server (unless --bash-ast-hook-mode) and the
// PreToolUse hook. A plugin can carry neither permission rules nor rules
// files, so those stay in config.toml and rules/.
func grokPlugin(binPath string, p grokPlan) (agentPluginDir, error) {
	plugin := agentPluginDir{
		name:     grokPluginName,
		manifest: filepath.Join(".grok-plugin", "plugin.json"),
		files:    map[string][]byte{},
	}
	description := "Run every shell command through lite-sandbox's sandboxed bash tool: adds the MCP server, " +
		"redirects the built-in shell tools, and confines the built-in file tools to lite-sandbox's paths."
	if p.validateBash {
		description = "Keep Grok's built-in shell with lite-sandbox's AST check in front of it, and confine " +
			"the built-in file tools to lite-sandbox's paths. Static check only, no OS sandbox."
	}
	manifest, err := marshalPluginJSON(map[string]any{
		"name":        grokPluginName,
		"version":     version.Version(),
		"description": description,
		"homepage":    "https://github.com/gartnera/lite-sandbox",
	})
	if err != nil {
		return plugin, err
	}
	plugin.files[plugin.manifest] = manifest
	if p.configMCP {
		mcp, err := marshalPluginJSON(map[string]any{"mcpServers": map[string]any{
			grokServerName: map[string]any{"command": binPath, "args": []string{"serve-mcp"}},
		}})
		if err != nil {
			return plugin, err
		}
		plugin.files[".mcp.json"] = mcp
	}
	hooks, err := marshalPluginJSON(map[string]any{"hooks": grokHookGroups(p.hookCommand)})
	if err != nil {
		return plugin, err
	}
	plugin.files[filepath.Join("hooks", "hooks.json")] = hooks
	return plugin, nil
}

// runInstallGrok configures Grok Build (xAI's `grok` CLI). Grok's PreToolUse
// protocol is Claude-compatible, so the same `lite-sandbox hook` governs it;
// only the tool names differ, and the hook knows Grok's. Unlike Claude Code,
// the file tools are always governed — --with-tool-hook is implied — because
// Grok's read_file, grep and list_dir otherwise run without a prompt anywhere
// on disk.
//
// By default it writes lite-sandbox's plugin (grokPlugin) to
// ~/.grok/plugins/lite-sandbox, carrying the MCP server and the PreToolUse
// hook, and enables it in config.toml's [plugins]. With --plugin=false it
// writes those into Grok's own config instead: the MCP server in
// config.toml, and the hook in ~/.grok/hooks/lite-sandbox.json (hooks there
// are always trusted, unlike project hooks). Each mode removes what the
// other wrote, so Grok never loads both. Either way:
//
//   - config.toml gets a permission rule auto-allowing the MCP server's tools
//     (a hook "allow" does not skip Grok's approval prompt) and, in the
//     default mode, one denying the built-in shell. A plugin can't carry
//     permission rules.
//   - ~/.grok/rules/lite-sandbox.md gets the usage directive. A plugin can't
//     carry rules, and Grok doesn't add a SessionStart hook's context.
//
// The hook redirects the built-in shell (or AST-checks it, in
// --bash-ast-hook-mode) and confines the file tools to the sandbox's paths.
// All paths honor GROK_HOME.
func runInstallGrok(binPath string) error {
	grokDir, err := grokHome()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(grokDir, 0755); err != nil {
		return fmt.Errorf("failed to create %s: %w", grokDir, err)
	}
	configPath := filepath.Join(grokDir, "config.toml")
	hookPath := filepath.Join(grokDir, "hooks", "lite-sandbox.json")
	rulesPath := filepath.Join(grokDir, "rules", "lite-sandbox.md")
	pluginsDir := filepath.Join(grokDir, "plugins")
	plan, err := grokInstallPlan(binPath)
	if err != nil {
		return err
	}
	plugin, err := grokPlugin(binPath, plan)
	if err != nil {
		return err
	}
	// Check the plugin directory first, so one that isn't ours stops the
	// plugin install before any file is edited.
	if _, err := checkPluginDir(pluginsDir, plugin); err != nil && installPlugin {
		return err
	}

	if installPlugin {
		// 1. The plugin: MCP server and hook. It's enabled first: a
		// [plugins] table that can't be rewritten stops the install before
		// the settings-file install's hook is removed, which would leave
		// Grok with no hook at all.
		enabled, err := setGrokPluginEnabled(configPath, true)
		if err != nil {
			return fmt.Errorf("failed to enable the Grok plugin: %w", err)
		}
		if !enabled {
			return fmt.Errorf("cannot enable the lite-sandbox plugin in %s: its [plugins] table can't be rewritten "+
				"(e.g. it is an inline table, or the file doesn't parse); add %s to its enabled list and rerun, "+
				"or install with --plugin=false", configPath, tomlString(grokPluginName))
		}
		// The settings-file install's MCP table would take precedence over
		// the plugin's server of the same name, and its hook file would run
		// the hook twice, so both go.
		if err := removeTOMLTable(configPath, "[mcp_servers."+grokServerName+"]"); err != nil {
			return fmt.Errorf("failed to update %s: %w", configPath, err)
		}
		if err := os.Remove(hookPath); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("failed to remove %s: %w", hookPath, err)
		}
		pluginDir, err := writePluginDir(pluginsDir, plugin)
		if err != nil {
			return fmt.Errorf("failed to write the Grok plugin: %w", err)
		}
		what := "MCP server and PreToolUse hook"
		if !plan.configMCP {
			what = "PreToolUse hook"
		}
		fmt.Printf("✓ Wrote plugin %s to %s (%s) and enabled it in [plugins] in %s\n", plugin.name, pluginDir, what, configPath)
	} else {
		// 1. MCP server.
		if plan.configMCP {
			if err := configureGrokMCPServer(configPath, binPath); err != nil {
				return fmt.Errorf("failed to configure Grok MCP server: %w", err)
			}
			fmt.Printf("✓ Added MCP server to %s\n", configPath)
		} else if err := removeTOMLTable(configPath, "[mcp_servers."+grokServerName+"]"); err != nil {
			return fmt.Errorf("failed to update %s: %w", configPath, err)
		}
		// 1b. PreToolUse hook.
		if err := writeGrokHookFile(hookPath, plan.hookCommand); err != nil {
			return fmt.Errorf("failed to configure Grok hook: %w", err)
		}
		if plan.validateBash {
			fmt.Printf("✓ Registered PreToolUse hook to AST-check the built-in shell (runs unsandboxed) and confine file tools to sandbox paths in %s\n", hookPath)
		} else {
			fmt.Printf("✓ Registered PreToolUse hook to redirect the built-in shell and confine file tools to sandbox paths in %s\n", hookPath)
		}
		removed, err := removePluginDir(pluginsDir, plugin)
		if err != nil {
			fmt.Printf("! Left %s alone: %v\n", filepath.Join(pluginsDir, plugin.name), err)
		}
		if removed {
			if _, err := setGrokPluginEnabled(configPath, false); err != nil {
				return fmt.Errorf("failed to update %s: %w", configPath, err)
			}
			fmt.Printf("✓ Removed the plugin %s an earlier install wrote\n", filepath.Join(pluginsDir, plugin.name))
		}
	}

	// 2. Permission rules.
	written, err := reconcileGrokPermissions(configPath, plan)
	if err != nil {
		return fmt.Errorf("failed to configure Grok permissions: %w", err)
	}
	switch {
	case !written:
		fmt.Printf("! Could not add permission rules to %s: its [permission] section cannot be\n", configPath)
		fmt.Println("  extended with [[permission.rules]] tables (e.g. it sets `rules = [...]` inline).")
		fmt.Println("  Add these rules to it by hand:")
		fmt.Print(indent(grokPermissionRules(plan), "    "))
	case plan.denyShell:
		fmt.Printf("✓ Allowed lite-sandbox MCP tools and denied the built-in shell in %s\n", configPath)
	case plan.configMCP:
		fmt.Printf("✓ Allowed lite-sandbox MCP tools in %s\n", configPath)
	}

	// 3. Usage directive. --bash-ast-hook-mode has no MCP tool to point at, so
	// a directive left by an earlier install is removed instead.
	if plan.configMCP {
		if err := writeFileMkdir(rulesPath, []byte(grokDirective)); err != nil {
			return fmt.Errorf("failed to write %s: %w", rulesPath, err)
		}
		fmt.Printf("✓ Added usage directive to %s\n", rulesPath)
	} else if err := os.Remove(rulesPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to remove %s: %w", rulesPath, err)
	}

	fmt.Println("\n✓ Grok Build installation complete!")
	if installBashASTHookMode {
		fmt.Println("(--bash-ast-hook-mode: MCP server not configured)")
	}
	if installPlugin {
		fmt.Println("Restart Grok for the changes to take effect; `grok inspect` lists the plugin, its hook and its MCP server.")
	} else {
		fmt.Println("Restart Grok for the changes to take effect; /hooks lists the lite-sandbox hook.")
	}
	fmt.Println("Grok also loads Claude Code's hooks, permissions and MCP servers by default; if")
	fmt.Println("Claude Code is configured with a different lite-sandbox mode, both hooks run and")
	fmt.Println("the stricter decision wins.")
	return nil
}

// configureGrokMCPServer registers (or updates) the lite-sandbox MCP server in
// Grok's config.toml, preserving the rest of the file (see upsertTOMLTable).
func configureGrokMCPServer(configPath, binPath string) error {
	header := "[mcp_servers." + grokServerName + "]"
	block := header + "\n" +
		"command = " + tomlString(binPath) + "\n" +
		`args = ["serve-mcp"]` + "\n"
	return upsertTOMLTable(configPath, header, block)
}

// grokPermissionRules renders the plan's permission rules as
// [[permission.rules]] tables, or "" when the plan needs none.
func grokPermissionRules(p grokPlan) string {
	var rules string
	if p.configMCP {
		// Grok's MCP rule patterns glob the qualified server__tool name.
		rules += "[[permission.rules]]\n" +
			`action = "allow"` + "\n" +
			`tool = "mcp"` + "\n" +
			"pattern = " + tomlString(grokMCPToolPrefix+"*") + "\n"
	}
	if p.denyShell {
		if rules != "" {
			rules += "\n"
		}
		// No pattern: every command of the built-in shell.
		rules += "[[permission.rules]]\n" +
			`action = "deny"` + "\n" +
			`tool = "bash"` + "\n"
	}
	return rules
}

// reconcileGrokPermissions makes the managed permission block in config.toml
// match the plan: any prior block is removed and, when the plan has rules, a
// fresh one appended. It reports false (and leaves the file as it was, minus
// any stale block) when appending would make the file invalid TOML — the one
// case being a [permission] section that already defines `rules` as an inline
// array, which [[permission.rules]] tables cannot extend.
func reconcileGrokPermissions(configPath string, p grokPlan) (bool, error) {
	data, err := os.ReadFile(configPath)
	if err != nil && !os.IsNotExist(err) {
		return false, err
	}
	content := stripManagedBlock(string(data), grokPermissionBlockStart, grokPermissionBlockEnd)

	rules := grokPermissionRules(p)
	if rules == "" {
		return true, writeIfChanged(configPath, data, content)
	}
	updated := appendConfigBlock(content, grokPermissionBlockStart+"\n"+rules+grokPermissionBlockEnd+"\n")

	// Only refuse when our block is what breaks the file: a config that was
	// already invalid is Grok's to report, not a reason to skip the rules.
	if tomlValid(updated) || !tomlValid(content) {
		return true, os.WriteFile(configPath, []byte(updated), 0644)
	}
	return false, writeIfChanged(configPath, data, content)
}

func tomlValid(content string) bool {
	var v map[string]any
	return toml.Unmarshal([]byte(content), &v) == nil
}

// writeIfChanged writes content to path unless it equals the original bytes,
// so a no-op reconcile does not create or touch the file.
func writeIfChanged(path string, original []byte, content string) error {
	if string(original) == content {
		return nil
	}
	return os.WriteFile(path, []byte(content), 0644)
}

// writeGrokHookFile writes the hook file lite-sandbox owns in ~/.grok/hooks.
// Grok merges every *.json file in that directory, so owning a whole file
// needs no merging with the user's hooks; reinstalling rewrites it.
func writeGrokHookFile(hookPath, command string) error {
	out, err := marshalPluginJSON(map[string]any{"hooks": grokHookGroups(command)})
	if err != nil {
		return err
	}
	return writeFileMkdir(hookPath, out)
}

// removeTOMLTable removes the table under header from the TOML file at path,
// as upsertTOMLTable wrote it: the header and its run of key = value lines.
// A missing file or table is left as it is.
func removeTOMLTable(path, header string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	lines := strings.Split(string(data), "\n")
	start := slices.IndexFunc(lines, func(ln string) bool { return strings.TrimSpace(ln) == header })
	if start == -1 {
		return nil
	}
	end := len(lines)
	for i := start + 1; i < len(lines); i++ {
		t := strings.TrimSpace(lines[i])
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "[") {
			end = i
			break
		}
	}
	// Drop one blank line the table was separated by, so repeated switches
	// don't accumulate them.
	if end < len(lines) && strings.TrimSpace(lines[end]) == "" && end+1 < len(lines) {
		end++
	}
	out := strings.Join(append(slices.Clone(lines[:start]), lines[end:]...), "\n")
	return writeIfChanged(path, data, out)
}

// setGrokPluginEnabled adds lite-sandbox's plugin to (or, with enable false,
// removes it from) the enabled list of config.toml's [plugins] table, keeping
// the table's other keys. With no [plugins] table, enabling appends one. A
// [plugins] table that isn't a plain [plugins] section (an inline table,
// dotted keys) can't be rewritten in place: it reports false and leaves the
// file alone. The table is rendered afresh, so comments inside it are lost;
// everything outside it is kept as it was.
func setGrokPluginEnabled(configPath string, enable bool) (bool, error) {
	data, err := os.ReadFile(configPath)
	if err != nil && !os.IsNotExist(err) {
		return false, err
	}
	content := string(data)
	var doc map[string]any
	if err := toml.Unmarshal(data, &doc); err != nil {
		// A config that doesn't parse is Grok's to report; enabling the
		// plugin by hand is the user's to do once it's fixed.
		return false, nil
	}
	table, present := doc["plugins"].(map[string]any)
	if _, other := doc["plugins"]; other && !present {
		return false, nil
	}
	var enabled []string
	if present {
		list, ok := table["enabled"].([]any)
		if _, set := table["enabled"]; set && !ok {
			return false, nil
		}
		for _, v := range list {
			name, ok := v.(string)
			if !ok {
				return false, nil
			}
			enabled = append(enabled, name)
		}
	}
	has := slices.Contains(enabled, grokPluginName)
	switch {
	case enable && has, !enable && !has:
		return true, nil
	case enable:
		enabled = append(enabled, grokPluginName)
	default:
		enabled = slices.DeleteFunc(enabled, func(n string) bool { return n == grokPluginName })
	}

	if !present {
		block := "[plugins]\nenabled = [" + tomlString(grokPluginName) + "]\n"
		updated := appendConfigBlock(content, block)
		if !tomlValid(updated) {
			return false, nil
		}
		return true, os.WriteFile(configPath, []byte(updated), 0644)
	}

	lines := strings.Split(content, "\n")
	start := slices.IndexFunc(lines, func(ln string) bool { return strings.TrimSpace(ln) == "[plugins]" })
	if start == -1 {
		return false, nil
	}
	// The table runs to the next table header; blank lines and comments
	// right before that header belong to what follows.
	end := len(lines)
	for i := start + 1; i < len(lines); i++ {
		if strings.HasPrefix(strings.TrimSpace(lines[i]), "[") {
			end = i
			break
		}
	}
	for end > start+1 {
		t := strings.TrimSpace(lines[end-1])
		if t != "" && !strings.HasPrefix(t, "#") {
			break
		}
		end--
	}
	if len(enabled) == 0 {
		delete(table, "enabled")
	} else {
		table["enabled"] = enabled
	}
	body, err := toml.Marshal(table)
	if err != nil {
		return false, err
	}
	rendered := strings.TrimRight("[plugins]\n"+string(body), "\n")
	out := slices.Clone(lines[:start])
	out = append(out, strings.Split(rendered, "\n")...)
	out = append(out, lines[end:]...)
	updated := strings.Join(out, "\n")

	// The rewrite must parse and change nothing but the plugin list.
	var check map[string]any
	if toml.Unmarshal([]byte(updated), &check) != nil {
		return false, nil
	}
	got, _ := check["plugins"].(map[string]any)
	var gotEnabled []string
	if list, ok := got["enabled"].([]any); ok {
		for _, v := range list {
			s, _ := v.(string)
			gotEnabled = append(gotEnabled, s)
		}
	}
	delete(check, "plugins")
	delete(doc, "plugins")
	if !slices.Equal(gotEnabled, enabled) || !tomlDocsEqual(check, doc) {
		return false, nil
	}
	return true, os.WriteFile(configPath, []byte(updated), 0644)
}

// tomlDocsEqual reports whether two decoded TOML documents hold the same
// values.
func tomlDocsEqual(a, b map[string]any) bool {
	ja, errA := json.Marshal(a)
	jb, errB := json.Marshal(b)
	return errA == nil && errB == nil && string(ja) == string(jb)
}

// writeFileMkdir writes data to path, creating its parent directory.
func writeFileMkdir(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0644)
}

// indent prefixes every non-blank line of s with prefix.
func indent(s, prefix string) string {
	var b strings.Builder
	for _, ln := range strings.SplitAfter(s, "\n") {
		if ln != "" && ln != "\n" {
			b.WriteString(prefix)
		}
		b.WriteString(ln)
	}
	return b.String()
}
