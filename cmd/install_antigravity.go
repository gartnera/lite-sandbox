package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/gartnera/lite-sandbox/config"
	"github.com/gartnera/lite-sandbox/internal/hook"
	"github.com/gartnera/lite-sandbox/internal/version"
)

// antigravityServerName is the name the settings-file install
// (--plugin=false) registers lite-sandbox under in Antigravity's
// mcp_config.json. Antigravity reaches a lazily loaded MCP tool through
// call_mcp_tool (ServerName, ToolName, Arguments) and declares an eagerly
// loaded one to the model as mcp_<server>_<tool>.
const antigravityServerName = hook.AntigravityMCPServerName

// lite-sandbox's Antigravity plugin, which `install agy` writes by default:
// a plugin directory named antigravityPluginName under Antigravity's global
// plugins directory (~/.gemini/config/plugins), which Antigravity loads in
// every session, enabled unless the user turns it off (`agy plugin disable`,
// recorded in ~/.gemini/config/config.json, so a reinstall keeps it).
// Antigravity names a plugin's MCP server <plugin>_<server key>, so the
// server key antigravityPluginServerKey makes the server
// hook.AntigravityPluginMCPServerName (lite-sandbox_sandbox), the same
// <plugin>, <server> pair as the Claude Code plugin's.
const (
	antigravityPluginName      = "lite-sandbox"
	antigravityPluginServerKey = "sandbox"
)

// antigravityHookName is the key lite-sandbox owns in hooks.json, the global
// one or its plugin's, which maps hook names to their event configuration.
const antigravityHookName = "lite-sandbox"

// antigravityHookTimeoutSec is the timeout on the registered hook (the
// Antigravity default, made explicit): a boundary check that runs git or
// runtime detection on a cold cache must not be cut short.
const antigravityHookTimeoutSec = 30

// Antigravity's permission rules (settings.json permissions.allow / deny):
// the sandbox's MCP tools are allowed without a prompt, and every command of
// the built-in run_command tool is denied, a backstop that holds even when
// the hook doesn't answer. A plugin can't add permission rules, so the
// plugin install writes them too, allowing the plugin's server.
const antigravityDenyShellRule = "command(*)"

// antigravityAllowMCPRule allows the sandbox's MCP tools served as server.
func antigravityAllowMCPRule(server string) string { return "mcp(" + server + "/*)" }

// antigravityRedirectHint tells the model how to reach the sandbox's bash
// tool, served as server, from a run_command denial.
func antigravityRedirectHint(server string) string {
	return "Use the `bash` tool of the `" + server + "` MCP server instead: `" +
		hook.AntigravityEagerMCPToolName(server, "bash") + "` with {\"command\": \"<the command>\"}, " +
		"or, if it isn't loaded, `call_mcp_tool` with ServerName \"" + server + "\", ToolName \"bash\" " +
		"and Arguments {\"command\": \"<the command>\"}."
}

// antigravityDirective is the usage directive for the sandbox's MCP server
// served as server: a global rule, ~/.gemini/config/rules/lite-sandbox.md, or
// the plugin's rules/lite-sandbox.md, which Antigravity loads into every
// session. A rule file must open with YAML frontmatter declaring a trigger,
// or Antigravity drops it.
func antigravityDirective(server string) string {
	return "---\n" +
		"trigger: always_on\n" +
		"description: \"Run every shell command through the lite-sandbox MCP server's bash tool.\"\n" +
		"---\n\n" +
		"# lite-sandbox\n\n" +
		"For every shell command, use the `bash` tool of the `" + server + "` MCP server (`" +
		hook.AntigravityEagerMCPToolName(server, "bash") + "`, " +
		"or through `call_mcp_tool` with ServerName \"" + server + "\" and ToolName \"bash\"), passing " +
		"{\"command\": \"<the command>\"}. Add \"run_in_background\": true for long-running commands: the " +
		"result names a file their output is written to, and the server's `list_shells` and `kill_shell` " +
		"tools manage background shells. The built-in `run_command` tool is blocked and will not run. " +
		"The sandboxed tool is pre-approved and runs commands through lite-sandbox's AST validation and " +
		"filesystem path boundaries. The built-in file tools (`read_file`, `write_file`, `edit_file`) are " +
		"confined to the same paths: reads and edits outside the project are denied.\n"
}

// antigravityPaths are the files `install agy` edits.
type antigravityPaths struct {
	configDir string // ~/.gemini/config, shared by the Antigravity App, IDE and CLI
	plugins   string // <configDir>/plugins, the global plugins directory
	mcpConfig string // <configDir>/mcp_config.json
	hooks     string // <configDir>/hooks.json
	rules     string // <configDir>/rules/lite-sandbox.md
	settings  string // ~/.gemini/antigravity-cli/settings.json (the CLI's own)
}

func resolveAntigravityPaths() (antigravityPaths, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return antigravityPaths{}, fmt.Errorf("failed to get home directory: %w", err)
	}
	cfg := config.AntigravityConfigDir(home)
	return antigravityPaths{
		configDir: cfg,
		plugins:   filepath.Join(cfg, "plugins"),
		mcpConfig: filepath.Join(cfg, "mcp_config.json"),
		hooks:     filepath.Join(cfg, "hooks.json"),
		rules:     filepath.Join(cfg, "rules", "lite-sandbox.md"),
		settings:  filepath.Join(config.AntigravityCLIDir(home), "settings.json"),
	}, nil
}

// detectAntigravity reports whether Antigravity CLI is installed: its `agy`
// binary is on PATH or its data directory (~/.gemini/antigravity-cli) exists.
// ~/.gemini alone doesn't count: Gemini CLI uses it too.
func detectAntigravity() bool {
	if cliOnPath("agy") {
		return true
	}
	home, err := os.UserHomeDir()
	return err == nil && dirExists(config.AntigravityCLIDir(home))
}

// antigravityHookEntry is lite-sandbox's hooks.json entry: a PreToolUse hook
// running command on every tool the hook governs, with the sandbox's MCP
// tools named as served by server.
func antigravityHookEntry(server, command string) map[string]any {
	return map[string]any{
		"PreToolUse": []any{
			map[string]any{
				"matcher": hook.AntigravityHookMatcher(server),
				"hooks": []any{
					map[string]any{
						"type":    "command",
						"command": command,
						"timeout": antigravityHookTimeoutSec,
					},
				},
			},
		},
	}
}

// antigravityPlugin renders lite-sandbox's Antigravity plugin for the binary
// at binPath: the MCP server (its tools eager unless eager is false), the
// PreToolUse hook (run with --antigravity-plugin, so it knows the server's
// plugin name), and the usage directive as an always-on rule. Antigravity
// runs a plugin's hook commands from the plugin directory, so the binary is
// named by its absolute path.
func antigravityPlugin(binPath string, eager bool) (agentPluginDir, error) {
	p := agentPluginDir{
		name:     antigravityPluginName,
		manifest: filepath.Join(".antigravity-plugin", "plugin.json"),
		files:    map[string][]byte{},
	}
	server := hook.AntigravityPluginMCPServerName
	manifest, err := marshalPluginJSON(map[string]any{
		"name":        antigravityPluginName,
		"displayName": "lite-sandbox",
		"version":     version.Version(),
		"description": "Run every shell command through lite-sandbox's sandboxed bash tool: adds the MCP server, " +
			"redirects the built-in run_command, confines the built-in file tools to lite-sandbox's paths, " +
			"and pre-approves the sandbox tools.",
		"homepage": "https://github.com/gartnera/lite-sandbox",
	})
	if err != nil {
		return p, err
	}
	p.files[p.manifest] = manifest
	mcp, err := marshalPluginJSON(map[string]any{"mcpServers": map[string]antigravityMCPServer{
		antigravityPluginServerKey: antigravityMCPServerEntry(binPath, eager),
	}})
	if err != nil {
		return p, err
	}
	p.files["mcp_config.json"] = mcp
	hooks, err := marshalPluginJSON(map[string]any{
		antigravityHookName: antigravityHookEntry(server, shellQuotePath(binPath)+" hook --antigravity-plugin"),
	})
	if err != nil {
		return p, err
	}
	p.files["hooks.json"] = hooks
	p.files[filepath.Join("rules", "lite-sandbox.md")] = []byte(antigravityDirective(server))
	return p, nil
}

// runInstallAntigravity configures Antigravity CLI (Google's `agy`). Its hook
// protocol is its own, but `lite-sandbox hook` recognizes and answers it, so
// the same hook governs it; the file tools are always governed
// (--with-tool-hook is implied), since Antigravity reads and writes anywhere
// in the workspace without a prompt. By default it writes lite-sandbox's
// plugin (antigravityPlugin) to ~/.gemini/config/plugins/lite-sandbox, which
// carries the MCP server, the PreToolUse hook and the usage directive; with
// --plugin=false it writes those into the global config files instead:
//
//   - MCP server in ~/.gemini/config/mcp_config.json, its tools loaded
//     eagerly unless --always-load=false.
//   - ~/.gemini/config/hooks.json: a PreToolUse hook (the "lite-sandbox"
//     entry) that redirects run_command, confines the file tools to the
//     sandbox's paths, and auto-approves the sandbox's MCP tools.
//   - ~/.gemini/config/rules/lite-sandbox.md: the usage directive.
//
// Either way, ~/.gemini/antigravity-cli/settings.json gets permission rules
// allowing the sandbox's MCP tools and denying every run_command (the hook's
// backstop), which a plugin can't carry. Each mode removes what the other
// wrote, so the agent never loads both. The ~/.gemini/config files and
// plugins are shared with the Antigravity App and IDE.
func runInstallAntigravity(binPath string) error {
	if installBashASTHookMode {
		fmt.Println("⚠ --bash-ast-hook-mode is not supported for Antigravity: its run_command tool is always redirected to the MCP tool — skipping Antigravity.")
		fmt.Println("  Run `lite-sandbox install agy` (without the flag) for the standard Antigravity setup.")
		return nil
	}
	paths, err := resolveAntigravityPaths()
	if err != nil {
		return err
	}
	plugin, err := antigravityPlugin(binPath, installAlwaysLoad)
	if err != nil {
		return err
	}
	// Check the plugin directory first, so one that isn't ours stops the
	// plugin install before any file is edited.
	if _, err := checkPluginDir(paths.plugins, plugin); err != nil && installPlugin {
		return err
	}
	server := antigravityServerName
	if installPlugin {
		server = hook.AntigravityPluginMCPServerName
	}

	if installPlugin {
		// The plugin goes in before the settings-file install's entries come
		// out, so a failure in between leaves both loaded (the hook runs
		// twice), never neither.
		pluginDir, err := writePluginDir(paths.plugins, plugin)
		if err != nil {
			return fmt.Errorf("failed to write the Antigravity plugin: %w", err)
		}
		fmt.Printf("✓ Wrote plugin %s to %s (MCP server, PreToolUse hook and usage directive)\n", plugin.name, pluginDir)
	}
	// The settings-file install's entries: written with --plugin=false,
	// removed by the plugin install.
	if err := configureAntigravityMCPServer(paths.mcpConfig, binPath, installAlwaysLoad, !installPlugin); err != nil {
		return fmt.Errorf("failed to configure Antigravity MCP server: %w", err)
	}
	if err := configureAntigravityHook(paths.hooks, shellQuotePath(binPath)+" hook", !installPlugin); err != nil {
		return fmt.Errorf("failed to configure Antigravity hook: %w", err)
	}
	if installPlugin {
		if err := os.Remove(paths.rules); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("failed to remove %s: %w", paths.rules, err)
		}
	} else {
		if installAlwaysLoad {
			fmt.Printf("✓ Added MCP server to %s (tools loaded eagerly)\n", paths.mcpConfig)
		} else {
			fmt.Printf("✓ Added MCP server to %s\n", paths.mcpConfig)
		}
		fmt.Printf("✓ Registered PreToolUse hook to redirect run_command, confine file tools to sandbox paths, and pre-approve the sandbox tools in %s\n", paths.hooks)
		if err := writeFileMkdir(paths.rules, []byte(antigravityDirective(server))); err != nil {
			return fmt.Errorf("failed to write %s: %w", paths.rules, err)
		}
		fmt.Printf("✓ Added usage directive to %s\n", paths.rules)
		if removed, err := removePluginDir(paths.plugins, plugin); err != nil {
			fmt.Printf("! Left %s alone: %v\n", filepath.Join(paths.plugins, plugin.name), err)
		} else if removed {
			fmt.Printf("✓ Removed the plugin %s an earlier install wrote\n", filepath.Join(paths.plugins, plugin.name))
		}
	}

	if err := configureAntigravityPermissions(paths.settings, server); err != nil {
		return fmt.Errorf("failed to configure Antigravity permissions: %w", err)
	}
	fmt.Printf("✓ Allowed lite-sandbox MCP tools and denied run_command in %s\n", paths.settings)

	fmt.Println("\n✓ Antigravity CLI installation complete!")
	if installPlugin {
		fmt.Println("Restart agy for the changes to take effect; `agy plugin list` shows the plugin, /hooks its hook and /mcp the server.")
		fmt.Printf("The plugin in %s also applies to the Antigravity App and IDE.\n", paths.plugins)
	} else {
		fmt.Println("Restart agy for the changes to take effect; /hooks lists the lite-sandbox hook and /mcp the server.")
		fmt.Printf("The MCP server, hook and rule in %s also apply to the Antigravity App and IDE.\n", paths.configDir)
	}
	return nil
}

// readJSONObject reads a JSON object file into a map, preserving every key;
// a missing file is an empty object.
func readJSONObject(path string) (map[string]json.RawMessage, error) {
	obj := map[string]json.RawMessage{}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return obj, nil
		}
		return nil, err
	}
	// A UTF-8 byte order mark, which Antigravity accepts, would fail the parse.
	data = trimBOM(data)
	if len(data) == 0 {
		return obj, nil
	}
	if err := json.Unmarshal(data, &obj); err != nil {
		return nil, fmt.Errorf("failed to parse %s: %w", path, err)
	}
	if obj == nil {
		return nil, fmt.Errorf("failed to parse %s: expected a JSON object", path)
	}
	return obj, nil
}

func trimBOM(data []byte) []byte {
	if len(data) >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF {
		return data[3:]
	}
	return data
}

// writeJSONObject writes obj as indented JSON, creating the parent directory.
func writeJSONObject(path string, obj map[string]json.RawMessage) error {
	out, err := json.MarshalIndent(obj, "", "  ")
	if err != nil {
		return err
	}
	return writeFileMkdir(path, append(out, '\n'))
}

// setJSONMember sets obj[key][member] = val, keeping obj[key]'s other members.
func setJSONMember(obj map[string]json.RawMessage, key, member string, val any) error {
	sub := map[string]json.RawMessage{}
	if raw, ok := obj[key]; ok && string(raw) != "null" {
		if err := json.Unmarshal(raw, &sub); err != nil || sub == nil {
			return fmt.Errorf("%q is not a JSON object", key)
		}
	}
	v, err := json.Marshal(val)
	if err != nil {
		return err
	}
	sub[member] = v
	raw, err := json.Marshal(sub)
	if err != nil {
		return err
	}
	obj[key] = raw
	return nil
}

// antigravityMCPServer is lite-sandbox's mcp_config.json entry.
type antigravityMCPServer struct {
	Command string                        `json:"command"`
	Args    []string                      `json:"args"`
	Tools   map[string]antigravityMCPTool `json:"tools,omitempty"`
}

type antigravityMCPTool struct {
	Eager bool `json:"eager"`
}

// configureAntigravityMCPServer registers (or updates) the lite-sandbox MCP
// server in mcp_config.json, preserving the other servers and keys. With
// eager set, the sandbox's tools are declared to the model up front
// (tools.<name>.eager) instead of being read from disk on first use: the
// built-in shell is denied, so the bash tool is needed on nearly every turn.
// No --config-requests: Antigravity can't put a config request to the user
// (hook.Event.CanAsk), so the server refuses them.
//
// With add false (the plugin install), the entry is removed instead, and a
// file it isn't in is left untouched.
func configureAntigravityMCPServer(path, binPath string, eager, add bool) error {
	obj, err := readJSONObject(path)
	if err != nil {
		return err
	}
	if !add {
		changed, err := deleteJSONMember(obj, "mcpServers", antigravityServerName)
		if err != nil || !changed {
			return err
		}
		return writeJSONObject(path, obj)
	}
	if err := setJSONMember(obj, "mcpServers", antigravityServerName, antigravityMCPServerEntry(binPath, eager)); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return writeJSONObject(path, obj)
}

// antigravityMCPServerEntry is lite-sandbox's MCP server entry, in
// mcp_config.json or the plugin's.
func antigravityMCPServerEntry(binPath string, eager bool) antigravityMCPServer {
	entry := antigravityMCPServer{Command: binPath, Args: []string{"serve-mcp"}}
	if eager {
		entry.Tools = map[string]antigravityMCPTool{}
		for _, t := range mcpToolPermissions {
			entry.Tools[t[len(mcpToolPrefix):]] = antigravityMCPTool{Eager: true}
		}
	}
	return entry
}

// deleteJSONMember removes obj[key][member], keeping obj[key]'s other
// members, and reports whether there was one to remove.
func deleteJSONMember(obj map[string]json.RawMessage, key, member string) (bool, error) {
	raw, ok := obj[key]
	if !ok || string(raw) == "null" {
		return false, nil
	}
	sub := map[string]json.RawMessage{}
	if err := json.Unmarshal(raw, &sub); err != nil || sub == nil {
		return false, fmt.Errorf("%q is not a JSON object", key)
	}
	if _, ok := sub[member]; !ok {
		return false, nil
	}
	delete(sub, member)
	raw, err := json.Marshal(sub)
	if err != nil {
		return false, err
	}
	obj[key] = raw
	return true, nil
}

// configureAntigravityHook writes lite-sandbox's entry in hooks.json, which
// maps hook names to their events; the other hooks are left as they are, and
// reinstalling replaces the entry. With add false (the plugin install), the
// entry is removed instead, and a file it isn't in is left untouched.
func configureAntigravityHook(path, command string, add bool) error {
	obj, err := readJSONObject(path)
	if err != nil {
		return err
	}
	if !add {
		if _, ok := obj[antigravityHookName]; !ok {
			return nil
		}
		delete(obj, antigravityHookName)
		return writeJSONObject(path, obj)
	}
	raw, err := json.Marshal(antigravityHookEntry(antigravityServerName, command))
	if err != nil {
		return err
	}
	obj[antigravityHookName] = raw
	return writeJSONObject(path, obj)
}

// configureAntigravityPermissions adds the allow and deny rules to the CLI's
// settings.json, allowing the sandbox's tools as served by server, and
// preserving the user's own rules and every other setting. An allow rule an
// earlier install added for the other server name (the plugin's or the
// settings-file install's) is removed.
func configureAntigravityPermissions(path, server string) error {
	obj, err := readJSONObject(path)
	if err != nil {
		return err
	}
	perms := map[string]json.RawMessage{}
	if raw, ok := obj["permissions"]; ok && string(raw) != "null" {
		if err := json.Unmarshal(raw, &perms); err != nil || perms == nil {
			return fmt.Errorf("%s: \"permissions\" is not a JSON object", path)
		}
	}
	stale := antigravityAllowMCPRule(hook.AntigravityPluginMCPServerName)
	if server == hook.AntigravityPluginMCPServerName {
		stale = antigravityAllowMCPRule(antigravityServerName)
	}
	for key, rule := range map[string]string{"allow": antigravityAllowMCPRule(server), "deny": antigravityDenyShellRule} {
		list, err := stringList(perms, key)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if key == "allow" {
			list = slices.DeleteFunc(list, func(r string) bool { return r == stale })
		}
		if !slices.Contains(list, rule) {
			list = append(list, rule)
		}
		if err := setStringList(perms, key, list); err != nil {
			return err
		}
	}
	raw, err := json.Marshal(perms)
	if err != nil {
		return err
	}
	obj["permissions"] = raw
	return writeJSONObject(path, obj)
}
