package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/gartnera/lite-sandbox/config"
	"github.com/gartnera/lite-sandbox/internal/hook"
)

// antigravityServerName is the name lite-sandbox is registered under in
// Antigravity's mcp_config.json. Antigravity reaches a lazily loaded MCP tool
// through call_mcp_tool (ServerName, ToolName, Arguments) and declares an
// eagerly loaded one to the model as mcp_<server>_<tool>.
const antigravityServerName = "lite-sandbox"

// antigravityHookName is the key lite-sandbox owns in hooks.json, which maps
// hook names to their event configuration.
const antigravityHookName = "lite-sandbox"

// antigravityHookTimeoutSec is the timeout on the registered hook (the
// Antigravity default, made explicit): a boundary check that runs git or
// runtime detection on a cold cache must not be cut short.
const antigravityHookTimeoutSec = 30

// Antigravity's permission rules (settings.json permissions.allow / deny):
// the sandbox's MCP tools are allowed without a prompt, and every command of
// the built-in run_command tool is denied, a backstop that holds even when
// the hook doesn't answer.
const (
	antigravityAllowMCPRule  = "mcp(" + antigravityServerName + "/*)"
	antigravityDenyShellRule = "command(*)"
)

// antigravityRedirectHint tells the model how to reach the sandbox's bash
// tool from a run_command denial.
const antigravityRedirectHint = "Use the `bash` tool of the `lite-sandbox` MCP server instead: call it directly if it is " +
	"loaded, or through `call_mcp_tool` with ServerName \"lite-sandbox\", ToolName \"bash\" and " +
	"Arguments {\"command\": \"<the command>\"}."

// antigravityDirective is written to ~/.gemini/config/rules/lite-sandbox.md,
// a global rule Antigravity loads into every session. Files in rules/ must
// open with YAML frontmatter declaring a trigger, or Antigravity drops them.
const antigravityDirective = "---\n" +
	"trigger: always_on\n" +
	"description: \"Run every shell command through the lite-sandbox MCP server's bash tool.\"\n" +
	"---\n\n" +
	"# lite-sandbox\n\n" +
	"For every shell command, use the `bash` tool of the `lite-sandbox` MCP server (call it directly, " +
	"or through `call_mcp_tool` with ServerName \"lite-sandbox\" and ToolName \"bash\"), passing " +
	"{\"command\": \"<the command>\"}. Add \"run_in_background\": true for long-running commands: the " +
	"result names a file their output is written to, and the server's `list_shells` and `kill_shell` " +
	"tools manage background shells. The built-in `run_command` tool is blocked and will not run. " +
	"The sandboxed tool is pre-approved and runs commands through lite-sandbox's AST validation and " +
	"filesystem path boundaries. The built-in file tools (`view_file`, `list_dir`, `find_by_name`, " +
	"`grep_search`, `write_to_file`, `replace_file_content`, `multi_replace_file_content`) are confined " +
	"to the same paths: reads and edits outside the project are denied.\n"

// antigravityPaths are the files `install agy` edits.
type antigravityPaths struct {
	configDir string // ~/.gemini/config, shared by the Antigravity App, IDE and CLI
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

// runInstallAntigravity configures Antigravity CLI (Google's `agy`). Its hook
// protocol is its own, but `lite-sandbox hook` recognizes and answers it, so
// the same hook governs it; the file tools are always governed
// (--with-tool-hook is implied), since Antigravity reads and writes anywhere
// in the workspace without a prompt:
//
//   - MCP server in ~/.gemini/config/mcp_config.json, its tools loaded
//     eagerly unless --always-load=false.
//   - ~/.gemini/config/hooks.json: a PreToolUse hook (the "lite-sandbox"
//     entry) that redirects run_command, confines the file tools to the
//     sandbox's paths, and auto-approves the sandbox's MCP tools.
//   - ~/.gemini/antigravity-cli/settings.json: permission rules allowing the
//     sandbox's MCP tools and denying every run_command (the hook's backstop).
//   - ~/.gemini/config/rules/lite-sandbox.md: the usage directive.
//
// The ~/.gemini/config files are shared with the Antigravity App and IDE,
// which load the same MCP servers, hooks and rules.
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

	// 1. MCP server.
	if err := configureAntigravityMCPServer(paths.mcpConfig, binPath, installAlwaysLoad); err != nil {
		return fmt.Errorf("failed to configure Antigravity MCP server: %w", err)
	}
	if installAlwaysLoad {
		fmt.Printf("✓ Added MCP server to %s (tools loaded eagerly)\n", paths.mcpConfig)
	} else {
		fmt.Printf("✓ Added MCP server to %s\n", paths.mcpConfig)
	}

	// 2. PreToolUse hook.
	if err := configureAntigravityHook(paths.hooks, shellQuotePath(binPath)+" hook"); err != nil {
		return fmt.Errorf("failed to configure Antigravity hook: %w", err)
	}
	fmt.Printf("✓ Registered PreToolUse hook to redirect run_command, confine file tools to sandbox paths, and pre-approve the sandbox tools in %s\n", paths.hooks)

	// 3. Permission rules.
	if err := configureAntigravityPermissions(paths.settings); err != nil {
		return fmt.Errorf("failed to configure Antigravity permissions: %w", err)
	}
	fmt.Printf("✓ Allowed lite-sandbox MCP tools and denied run_command in %s\n", paths.settings)

	// 4. Usage directive.
	if err := writeFileMkdir(paths.rules, []byte(antigravityDirective)); err != nil {
		return fmt.Errorf("failed to write %s: %w", paths.rules, err)
	}
	fmt.Printf("✓ Added usage directive to %s\n", paths.rules)

	fmt.Println("\n✓ Antigravity CLI installation complete!")
	fmt.Println("Restart agy for the changes to take effect; /hooks lists the lite-sandbox hook and /mcp the server.")
	fmt.Printf("The MCP server, hook and rule in %s also apply to the Antigravity App and IDE.\n", paths.configDir)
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
func configureAntigravityMCPServer(path, binPath string, eager bool) error {
	obj, err := readJSONObject(path)
	if err != nil {
		return err
	}
	entry := antigravityMCPServer{Command: binPath, Args: []string{"serve-mcp"}}
	if eager {
		entry.Tools = map[string]antigravityMCPTool{}
		for _, t := range mcpToolPermissions {
			entry.Tools[t[len(mcpToolPrefix):]] = antigravityMCPTool{Eager: true}
		}
	}
	if err := setJSONMember(obj, "mcpServers", antigravityServerName, entry); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return writeJSONObject(path, obj)
}

// configureAntigravityHook writes lite-sandbox's entry in hooks.json, which
// maps hook names to their events; the other hooks are left as they are, and
// reinstalling replaces the entry.
func configureAntigravityHook(path, command string) error {
	obj, err := readJSONObject(path)
	if err != nil {
		return err
	}
	entry := map[string]any{
		"PreToolUse": []any{
			map[string]any{
				"matcher": hook.AntigravityHookMatcher,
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
	raw, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	obj[antigravityHookName] = raw
	return writeJSONObject(path, obj)
}

// configureAntigravityPermissions adds the allow and deny rules to the CLI's
// settings.json, preserving the user's own rules and every other setting.
func configureAntigravityPermissions(path string) error {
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
	for key, rule := range map[string]string{"allow": antigravityAllowMCPRule, "deny": antigravityDenyShellRule} {
		list, err := stringList(perms, key)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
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
