package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gartnera/lite-sandbox/config"
	"github.com/gartnera/lite-sandbox/internal/hook"
	"github.com/gartnera/lite-sandbox/internal/selfupdate"
	"github.com/gartnera/lite-sandbox/internal/shellword"
)

var installWithToolHook bool
var installBashASTHookMode bool
var installAlwaysLoad bool
var installPlugin bool

// builtinBashPermission is the permission entry for Claude Code's built-in
// Bash tool, which lite-sandbox denies so shell commands can only run through
// the sandbox.
const builtinBashPermission = "Bash"

// mcpToolPermissions are the Claude Code permission entries auto-allowed for the
// lite-sandbox MCP server: the bash tool and its background-process management
// companions.
var mcpToolPermissions = func() []string {
	out := make([]string, len(hook.SandboxMCPTools))
	for i, t := range hook.SandboxMCPTools {
		out[i] = mcpToolPrefix + t
	}
	return out
}()

var installCmd = &cobra.Command{
	Use:   "install [claude|codex|opencode|crush|grok|pi|agy ...]",
	Short: "Configure installed agent CLIs (Claude Code, Codex, opencode, Crush, Grok Build, pi, Antigravity) to use lite-sandbox",
	Long: `Configures AI coding agents to route shell commands through lite-sandbox.

With no arguments, autodetects which supported agent CLIs are installed on this
host — their binary is on PATH or their config directory exists — and configures
every detected one. Pass agent names to configure an explicit set instead:

  lite-sandbox install                 # autodetect claude / codex / opencode / crush / grok / pi / agy
  lite-sandbox install claude codex    # configure exactly these

Per agent:

  claude   — writes lite-sandbox's Claude Code plugins to ~/.claude/skills
             (honoring CLAUDE_CONFIG_DIR), each of which you can turn on or
             off in /plugin: lite-sandbox (the MCP server, a hook that blocks
             the built-in Bash and Monitor tools with a redirect and
             pre-approves the sandbox tools, also in subagents, skills and
             plan mode, and the usage directive), lite-sandbox-file-tools (on
             with --with-tool-hook) and lite-sandbox-bash-ast (on, in place of
             lite-sandbox, with --bash-ast-hook-mode). With --plugin=false it
             instead adds the MCP server to ~/.claude.json, auto-allows the
             mcp__lite-sandbox__* tools and denies the built-in Bash tool in
             ~/.claude/settings.json, registers the hooks there, and adds a
             usage directive to ~/.claude/CLAUDE.md
  codex    — registers the MCP server and a PreToolUse hook in
             ~/.codex/config.toml (honoring CODEX_HOME) and adds a usage
             directive to ~/.codex/AGENTS.md; Codex has no permission deny, so
             the hook is what blocks the built-in shell
  opencode — registers the MCP server, denies the built-in shell tool (and
             v2's access to opencode's own API), and auto-allows the sandbox
             tools in ~/.config/opencode/opencode.json (honoring
             XDG_CONFIG_HOME, and OPENCODE_CONFIG_DIR for v2), and adds a usage
             directive to ~/.config/opencode/AGENTS.md; writes
             opencode v2's config format when ` + "`opencode --version`" + ` reports v2
             (or the config already uses it), else v1's, which v2 also reads
  crush    — registers the MCP server, hides the built-in bash and terminal
             tools (permissions deny bash terminal), and auto-allows the sandbox tools in
             ~/.config/crush/crushrc (or the legacy crush.json, whichever
             exists; honoring CRUSH_GLOBAL_CONFIG / XDG_CONFIG_HOME), and adds
             a usage directive to ~/.config/crush/CRUSH.md
  grok     — writes lite-sandbox's Grok Build plugin to ~/.grok/plugins/
             lite-sandbox and enables it in [plugins] in ~/.grok/config.toml:
             the MCP server and a PreToolUse hook that redirects the built-in
             shell and confines read_file / grep / list_dir / search_replace /
             write to the sandbox's paths (always: --with-tool-hook is
             implied). With --plugin=false the MCP server goes in config.toml
             and the hook in ~/.grok/hooks/lite-sandbox.json instead. Either
             way, adds permission rules to config.toml that auto-allow the
             sandbox tools and deny the built-in shell, and a usage directive
             to ~/.grok/rules/lite-sandbox.md (all honoring GROK_HOME)
  pi       — writes an extension to ~/.pi/agent/extensions/lite-sandbox.ts
             that registers the MCP server, forwards the built-in shell and
             file tools to the hook (redirecting bash, confining read / write
             / edit / grep / find / ls to the sandbox's paths: --with-tool-hook
             is implied), puts config requests to the user in a dialog, and
             adds a usage directive to the system prompt; and removes the
             built-in bash tool from defaultTools in ~/.pi/agent/settings.json
             (all honoring PI_CODING_AGENT_DIR). Needs pi 1.0 or later.
  agy      — (Antigravity CLI; "antigravity" also works) writes lite-sandbox's
             Antigravity plugin to ~/.gemini/config/plugins/lite-sandbox: the
             MCP server, a PreToolUse hook that redirects run_command and
             confines read_file / write_file / edit_file to the sandbox's paths
             (always: --with-tool-hook is implied), and a usage directive rule.
             With --plugin=false those go in ~/.gemini/config/mcp_config.json,
             hooks.json and rules/lite-sandbox.md instead. Either way, allows
             the sandbox tools and denies run_command in
             ~/.gemini/antigravity-cli/settings.json. The plugin and
             ~/.gemini/config files also apply to the Antigravity App and IDE.

For claude's default plugin install, --with-tool-hook and --bash-ast-hook-mode
only choose which of the plugins start enabled (see above); all three are
written either way. The rest of this describes the hook they correspond to,
which --plugin=false registers in settings.json.

With --with-tool-hook, registers a PreToolUse hook that governs the built-in
tools instead of the blunt Bash deny: it blocks the built-in Bash and Monitor
tools with a message redirecting to mcp__lite-sandbox__bash, and denies Read outside the
sandbox's readable paths and Write/Edit/NotebookEdit outside its writable paths,
matching the boundaries the bash tool enforces. Applies to claude and codex;
grok, pi and agy always get it; opencode has no compatible hook protocol and Crush's
built-in tools are not governed by the hook, so the flag is a no-op for those
two.

With --bash-ast-hook-mode, the MCP server is NOT configured. Instead, the PreToolUse
hook statically parses each built-in Bash and Monitor command's AST and checks it against the
sandbox's whitelist and path boundaries, allowing it when it passes and denying it
otherwise. Note Bash itself still runs UNSANDBOXED — there is no runtime
enforcement, only this up-front static check — so it is a weaker guarantee than
routing execution through the MCP tool. Combine it with --with-tool-hook to also
confine the built-in Read/Write/Edit tools to the sandbox's paths; on its own it
governs only Bash and Monitor. Applies to claude, codex, grok and pi (which still confine their
file tools); opencode and crush are skipped in this mode since the check
requires a hook over their built-in shell, and so is agy, whose run_command is
always redirected.

The sandbox's own config (lite-sandbox config path) is left strict by default:
a first install creates it with only audit: true, so the mode stays at its
allowlist default and validation findings are logged for "lite-sandbox audit
report". To adopt incrementally, opt into a looser mode explicitly with
--mode denylist (any program may run, but paths stay inside the project and
git push / publish stay blocked; the OS sandbox is enabled when bubblewrap or
sandbox-exec passes a preflight check, since it is what masks credentials from
the programs commands start) or --mode open (nothing enforced, audit only).
An existing config is left untouched unless --mode is given. See
docs/adoption.md for the workflow.

--always-load (on by default) exempts the sandbox MCP tools from tool-search
deferral so they are present in the model's initial tool list rather than loaded
on demand — the built-in shell is denied/redirected, so the sandbox bash tool is
needed on essentially every turn. For claude it sets alwaysLoad on the MCP server
entry; for codex it sets omit_tools_from = ["deferred"]; for agy it marks the
tools eager in mcp_config.json. Pass --always-load=false
to let the tools be deferred. The flag is a no-op for opencode, crush, grok
(Grok always reaches MCP tools through its search_tool / use_tool pair; opencode
v2 through Code Mode's execute tool) and pi (whose extension always declares
the tools to the model directly), and in --bash-ast-hook-mode (which does not
configure the MCP server).`,
	ValidArgs: []string{"claude", "codex", "opencode", "crush", "grok", "pi", "agy", "antigravity"},
	Args:      cobra.OnlyValidArgs,
	RunE:      runInstall,
}

func init() {
	installCmd.Flags().BoolVar(&installWithToolHook, "with-tool-hook", false,
		"register a PreToolUse hook that redirects built-in Bash to the MCP tool and confines built-in Read/Write/Edit to the sandbox's readable/writable paths")
	installCmd.Flags().BoolVar(&installBashASTHookMode, "bash-ast-hook-mode", false,
		"statically AST-check the built-in Bash tool in the hook instead of redirecting it — Bash still runs unsandboxed (no runtime enforcement), no MCP server, no Bash deny; combine with --with-tool-hook to also confine Read/Write/Edit")
	installCmd.Flags().BoolVar(&installAlwaysLoad, "always-load", true,
		"exempt the sandbox MCP tools from tool-search deferral so they load at session start (claude: alwaysLoad; codex: omit_tools_from=[\"deferred\"]); --always-load=false to defer them")
	installCmd.Flags().BoolVar(&installPlugin, "plugin", true,
		"claude, grok, agy: set the agent up with lite-sandbox's plugin(s) (claude: in its skills directory; grok: ~/.grok/plugins; agy: ~/.gemini/config/plugins); --plugin=false writes the MCP server, hooks and directive into the agent's own config files instead")
	installCmd.Flags().StringVar(&installMode, "mode", "",
		"enforcement mode to write into the sandbox config: open, denylist, or allowlist (default: leave the config's mode alone, i.e. allowlist for a new config)")
	installCmd.Flags().BoolVar(&installCodex, "codex", false,
		"configure OpenAI Codex CLI")
	_ = installCmd.Flags().MarkDeprecated("codex", "use `lite-sandbox install codex` instead")
	rootCmd.AddCommand(installCmd)
}

// claudeInstallOptions is the install command's flags as the shared Claude
// options (see claudeOptions).
func claudeInstallOptions() claudeOptions {
	return claudeOptions{
		withToolHook: installWithToolHook,
		// --with-tool-hook has always moved the Bash block from the permission
		// deny to the hook, so the redirect message reaches the model.
		redirectBash:    installWithToolHook,
		bashASTHookMode: installBashASTHookMode,
		alwaysLoad:      installAlwaysLoad,
	}
}

// installTarget is one supported agent CLI the install command can configure.
type installTarget struct {
	name        string // positional-arg / binary name
	displayName string
	detected    func() bool                // is this CLI installed on the host?
	run         func(binPath string) error // configure it
}

// installTargets lists the supported agents in install order.
func installTargets() []installTarget {
	return []installTarget{
		{"claude", "Claude Code", detectClaude, runInstallClaude},
		{"codex", "OpenAI Codex CLI", detectCodex, runInstallCodex},
		{"opencode", "opencode", detectOpencode, runInstallOpencode},
		{"crush", "Crush", detectCrush, runInstallCrush},
		{"grok", "Grok Build", detectGrok, runInstallGrok},
		{"pi", "pi", detectPi, runInstallPi},
		{"agy", "Antigravity CLI", detectAntigravity, runInstallAntigravity},
	}
}

// installAliases maps other names an agent may be given by to its target.
var installAliases = map[string]string{"antigravity": "agy"}

// cliOnPath reports whether an executable named bin is on PATH.
func cliOnPath(bin string) bool {
	_, err := exec.LookPath(bin)
	return err == nil
}

func dirExists(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.IsDir()
}

// A CLI counts as installed when its binary is on PATH or its config directory
// exists (covering hosts where the binary lives outside PATH, e.g. an alias).

func detectClaude() bool {
	if cliOnPath("claude") {
		return true
	}
	dir, err := claudeConfigDir()
	return err == nil && dirExists(dir)
}

// claudeConfigDir returns Claude Code's configuration directory: $CLAUDE_CONFIG_DIR
// when set, otherwise ~/.claude. This mirrors how Claude Code itself resolves it.
func claudeConfigDir() (string, error) {
	dir, _, err := claudePaths()
	return dir, err
}

// claudePaths resolves Claude Code's configuration directory and the path of
// its user config file (config.ClaudeConfigPaths, shared with the built-in
// deny lists).
func claudePaths() (claudeDir, userConfigPath string, err error) {
	home, err := userHome("CLAUDE_CONFIG_DIR")
	if err != nil {
		return "", "", err
	}
	claudeDir, userConfigPath = config.ClaudeConfigPaths(home)
	return claudeDir, userConfigPath, nil
}

// userHome returns the home directory for one of config's agent directory
// resolvers. A failed lookup is an error only when none of envs, the
// variables that move the directory out of the home directory, is set.
func userHome(envs ...string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil && !slices.ContainsFunc(envs, func(e string) bool { return os.Getenv(e) != "" }) {
		return "", fmt.Errorf("failed to get home directory: %w", err)
	}
	return home, nil
}

func detectCodex() bool {
	if cliOnPath("codex") {
		return true
	}
	dir, err := codexHome()
	return err == nil && dirExists(dir)
}

func detectOpencode() bool {
	if cliOnPath("opencode") {
		return true
	}
	if dir, err := opencodeConfigDir(); err == nil && dirExists(dir) {
		return true
	}
	dir, err := opencodeV2ConfigDir()
	return err == nil && dirExists(dir)
}

// resolveInstallTargets picks which agents to configure: the ones named in
// args (order preserved, duplicates dropped), or — when none are named — every
// agent detected on the host. The returned bool reports whether autodetection
// was used.
func resolveInstallTargets(args []string) ([]installTarget, bool, error) {
	all := installTargets()

	// The deprecated --codex flag is an alias for naming codex explicitly.
	if installCodex {
		args = append(slices.Clone(args), "codex")
	}

	if len(args) > 0 {
		var targets []installTarget
		for _, arg := range args {
			if alias, ok := installAliases[arg]; ok {
				arg = alias
			}
			i := slices.IndexFunc(all, func(t installTarget) bool { return t.name == arg })
			if i == -1 {
				return nil, false, fmt.Errorf("unknown agent %q (supported: claude, codex, opencode, crush, grok, pi, agy)", arg)
			}
			if slices.ContainsFunc(targets, func(t installTarget) bool { return t.name == arg }) {
				continue
			}
			targets = append(targets, all[i])
		}
		return targets, false, nil
	}

	var detected []installTarget
	for _, t := range all {
		if t.detected() {
			detected = append(detected, t)
		}
	}
	if len(detected) == 0 {
		return nil, false, fmt.Errorf("no supported agent CLI detected (no claude, codex, opencode, crush, grok, pi, or agy binary on PATH and no ~/.claude (or $CLAUDE_CONFIG_DIR), ~/.codex, ~/.config/opencode, ~/.config/crush, ~/.grok, ~/.pi/agent, or ~/.gemini/antigravity-cli directory) — name one explicitly, e.g. `lite-sandbox install claude`")
	}
	return detected, true, nil
}

func runInstall(cmd *cobra.Command, args []string) error {
	// Get the path to the current binary
	binPath, err := selfupdate.ExecutablePath()
	if err != nil {
		return err
	}

	targets, autodetected, err := resolveInstallTargets(args)
	if err != nil {
		return err
	}
	if autodetected {
		names := make([]string, len(targets))
		for i, t := range targets {
			names[i] = t.displayName
		}
		fmt.Printf("Detected agent CLIs: %s\n", strings.Join(names, ", "))
	}

	// Configure every target, continuing past per-agent failures so one broken
	// config doesn't block the rest; errors are aggregated at the end.
	var errs []error
	for i, t := range targets {
		if i > 0 || autodetected {
			fmt.Println()
		}
		if len(targets) > 1 {
			fmt.Printf("── %s ──\n", t.displayName)
		}
		if err := t.run(binPath); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", t.name, err))
		}
	}

	// The sandbox's own config: a first-time install creates it with audit on
	// and the strict allowlist default; an existing config is left as is. --mode
	// opts into a looser posture explicitly (see configureSandboxConfig).
	res, err := configureSandboxConfig(cmd.Context(), osSandboxPreflight)
	if err != nil {
		errs = append(errs, fmt.Errorf("sandbox config: %w", err))
	} else {
		printInstallConfig(res)
	}
	return errors.Join(errs...)
}

// runInstallClaude configures Claude Code: by default by writing lite-sandbox's
// plugins into its skills directory (installClaudePlugins); with
// --plugin=false, with the MCP server in ~/.claude.json,
// permissions + optional PreToolUse hook in ~/.claude/settings.json, and a
// usage directive in ~/.claude/CLAUDE.md. All paths honor CLAUDE_CONFIG_DIR
// the way Claude Code does (see claudePaths).
func runInstallClaude(binPath string) error {
	claudeDir, claudeJsonPath, err := claudePaths()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(claudeDir, 0755); err != nil {
		return fmt.Errorf("failed to create %s: %w", claudeDir, err)
	}
	if installPlugin {
		if err := installClaudePlugins(claudeDir, binPath, claudeInstallOptions()); err != nil {
			return fmt.Errorf("failed to write the Claude Code plugins: %w", err)
		}
		fmt.Println("\n✓ Claude Code installation complete!")
		fmt.Println("Restart Claude Code for the changes to take effect. Turn the plugins on or off with /plugin.")
		return nil
	}
	settingsPath := filepath.Join(claudeDir, "settings.json")

	// Resolve the composable flags into the shared plan (see claudeOptions);
	// `launch claude` builds the same plan and applies it to one run instead of
	// writing it to disk.
	plan := claudeInstallOptions().plan(binPath)

	// 1. Configure MCP server in the user config (~/.claude.json, or its
	// CLAUDE_CONFIG_DIR equivalent)
	if plan.configMCP {
		if err := configureMCPServer(claudeJsonPath, binPath, plan.alwaysLoad); err != nil {
			return fmt.Errorf("failed to configure MCP server: %w", err)
		}
		if plan.alwaysLoad {
			fmt.Printf("✓ Added MCP server to %s (alwaysLoad: tools skip Tool Search deferral)\n", claudeJsonPath)
		} else {
			fmt.Printf("✓ Added MCP server to %s\n", claudeJsonPath)
		}
	}

	// 2. Configure permissions. Allow the MCP tool only when it's configured.
	// Deny the built-in Bash tool only in the default mode; when a hook governs
	// Bash, a deny rule would override the hook's decision, so it's left off.
	if err := configurePermissions(claudeDir, plan); err != nil {
		return fmt.Errorf("failed to configure permissions: %w", err)
	}
	switch {
	case plan.denyBash:
		fmt.Printf("✓ Allowed lite-sandbox MCP tools and denied built-in Bash in %s\n", settingsPath)
	case plan.configMCP:
		fmt.Printf("✓ Allowed lite-sandbox MCP tools in %s (built-in Bash governed by the tool hook)\n", settingsPath)
	default:
		fmt.Printf("✓ Ensured built-in Bash is not denied in %s (governed by the validating hook)\n", settingsPath)
	}

	// 3. Configure CLAUDE.md (only meaningful when the MCP tool exists for the
	// directive to point at).
	if plan.configMCP {
		if err := configureCLAUDEMD(claudeDir); err != nil {
			return fmt.Errorf("failed to configure CLAUDE.md: %w", err)
		}
		fmt.Printf("✓ Added usage directive to %s\n", filepath.Join(claudeDir, "CLAUDE.md"))
	}

	// 4. Reconcile the PreToolUse hook (register the right one for the chosen
	// mode, removing any stale lite-sandbox hook from a prior install). Whenever
	// the MCP server is configured, the hook also matches the sandbox's own MCP
	// tools and allows them: subagents and skills do not inherit
	// permissions.allow from settings.json (anthropics/claude-code#18950), but
	// PreToolUse hooks still fire there, so this is what keeps the sandbox tools
	// prompt-free inside them.
	// The PermissionRequest hook covers plan mode, where Claude Code ignores
	// both the PreToolUse allow and permissions.allow for the MCP tools.
	if err := reconcileClaudeHooks(claudeDir, binPath, plan); err != nil {
		return fmt.Errorf("failed to configure tool hook: %w", err)
	}
	switch {
	case plan.governFS && plan.validateBash:
		fmt.Printf("✓ Registered PreToolUse hook to AST-check built-in Bash (runs unsandboxed) and confine reads/writes to sandbox paths in %s\n", settingsPath)
	case plan.governFS:
		fmt.Printf("✓ Registered PreToolUse hook to redirect built-in Bash, confine reads/writes to sandbox paths, and pre-approve the sandbox tools in subagents in %s\n", settingsPath)
	case plan.validateBash:
		fmt.Printf("✓ Registered PreToolUse hook to AST-check built-in Bash (runs unsandboxed) in %s\n", settingsPath)
	case plan.configMCP:
		fmt.Printf("✓ Registered PreToolUse hook to pre-approve the sandbox tools in subagents and skills in %s\n", settingsPath)
	}
	if plan.permissionHookCommand != "" {
		fmt.Printf("✓ Registered PermissionRequest hook to pre-approve the sandbox tools in plan mode in %s\n", settingsPath)
	}

	fmt.Println("\n✓ Claude Code installation complete!")
	if installBashASTHookMode {
		fmt.Println("(--bash-ast-hook-mode: MCP server not configured)")
	}
	fmt.Println("Restart Claude Code for the changes to take effect.")
	return nil
}

type mcpServerConfig struct {
	Command string   `json:"command"`
	Args    []string `json:"args"`
	// AlwaysLoad exempts the server from Claude Code's Tool Search deferral, so
	// its tools load into context at session start instead of on demand. omitempty
	// keeps the key absent (and strips a stale one) when false.
	AlwaysLoad bool `json:"alwaysLoad,omitempty"`
}

// configureMCPServer adds (or updates) the lite-sandbox MCP server entry in
// Claude Code's user config at claudeJsonPath (~/.claude.json, or
// $CLAUDE_CONFIG_DIR/.claude.json). alwaysLoad sets Claude Code's alwaysLoad flag so the sandbox
// tools are never deferred behind Tool Search — the built-in Bash tool is
// denied, so the sandbox bash tool is needed on essentially every turn.
func configureMCPServer(claudeJsonPath, binPath string, alwaysLoad bool) error {
	// Read the existing user config (preserving all other keys)
	var cfg map[string]json.RawMessage
	data, err := os.ReadFile(claudeJsonPath)
	if err != nil {
		if !os.IsNotExist(err) {
			return err
		}
		// File doesn't exist, start with empty config
		cfg = make(map[string]json.RawMessage)
	} else {
		if err := json.Unmarshal(data, &cfg); err != nil {
			return fmt.Errorf("failed to parse existing %s: %w", claudeJsonPath, err)
		}
	}

	// Parse existing mcpServers if present
	mcpServers := make(map[string]mcpServerConfig)
	if raw, ok := cfg["mcpServers"]; ok {
		if err := json.Unmarshal(raw, &mcpServers); err != nil {
			return fmt.Errorf("failed to parse mcpServers in %s: %w", claudeJsonPath, err)
		}
	}

	// Add or update the lite-sandbox server
	mcpServers["lite-sandbox"] = mcpServerEntry(binPath, alwaysLoad)

	// Marshal mcpServers back into the config
	mcpServersRaw, err := json.Marshal(mcpServers)
	if err != nil {
		return err
	}
	cfg["mcpServers"] = mcpServersRaw

	// Write back
	data, err = json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(claudeJsonPath, data, 0644)
}

type permissionsConfig struct {
	Allow []string `json:"allow,omitempty"`
	Deny  []string `json:"deny,omitempty"`
	// DefaultMode is Claude Code's permission mode for the session
	// ("acceptEdits", ...). Only `launch` sets it; `install` leaves whatever the
	// user configured alone.
	DefaultMode string `json:"defaultMode,omitempty"`
}

// readSettingsFile reads and parses a settings.json file into a generic map,
// preserving all keys. Returns an empty map if the file doesn't exist.
func readSettingsFile(settingsPath string) (map[string]json.RawMessage, error) {
	cfg := make(map[string]json.RawMessage)
	data, err := os.ReadFile(settingsPath)
	if err != nil {
		if !os.IsNotExist(err) {
			return nil, err
		}
		return cfg, nil
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("failed to parse existing settings.json: %w", err)
	}
	return cfg, nil
}

// writeSettingsFile writes a generic map back to settings.json.
func writeSettingsFile(settingsPath string, cfg map[string]json.RawMessage) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(settingsPath, data, 0644)
}

// configurePermissions merges the plan's permissions (see claudePermissions)
// into the user's settings.json, preserving any rules they added themselves.
// The plan's allow entries add the mcp__lite-sandbox__* auto-allows (absent in
// --bash-ast-hook-mode, which doesn't configure the MCP server), and its deny
// hard-denies the built-in Bash tool so Claude must use the sandbox. When the
// plan does not deny Bash (a hook governs it instead) any existing Bash deny is
// removed, since a permission deny takes precedence over the hook's
// allow/redirect decision and would suppress it.
func configurePermissions(claudeDir string, plan claudePlan) error {
	settingsPath := filepath.Join(claudeDir, "settings.json")

	cfg, err := readSettingsFile(settingsPath)
	if err != nil {
		return err
	}

	// The permissions subtree is edited key by key so the settings lite-sandbox
	// has no opinion about (defaultMode, ask, additionalDirectories, ...) survive
	// the round-trip.
	perms := make(map[string]json.RawMessage)
	if raw, ok := cfg["permissions"]; ok {
		if err := json.Unmarshal(raw, &perms); err != nil {
			return fmt.Errorf("failed to parse permissions in settings.json: %w", err)
		}
	}
	allow, err := stringList(perms, "allow")
	if err != nil {
		return err
	}
	deny, err := stringList(perms, "deny")
	if err != nil {
		return err
	}

	want := plan.claudePermissions()
	// Auto-allow every sandbox tool — the bash tool plus the background-process
	// management tools (kill_shell, list_shells) — so checking on and stopping
	// background commands never triggers a permission prompt.
	for _, allowPermission := range want.Allow {
		if !slices.Contains(allow, allowPermission) {
			allow = append(allow, allowPermission)
		}
	}
	if !slices.Contains(want.Deny, builtinBashPermission) {
		// Let the hook own the Bash block; a deny rule would suppress its
		// decision. Strip any Bash deny a prior install added.
		deny = slices.DeleteFunc(deny, func(p string) bool { return p == builtinBashPermission })
	} else if !slices.Contains(deny, builtinBashPermission) {
		// Ban the built-in Bash tool outright so Claude must use the sandbox.
		deny = append(deny, builtinBashPermission)
	}

	if err := setStringList(perms, "allow", allow); err != nil {
		return err
	}
	if err := setStringList(perms, "deny", deny); err != nil {
		return err
	}

	permsRaw, err := json.Marshal(perms)
	if err != nil {
		return err
	}
	cfg["permissions"] = permsRaw

	return writeSettingsFile(settingsPath, cfg)
}

// stringList reads a string-array key from a JSON object, treating an absent
// key as empty.
func stringList(obj map[string]json.RawMessage, key string) ([]string, error) {
	raw, ok := obj[key]
	if !ok {
		return nil, nil
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("failed to parse permissions.%s in settings.json: %w", key, err)
	}
	return list, nil
}

// setStringList writes a string-array key back, removing it when the list is
// empty so the file keeps the shape it had before.
func setStringList(obj map[string]json.RawMessage, key string, list []string) error {
	if len(list) == 0 {
		delete(obj, key)
		return nil
	}
	raw, err := json.Marshal(list)
	if err != nil {
		return err
	}
	obj[key] = raw
	return nil
}

// reconcilePreToolUseHook makes the registered lite-sandbox PreToolUse hook
// match the requested install mode. It first removes any stale lite-sandbox hook
// entry (so switching between modes — or back to no hook — doesn't leave a
// conflicting one behind), then registers `command` under `matcher` when command
// is non-empty, without "onFailure" (claudeOptions.plan decides that for a
// real install). binPath identifies our hook entries to remove.
func reconcilePreToolUseHook(claudeDir, binPath, command, matcher string) error {
	return reconcileClaudeHooks(claudeDir, binPath, claudePlan{hookCommand: command, hookMatcher: matcher})
}

// reconcileClaudeHooks makes the registered lite-sandbox hooks match the
// plan: the PreToolUse hook (hookCommand under hookMatcher) and the
// PermissionRequest hook for the MCP tools (permissionHookCommand). Stale
// lite-sandbox entries for either event are removed first.
func reconcileClaudeHooks(claudeDir, binPath string, plan claudePlan) error {
	if err := removeLiteSandboxHooks(claudeDir, binPath); err != nil {
		return err
	}
	if plan.hookCommand != "" {
		if err := configureClaudeHook(claudeDir, hook.EventPreToolUse, claudeHookEntry(plan.hookCommand, plan.hookBlockOnFailure), plan.hookMatcher); err != nil {
			return err
		}
	}
	if plan.permissionHookCommand != "" {
		if err := configureClaudeHook(claudeDir, hook.EventPermissionRequest, claudeHookEntry(plan.permissionHookCommand, false), mcpToolMatcher); err != nil {
			return err
		}
	}
	return nil
}

// liteSandboxHookEvents are the settings.json hook events lite-sandbox
// registers entries under.
var liteSandboxHookEvents = []hook.EventName{hook.EventPreToolUse, hook.EventPermissionRequest}

// isLiteSandboxHookCommand reports whether a settings.json hook command runs
// `lite-sandbox hook`: the binary at binPath, or a lite-sandbox binary
// elsewhere, such as one an earlier install registered before the binary moved
// (a `go install` replaced by install.sh). Those are replaced too: the hooks
// that govern built-in tools block every call they match when they can't
// start ("onFailure": "block"), so a stale one left behind for a deleted
// binary would lock the user out of those tools.
//
// The binary path is recognized both shell-quoted, as claudeHookPlan writes
// it, and unquoted, as installs before that wrote it, including an unquoted
// path with a space in it.
func isLiteSandboxHookCommand(cmd, binPath string) bool {
	for _, exe := range []string{shellQuotePath(binPath), binPath} {
		hookPrefix := exe + " hook"
		if cmd == hookPrefix || strings.HasPrefix(cmd, hookPrefix+" ") {
			return true
		}
	}
	if exe, sub, ok := shellword.HookPrefix(cmd); ok && filepath.Base(exe) == "lite-sandbox" && sub == "hook" {
		return true
	}
	// An unquoted path without a space, split at the first space: this also
	// catches entries the shell couldn't parse ("/Users/O'Brien/bin/...").
	if exe, rest, _ := strings.Cut(cmd, " "); filepath.Base(exe) == "lite-sandbox" && (rest == "hook" || strings.HasPrefix(rest, "hook ")) {
		return true
	}
	return isLegacyUnquotedHookCommand(cmd)
}

// onlyFlags reports whether rest (what follows "hook") is nothing but
// space-separated --flags, as every hook command lite-sandbox writes is.
func onlyFlags(rest string) bool {
	for _, f := range strings.Fields(rest) {
		if !strings.HasPrefix(f, "--") || strings.ContainsAny(f, legacyDirRejects) {
			return false
		}
	}
	return true
}

// legacyDirRejects are what an unquoted legacy directory can't contain: shell
// syntax that means the command is something else than a lone lite-sandbox
// path (a wrapper, a chain, a comment), so a user's own hook isn't taken for
// one of ours.
const legacyDirRejects = ";&|#<>`$\\'\"(){}~=\t\n"

// isLegacyUnquotedHookCommand recognizes `<dir>/lite-sandbox hook [flags]`
// written with the directory unquoted, as installs before claudeHookPlan
// quoted the path did. Such a directory may contain spaces, so it can't be
// split into words; it is taken to be everything before the last
// "lite-sandbox hook", and must be an absolute directory (or absent) with no
// shell syntax in it (legacyDirRejects) and no second absolute path (" /"),
// such as a wrapper program's. Only flags may follow "hook".
func isLegacyUnquotedHookCommand(cmd string) bool {
	const tail = "lite-sandbox hook"
	for i := strings.LastIndex(cmd, tail); i >= 0; i = strings.LastIndex(cmd[:i], tail) {
		rest := cmd[i+len(tail):]
		if rest != "" && !strings.HasPrefix(rest, " ") {
			continue
		}
		if !onlyFlags(rest) {
			return false
		}
		dir := cmd[:i]
		if dir == "" {
			return true
		}
		if strings.HasPrefix(dir, "/") && strings.HasSuffix(dir, "/") &&
			!strings.ContainsAny(dir, legacyDirRejects) && !strings.Contains(dir, " /") {
			return true
		}
	}
	return false
}

// removeLiteSandboxHooks strips any PreToolUse or PermissionRequest hook entry
// that invokes a lite-sandbox binary (see isLiteSandboxHookCommand),
// dropping matcher groups that become empty. Other hooks and settings are
// preserved. It is a no-op when no hooks are configured.
func removeLiteSandboxHooks(claudeDir, binPath string) error {
	settingsPath := filepath.Join(claudeDir, "settings.json")

	cfg, err := readSettingsFile(settingsPath)
	if err != nil {
		return err
	}
	raw, ok := cfg["hooks"]
	if !ok {
		return nil
	}
	var hooks map[string]any
	if err := json.Unmarshal(raw, &hooks); err != nil {
		return fmt.Errorf("failed to parse hooks in settings.json: %w", err)
	}

	isOurs := func(cmd string) bool { return isLiteSandboxHookCommand(cmd, binPath) }

	for _, event := range liteSandboxHookEvents {
		key := string(event)
		if _, ok := hooks[key]; !ok {
			continue
		}
		var kept []any
		for _, rawGroup := range asSlice(hooks[key]) {
			group := asMap(rawGroup)
			var cmds []any
			for _, c := range asSlice(group["hooks"]) {
				if isOurs(asString(asMap(c)["command"])) {
					continue
				}
				cmds = append(cmds, c)
			}
			if len(cmds) == 0 {
				// Whole group was lite-sandbox's; drop it.
				continue
			}
			group["hooks"] = cmds
			kept = append(kept, group)
		}
		if len(kept) == 0 {
			delete(hooks, key)
		} else {
			hooks[key] = kept
		}
	}

	hooksRaw, err := json.Marshal(hooks)
	if err != nil {
		return err
	}
	cfg["hooks"] = hooksRaw

	return writeSettingsFile(settingsPath, cfg)
}

// configurePreToolUseHook registers (or updates) a PreToolUse hook entry in
// settings.json that invokes `command` for the given tool matcher, without
// "onFailure" (see configureClaudeHook).
func configurePreToolUseHook(claudeDir, command, matcher string) error {
	return configureClaudeHook(claudeDir, hook.EventPreToolUse, claudeHookEntry(command, false), matcher)
}

// configureClaudeHook registers (or updates) a hook entry for event in
// settings.json (entry, from claudeHookEntry) for the given tool matcher. Existing
// settings and other hooks are preserved, and the operation is idempotent:
// re-running with the same command/matcher does not duplicate the entry. The
// hooks subtree is manipulated as untyped JSON so unrelated events
// (PostToolUse, etc.) and fields (timeouts) survive the round-trip.
func configureClaudeHook(claudeDir string, event hook.EventName, entry map[string]any, matcher string) error {
	settingsPath := filepath.Join(claudeDir, "settings.json")

	cfg, err := readSettingsFile(settingsPath)
	if err != nil {
		return err
	}

	var hooks map[string]any
	if raw, ok := cfg["hooks"]; ok {
		if err := json.Unmarshal(raw, &hooks); err != nil {
			return fmt.Errorf("failed to parse hooks in settings.json: %w", err)
		}
	}
	if hooks == nil {
		hooks = map[string]any{}
	}

	pre := asSlice(hooks[string(event)])
	command := asString(entry["command"])

	// Find an existing matcher group; update it in place if present.
	updated := false
	for i, raw := range pre {
		group := asMap(raw)
		if asString(group["matcher"]) != matcher {
			continue
		}
		cmds := asSlice(group["hooks"])
		// Replace any existing entry with the same command, else append.
		replaced := false
		for j, c := range cmds {
			if asString(asMap(c)["command"]) == command {
				cmds[j] = entry
				replaced = true
				break
			}
		}
		if !replaced {
			cmds = append(cmds, entry)
		}
		group["hooks"] = cmds
		pre[i] = group
		updated = true
		break
	}
	if !updated {
		pre = append(pre, map[string]any{"matcher": matcher, "hooks": []any{entry}})
	}
	hooks[string(event)] = pre

	hooksRaw, err := json.Marshal(hooks)
	if err != nil {
		return err
	}
	cfg["hooks"] = hooksRaw

	return writeSettingsFile(settingsPath, cfg)
}

// Helpers tolerant of the untyped map[string]any decoded from arbitrary JSON.

func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return map[string]any{}
}

func asSlice(v any) []any {
	if s, ok := v.([]any); ok {
		return s
	}
	return nil
}

func asString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func configureCLAUDEMD(claudeDir string) error {
	path := filepath.Join(claudeDir, "CLAUDE.md")
	if err := replaceDirectives(path, supersededClaudeDirectives, claudeDirectives[1]); err != nil {
		return err
	}
	for _, d := range claudeDirectives {
		if err := appendDirectiveOnce(path, d); err != nil {
			return err
		}
	}
	return nil
}

// replaceDirectives rewrites the first copy of any of the old directives in
// the instructions file at path to directive, and removes every other copy,
// so an install over an earlier release's updates its directive in place
// rather than adding the new one beside it. When directive is already there,
// the old ones are only removed. A missing file, or one with none of them, is
// left alone.
func replaceDirectives(path string, old []string, directive string) error {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	content := string(data)
	placed := strings.Contains(content, directive)
	for _, o := range old {
		for strings.Contains(content, o) {
			if !placed {
				content = strings.Replace(content, o, directive, 1)
				placed = true
				continue
			}
			content = removeDirective(content, o)
		}
	}
	if content == string(data) {
		return nil
	}
	return os.WriteFile(path, []byte(content), 0644)
}

// removeDirective removes the first copy of directive from content, with the
// line break after it and, when it stood in a paragraph of its own, the blank
// line that set it off.
func removeDirective(content, directive string) string {
	i := strings.Index(content, directive)
	before, after := content[:i], content[i+len(directive):]
	after = strings.TrimPrefix(strings.TrimPrefix(after, "\r"), "\n")
	if strings.HasSuffix(before, "\n\n") || strings.HasSuffix(before, "\r\n\r\n") || before == "" {
		after = strings.TrimPrefix(strings.TrimPrefix(after, "\r"), "\n")
		if after == "" {
			before = strings.TrimSuffix(strings.TrimSuffix(before, "\n"), "\r")
		}
	}
	return before + after
}

// appendDirectiveOnce appends directive to the agent instructions file at path
// (Claude's CLAUDE.md or Codex's AGENTS.md), creating it if needed. It is
// idempotent — the directive is added only when not already present — and
// existing content is preserved.
func appendDirectiveOnce(path, directive string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		if !os.IsNotExist(err) {
			return err
		}
		// File doesn't exist, create it with the directive.
		return os.WriteFile(path, []byte(directive+"\n"), 0644)
	}

	content := string(data)
	if strings.Contains(content, directive) {
		// Directive already present, nothing to do.
		return nil
	}

	if len(content) > 0 && content[len(content)-1] != '\n' {
		content += "\n"
	}
	content += "\n" + directive + "\n"

	return os.WriteFile(path, []byte(content), 0644)
}
