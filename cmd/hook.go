package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gartnera/lite-sandbox/config"
	"github.com/gartnera/lite-sandbox/internal/approval"
	"github.com/gartnera/lite-sandbox/internal/audit"
	"github.com/gartnera/lite-sandbox/internal/configrequest"
	"github.com/gartnera/lite-sandbox/internal/hook"
	bash_sandboxed "github.com/gartnera/lite-sandbox/tool/bash_sandboxed"
)

// hookToolMatcher is the tool matcher used when the PreToolUse hook is
// registered in settings.json (Claude Code) or config.toml (Codex). It covers
// the built-in shell tools, Bash and Monitor (which the hook redirects to the
// MCP tool), and the filesystem tools whose paths we govern. apply_patch is
// Codex's file-editing tool (Claude never emits it, so it is a harmless no-op
// there). The hook itself re-checks the tool name, so the matcher is just an
// optimization that avoids invoking the binary for unrelated tools.
const hookToolMatcher = bashValidateMatcher + "|" + fileToolMatcher + "|apply_patch"

// fileToolMatcher is Claude Code's built-in file tools whose paths the hook
// confines to the sandbox's readable and writable paths.
const fileToolMatcher = "Read|Edit|Write|NotebookEdit|Glob|Grep"

// bashValidateMatcher is the matcher used in --bash-ast-hook-mode, where the
// hook only governs the built-in shell tools (validating their command rather
// than redirecting it) and leaves the filesystem tools to Claude Code's normal
// flow. Monitor runs its command in the background with the same shell as
// Bash, so it is governed alongside it.
const bashValidateMatcher = "Bash|Monitor"

// mcpToolPrefix identifies the sandbox's own MCP tools (mcp__lite-sandbox__bash
// and its background-process companions), and mcpToolMatcher is the
// corresponding settings.json hook matcher (matchers are regexes).
const (
	mcpToolPrefix  = "mcp__lite-sandbox__"
	mcpToolMatcher = "mcp__lite-sandbox__.*"
)

// claudePluginMCPToolPrefix is how Claude Code names the sandbox's MCP tools
// when lite-sandbox's Claude Code plugin (see claude_plugin.go)
// declares the server: mcp__plugin_<plugin>_<server>__<tool>, with the plugin
// named lite-sandbox and its server sandbox. claudePluginMCPToolMatcher is
// the plugin's hooks.json matcher for them.
const (
	claudePluginMCPToolPrefix  = "mcp__plugin_lite-sandbox_sandbox__"
	claudePluginMCPToolMatcher = "mcp__plugin_lite-sandbox_sandbox__.*"
)

// grokMCPToolPrefix is how Grok Build names the sandbox's MCP tools:
// `<server>__<tool>`, with no mcp__ prefix (lite-sandbox__bash, ...). The model
// reaches them through Grok's use_tool dispatcher, and hooks see the qualified
// name.
const grokMCPToolPrefix = grokServerName + "__"

// piMCPToolPrefix is how pi names the sandbox's MCP tools:
// `mcp__<server>__<tool>` with every character other than letters, digits and
// _ replaced by _, so lite-sandbox's tools are mcp__lite_sandbox__bash, ...
const piMCPToolPrefix = "mcp__lite_sandbox__"

// opencodeMCPToolPrefix is how opencode names the sandbox's MCP tools,
// `<server>_<tool>` (lite-sandbox_bash, ...), in its tool hooks and
// permission rules. In a Code Mode program the model calls the same tool as
// tools["lite-sandbox"].bash, and a top-level call may spell it by that
// qualified name, lite-sandbox.bash; the plugin sends either as
// lite-sandbox_bash.
const opencodeMCPToolPrefix = "lite-sandbox_"

// isSandboxBashTool reports whether the event is a call to the sandbox's own
// bash MCP tool, under the name the sending agent gives it.
func isSandboxBashTool(event *hook.Event, opts hookOptions) bool {
	if event.FromAntigravity() {
		tool, ok := event.IsAntigravitySandboxMCPTool(opts.antigravityServer())
		return ok && tool == "bash"
	}
	switch {
	case event.FromPi():
		return event.ToolName == piMCPToolPrefix+"bash"
	case event.FromOpencode():
		return event.ToolName == opencodeMCPToolPrefix+"bash"
	}
	return event.ToolName == mcpToolPrefix+"bash" || event.ToolName == claudePluginMCPToolPrefix+"bash"
}

// isSandboxMCPTool reports whether the event is a call to any of the
// sandbox's MCP tools (bash, kill_shell, list_shells).
func isSandboxMCPTool(event *hook.Event, opts hookOptions) bool {
	if event.FromAntigravity() {
		_, ok := event.IsAntigravitySandboxMCPTool(opts.antigravityServer())
		return ok
	}
	switch {
	case event.FromPi():
		return strings.HasPrefix(event.ToolName, piMCPToolPrefix)
	case event.FromOpencode():
		return strings.HasPrefix(event.ToolName, opencodeMCPToolPrefix)
	}
	return strings.HasPrefix(event.ToolName, mcpToolPrefix) ||
		isClaudePluginMCPTool(event.ToolName) ||
		strings.HasPrefix(event.ToolName, grokMCPToolPrefix)
}

// sandboxMCPToolNames are the tools the sandbox's MCP server registers
// (newMCPServer).
var sandboxMCPToolNames = []string{"bash", "kill_shell", "list_shells"}

// isClaudePluginMCPTool reports whether name is one of the sandbox's tools
// under the Claude Code plugin's naming. It matches the tool names exactly
// rather than the prefix, which another MCP server's tools could share: a
// server named plugin_lite-sandbox_sandbox, or the plugin's own server under
// a longer name, would otherwise be pre-approved too.
func isClaudePluginMCPTool(name string) bool {
	tool, ok := strings.CutPrefix(name, claudePluginMCPToolPrefix)
	return ok && slices.Contains(sandboxMCPToolNames, tool)
}

// hookOptions are the hook's flags, fixed by the installer when it registers
// the hook.
type hookOptions struct {
	// validateBash selects the --bash-ast-hook-mode behavior: instead of
	// denying the built-in Bash tool, parse and validate its command against
	// the sandbox and allow it when it passes. Set by --validate-bash.
	validateBash bool
	// configRequests says the MCP server runs config requests
	// (serve-mcp --config-requests) and this agent prompts the user when the
	// hook answers "ask". Only then does the hook put a config request — a bash
	// tool call that is just `lite-sandbox config ...` — before the user; without
	// it the call is pre-approved like any other and the sandbox's deny list
	// refuses it. Set by --config-requests.
	configRequests bool
	// claudePlugin says the hook was registered by lite-sandbox's Claude Code
	// plugin, whose MCP server Claude Code names
	// mcp__plugin_lite-sandbox_sandbox__* rather than mcp__lite-sandbox__*, so
	// the hook's redirects and directives name that tool instead. Set by
	// --claude-plugin.
	claudePlugin bool
	// antigravityPlugin says the hook was registered by lite-sandbox's
	// Antigravity plugin, whose MCP server Antigravity names
	// lite-sandbox_sandbox rather than lite-sandbox, so the hook recognizes
	// and names the sandbox's tools under that server. Set by
	// --antigravity-plugin.
	antigravityPlugin bool
}

// antigravityServer is the name Antigravity gives the sandbox's MCP server
// under these options.
func (o hookOptions) antigravityServer() string {
	if o.antigravityPlugin {
		return hook.AntigravityPluginMCPServerName
	}
	return hook.AntigravityMCPServerName
}

// claudeSandboxTool is the name Claude Code gives the sandbox's bash tool
// under these options.
func (o hookOptions) claudeSandboxTool() string {
	if o.claudePlugin {
		return claudePluginMCPToolPrefix + "bash"
	}
	return mcpToolPrefix + "bash"
}

var hookFlags hookOptions

var hookCmd = &cobra.Command{
	Use:   "hook",
	Short: "Evaluate a Claude Code, Codex, Grok Build, pi, opencode, or Antigravity PreToolUse event (or a Claude Code PermissionRequest event) from stdin",
	Long: "Reads a PreToolUse hook event as JSON on stdin (Claude Code's protocol, which " +
		"Codex and Grok Build also speak, and lite-sandbox's pi extension and opencode plugin send, " +
		"or Antigravity CLI's own, answered in its shape) and enforces " +
		"the sandbox's filesystem boundaries: reads outside the readable paths and " +
		"writes outside the writable paths are denied. The sandbox's own MCP tools " +
		"(mcp__lite-sandbox__*) are allowed outright, so they stay prompt-free in " +
		"subagents and skills, which do not inherit permissions.allow " +
		"(anthropics/claude-code#18950). All other calls defer to " +
		"Claude Code's normal permission flow. Invoked by Claude Code; registered " +
		"by `lite-sandbox install`.\n\n" +
		"For Claude Code's PermissionRequest event, it allows the sandbox's MCP tools in " +
		"plan mode, where Claude Code ignores the PreToolUse allow and permissions.allow, " +
		"except for a call the PreToolUse hook answers \"ask\", which is left to the user.\n\n" +
		"With --validate-bash, the built-in Bash tool is validated through the " +
		"sandbox (AST whitelist + path boundaries) and allowed when it passes " +
		"instead of being redirected to the MCP tool.\n\n" +
		"With --config-requests, a bash tool call that is just `lite-sandbox config ...` " +
		"is answered \"ask\" instead, and recorded so the MCP server (serve-mcp " +
		"--config-requests) knows the user was asked before it runs the change. " +
		"Likewise a bash tool call that runs a command whose commands entry has ask: true.\n\n" +
		"With --validate-bash, a built-in Bash command that runs such a command is answered " +
		"\"ask\" when the agent puts an ask to the user (Claude Code), and denied otherwise.\n\n" +
		"For Claude Code's SessionStart and SubagentStart events, it adds the usage directive to the " +
		"context (lite-sandbox's Claude Code plugin registers it for both). With --claude-plugin, " +
		"the sandbox's MCP tools are named as the plugin declares them " +
		"(mcp__plugin_lite-sandbox_sandbox__*) in its redirects and directive. With --antigravity-plugin, " +
		"Antigravity's sandbox tools are recognized and named under the server name lite-sandbox's " +
		"Antigravity plugin gives them (lite-sandbox_sandbox).",
	Hidden: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		return runHook(cmd, hookFlags)
	},
}

func init() {
	hookCmd.Flags().BoolVar(&hookFlags.validateBash, "validate-bash", false,
		"validate the built-in Bash command through the sandbox and allow it when it passes, instead of denying it")
	hookCmd.Flags().BoolVar(&hookFlags.configRequests, "config-requests", false,
		"ask the user to approve each `lite-sandbox config` command run with the sandbox's bash tool (the server runs only those the hook asked about)")
	hookCmd.Flags().BoolVar(&hookFlags.claudePlugin, "claude-plugin", false,
		"name the sandbox's MCP tools as lite-sandbox's Claude Code plugin declares them (mcp__plugin_lite-sandbox_sandbox__*)")
	hookCmd.Flags().BoolVar(&hookFlags.antigravityPlugin, "antigravity-plugin", false,
		"recognize and name Antigravity's sandbox MCP tools under the server name lite-sandbox's Antigravity plugin gives them (lite-sandbox_sandbox)")
	rootCmd.AddCommand(hookCmd)
}

// runHook is the hot path Claude Code invokes per tool call. It is deliberately
// fail-open: any internal error (unparseable event, missing cwd) defers to
// Claude Code's normal permission flow rather than blocking the user's work.
func runHook(cmd *cobra.Command, opts hookOptions) error {
	out := cmd.OutOrStdout()
	errOut := cmd.ErrOrStderr()

	event, perr := hook.ParseEvent(cmd.InOrStdin())
	if event != nil && event.FromAntigravity() {
		return runAntigravityHook(event, opts, perr, out, errOut)
	}
	if event == nil {
		// Could not even decode the envelope; defer (exit 0, no output).
		fmt.Fprintf(errOut, "lite-sandbox hook: %v\n", perr)
		return nil
	}
	if perr != nil {
		// tool_input failed to decode but we can still act on tool name.
		fmt.Fprintf(errOut, "lite-sandbox hook: %v\n", perr)
	}
	if event.HookEventName == hook.EventPermissionRequest {
		if d := evaluatePermissionRequest(event, opts); d != nil {
			return d.Write(out)
		}
		return nil
	}
	if event.HookEventName == hook.EventSessionStart || event.HookEventName == hook.EventSubagentStart {
		return sessionDirective(event, opts).Write(out)
	}
	if event.HookEventName != hook.EventPreToolUse {
		// Not our event; defer.
		return nil
	}

	decision := evaluate(event, opts)
	if decision == nil && event.FromOpencode() {
		// lite-sandbox's opencode plugin forwards only the calls it governs,
		// and rejects one the hook gives no answer for, so that a hook that
		// failed before deciding blocks the call. Its deferrals are allows.
		decision = hook.NewDecision(hook.DecisionAllow, "lite-sandbox: nothing to enforce for this call.")
	}
	if decision != nil && event.FromCodex() && decision.HookSpecificOutput.PermissionDecision == hook.DecisionAllow {
		// Codex doesn't support a bare "allow": it counts the output as a
		// failed hook run, and since the hook is registered with
		// onFailure = "block" (codexHookOnFailure), a failure refuses the call.
		// Deferring leaves the call to Codex's own approval flow, which is
		// what an unsupported allow got before Codex had onFailure.
		decision = nil
	}
	if decision == nil {
		// Nothing to enforce: defer to normal permission flow (no JSON).
		return nil
	}
	return decision.Write(out)
}

// runAntigravityHook answers an Antigravity CLI event. Antigravity requires a
// decision on stdout, so a deferral is written as one ("allow", which hands
// the call to Antigravity's own policy) rather than left silent.
func runAntigravityHook(event *hook.Event, opts hookOptions, perr error, out, errOut io.Writer) error {
	if perr != nil {
		fmt.Fprintf(errOut, "lite-sandbox hook: %v\n", perr)
	}
	var decision *hook.Decision
	if event.HookEventName == hook.EventPreToolUse {
		// The flags are the installer's; of them only --antigravity-plugin
		// applies to Antigravity, which can't put an ask to the user
		// (hook.Event.CanAsk) and whose shell is always redirected.
		decision = evaluate(event, hookOptions{antigravityPlugin: opts.antigravityPlugin})
	}
	return decision.WriteAntigravity(out)
}

// sessionDirective answers a Claude Code SessionStart or SubagentStart event
// with the usage directives as additional context. lite-sandbox's Claude Code
// plugin registers it for both, since a plugin can't add to CLAUDE.md, and a
// subagent may not see what SessionStart added to the main conversation. The
// config request directive is included only when the hook puts config
// requests to the user (--config-requests); the REPL directive always is.
func sessionDirective(event *hook.Event, opts hookOptions) *hook.ContextDecision {
	tool := opts.claudeSandboxTool()
	directives := claudeDirectivesFor(tool)
	if !opts.configRequests {
		directives = directives[:1]
	}
	directives = append(directives, claudeREPLDirective(tool))
	return hook.NewContextDecision(event.HookEventName, strings.Join(directives, "\n\n"))
}

// evaluate returns a decision for a governed tool call, or nil to defer to
// Claude Code's normal permission flow. For the built-in Bash tool: when
// validateBash is set (--bash-ast-hook-mode) the command is validated through
// the sandbox and allowed when it passes; otherwise it is redirected to the
// sandboxed MCP tool. Filesystem tools are checked against path boundaries.
func evaluate(event *hook.Event, opts hookOptions) *hook.Decision {
	// A config request rewrites the policy itself, so unlike every other
	// sandbox bash command it is never pre-approved: the user confirms it.
	// Its decisions are about running `lite-sandbox config`, so they get no
	// hint suggesting it.
	if isSandboxBashTool(event, opts) {
		if d := evaluateConfigRequest(event, opts); d != nil {
			return d
		}
		if d := evaluateAskCommand(event, opts); d != nil {
			return d
		}
	}
	d := evaluateTool(event, opts)
	// A denial naming a `lite-sandbox config` fix also says the agent can run
	// it, when this agent can put config requests to the user.
	if d != nil && opts.configRequests && !event.FromGrok() && !event.FromAntigravity() &&
		d.HookSpecificOutput.PermissionDecision == hook.DecisionDeny {
		d.HookSpecificOutput.PermissionDecisionReason = withConfigRequestHint(d.HookSpecificOutput.PermissionDecisionReason)
	}
	return d
}

// evaluateTool is evaluate before the config request hint.
func evaluateTool(event *hook.Event, opts hookOptions) *hook.Decision {
	validateBash := opts.validateBash
	// The sandbox's own MCP tools are pre-approved via the hook because
	// subagents and skills do not inherit permissions.allow from settings.json
	// (anthropics/claude-code#18950) but PreToolUse hooks still fire there.
	// This grants nothing the installer's allow rules don't already: the tools
	// validate and sandbox every command themselves.
	if isSandboxMCPTool(event, opts) {
		return hook.NewDecision(hook.DecisionAllow,
			"Pre-approved by lite-sandbox: its MCP tools validate and sandbox every command themselves.")
	}
	// A Monitor WebSocket watch runs no shell: it is network access by the
	// agent itself, like WebFetch, and Claude Code asks before opening one.
	if in, ok := event.ToolInput.(*hook.MonitorInput); ok && in.IsWebSocket() {
		return nil
	}
	// Claude Code's and Codex's Bash, Claude Code's Monitor, one of Grok
	// Build's shell tools (run_terminal_command, monitor, ...), pi's bash, or
	// opencode's shell. The redirect needs only the name. pi's powershell
	// tool runs PowerShell, which the bash validator cannot check, so it is
	// always redirected, as is opencode's shell: opencode has no
	// --bash-ast-hook-mode.
	if event.IsShellTool() && (!validateBash || event.FromOpencode() || event.FromAntigravity() ||
		(event.FromPi() && event.ToolName == hook.PiToolPowerShell)) {
		return denyBuiltinBash(event, opts)
	}
	if d := denyUninspectableGrokInput(event); d != nil {
		return d
	}
	if d := denyUninspectableOpencodeInput(event); d != nil {
		return d
	}
	if d := denyUninspectableAntigravityInput(event); d != nil {
		return d
	}
	if event.IsShellTool() {
		return validateBuiltinBash(event)
	}
	return evaluatePathPolicy(event)
}

// evaluateConfigRequest decides a sandbox bash tool call that is a config
// request (configrequest.Parse), or returns nil for any other command. When
// this agent was installed to make config requests (--config-requests), it
// parses the request as the config command will (parseConfigRequest, which
// refuses --dir and whole-file commands), records a ticket for the exact
// request and answers "ask", so the agent prompts the user; the server runs the request only on that ticket (see
// internal/configrequest), for its session only. A request ending in --save,
// which writes such a change to the config file, is never put to the user:
// it is allowed when the user approved the same request in a server session
// that is still running (configrequest.Granted), and denied otherwise. Without the flag it returns nil: the call is
// pre-approved like any other, and the sandbox's deny list refuses it.
func evaluateConfigRequest(event *hook.Event, opts hookOptions) *hook.Decision {
	if !opts.configRequests || event.FromGrok() || event.FromAntigravity() {
		return nil
	}
	// Read exactly as the server does (bashToolArgs), so the command the hook
	// judges is the one that runs. Input the server cannot read either is
	// refused there, so deferring to the usual pre-approval is safe.
	var args map[string]any
	if err := json.Unmarshal(event.RawToolInput, &args); err != nil {
		return nil
	}
	command, background, ok := bashToolArgs(args)
	if !ok {
		return nil
	}
	req, ok := configrequest.Parse(command)
	if !ok {
		return nil
	}
	if background {
		return hook.NewDecision(hook.DecisionDeny,
			"Blocked by lite-sandbox: run `lite-sandbox config` in the foreground (run_in_background false).")
	}
	scope, err := parseConfigRequest(req)
	if err != nil {
		return hook.NewDecision(hook.DecisionDeny, "Blocked by lite-sandbox: "+err.Error())
	}
	if scope.ReadOnly {
		// A read changes nothing; the server runs it without a ticket.
		return hook.NewDecision(hook.DecisionAllow,
			"Pre-approved by lite-sandbox: `"+req.Command()+"` only reads the config.")
	}
	cwd := eventCWD(event)
	// The ticket names the directory shown here, so the server runs the
	// request only if it resolves the same one.
	scopeDir := configrequest.DefaultDir(cwd)
	if !configrequest.Displayable(scopeDir) {
		return hook.NewDecision(hook.DecisionDeny, fmt.Sprintf(
			"Blocked by lite-sandbox: the project directory %q contains characters the approval prompt cannot show faithfully", scopeDir))
	}
	if scope.Save {
		// A save is never put to the user: it keeps a change they approved in
		// the server's session, which the server recorded as a grant, and the
		// server refuses one for any other (it checks its own session, not
		// the grant).
		base, _ := req.SplitSave()
		if configrequest.Granted(cwd, scopeDir, base) {
			return hook.NewDecision(hook.DecisionAllow,
				"Pre-approved by lite-sandbox: the user approved `"+base.Command()+"` in this session; "+configrequest.SaveFlag+" keeps it.")
		}
		return hook.NewDecision(hook.DecisionDeny, fmt.Sprintf(
			"Blocked by lite-sandbox: `%s` keeps a change the user approved in this agent session, and `%s` was not. "+
				"Run `%s` first, without %s, so the user is asked to approve it; once approved, re-run it with %s to keep it.",
			req.Command(), base.Command(), base.Command(), configrequest.SaveFlag, configrequest.SaveFlag))
	}
	if err := configrequest.Issue(cwd, scopeDir, req); err != nil {
		return hook.NewDecision(hook.DecisionDeny, fmt.Sprintf(
			"Blocked by lite-sandbox: could not record the request for the user's approval: %v", err))
	}
	return hook.NewDecision(hook.DecisionAsk,
		req.Command()+"\n"+scope.Summary(tildePath(scopeDir))+"\n"+configrequest.TemporaryNote)
}

// tildePath abbreviates the home directory in p as ~, for display.
func tildePath(p string) string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return p
	}
	if p == home {
		return "~"
	}
	if rest, ok := strings.CutPrefix(p, home+string(filepath.Separator)); ok {
		return "~" + string(filepath.Separator) + rest
	}
	return p
}

// evaluateAskCommand decides a sandbox bash tool call whose command runs
// a prompted invocation (a commands entry with ask: true), or returns nil
// for any other command. When this agent was installed to make config
// requests (--config-requests, which the server's flag of the same name
// pairs with), it validates the command as the server would once approved —
// a command the sandbox refuses anyway is denied with that error rather than
// put to the user — then records a ticket for the exact command and answers
// "ask"; the server treats the call as approved only on that ticket (see
// internal/approval). Without the flag it returns nil: the call is
// pre-approved like any other, and the sandbox refuses the prompted command
// for want of an approval.
func evaluateAskCommand(event *hook.Event, opts hookOptions) *hook.Decision {
	if !opts.configRequests || !event.CanAsk() {
		return nil
	}
	var args map[string]any
	if err := json.Unmarshal(event.RawToolInput, &args); err != nil {
		return nil
	}
	command, _, ok := bashToolArgs(args)
	if !ok {
		return nil
	}
	cwd := eventCWD(event)
	if cwd == "" {
		return nil
	}
	sb, prompted := promptedCommands(command, cwd)
	if sb == nil {
		return nil
	}
	defer sb.Close()
	readPaths, writePaths := sandboxPaths(sb, cwd)
	if err := sb.ValidateCommandContext(bash_sandboxed.WithApproval(context.Background()), command, cwd, readPaths, writePaths); err != nil {
		return hook.NewDecision(hook.DecisionDeny, "Blocked by lite-sandbox: this command did not pass sandbox validation: "+withConfigRequestHint(err.Error()))
	}
	reason := askReason(prompted)
	if event.FromOpencode() {
		// opencode's prompt shows the plugin's request by its title alone, and
		// a Code Mode program can build the command at run time, so the reason
		// leads with the command itself, which must then show as it is.
		if !configrequest.Displayable(command) {
			return hook.NewDecision(hook.DecisionDeny,
				"Blocked by lite-sandbox: this command runs a command the sandbox's config asks the user to approve, "+
					"and it contains characters (such as a line break) the approval prompt cannot show faithfully. "+
					"Put it on one line.")
		}
		reason = command + "\n" + strings.TrimPrefix(reason, "lite-sandbox: ")
	}
	if err := approval.Issue(cwd, approval.CommandSubject(command), command); err != nil {
		return hook.NewDecision(hook.DecisionDeny, fmt.Sprintf(
			"Blocked by lite-sandbox: could not record the command for the user's approval: %v", err))
	}
	return hook.NewDecision(hook.DecisionAsk, reason)
}

// promptedCommands returns the commands entries with ask: true that command
// runs, with the sandbox that found them (the caller closes it), or a nil
// sandbox when it runs none. It has no side effects. It is the hot path for
// every sandbox bash call, so it reads the settings alone and builds a sandbox
// only when some entry asks.
func promptedCommands(command, cwd string) (*bash_sandboxed.Sandbox, []string) {
	if cfg, err := config.LoadSettingsForDirectory(cwd); err != nil || len(cfg.AskCommandList()) == 0 {
		return nil, nil
	}
	sb := configuredSandbox(cwd)
	prompted := sb.AskCommands(command)
	if len(prompted) == 0 {
		sb.Close()
		return nil, nil
	}
	return sb, prompted
}

// evaluatePermissionRequest answers Claude Code's PermissionRequest event,
// which fires when Claude Code is about to prompt the user for a tool call.
// It allows a call to one of the sandbox's MCP tools in plan mode, and
// otherwise returns nil to leave the prompt to the user.
//
// Plan mode is the one place the PreToolUse allow (evaluateTool) and the
// installer's permissions.allow rules don't reach: Claude Code ignores both
// for a call it doesn't consider read-only, and it counts every MCP tool as
// such (https://code.claude.com/docs/en/permissions.md#hook-approvals-in-plan-mode,
// anthropics/claude-code#104446). A PermissionRequest allow still applies
// there. Like the PreToolUse allow, it grants nothing the sandbox doesn't
// already police: the tools validate and sandbox every command themselves,
// and Claude Code still applies matching deny and ask rules.
//
// It must not answer for a call that PreToolUse put to the user on purpose.
// Claude Code shows that prompt too, and so fires this event for it. That
// covers a config request and a command whose commands entry has ask: true:
// for those it defers, so the user still decides. It is side-effect free:
// the approval tickets those prompts depend on are issued by PreToolUse
// alone.
//
// Plan mode writes: a call allowed here runs with the sandbox's usual write
// set, the same as outside plan mode. This is the place to consult a setting
// that confines plan mode to reads instead.
func evaluatePermissionRequest(event *hook.Event, opts hookOptions) *hook.PermissionRequestDecision {
	if event.PermissionMode != hook.PermissionModePlan || !isSandboxMCPTool(event, opts) ||
		event.FromGrok() || event.FromPi() || event.FromCodex() || event.FromOpencode() || event.FromAntigravity() {
		return nil
	}
	if isSandboxBashTool(event, opts) && needsUserApproval(event, opts) {
		return nil
	}
	return hook.NewPermissionRequestDecision(hook.BehaviorAllow)
}

// needsUserApproval reports whether a sandbox bash call is one that
// evaluateConfigRequest or evaluateAskCommand would put to the user: a config
// request that changes the config (other than a --save), or a command running a commands entry with
// ask: true. It reads the call as they do but issues no ticket. When the
// arguments can't be read it answers true, so the user decides.
func needsUserApproval(event *hook.Event, opts hookOptions) bool {
	if !opts.configRequests {
		// Without --config-requests neither is ever put to the user: the server
		// refuses both outright, so there is nothing to protect.
		return false
	}
	var args map[string]any
	if err := json.Unmarshal(event.RawToolInput, &args); err != nil {
		return true
	}
	command, _, ok := bashToolArgs(args)
	if !ok {
		return true
	}
	if req, ok := configrequest.Parse(command); ok {
		// A --save is allowed or denied outright, never asked.
		scope, err := parseConfigRequest(req)
		return err != nil || !scope.ReadOnly && !scope.Save
	}
	cwd := eventCWD(event)
	if cwd == "" {
		return true
	}
	sb, _ := promptedCommands(command, cwd)
	if sb == nil {
		return false
	}
	sb.Close()
	return true
}

// askReason is the "ask" reason for a command running the prompted
// entries, shown with the user's permission prompt.
func askReason(prompted []string) string {
	quoted := make([]string, len(prompted))
	for i, p := range prompted {
		quoted[i] = "`" + p + "`"
	}
	return "lite-sandbox: this command runs " + strings.Join(quoted, ", ") +
		", which the sandbox's config asks you to approve each time (commands entries with ask: true)."
}

// denyUninspectableGrokInput blocks a governed Grok Build tool call whose
// arguments the hook cannot read: either Grok clipped them (over its 128 KiB
// hook payload limit, sent as a truncated string) or they do not decode (a
// value of the wrong type). With no command or path to check, deferring would
// let a large write outside the project, or a command in
// --bash-ast-hook-mode, through unchecked — Grok's own argument parsing is
// lenient enough that the call may still run. A read, write or delete that
// names no path the hook reads (a key it doesn't model, and no resolvedPath)
// is denied the same way, since unlike a search it has no harmless default.
// This is the one case the hook fails closed, and only where the mode
// enforces the checks.
func denyUninspectableGrokInput(event *hook.Event) *hook.Decision {
	if !event.FromGrok() || !hook.IsGrokTool(event.ToolName) {
		return nil
	}
	pt, isPath := event.ToolInput.(*hook.PathToolInput)
	noWritePath := isPath && pt.NeedsPath() && len(pt.PathsWith(event.ResolvedPath)) == 0
	if !event.ToolInputTruncated && event.ToolInput != nil && !noWritePath {
		return nil
	}
	if cfg, _ := config.LoadSettingsForDirectory(eventCWD(event)); cfg.EffectiveMode() == config.ModeOpen {
		return nil
	}
	if event.ToolInputTruncated {
		return hook.NewDecision(hook.DecisionDeny, fmt.Sprintf(
			"Blocked by lite-sandbox: this %s call is over Grok's 128 KiB hook limit, so its paths cannot be checked. "+
				"Split it into smaller calls (e.g. write part of the file, then add the rest with edits).",
			event.ToolName,
		))
	}
	if noWritePath {
		return hook.NewDecision(hook.DecisionDeny, fmt.Sprintf(
			"Blocked by lite-sandbox: this %s call names no file path the sandbox can check. "+
				"Pass the file in file_path or path.",
			event.ToolName,
		))
	}
	return hook.NewDecision(hook.DecisionDeny, fmt.Sprintf(
		"Blocked by lite-sandbox: the %s arguments could not be read, so their paths cannot be checked. "+
			"Pass each path (and the command) as a plain string.",
		event.ToolName,
	))
}

// opencodeMediaOutputs returns the paths an opencode media tool may write for
// each requested path: the path itself, and every existing entry beside it
// whose name starts with the path's name without its extension.
// generate_image saves to the path with the extension of the image's real
// format, and generate_video its second and later videos to name-1.ext,
// name-2.ext, ..., writing through a symlink already at that name; listing
// the entries lets the boundary check follow such a link.
func opencodeMediaOutputs(cwd string, paths []string) []string {
	out := slices.Clone(paths)
	sep := string(filepath.Separator)
	for _, p := range paths {
		abs := p
		if !filepath.IsAbs(abs) {
			if cwd == "" {
				continue
			}
			abs = cwd + sep + abs
		}
		dir, base := filepath.Split(abs)
		stem := strings.TrimSuffix(base, filepath.Ext(base))
		if stem == "" {
			continue
		}
		// The siblings are listed in both readings of a ".." in the
		// directory: as written, where after a symlink it names the parent
		// of the link's target, and cleaned, as opencode may open it.
		dirs := []string{dir}
		if c := strings.TrimSuffix(filepath.Clean(dir), sep) + sep; c != dir {
			dirs = append(dirs, c)
		}
		for _, d := range dirs {
			entries, err := os.ReadDir(d)
			if err != nil {
				continue
			}
			for _, e := range entries {
				if strings.HasPrefix(e.Name(), stem) {
					if q := d + e.Name(); !slices.Contains(out, q) {
						out = append(out, q)
					}
				}
			}
		}
	}
	return out
}

// denyUninspectableOpencodeInput blocks a governed opencode tool call whose
// arguments the hook cannot read (a value of the wrong type, or input that is
// not an object). The plugin forwards a call before the tool decodes it, and
// deferring would let the call run unchecked if opencode reads the input
// some other way, so the hook fails closed here, where the mode enforces the
// checks. A call opencode would reject anyway loses nothing.
func denyUninspectableOpencodeInput(event *hook.Event) *hook.Decision {
	if !event.FromOpencode() || !hook.IsOpencodeTool(event.ToolName) || event.ToolInput != nil {
		return nil
	}
	if cfg, _ := config.LoadSettingsForDirectory(eventCWD(event)); cfg.EffectiveMode() == config.ModeOpen {
		return nil
	}
	return hook.NewDecision(hook.DecisionDeny, fmt.Sprintf(
		"Blocked by lite-sandbox: the %s arguments could not be read, so their paths cannot be checked. "+
			"Pass each path as a plain string.",
		event.ToolName,
	))
}

// denyUninspectableAntigravityInput blocks a governed Antigravity tool call
// whose arguments the hook cannot read (a value of the wrong type, or args
// that are not an object). Deferring would let the call run unchecked if
// Antigravity reads the arguments some other way, so the hook fails closed
// here, where the mode enforces the checks.
func denyUninspectableAntigravityInput(event *hook.Event) *hook.Decision {
	if !event.FromAntigravity() || !hook.IsAntigravityTool(event.ToolName) || event.ToolInput != nil {
		return nil
	}
	if event.ToolName == hook.AntigravityToolCallMCPTool {
		// Only a call naming the sandbox server is acted on; any other is
		// Antigravity's to decide.
		return nil
	}
	if cfg, _ := config.LoadSettingsForDirectory(eventCWD(event)); cfg.EffectiveMode() == config.ModeOpen {
		return nil
	}
	return hook.NewDecision(hook.DecisionDeny, fmt.Sprintf(
		"Blocked by lite-sandbox: the %s arguments could not be read, so their paths cannot be checked. "+
			"Pass each path as a plain string.",
		event.ToolName,
	))
}

// denyBuiltinBash blocks a built-in shell tool and points the model at the
// sandboxed MCP tool, which runs the same command through lite-sandbox's
// validation and path boundaries. The built-in shell tools have no sandbox.
func denyBuiltinBash(event *hook.Event, opts hookOptions) *hook.Decision {
	if !event.IsShellTool() {
		return nil
	}
	if event.FromGrok() {
		// Grok clips the reason to 256 characters, so it carries only the
		// redirect; the rules file explains the rest.
		return hook.NewDecision(hook.DecisionDeny, fmt.Sprintf(
			"Blocked by lite-sandbox: the built-in %s tool is disabled. %s",
			event.ToolName, grokRedirectHint,
		))
	}
	tool := opts.claudeSandboxTool()
	if event.FromPi() {
		tool = piMCPToolPrefix + "bash"
	}
	instead := "Use the " + tool + " tool instead."
	switch {
	case event.FromOpencode():
		instead = "Use the `bash` tool of the `lite-sandbox` MCP server instead " +
			"(in Code Mode, call `tools[\"lite-sandbox\"].bash({ command })` from `execute`)."
	case event.FromAntigravity():
		instead = antigravityRedirectHint(opts.antigravityServer())
	case event.FromPi() && event.ToolName == hook.PiToolPowerShell:
		instead = "Use the " + tool + " tool instead (it runs bash, not PowerShell)."
	case event.ToolName == hook.ToolMonitor:
		// The MCP tool's background shells take Monitor's place. A client
		// that runs MCP tasks reports when one finishes, so a watch written
		// to exit once its condition holds wakes the model when it matters,
		// where a stream that never ends would have to be polled.
		instead = "Run it in a background shell instead: call " + tool +
			" with run_in_background: true. Write the command to exit once the condition " +
			"you are waiting for is met and prints a line saying so (e.g. an until-loop " +
			"that checks and sleeps, then echoes), so its finishing is the signal, " +
			"rather than streaming output forever; " +
			"read the output file it names to follow progress."
	}
	// The model knows the command it just sent, so the reason does not
	// echo it back.
	reason := fmt.Sprintf("Blocked by lite-sandbox: the built-in %s tool is disabled.\n%s",
		event.ToolName, instead)
	return hook.NewDecision(hook.DecisionDeny, reason)
}

// validateBuiltinBash parses and validates the built-in Bash tool's command
// through the sandbox (AST whitelist + read/write path boundaries). A command
// that passes is allowed outright (skipping the permission prompt, mirroring the
// MCP tool's pre-approval); a command that fails is denied with the validation
// error so the model can correct it. Any inability to inspect the command
// (missing input, no cwd) fails open to Claude Code's normal flow.
//
// A command that runs a prompted invocation (a commands entry with
// ask: true) is validated as approved and, when it passes, answered "ask"
// so the agent puts it to the user — when the agent does that
// (hook.Event.CanAsk: Claude Code, not Codex or Grok Build). The built-in Bash
// tool runs only once the user approves, so no ticket is needed. Otherwise
// the ask check stands and the command is denied.
func validateBuiltinBash(event *hook.Event) *hook.Decision {
	in, ok := event.ToolInput.(hook.ShellInput)
	if !ok || in.ShellCommand() == "" {
		// Could not see the command; defer rather than guess.
		return nil
	}
	// Grok's daemon-route Shell runs the command in working_directory, while
	// the check below resolves its paths from the event's cwd.
	if g, ok := in.(*hook.GrokShellInput); ok && g.WorkingDirectory != "" {
		if cfg, _ := config.LoadSettingsForDirectory(eventCWD(event)); cfg.EffectiveMode() != config.ModeOpen {
			return hook.NewDecision(hook.DecisionDeny,
				"Blocked by lite-sandbox: working_directory is not supported; omit it and cd in the command instead.")
		}
	}

	sb, cwd := sandboxForEvent(event)
	if sb == nil {
		// Without a working directory we cannot resolve path boundaries; defer.
		return nil
	}
	defer sb.Close()
	readPaths, writePaths := sandboxPaths(sb, cwd)

	var prompted []string
	// The agent's own shell runs the command, so this check is all there is.
	ctx := bash_sandboxed.WithStaticOnly(context.Background())
	if event.CanAsk() {
		if prompted = sb.AskCommands(in.ShellCommand()); len(prompted) > 0 {
			ctx = bash_sandboxed.WithApproval(ctx)
		}
	}
	if err := sb.ValidateCommandContext(ctx, in.ShellCommand(), cwd, readPaths, writePaths); err != nil {
		if event.FromGrok() {
			// Short enough to survive Grok's 256-character clip, with the
			// validation error (which names the fix) up front.
			return hook.NewDecision(hook.DecisionDeny, fmt.Sprintf(
				"Blocked by lite-sandbox: this command did not pass sandbox validation: %v", err))
		}
		reason := fmt.Sprintf(
			"Blocked by lite-sandbox: this command did not pass sandbox validation.\n"+
				"Attempted action: %s\n"+
				"Reason: %v\n"+
				"What to do instead: rework the command to use only sandbox-approved, "+
				"non-destructive operations within the project's paths. If this command "+
				"is genuinely needed, ask the user to permit it via `lite-sandbox config` "+
				"(e.g. `config commands allow` or `config paths allow`).",
			in.Describe(), err,
		)
		return hook.NewDecision(hook.DecisionDeny, reason)
	}
	// A pass auto-approves (skipping the permission prompt) only in allowlist
	// mode, where "passed" means the full whitelist held. In denylist and open
	// mode the whitelist is advisory, so a pass says nothing about what the
	// command runs — and the built-in Bash tool has no runtime layer and no OS
	// sandbox worker behind it. Defer to Claude Code's normal permission flow
	// instead: the static checks that did apply were still enforced above.
	// pi has no permission flow of its own — deferring there runs the command
	// unasked — so its extension is told to ask the user instead.
	if len(prompted) > 0 {
		return hook.NewDecision(hook.DecisionAsk, askReason(prompted))
	}
	if cfg, _ := config.LoadSettingsForDirectory(cwd); cfg.EffectiveMode() != config.ModeAllowlist {
		if event.FromPi() {
			return hook.NewDecision(hook.DecisionAsk, fmt.Sprintf(
				"lite-sandbox: in %s mode the command whitelist is advisory, and pi's bash runs this command "+
					"outside the sandbox: %s", cfg.EffectiveMode(), in.Describe()))
		}
		return nil
	}
	return hook.NewDecision(hook.DecisionAllow, "Validated by lite-sandbox: command passed the sandbox AST whitelist and path boundaries.")
}

// evaluatePathPolicy returns a deny decision when a filesystem tool targets a
// path outside the sandbox boundary, or nil to defer to Claude Code's normal
// flow. Read-family tools (Read/Glob/Grep) are checked against the readable
// paths; write-family tools (Edit/Write/NotebookEdit) against the writable
// paths. A Claude Code write that passes every check is allowed outright
// (fileWriteApproval).
func evaluatePathPolicy(event *hook.Event) *hook.Decision {
	// Codex's apply_patch can touch several files in one call; check every write
	// target against the writable boundary.
	if ap, ok := event.ToolInput.(*hook.ApplyPatchInput); ok {
		return evaluateApplyPatch(event, ap)
	}
	// Grok Build's file tools: check every spelling of the target the tool may
	// open (see PathToolInput.Paths), and the path the daemon route says it
	// opens.
	if pt, ok := event.ToolInput.(*hook.PathToolInput); ok {
		paths := pt.PathsWith(event.ResolvedPath)
		if pt.Tool() == hook.GrokToolDelete {
			// Delete removes the directory entry itself, not what a symlink
			// there points to, so the directory holding it must be writable:
			// ~/.bashrc -> <project>/bashrc resolves in bounds but is unlinked
			// from $HOME.
			for _, p := range paths {
				if dir := filepath.Dir(p); !slices.Contains(paths, dir) {
					paths = append(paths, dir)
				}
			}
		}
		return evaluatePaths(event, pt.Describe(), paths, pt.Write())
	}
	// Grok Build's image and video tools read the local files they reference.
	if mi, ok := event.ToolInput.(*hook.MediaInput); ok {
		return evaluatePaths(event, mi.Describe(), mi.Paths(), false)
	}
	// Antigravity's file tools and generate_image's input images.
	switch in := event.ToolInput.(type) {
	case *hook.AntigravityPathInput:
		return evaluatePaths(event, in.Describe(), in.Paths(), in.Write())
	case *hook.AntigravityImageInput:
		return evaluatePaths(event, in.Describe(), in.Paths(), false)
	}
	// pi's file tools.
	if pt, ok := event.ToolInput.(*hook.PiPathInput); ok {
		if pt.SpellingUnknown() {
			reason := fmt.Sprintf("Blocked by lite-sandbox: %s\nThe path has characters pi may read as another file's name "+
				"(too many combining marks, or ones newer than lite-sandbox knows), so it can't be checked.", pt.Describe())
			if auditHookFinding(eventCWD(event), pt.Describe(), pt.Path, reason) {
				return hook.NewDecision(hook.DecisionDeny, reason)
			}
		}
		return evaluatePaths(event, pt.Describe(), pt.Paths(eventCWD(event)), pt.Write())
	}
	// opencode's file tools, patch, and media generation tools.
	switch in := event.ToolInput.(type) {
	case *hook.OpencodePathInput:
		return evaluatePaths(event, in.Describe(), in.Paths(), in.Write())
	case *hook.OpencodePatchInput:
		return evaluatePaths(event, in.Describe(), in.Paths(), true)
	case *hook.OpencodeMediaInput:
		if d := evaluatePaths(event, in.Describe(), in.ReadPaths(), false); d != nil {
			return d
		}
		return evaluatePaths(event, in.Describe(), opencodeMediaOutputs(eventCWD(event), in.WritePaths()), true)
	}

	// Claude Code's Glob searches from an absolute pattern's own leading
	// directory, whatever its path says, so that directory is checked too.
	// There is no .claude deferral here: Claude Code's permission check looks
	// only at the path, so deferring would list the directory unprompted.
	if g, ok := event.ToolInput.(*hook.GlobInput); ok {
		if base := globPatternBase(g.Pattern); base != "" {
			// ripgrep gets the base as written, so the kernel resolves a ".."
			// after a symlink from the link's target, where the boundary check
			// cleans it as text first; judge the kernel's reading as well.
			bases := []string{base}
			if slices.Contains(strings.Split(base, "/"), "..") {
				if r, err := filepath.EvalSymlinks(base); err == nil {
					bases = append(bases, r)
				}
			}
			if d := evaluatePaths(event, g.Describe(), bases, false); d != nil {
				return d
			}
		}
	}

	path, write, governed := fsTarget(event)
	if !governed || path == "" {
		// Not a filesystem tool we govern, or no explicit path was supplied
		// (e.g. Glob/Grep without a path default to cwd, which is allowed).
		return nil
	}
	// The path Claude Code opens: it trims the path and expands a leading ~
	// before resolving it (see hook.ClaudeModelPath), so "~/.aws/credentials"
	// must be judged as the home directory's file, not <cwd>/~/.aws/....
	// The boundary checks below look at both spellings, the opened path
	// first so a denial names it; the .claude deferral looks only at what is
	// opened, so it can't be reached by a spelling that merely looks like a
	// .claude path. A path that trims to nothing opens the working directory.
	target := hook.ClaudeModelPath(path)
	if target == "" {
		target = "."
	}
	paths := []string{target}
	if path != target {
		paths = append(paths, path)
	}

	if isClaudeConfigTarget(target, eventCWD(event), write) {
		return nil
	}

	sb, cwd := sandboxForEvent(event)
	if sb == nil {
		// Without a working directory we cannot resolve the boundary; fail-open.
		return nil
	}
	defer sb.Close()

	what := event.ToolName
	if event.ToolInput != nil {
		what = event.ToolInput.Describe()
	}
	for _, p := range paths {
		if d := boundaryDenial(sb, cwd, what, p, write, event.FromGrok()); d != nil {
			return d
		}
	}
	if !write {
		return nil
	}
	for _, p := range paths {
		if d := agentConfigWriteDecision(event, cwd, what, p); d != nil {
			return d
		}
	}
	// fileWriteApproval gets the path as written: it approves only an
	// absolute path that Claude Code's clean-up leaves unchanged.
	return fileWriteApproval(event, sb, cwd, path)
}

// fileWriteApproval returns an allow decision for a Claude Code file-tool
// write (Edit/Write/NotebookEdit) that has passed every check above — inside
// the writable paths, not into .git, not into agent configuration — or nil to
// defer to Claude Code's normal permission flow.
//
// Without it, a write the hook has checked still prompts whenever Claude
// Code's own rules don't cover it: acceptEdits auto-approves only paths under
// the working directory and additionalDirectories, so a `paths allow
// <dir> --write` grant reached by sandboxed bash without a prompt still
// prompted for the agent's file tools. Allowing here keeps the two in step.
// It is meant to grant nothing sandboxed bash can't already do: the same
// writable boundary, and it defers wherever bash would be refused or Claude
// Code singles a path out:
//
//   - Only in allowlist and denylist mode, where the boundary is enforced. In
//     open mode a passing boundary check says nothing (it only audits).
//   - Only for Claude Code. Codex and Grok Build send no Edit/Write events
//     (and can't take an allow on a file tool), and pi's and opencode's file
//     tools are decided by lite-sandbox's extension and plugin for them.
//   - Not in plan mode, which is for reading: Claude Code ignores a hook's
//     allow on a write there anyway.
//   - Only for a path given absolute and without surrounding white space,
//     so that the path as written is the one Claude Code opens: it trims the
//     path and expands a leading ~ (hook.ClaudeModelPath). The checks above
//     judge both spellings, but an allow is kept to a path with only one.
//   - Not for a path sandboxed commands may not write or read
//     (hookWriteDenied): the config's deny lists, built-ins included, the
//     paths granted only to some commands, and the programs the host runs.
//   - Only under the project, a `paths` write grant, the worktree parent,
//     or (on macOS) the Claude Code scratchpad root: not under the per-user
//     temp dir the boundary also admits, and not under the scratchpad on
//     Linux, where the OS sandbox gives commands a private /tmp, so bash
//     never writes the host's. The scratchpad root is taken to be the
//     user's own directory (Claude Code creates it per uid).
//   - Only for a path of ASCII characters, as given and resolved. A
//     case-insensitive file system folds more than ASCII case (ſ for s),
//     and non-ASCII spellings can differ in Unicode normalization, so the
//     deny-list comparison below could miss the entry the file system
//     would open.
//   - Not through a symlink that doesn't resolve: the checks follow it to its
//     missing target, but the link can be repointed before Claude Code writes
//     through it, so an allow is left to Claude Code's own flow.
//   - Not for a path with a ".." element: after a symlink it names the
//     parent of the link's target (link/../x is /outside/x when link points
//     at /outside/inner), and whether Claude Code cleans the path before it
//     opens it is its own business, so the hook approves only a path both
//     readings agree on by having none.
//   - Not for one of Claude Code's protected paths (claudeProtectedPath):
//     its docs don't say whether a hook's allow lifts the prompt it puts on
//     those, so the hook stays out of that decision. (The e2e suite's pinned
//     Claude Code keeps the prompt either way; this doesn't rely on that.)
func fileWriteApproval(event *hook.Event, sb *bash_sandboxed.Sandbox, cwd, path string) *hook.Decision {
	if event.FromGrok() || event.FromCodex() || event.FromPi() || event.FromOpencode() || event.FromAntigravity() ||
		event.PermissionMode == hook.PermissionModePlan {
		return nil
	}
	if !filepath.IsAbs(path) || hook.ClaudeModelPath(path) != path {
		return nil
	}
	cfg, err := config.LoadForDirectory(cwd)
	if err != nil || cfg == nil {
		return nil
	}
	if mode := cfg.EffectiveMode(); mode != config.ModeAllowlist && mode != config.ModeDenylist {
		return nil
	}
	if !isASCII(path) || slices.Contains(strings.Split(path, string(filepath.Separator)), "..") {
		return nil
	}
	abs := filepath.Clean(path)
	if hasDanglingSymlink(abs) {
		return nil
	}
	resolved := bash_sandboxed.ResolvePath(abs, cwd)
	// The resolved path can spell what a symlink names, not what was asked.
	if !isASCII(resolved) {
		return nil
	}
	approvable := append([]string{cwd}, sb.ConfigWritePaths()...)
	if parent := sb.WorktreeParentPath(cwd); parent != "" {
		approvable = append(approvable, parent)
	}
	// macOS's OS sandbox leaves /private/tmp writable, so sandboxed bash
	// already writes the scratchpad there; on Linux it has its own /tmp.
	if runtime.GOOS == "darwin" {
		approvable = append(approvable, claudeScratchpadPath())
	}
	if !bash_sandboxed.IsUnderAllowedPaths(resolved, approvable) {
		return nil
	}
	if claudeProtectedPath(abs) || claudeProtectedPath(resolved) {
		return nil
	}
	if hookWriteDenied(cfg, cwd, abs, resolved) {
		return nil
	}
	return hook.NewDecision(hook.DecisionAllow, fmt.Sprintf(
		"Validated by lite-sandbox: %q is inside the sandbox's writable paths, the same ones sandboxed commands may write.",
		resolved))
}

// isASCII reports whether s holds only ASCII characters.
func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// hasDanglingSymlink reports whether a component of the absolute, clean path
// p that exists is a symlink whose target can't be resolved. Components after
// the first one that doesn't exist are not looked at: nothing is there yet.
func hasDanglingSymlink(p string) bool {
	cur := string(filepath.Separator)
	for _, part := range strings.Split(p, string(filepath.Separator)) {
		if part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if err != nil {
			return false
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			if _, err := filepath.EvalSymlinks(cur); err != nil {
				return true
			}
		}
	}
	return false
}

// hasDanglingSymlinkAsWritten is hasDanglingSymlink for the kernel's reading
// of the absolute path p as written, where a ".." after a symlink is the
// parent of the link's target: the walk follows each symlink before the ".."
// after it, where hasDanglingSymlink's caller has cleaned the ".." away.
func hasDanglingSymlinkAsWritten(p string) bool {
	cur := string(filepath.Separator)
	for _, part := range strings.Split(p, string(filepath.Separator)) {
		switch part {
		case "", ".":
			continue
		case "..":
			cur = filepath.Dir(cur) // cur holds no symlink
			continue
		}
		next := filepath.Join(cur, part)
		fi, err := os.Lstat(next)
		if err != nil {
			return false
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			r, err := filepath.EvalSymlinks(next)
			if err != nil {
				return true
			}
			next = r
		}
		cur = next
	}
	return false
}

// hookWriteDenied reports whether a file-tool write to abs (resolving to
// resolved) lands where sandboxed commands can't write, so the hook must not
// approve it: the config's effective write and read deny lists, the paths
// granted only to some commands (which the shared worker hides), the
// credential files the hidden home masks, the
// lite-sandbox binary, the directories on PATH up to lite-sandbox's and Go's
// install directory outside the project (config.HostProgramDirs, as
// bash_sandboxed's hostProgramDenies), and buildx's builder state. Paths are
// compared ignoring ASCII case, so a case-insensitive file system (macOS)
// can't spell its way past an entry (fileWriteApproval only gets this far
// with an ASCII path).
func hookWriteDenied(cfg *config.Config, cwd, abs, resolved string) bool {
	denied := append(cfg.EffectiveDeniedWritePaths(), cfg.EffectiveDeniedReadPaths()...)
	for _, d := range append(cfg.ScopedDeniedReadEntries(), cfg.HiddenHomeDeniedReadEntries()...) {
		denied = append(denied, d.Path)
	}
	denied = append(denied, config.ServerExecutable()...)
	for _, dir := range cfg.HostProgramDirs(os.Getenv("PATH")) {
		if !bash_sandboxed.IsUnderAllowedPaths(dir, []string{cwd}) {
			denied = append(denied, dir)
		}
	}
	if dir := config.BuildxConfigDir(); filepath.IsAbs(dir) {
		denied = append(denied, filepath.Join(dir, "instances"), filepath.Join(dir, "defaults"), filepath.Join(dir, "current"))
	}
	for _, d := range denied {
		// An entry that doesn't exist yet is resolved through its longest
		// existing prefix, so a symlinked $HOME or ~/.config still matches.
		forms := []string{filepath.Clean(d), bash_sandboxed.ResolvePath(filepath.Clean(d), string(filepath.Separator))}
		for _, f := range forms {
			lf := strings.ToLower(f)
			for _, p := range []string{abs, resolved} {
				lp := strings.ToLower(p)
				if lp == lf || strings.HasPrefix(lp, strings.TrimSuffix(lf, string(filepath.Separator))+string(filepath.Separator)) {
					return true
				}
			}
		}
	}
	return false
}

// claudeProtectedDirs and claudeProtectedFiles mirror the protected paths
// Claude Code prompts before writing in default and acceptEdits mode
// (https://code.claude.com/docs/en/permission-modes.md#protected-paths). The
// hook defers on them rather than allowing (see fileWriteApproval). Matching
// is by path component and case-insensitive, so it errs toward deferring.
var (
	claudeProtectedDirs = []string{
		".git", ".vscode", ".idea", ".husky", ".cargo", ".devcontainer", ".yarn", ".mvn", ".claude",
	}
	claudeProtectedFiles = []string{
		".gitconfig", ".gitmodules",
		".bashrc", ".bash_profile", ".bash_login", ".bash_aliases", ".bash_logout",
		".zshrc", ".zprofile", ".zshenv", ".zlogin", ".zlogout", ".profile", ".envrc",
		".npmrc", ".yarnrc", ".yarnrc.yml", ".pnp.cjs", ".pnp.js", ".pnp.data.json", ".pnp.loader.mjs", ".pnpmfile.cjs",
		"bunfig.toml", ".bunfig.toml", ".bazelrc", ".bazelversion", ".bazeliskrc",
		".pre-commit-config.yaml", "gradle-wrapper.properties", "maven-wrapper.properties",
		".devcontainer.json", ".ripgreprc", "pyrightconfig.json",
		".mcp.json", ".claude.json", "remote-settings.json",
	}
)

// claudeProtectedPath reports whether path (absolute and clean) is one of
// Claude Code's protected paths, or lies inside a protected directory.
func claudeProtectedPath(path string) bool {
	parts := strings.Split(path, string(filepath.Separator))
	for i, p := range parts {
		// Claude Code's own worktrees are exempt, as in IsClaudeConfigPath.
		if strings.EqualFold(p, ".claude") && i+1 < len(parts) && strings.EqualFold(parts[i+1], "worktrees") {
			continue
		}
		for _, d := range claudeProtectedDirs {
			if strings.EqualFold(p, d) {
				return true
			}
		}
		// ~/.config/git (git's XDG config).
		if strings.EqualFold(p, ".config") && i+1 < len(parts) && strings.EqualFold(parts[i+1], "git") {
			return true
		}
	}
	base := strings.ToLower(filepath.Base(path))
	if slices.Contains(claudeProtectedFiles, base) {
		return true
	}
	// lefthook's config in all its spellings (lefthook.yml, .lefthook.yaml,
	// lefthook-local.yml, ...).
	if l := strings.TrimPrefix(base, "."); strings.HasPrefix(l, "lefthook") &&
		(strings.HasSuffix(l, ".yml") || strings.HasSuffix(l, ".yaml")) {
		return true
	}
	return false
}

// agentConfigWriteDecision returns the decision for a file tool's write to
// path when it lands in a coding agent's configuration
// (bash_sandboxed.AgentConfigWrite), or nil when it does not. Those paths are
// read-only to sandboxed commands, since the agents run or obey them outside
// the sandbox: .pi's extensions, .claude's hooks, opencode.json's
// permissions and .opencode's plugins, .grok's hooks, Crush's crushrc. The
// agents' file tools are held to the same rule. Codex and Grok Build can't put
// an "ask" to the user, and pi doesn't prompt before a tool call on its own,
// so their writes are denied, as are opencode's (whose `run --auto` approves
// every prompt unattended); Claude Code's are asked about, so the user
// decides, as Claude Code does itself for .claude (see isClaudeConfigTarget,
// which runs first) and .mcp.json. In open mode the finding is only audited.
func agentConfigWriteDecision(event *hook.Event, cwd, what, path string) *hook.Decision {
	match, resolved := bash_sandboxed.AgentConfigWrite(path, cwd)
	if match == "" {
		return nil
	}
	reason := fmt.Sprintf(
		"Blocked by lite-sandbox: %s\n"+
			"%q resolves to %q, which is %s: agent configuration, "+
			"which is read-only in the sandbox. Ask the user to make this change.",
		what, path, resolved, match,
	)
	if !auditHookFinding(cwd, what, resolved, reason) {
		return nil
	}
	if event.CanAsk() && !event.FromPi() && !event.FromOpencode() {
		return hook.NewDecision(hook.DecisionAsk, fmt.Sprintf(
			"lite-sandbox: %s writes %q, which is %s: a coding agent's configuration, which runs or "+
				"is obeyed outside the sandbox and is read-only to sandboxed commands.",
			what, resolved, match))
	}
	if event.FromGrok() {
		reason = fmt.Sprintf("Blocked by lite-sandbox: writing %s (agent configuration) is not allowed; ask the user to make this change. Path: %s", match, resolved)
	}
	return hook.NewDecision(hook.DecisionDeny, reason)
}

// isClaudeConfigTarget reports whether a Claude Code file tool's target
// resolves inside a .claude directory (see bash_sandboxed.IsClaudeConfigPath).
// The hook leaves those calls to Claude Code's normal permission flow, reads
// and writes alike: Claude Code treats .claude as a protected path and prompts
// before writing it, so the user decides — rather than the hook denying
// ~/.claude as outside the boundary, or letting a project's .claude through as
// inside it. Sandboxed bash, by contrast, may only read .claude.
//
// Only the resolved path counts, so a symlink named .claude (a cloned repo's
// .claude -> ~/.ssh) gets the boundary check like any other path. A write into
// .git keeps its denial, and the read-denied built-ins and config denials
// (~/.claude/.credentials.json) keep the boundary check: deferring them
// would hand the agent's credentials to a read Claude Code may not prompt for.
func isClaudeConfigTarget(path, cwd string, write bool) bool {
	if cwd == "" && !filepath.IsAbs(path) {
		return false
	}
	// Every reading of the path's ".." must land in .claude
	// (bash_sandboxed.ResolvedForms): .claude/link/../x is the parent of the
	// link's target to the kernel.
	forms := bash_sandboxed.ResolvedForms(path, cwd)
	for _, resolved := range forms {
		if !bash_sandboxed.IsClaudeConfigPath(resolved) {
			return false
		}
		if write && bash_sandboxed.IsGitInternalPath(resolved) {
			return false
		}
	}
	cfg, err := config.LoadForDirectory(cwd)
	if err != nil {
		return false
	}
	for _, resolved := range forms {
		if bash_sandboxed.IsUnderAllowedPaths(resolved, cfg.EffectiveDeniedReadPaths()) {
			return false
		}
	}
	return true
}

// evaluateApplyPatch enforces the writable-path boundary on Codex's apply_patch
// tool, which edits, creates, deletes, or renames files. Every target the patch
// touches must resolve inside the writable paths; the first one outside (or
// inside .git) is denied. When no patch targets are visible (unexpected input
// shape) it defers, keeping the hook fail-open.
func evaluateApplyPatch(event *hook.Event, ap *hook.ApplyPatchInput) *hook.Decision {
	return evaluatePaths(event, ap.Describe(), ap.Paths(), true)
}

// evaluatePaths enforces the sandbox boundary on every path a tool call
// touches (Codex's apply_patch, Grok Build's file and media tools): the
// readable paths for reads and searches, the writable paths for edits. A call
// without a path (grep or glob over the workspace) defers.
func evaluatePaths(event *hook.Event, what string, paths []string, write bool) *hook.Decision {
	if len(paths) == 0 {
		return nil
	}

	sb, cwd := sandboxForEvent(event)
	if sb == nil {
		// Without a working directory we cannot resolve the boundary; fail-open.
		return nil
	}
	defer sb.Close()

	for _, p := range paths {
		if d := boundaryDenial(sb, cwd, what, p, write, event.FromGrok()); d != nil {
			return d
		}
		if write {
			if d := agentConfigWriteDecision(event, cwd, what, p); d != nil {
				return d
			}
			if event.FromOpencode() || event.FromAntigravity() {
				if d := danglingSymlinkWriteDenial(cwd, what, p); d != nil {
					return d
				}
			}
		}
	}
	return nil
}

// danglingSymlinkWriteDenial denies a write through a symlink whose target
// doesn't exist yet. The boundary check follows such a link to its missing
// target (bash_sandboxed.ResolvePath), but the link can be repointed between
// the check and opencode's (or Antigravity's) write, and nothing else stands
// behind those agents' writes, which the hook otherwise lets through (opencode)
// or Antigravity auto-approves inside the workspace, so they are refused
// whenever the link is still dangling.
func danglingSymlinkWriteDenial(cwd, what, path string) *hook.Decision {
	abs := path
	if !filepath.IsAbs(abs) {
		if cwd == "" {
			return nil
		}
		abs = cwd + string(filepath.Separator) + abs
	}
	raw := abs
	abs = filepath.Clean(abs)
	if !hasDanglingSymlink(abs) && !hasDanglingSymlinkAsWritten(raw) {
		return nil
	}
	reason := fmt.Sprintf(
		"Blocked by lite-sandbox: %s\n%q goes through a symlink whose target doesn't exist, and the link could be "+
			"repointed before the write lands. Remove the link or write to its target's path.",
		what, path,
	)
	if !auditHookFinding(cwd, what, abs, reason) {
		return nil
	}
	return hook.NewDecision(hook.DecisionDeny, reason)
}

// boundaryDenial checks a single path against the sandbox boundary for the given
// access and returns a deny Decision if it is outside — or, for writes, inside a
// .git directory — otherwise nil (in bounds; defer). `what` describes the action
// for the deny message. It does the cheap boundary check (cwd + configured
// paths, profiles' included) before the full computation that may shell out to
// git, so common in-project accesses stay cheap. sb must be configured for cwd.
//
// compact selects the short form of the deny reason for Grok Build, which
// clips a hook's reason to 256 characters before the model sees it: the
// verdict and the fix come first, the paths last. The audit log always gets
// the full reason.
//
// Every reading of the path's ".." elements is checked
// (bash_sandboxed.ResolvedForms): a tool may open the path as written, where
// a ".." after a symlink is the parent of the link's target, or clean it
// first.
func boundaryDenial(sb *bash_sandboxed.Sandbox, cwd, what, path string, write, compact bool) *hook.Decision {
	for _, resolved := range bash_sandboxed.ResolvedForms(path, cwd) {
		if d := resolvedBoundaryDenial(sb, cwd, what, path, resolved, write, compact); d != nil {
			return d
		}
	}
	return nil
}

// resolvedBoundaryDenial is boundaryDenial for one resolved form of path.
func resolvedBoundaryDenial(sb *bash_sandboxed.Sandbox, cwd, what, path, resolved string, write, compact bool) *hook.Decision {

	// Writes into .git are blocked outright (matching the bash sandbox), so an
	// agent cannot plant a hook or rewrite git internals to escape the sandbox.
	if write && bash_sandboxed.IsGitInternalPath(resolved) {
		reason := fmt.Sprintf(
			"Blocked by lite-sandbox: %s\n"+
				"%q resolves to %q, which is inside a .git directory.\n"+
				"Writing git internals directly is not allowed; use git commands instead.",
			what, path, resolved,
		)
		if !auditHookFinding(cwd, what, resolved, reason) {
			return nil
		}
		if compact {
			reason = fmt.Sprintf("Blocked by lite-sandbox: writing inside a .git directory is not allowed; use git commands instead. Path: %s", resolved)
		}
		return hook.NewDecision(hook.DecisionDeny, reason)
	}

	// Cheap boundary first: cwd plus the configured paths cover the vast
	// majority of accesses and need no git invocation.
	cheap := append([]string{cwd}, sb.ConfigWritePaths()...)
	if !write {
		cheap = append(cheap, sb.ConfigReadPaths()...)
	}
	if bash_sandboxed.IsUnderAllowedPaths(resolved, cheap) {
		return nil
	}

	// Outside the cheap set: compute the full boundary, which adds the temp
	// and scratchpad roots and the worktree parent before deciding.
	readPaths, writePaths := sandboxPaths(sb, cwd)
	allowed := readPaths
	boundary := "readable"
	allowFlag := ""
	if write {
		allowed = writePaths
		boundary = "writable"
		allowFlag = " --write"
	}
	if bash_sandboxed.IsUnderAllowedPaths(resolved, allowed) {
		return nil
	}

	reason := fmt.Sprintf(
		"Blocked by lite-sandbox: %s\n"+
			"%q resolves to %q, which is outside the sandbox's %s paths.\n"+
			"Allowed %s paths: %s\n"+
			"What to do instead: work within the project directory (%s). "+
			"If this path is genuinely needed, ask the user to add it via "+
			"`lite-sandbox config paths allow <path>%s`.",
		what, path, resolved, boundary,
		boundary, strings.Join(allowed, ", "),
		cwd, allowFlag,
	)
	// The file-tool boundary is a path_boundary finding: enforced in denylist
	// and allowlist mode, advisory (audited, then deferred to Claude Code's
	// normal flow) in open mode.
	if !auditHookFinding(cwd, what, resolved, reason) {
		return nil
	}
	if compact {
		reason = fmt.Sprintf(
			"Blocked by lite-sandbox: outside the sandbox's %s paths. Work within the project, "+
				"or ask the user to run `lite-sandbox config paths allow <path>%s`. Path: %s",
			boundary, allowFlag, resolved,
		)
	}
	return hook.NewDecision(hook.DecisionDeny, reason)
}

// auditHookFinding records a hook path-boundary finding to the audit log when
// auditing is on and reports whether the current mode enforces it. In open mode
// nothing is enforced, so the caller defers instead of denying.
func auditHookFinding(cwd, tool, resolved, reason string) bool {
	cfg, _ := config.LoadSettingsForDirectory(cwd)
	mode := cfg.EffectiveMode()
	blocked := mode != config.ModeOpen
	if cfg.AuditEnabled() {
		if p, err := audit.DefaultPath(); err == nil {
			_ = audit.New(p, 0).Write(audit.Record{
				CWD:          cwd,
				Mode:         string(mode),
				Source:       "hook",
				Tool:         tool,
				Layer:        "hook",
				Rule:         "path_boundary",
				Message:      reason,
				Subject:      resolved,
				Blocked:      blocked,
				WouldBlockIn: []string{string(config.ModeDenylist), string(config.ModeAllowlist)},
			})
		}
	}
	return blocked
}

// fsTarget reports the filesystem path a tool call targets, whether the access
// is a write, and whether the tool is one whose paths the sandbox governs.
func fsTarget(e *hook.Event) (path string, write bool, governed bool) {
	switch in := e.ToolInput.(type) {
	case *hook.ReadInput:
		return in.FilePath, false, true
	case *hook.GlobInput:
		return in.Path, false, true
	case *hook.GrepInput:
		return in.Path, false, true
	case *hook.EditInput:
		return in.FilePath, true, true
	case *hook.WriteInput:
		return in.FilePath, true, true
	case *hook.NotebookEditInput:
		return in.NotebookPath, true, true
	}
	return "", false, false
}

// globPatternBase returns the directory Claude Code's Glob searches from when
// the pattern names one itself, or "" for a relative pattern (which searches
// the call's path or cwd). Claude Code splits an absolute pattern at its first
// `*`, `?`, `[` or `{` and searches from the text before the last / ahead of
// it, or, with none of those, from node's path.dirname of the pattern
// ("/etc/host*" and "/etc/hosts" both give "/etc", "/etc/hosts/" gives "/etc"
// too). Claude Code takes the pattern as written; the hook also cleans it as
// hook.ClaudeModelPath does (trim, leading ~ expanded), which can only judge a
// pattern Claude Code treats as relative more strictly.
func globPatternBase(pattern string) string {
	p := hook.ClaudeModelPath(pattern)
	if !filepath.IsAbs(p) {
		return ""
	}
	if i := strings.IndexAny(p, "*?[{"); i >= 0 {
		prefix := p[:i]
		j := strings.LastIndex(prefix, "/")
		if j <= 0 {
			return "/"
		}
		return prefix[:j]
	}
	// node's dirname: trailing separators are ignored and nothing is cleaned,
	// so a ".." stays for the caller's check (filepath.Dir would clean it).
	trimmed := strings.TrimRight(p, "/")
	j := strings.LastIndex(trimmed, "/")
	if j <= 0 {
		return "/"
	}
	return trimmed[:j]
}

// sandboxForEvent resolves the working directory an event's paths are relative
// to (the event's cwd, falling back to the process's) and returns a sandbox
// configured for it. A nil sandbox means no working directory could be
// determined, so the caller must defer to Claude Code's normal flow. The caller
// owns Close() on a non-nil sandbox.
func sandboxForEvent(event *hook.Event) (*bash_sandboxed.Sandbox, string) {
	cwd := eventCWD(event)
	if cwd == "" {
		return nil, ""
	}
	return configuredSandbox(cwd), cwd
}

// eventCWD is the working directory an event's paths are relative to: the
// event's cwd, falling back to the process's ("" when neither is known).
func eventCWD(event *hook.Event) string {
	if event.CWD != "" {
		return event.CWD
	}
	cwd, _ := os.Getwd()
	return cwd
}

// configuredSandbox builds a sandbox for cwd with the user's config applied,
// matching how the MCP server constructs it. The caller owns Close().
func configuredSandbox(cwd string) *bash_sandboxed.Sandbox {
	sb := bash_sandboxed.NewSandbox()
	// Resolve per-directory overrides for cwd so the hook confines file tools to
	// the same effective path boundary the MCP server would for this directory.
	if cfg, err := config.LoadForDirectory(cwd); err == nil && cfg != nil {
		sb.UpdateConfig(cfg, cwd)
	}
	return sb
}
