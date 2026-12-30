package cmd

import (
	"fmt"
	"strings"

	"github.com/gartnera/lite-sandbox/internal/hook"
)

// agentTraits is what the hook's decisions need to know about the agent that
// sent an event. Every agent has a row in agentTraitTable; call sites read a
// field instead of testing which agent it is.
//
// An event that carries several agents' markers (hook.Event.Agents) gets the
// strictest combination of their rows (eventTraits): a capability holds only
// if every one of them has it, and a restriction applies if any one of them
// has it. Naming (how the sandbox's MCP tools are recognized and what a
// redirect tells the model) follows the classified agent (hook.Event.Agent).
type agentTraits struct {
	// Capabilities: an event has one only if every agent it claims has it.

	// canAsk: the agent puts an "ask" decision to the user. Claude Code does.
	// Codex parses "ask" but does not support it: it reports the hook as
	// failed, which before 0.173.0 (or without onFailure = "block") runs the
	// tool call, so an "ask" there could let the call through unchecked, and
	// with it refuses the call without asking anyone. Either way a denial
	// with a reason is better. Grok Build does not support it either.
	// lite-sandbox's pi extension does: it puts the ask to the user in a
	// confirmation dialog, and blocks the call when pi has no UI to show one.
	// So does its opencode plugin, through opencode's own permission prompt,
	// which rejects the call when nobody is there to answer. Antigravity does
	// prompt on "force_ask", but its docs don't say what a headless (-p) or
	// --dangerously-skip-permissions run does with one, so it is treated as
	// unable to ask: its asks become denials.
	canAsk bool
	// configRequests: the agent can make config requests (--config-requests):
	// a sandbox bash call that is just `lite-sandbox config ...` is put to the
	// user, and a denial naming a config fix says the agent can run it.
	configRequests bool
	// asksOnConfigWrite: a file-tool write into agent configuration is put to
	// the user rather than denied (agentConfigWriteDecision). Only Claude
	// Code: pi doesn't prompt before a tool call on its own, and opencode's
	// prompt can be answered unattended (`run --auto`).
	asksOnConfigWrite bool
	// approvesFileWrites: a file-tool write that passed every check is allowed
	// outright (fileWriteApproval).
	approvesFileWrites bool
	// permissionRequests: the agent sends Claude Code's PermissionRequest
	// event, answered by evaluatePermissionRequest.
	permissionRequests bool

	// Restrictions and behaviors: an event has one if any agent it claims has it.

	// redirectShell reports whether a built-in shell tool is always
	// redirected to the sandbox's MCP tool, even with --bash-ast-hook-mode
	// (nil: never). pi's powershell runs PowerShell, which the bash validator
	// cannot check; opencode has no --bash-ast-hook-mode; Antigravity's shell
	// is always redirected.
	redirectShell func(tool string) bool
	// denyDanglingWrite: a write through a dangling symlink is refused
	// (danglingSymlinkWriteDenial), since nothing else stands behind the
	// agent's writes.
	denyDanglingWrite bool
	// deferAsAllow: a deferral is answered "allow". lite-sandbox's opencode
	// plugin forwards only the calls it governs, and rejects one the hook
	// gives no answer for, so that a hook that failed before deciding blocks
	// the call.
	deferAsAllow bool
	// allowAsDefer: an "allow" is answered with a deferral. Codex doesn't
	// support a bare "allow": it counts the output as a failed hook run, and
	// since the hook is registered with onFailure = "block"
	// (codexHookOnFailure), a failure refuses the call. Deferring leaves the
	// call to Codex's own approval flow. Applied after deferAsAllow.
	allowAsDefer bool
	// compactReasons: denial reasons are kept short, verdict and fix first.
	// Grok Build clips a hook's reason to 256 characters.
	compactReasons bool
	// asksWhenAdvisory: a built-in shell command that passed validation in
	// a mode where the whitelist is advisory is put to the user rather than
	// deferred. pi has no permission flow of its own, so deferring there runs
	// the command unasked.
	asksWhenAdvisory bool
	// askLeadsWithCommand: an "ask" for a prompted command leads with the
	// command itself. opencode's prompt shows the plugin's request by its
	// title alone, and a Code Mode program can build the command at run time.
	askLeadsWithCommand bool
	// denyUninspectable denies a governed call whose arguments the hook
	// cannot read, or returns nil (nil: no such check).
	denyUninspectable func(event *hook.Event) *hook.Decision

	// Naming: taken from the classified agent's row alone.

	// isSandboxMCPTool reports whether the call is to any of the sandbox's
	// MCP tools (bash, kill_shell, list_shells), and isSandboxBashTool
	// whether it is to its bash tool, under the agent's naming.
	isSandboxMCPTool  func(event *hook.Event, opts hookOptions) bool
	isSandboxBashTool func(event *hook.Event, opts hookOptions) bool
	// shellRedirect is the sentence of a built-in shell tool's denial that
	// names the tool to use instead.
	shellRedirect func(event *hook.Event, opts hookOptions) string
}

// agentTraitTable holds each agent's row. Claude Code, Codex and Grok Build
// share their MCP tool recognition: each accepts all three of their naming
// schemes.
var agentTraitTable = map[hook.Agent]agentTraits{
	hook.AgentClaude: {
		canAsk:             true,
		configRequests:     true,
		asksOnConfigWrite:  true,
		approvesFileWrites: true,
		permissionRequests: true,
		isSandboxMCPTool:   isSharedSandboxMCPTool,
		isSandboxBashTool:  isSharedSandboxBashTool,
		shellRedirect:      claudeShellRedirect,
	},
	hook.AgentCodex: {
		configRequests:    true,
		allowAsDefer:      true,
		isSandboxMCPTool:  isSharedSandboxMCPTool,
		isSandboxBashTool: isSharedSandboxBashTool,
		shellRedirect:     claudeShellRedirect,
	},
	hook.AgentGrok: {
		compactReasons:    true,
		denyUninspectable: denyUninspectableGrokInput,
		isSandboxMCPTool:  isSharedSandboxMCPTool,
		isSandboxBashTool: isSharedSandboxBashTool,
		shellRedirect:     claudeShellRedirect,
	},
	hook.AgentPi: {
		canAsk:           true,
		configRequests:   true,
		redirectShell:    func(tool string) bool { return tool == hook.PiToolPowerShell },
		asksWhenAdvisory: true,
		isSandboxMCPTool: func(event *hook.Event, _ hookOptions) bool {
			return strings.HasPrefix(event.ToolName, piMCPToolPrefix)
		},
		isSandboxBashTool: func(event *hook.Event, _ hookOptions) bool {
			return event.ToolName == piMCPToolPrefix+"bash"
		},
		shellRedirect: func(event *hook.Event, opts hookOptions) string {
			if event.Agents().Has(hook.AgentOpencode) {
				// An event carrying opencode's marker too names opencode's
				// tool, as the redirect always has.
				return opencodeShellRedirect(event, opts)
			}
			if event.ToolName == hook.PiToolPowerShell {
				return "Use the " + piMCPToolPrefix + "bash tool instead (it runs bash, not PowerShell)."
			}
			return "Use the " + piMCPToolPrefix + "bash tool instead."
		},
	},
	hook.AgentOpencode: {
		canAsk:              true,
		configRequests:      true,
		redirectShell:       alwaysRedirect,
		denyDanglingWrite:   true,
		deferAsAllow:        true,
		askLeadsWithCommand: true,
		denyUninspectable:   denyUninspectablePluginInput(hook.IsOpencodeTool),
		isSandboxMCPTool: func(event *hook.Event, _ hookOptions) bool {
			return strings.HasPrefix(event.ToolName, opencodeMCPToolPrefix)
		},
		isSandboxBashTool: func(event *hook.Event, _ hookOptions) bool {
			return event.ToolName == opencodeMCPToolPrefix+"bash"
		},
		shellRedirect: opencodeShellRedirect,
	},
	hook.AgentAntigravity: {
		redirectShell:     alwaysRedirect,
		denyDanglingWrite: true,
		// call_mcp_tool is left alone: only a call naming the sandbox server
		// is acted on, and any other is Antigravity's to decide.
		denyUninspectable: denyUninspectablePluginInput(func(name string) bool {
			return hook.IsAntigravityTool(name) && name != hook.AntigravityToolCallMCPTool
		}),
		isSandboxMCPTool: func(event *hook.Event, opts hookOptions) bool {
			_, ok := event.IsAntigravitySandboxMCPTool(opts.antigravityServer())
			return ok
		},
		isSandboxBashTool: func(event *hook.Event, opts hookOptions) bool {
			tool, ok := event.IsAntigravitySandboxMCPTool(opts.antigravityServer())
			return ok && tool == "bash"
		},
		shellRedirect: func(_ *hook.Event, opts hookOptions) string {
			return antigravityRedirectHint(opts.antigravityServer())
		},
	},
}

// restrictiveTraits is the row of an agent missing from agentTraitTable: no
// capability, every restriction, nothing recognized as the sandbox's own
// tool, and every call whose arguments weren't decoded (hook.Event's
// vocabulary for such an agent decodes none) denied.
var restrictiveTraits = agentTraits{
	redirectShell:     alwaysRedirect,
	denyDanglingWrite: true,
	allowAsDefer:      true,
	denyUninspectable: denyUninspectablePluginInput(func(string) bool { return true }),
	isSandboxMCPTool:  func(*hook.Event, hookOptions) bool { return false },
	isSandboxBashTool: func(*hook.Event, hookOptions) bool { return false },
	shellRedirect:     claudeShellRedirect,
}

func alwaysRedirect(string) bool { return true }

// traitsOf returns a's row, or restrictiveTraits for an agent without one.
func traitsOf(a hook.Agent) agentTraits {
	if t, ok := agentTraitTable[a]; ok {
		return t
	}
	return restrictiveTraits
}

// eventTraits returns the traits for event: its classified agent's row,
// combined with the row of every other agent whose marker it carries so that
// the strictest of them applies (see agentTraits).
func eventTraits(event *hook.Event) agentTraits {
	t := traitsOf(event.Agent())
	var redirects []func(string) bool
	var uninspectable []func(*hook.Event) *hook.Decision
	for _, a := range event.Agents().List() {
		r := traitsOf(a)
		t.canAsk = t.canAsk && r.canAsk
		t.configRequests = t.configRequests && r.configRequests
		t.asksOnConfigWrite = t.asksOnConfigWrite && r.asksOnConfigWrite
		t.approvesFileWrites = t.approvesFileWrites && r.approvesFileWrites
		t.permissionRequests = t.permissionRequests && r.permissionRequests
		t.denyDanglingWrite = t.denyDanglingWrite || r.denyDanglingWrite
		t.deferAsAllow = t.deferAsAllow || r.deferAsAllow
		t.allowAsDefer = t.allowAsDefer || r.allowAsDefer
		t.compactReasons = t.compactReasons || r.compactReasons
		t.asksWhenAdvisory = t.asksWhenAdvisory || r.asksWhenAdvisory
		t.askLeadsWithCommand = t.askLeadsWithCommand || r.askLeadsWithCommand
		if r.redirectShell != nil {
			redirects = append(redirects, r.redirectShell)
		}
		if r.denyUninspectable != nil {
			uninspectable = append(uninspectable, r.denyUninspectable)
		}
	}
	t.redirectShell = func(tool string) bool {
		for _, f := range redirects {
			if f(tool) {
				return true
			}
		}
		return false
	}
	t.denyUninspectable = func(event *hook.Event) *hook.Decision {
		for _, f := range uninspectable {
			if d := f(event); d != nil {
				return d
			}
		}
		return nil
	}
	return t
}

// isSharedSandboxMCPTool is the sandbox MCP tool recognition Claude Code,
// Codex and Grok Build share: mcp__lite-sandbox__*, the Claude Code plugin's
// exact tool names, and Grok's lite-sandbox__*.
func isSharedSandboxMCPTool(event *hook.Event, _ hookOptions) bool {
	return strings.HasPrefix(event.ToolName, mcpToolPrefix) ||
		isClaudePluginMCPTool(event.ToolName) ||
		strings.HasPrefix(event.ToolName, grokMCPToolPrefix)
}

// isSharedSandboxBashTool is the bash tool recognition Claude Code, Codex and
// Grok Build share. Grok's lite-sandbox__bash is not among them: Grok makes
// no config requests, which is all this is used for besides plan mode.
func isSharedSandboxBashTool(event *hook.Event, _ hookOptions) bool {
	return event.ToolName == mcpToolPrefix+"bash" || event.ToolName == claudePluginMCPToolPrefix+"bash"
}

// claudeShellRedirect points Claude Code's (and Codex's) built-in shell tools
// at the sandbox's bash tool.
func claudeShellRedirect(event *hook.Event, opts hookOptions) string {
	tool := opts.claudeSandboxTool()
	if event.ToolName == hook.ToolMonitor {
		// The MCP tool's background shells take Monitor's place. A client
		// that runs MCP tasks reports when one finishes, so a watch written
		// to exit once its condition holds wakes the model when it matters,
		// where a stream that never ends would have to be polled.
		return "Run it in a background shell instead: call " + tool +
			" with run_in_background: true. Write the command to exit once the condition " +
			"you are waiting for is met and prints a line saying so (e.g. an until-loop " +
			"that checks and sleeps, then echoes), so its finishing is the signal, " +
			"rather than streaming output forever; " +
			"read the output file it names to follow progress."
	}
	return "Use the " + tool + " tool instead."
}

// opencodeShellRedirect points opencode's shell at the sandbox's bash tool.
func opencodeShellRedirect(*hook.Event, hookOptions) string {
	return "Use the `bash` tool of the `lite-sandbox` MCP server instead " +
		"(in Code Mode, call `tools[\"lite-sandbox\"].bash({ command })` from `execute`)."
}

// grokShellRedirect is Grok Build's whole denial of a built-in shell tool:
// Grok clips the reason to 256 characters, so it carries only the redirect;
// the rules file explains the rest.
func grokShellRedirect(event *hook.Event) *hook.Decision {
	return hook.NewDecision(hook.DecisionDeny, fmt.Sprintf(
		"Blocked by lite-sandbox: the built-in %s tool is disabled. %s",
		event.ToolName, grokRedirectHint,
	))
}
