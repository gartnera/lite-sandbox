package mockedserver

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/gartnera/lite-sandbox/e2e/mockedserver/mockmodel"
)

// claudePluginSandboxTool is the sandbox bash tool as Claude Code names it
// when lite-sandbox's plugin declares the MCP server:
// mcp__plugin_<plugin>_<server>__<tool>.
const claudePluginSandboxTool = "mcp__plugin_lite-sandbox_sandbox__bash"

// TestClaudeCodePlugin drives Claude Code set up by `lite-sandbox install
// claude`'s default, which writes lite-sandbox's plugins into Claude Code's
// skills directory (and nothing into its settings files):
//
//   - default: the lite-sandbox plugin's MCP server is offered on the first
//     turn (alwaysLoad), its PreToolUse hook blocks the built-in Bash with a
//     redirect to the plugin's tool name, its SessionStart hook put the
//     directive, naming that tool, before the model, its skill is listed,
//     and the skill's text loads with `lite-sandbox skills`;
//   - in plan mode, its PermissionRequest hook keeps the sandbox tools
//     prompt-free;
//   - --with-tool-hook turns lite-sandbox-file-tools on: a Write outside the
//     writable paths is denied, with the config request hint;
//   - --bash-ast-hook-mode turns lite-sandbox-bash-ast on in place of
//     lite-sandbox: no MCP server, and the hook validates Bash in place;
//   - the plugins are toggled with enabledPlugins, as /plugin does;
//   - the hook fails closed: pointed at a binary that doesn't exist, Bash is
//     refused.
func TestClaudeCodePlugin(t *testing.T) {
	requireE2E(t)
	t.Parallel()
	bash := func(command string) mockmodel.ToolCall {
		return mockmodel.ToolCall{Name: "Bash", Arguments: map[string]string{"command": command}}
	}
	// install runs `install claude` with flags in a fresh Claude config
	// directory, and returns that directory and the environment for a run.
	install := func(t *testing.T, model *mockmodel.Server, flags ...string) (string, []string) {
		t.Helper()
		configDir, environ := claudeEnv(t, model)
		installSandbox(t, "claude", environ, flags...)
		return configDir, environ
	}
	run := func(t *testing.T, calls []mockmodel.ToolCall, flags ...string) agentRun {
		t.Helper()
		model := startModel(t, calls)
		configDir, environ := install(t, model, flags...)
		output := runAgent(t, newProject(t), environ, bins.claude, "-p", "--output-format", "json", prompt)
		assertClaudeConfigUntouched(t, configDir)
		return agentRun{model, output}
	}

	t.Run("default", func(t *testing.T) {
		t.Parallel()
		calls := append([]mockmodel.ToolCall{
			bash("echo built-in-shell"),
			// What the skill's stub has the agent run to load its text.
			{Name: claudePluginSandboxTool, Arguments: map[string]string{"command": "lite-sandbox skills sandbox-guide"}},
		}, sandboxCalls(claudePluginSandboxTool)...)
		r := run(t, calls)
		tools := assertConversation(t, r.output, r.Server, calls, claudePluginSandboxTool, true)
		if !tools["Bash"] {
			t.Errorf("built-in Bash tool should stay offered (the hook governs it) but was not")
		}
		results := lastResults(t, r.Server)
		assertResult(t, results, 0, hookBlockedShell)
		assertResult(t, results, 0, claudePluginSandboxTool)
		assertDirective(t, r.Server, "ALWAYS use the "+claudePluginSandboxTool+" tool")
		// The plugin's skill is listed to the model, and its text loads
		// through the sandbox tool without a prompt.
		assertDirective(t, r.Server, "lite-sandbox:sandbox-guide")
		assertResult(t, results, 1, "# Working within lite-sandbox")
	})
	t.Run("plan mode", func(t *testing.T) {
		t.Parallel()
		// Plan mode ignores the PreToolUse allow for MCP tools; the plugin's
		// PermissionRequest hook answers the prompt instead, so the sandbox
		// commands still run with nobody there to approve them.
		calls := sandboxCalls(claudePluginSandboxTool)
		model := startModel(t, calls)
		_, environ := install(t, model)
		output := runAgent(t, newProject(t), environ, bins.claude,
			"-p", "--output-format", "json", "--permission-mode", "plan", prompt)
		assertConversation(t, output, model, calls, claudePluginSandboxTool, true)
	})
	t.Run("with-tool-hook", func(t *testing.T) {
		t.Parallel()
		write := mockmodel.ToolCall{Name: "Write", Arguments: map[string]string{"file_path": outsidePath, "content": "denied"}}
		calls := append([]mockmodel.ToolCall{write}, sandboxCalls(claudePluginSandboxTool)...)
		r := run(t, calls, "--with-tool-hook")
		assertConversation(t, r.output, r.Server, calls, claudePluginSandboxTool, true)
		assertResult(t, lastResults(t, r.Server), 0, hookOutsideWritable)
		// The denial says the agent can make the config change itself.
		assertResult(t, lastResults(t, r.Server), 0, "You can make this config change yourself")
	})
	t.Run("bash-ast-hook-mode", func(t *testing.T) {
		t.Parallel()
		calls := []mockmodel.ToolCall{bash(blockedCommand), bash(allowedCommand)}
		r := run(t, calls, "--bash-ast-hook-mode")
		assertConversation(t, r.output, r.Server, calls, claudePluginSandboxTool, false)
		assertResult(t, lastResults(t, r.Server), 0, hookRejectedCommand)
	})
	t.Run("toggled in enabledPlugins", func(t *testing.T) {
		t.Parallel()
		// The default install with the core plugin turned off and the file
		// tools turned on in the user's settings, as /plugin would: no
		// sandbox tool, Bash runs, and a Write outside the writable paths is
		// denied.
		write := mockmodel.ToolCall{Name: "Write", Arguments: map[string]string{"file_path": outsidePath, "content": "denied"}}
		calls := []mockmodel.ToolCall{write, bash(allowedCommand)}
		model := startModel(t, calls)
		configDir, environ := install(t, model)
		writeFile(t, filepath.Join(configDir, "settings.json"),
			`{"enabledPlugins":{"lite-sandbox@skills-dir":false,"lite-sandbox-file-tools@skills-dir":true}}`)
		runAgent(t, newProject(t), append(environ, "IS_SANDBOX=1"), bins.claude,
			"-p", "--output-format", "json", "--dangerously-skip-permissions", prompt)
		turns := model.AgentTurns()
		if len(turns) == 0 {
			t.Fatal("no agent turns")
		}
		if turns[0].Tools[claudePluginSandboxTool] {
			t.Errorf("sandbox tool offered although the lite-sandbox plugin is disabled")
		}
		results := lastResults(t, model)
		if len(results) != len(calls) {
			t.Fatalf("tool results = %q, want one per call", results)
		}
		assertResult(t, results, 0, hookOutsideWritable)
		assertResult(t, results, 1, allowedOutput)
	})
	t.Run("fails closed", func(t *testing.T) {
		t.Parallel()
		// The hook is all that stands between the model and the built-in
		// Bash, so it is registered with "onFailure": "block". Point it at a
		// binary that doesn't exist and run with permission checks bypassed:
		// Bash must still be refused rather than run.
		calls := []mockmodel.ToolCall{bash(hookFailedOpenCommand)}
		model := startModel(t, calls)
		configDir, environ := install(t, model)
		breakClaudeHook(t, filepath.Join(configDir, "skills", "lite-sandbox", "hooks", "hooks.json"))
		runAgent(t, newProject(t), append(environ, "IS_SANDBOX=1"), bins.claude,
			"-p", "--output-format", "json", "--dangerously-skip-permissions", prompt)
		results := lastResults(t, model)
		if len(results) != 1 {
			t.Fatalf("tool results = %q, want one for the Bash call", results)
		}
		if strings.Contains(results[0], hookFailedOpenOutput) {
			t.Errorf("built-in Bash ran although its hook could not start: %q", results[0])
		}
		assertResult(t, results, 0, `onFailure is "block"`)
	})
}
