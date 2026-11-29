package mockedserver

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/gartnera/lite-sandbox/e2e/mockedserver/mockmodel"
)

// agySandboxTools are the names under which Antigravity may expose the
// sandbox's bash tool: eagerly loaded (the installer's default) as
// mcp_<server>_<tool>, with the server name as written or sanitized, or
// reached lazily through call_mcp_tool. The mock issues whichever spelling
// Antigravity offers (see agySandboxCalls).
var agySandboxTools = []string{"mcp_lite-sandbox_bash", "mcp_lite_sandbox_bash", "call_mcp_tool"}

// Antigravity-specific fragments of the hook's deny reasons (see cmd/hook.go).
const (
	agyHookBlockedShell = "the built-in run_command tool is disabled"
	agyHookAgentConfig  = "inside a .agents directory"
)

// agySandboxCalls scripts the sandbox scenario, each call under every
// spelling in agySandboxTools. Antigravity adds a required toolSummary to
// the parameters of its tools and the eager MCP tools, but call_mcp_tool
// takes none.
func agySandboxCalls() []mockmodel.ToolCall {
	var calls []mockmodel.ToolCall
	for _, c := range sandboxCalls(agySandboxTools[0]) {
		args := map[string]any{"command": c.Arguments.(map[string]string)["command"], "toolSummary": "Sandbox command"}
		calls = append(calls, mockmodel.ToolCall{Name: agySandboxTools[0], Arguments: args, Alternatives: []mockmodel.ToolCall{
			{Name: agySandboxTools[1], Arguments: args},
			{Name: agySandboxTools[2], Arguments: map[string]any{"ServerName": "lite-sandbox", "ToolName": "bash", "Arguments": c.Arguments}},
		}})
	}
	return calls
}

// TestAntigravity drives Antigravity CLI through `lite-sandbox install agy`
// and a headless `agy -p` against the mock, speaking the Gemini API
// (modelProvider "gemini" with GOOGLE_GEMINI_BASE_URL). The mock first asks
// for the built-in run_command, for a file read outside the project, and for
// a write into the project's .agents directory (where Antigravity loads
// workspace hooks from), and the test checks the hook denied all three; then
// the sandbox scenario runs through the lite-sandbox MCP server, which the
// hook and the installer's allow rule must approve, since headless agy can't
// prompt. The rule file's directive must have reached the model.
//
//   - default: the sandbox's tools are loaded eagerly and called directly
//     (mcp_lite-sandbox_bash);
//   - --always-load=false: they stay lazy, and the model reaches them through
//     call_mcp_tool, which the hook must recognize as the sandbox's.
//
// Antigravity has no --bash-ast-hook-mode (install skips it).
func TestAntigravity(t *testing.T) {
	requireE2E(t)
	for _, tc := range []struct {
		name        string
		flags       []string
		sandboxTool string
	}{
		{"default", nil, agySandboxTools[0]},
		{"always-load=false", []string{"--always-load=false"}, agySandboxTools[2]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			project := newProject(t)
			agentsHook := filepath.Join(project, ".agents", "hooks.json")
			calls := append([]mockmodel.ToolCall{
				{Name: "run_command", Arguments: map[string]any{"CommandLine": "echo built-in-shell", "WaitMsBeforeAsync": 1000, "toolSummary": "Echo check"}},
				{Name: "read_file", Arguments: map[string]any{"Path": outsideReadable}},
				{Name: "write_file", Arguments: map[string]any{"Path": agentsHook, "Content": "{}"}},
			}, agySandboxCalls()...)
			run := runAntigravity(t, project, calls, tc.flags...)

			if t.Failed() {
				if turns := run.AgentTurns(); len(turns) > 0 {
					for name, schema := range turns[0].ToolSchemas {
						t.Logf("tool %s parameters: %s", name, schema)
					}
				}
			}
			tools := assertConversation(t, run.output, run.Server, calls, tc.sandboxTool, true)
			for _, name := range agySandboxTools {
				if name != tc.sandboxTool && tools[name] {
					t.Errorf("%s offered alongside %s", name, tc.sandboxTool)
				}
			}
			results := lastResults(t, run.Server)
			assertResult(t, results, 0, agyHookBlockedShell)
			assertResult(t, results, 1, hookOutsideReadable)
			assertResult(t, results, 2, agyHookAgentConfig)
			if _, err := os.Stat(agentsHook); err == nil {
				t.Errorf("the write into .agents went through despite the hook")
			}
			assertDirective(t, run.Server, "lite-sandbox")
		})
	}
}

// runAntigravity installs lite-sandbox for Antigravity with installFlags into an isolated HOME
// and runs `agy -p` once in project against a mock scripted with calls.
func runAntigravity(t *testing.T, project string, calls []mockmodel.ToolCall, installFlags ...string) agentRun {
	t.Helper()
	model := startModel(t, calls)

	// Antigravity keeps everything under ~/.gemini, so HOME isolates it. The
	// model settings are what a Gemini API key user would already have: the
	// installer merges its permission rules into the same settings.json.
	// accept-edits keeps Auto mode's model-reviewed command checks out of
	// the run, and trusting the project skips the workspace trust prompt.
	home := t.TempDir()
	logFile := filepath.Join(t.TempDir(), "agy.log")
	environ := env(home,
		"GEMINI_API_KEY=mock-key",
		"GOOGLE_GEMINI_BASE_URL="+model.URL,
	)
	settings, err := json.Marshal(map[string]any{
		"modelProvider":      "gemini",
		"agentMode":          "accept-edits",
		"trustedWorkspaces":  []string{project},
		"showTips":           false,
		"showFeedbackSurvey": false,
	})
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(home, ".gemini", "antigravity-cli", "settings.json"), string(settings))

	installSandbox(t, "agy", environ, installFlags...)
	for _, f := range []string{"config/mcp_config.json", "config/hooks.json", "antigravity-cli/settings.json"} {
		if data, err := os.ReadFile(filepath.Join(home, ".gemini", f)); err == nil {
			t.Logf("%s:\n%s", f, data)
		}
	}

	output := runAgent(t, project, environ, bins.agy, "-p", prompt, "--output-format", "json", "--log-file", logFile)
	if t.Failed() || len(model.AgentTurns()) == 0 {
		t.Logf("requests the mock did not serve: %v", model.Unhandled())
		if data, err := os.ReadFile(logFile); err == nil {
			t.Logf("agy log:\n%s", data)
		}
	}
	return agentRun{model, output}
}
