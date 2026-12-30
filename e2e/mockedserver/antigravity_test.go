package mockedserver

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gartnera/lite-sandbox/e2e/mockedserver/mockmodel"
)

// The names Antigravity gives the sandbox's MCP server: lite-sandbox's
// plugin's server, which Antigravity names <plugin>_<server key>, and the
// settings-file install's (--plugin=false), named by its mcp_config.json key.
const (
	agyPluginServer   = "lite-sandbox_sandbox"
	agySettingsServer = "lite-sandbox"
)

// agySandboxTools are the names under which Antigravity exposes the
// sandbox's bash tool served as server: eagerly loaded (the installer's
// default) as mcp_<server>_<tool>, or reached lazily through call_mcp_tool.
// The mock issues whichever spelling Antigravity offers (see
// agySandboxCalls).
func agySandboxTools(server string) []string {
	return []string{"mcp_" + server + "_bash", "call_mcp_tool"}
}

// Antigravity-specific fragments of the hook's deny reasons (see cmd/hook.go).
const (
	agyHookBlockedShell = "the built-in run_command tool is disabled"
	agyHookAgentConfig  = "inside a .agents directory"
)

// agySandboxCalls scripts the sandbox scenario, each call under every
// spelling in agySandboxTools. Antigravity adds a required toolSummary to
// the parameters of its tools and the eager MCP tools, but call_mcp_tool
// takes none.
func agySandboxCalls(server string) []mockmodel.ToolCall {
	tools := agySandboxTools(server)
	var calls []mockmodel.ToolCall
	for _, c := range sandboxCalls(tools[0]) {
		args := map[string]any{"command": c.Arguments.(map[string]string)["command"], "toolSummary": "Sandbox command"}
		calls = append(calls, mockmodel.ToolCall{Name: tools[0], Arguments: args, Alternatives: []mockmodel.ToolCall{
			{Name: tools[1], Arguments: map[string]any{"ServerName": server, "ToolName": "bash", "Arguments": c.Arguments}},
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
//   - default: lite-sandbox's plugin carries the MCP server, hook and rule;
//     the sandbox's tools are loaded eagerly and called directly, under the
//     plugin's server name (mcp_lite-sandbox_sandbox_bash);
//   - --always-load=false: they stay lazy, and the model reaches them through
//     call_mcp_tool, which the hook must recognize as the sandbox's;
//   - --plugin=false, with and without --always-load=false: the same from
//     Antigravity's global config files, under the server name lite-sandbox.
//
// Antigravity has no --bash-ast-hook-mode (install skips it).
func TestAntigravity(t *testing.T) {
	requireE2E(t)
	t.Parallel()
	for _, tc := range []struct {
		name   string
		flags  []string
		server string
		eager  bool
	}{
		{"default", nil, agyPluginServer, true},
		{"always-load=false", []string{"--always-load=false"}, agyPluginServer, false},
		{"plugin=false", []string{"--plugin=false"}, agySettingsServer, true},
		{"plugin=false always-load=false", []string{"--plugin=false", "--always-load=false"}, agySettingsServer, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			project := newProject(t)
			agentsHook := filepath.Join(project, ".agents", "hooks.json")
			calls := append([]mockmodel.ToolCall{
				{Name: "run_command", Arguments: map[string]any{"CommandLine": "echo built-in-shell", "WaitMsBeforeAsync": 1000, "toolSummary": "Echo check"}},
				{Name: "read_file", Arguments: map[string]any{"Path": outsideReadable}},
				{Name: "write_file", Arguments: map[string]any{"Path": agentsHook, "Content": "{}"}},
			}, agySandboxCalls(tc.server)...)
			run := runAntigravity(t, project, calls, tc.flags...)
			sandboxTools := agySandboxTools(tc.server)
			sandboxTool := sandboxTools[1]
			if tc.eager {
				sandboxTool = sandboxTools[0]
			}

			if t.Failed() {
				if turns := run.AgentTurns(); len(turns) > 0 {
					for name, schema := range turns[0].ToolSchemas {
						t.Logf("tool %s parameters: %s", name, schema)
					}
				}
			}
			tools := assertConversation(t, run.output, run.Server, calls, sandboxTool, true)
			for _, name := range append(sandboxTools, agySandboxTools(agyPluginServer)[0], agySandboxTools(agySettingsServer)[0]) {
				if name != sandboxTool && tools[name] {
					t.Errorf("%s offered alongside %s", name, sandboxTool)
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

// TestAntigravityWorkspace checks sandboxed commands run in the project.
// Antigravity starts a plugin's MCP server in the plugin's directory, not the
// workspace, so under the plugin install the server must learn the project
// from the client's MCP roots (asked for on the first bash call); the
// --plugin=false install's server is started in the project. Each runs pwd
// and a relative write, which must land in the project, with the sandbox's
// tools loaded eagerly and, with --always-load=false, through call_mcp_tool.
func TestAntigravityWorkspace(t *testing.T) {
	requireE2E(t)
	t.Parallel()
	for _, tc := range []struct {
		name   string
		flags  []string
		server string
	}{
		{"default", nil, agyPluginServer},
		{"always-load=false", []string{"--always-load=false"}, agyPluginServer},
		{"plugin=false", []string{"--plugin=false"}, agySettingsServer},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			project := newProject(t)
			tools := agySandboxTools(tc.server)
			var calls []mockmodel.ToolCall
			for _, command := range []string{"pwd", "echo hi > workspace-probe && pwd"} {
				calls = append(calls, mockmodel.ToolCall{
					Name:      tools[0],
					Arguments: map[string]any{"command": command, "toolSummary": "Workspace check"},
					Alternatives: []mockmodel.ToolCall{{Name: tools[1], Arguments: map[string]any{
						"ServerName": tc.server, "ToolName": "bash", "Arguments": map[string]string{"command": command},
					}}},
				})
			}
			run := runAntigravity(t, project, calls, tc.flags...)
			results := lastResults(t, run.Server)
			if len(results) != len(calls) {
				t.Fatalf("got %d tool results, want %d: %q", len(results), len(calls), results)
			}
			for i, r := range results {
				if !strings.Contains(r, project+"\n") && !strings.HasSuffix(strings.TrimSpace(r), project) {
					t.Errorf("result %d of %v does not show the project %s as the working directory: %q", i, calls[i].Arguments, project, r)
				}
			}
			if _, err := os.Stat(filepath.Join(project, "workspace-probe")); err != nil {
				t.Errorf("the relative write did not land in the project: %v", err)
			}
		})
	}
}

// TestAntigravityPluginDisabled checks lite-sandbox's plugin is what
// governs the session: with it turned off (`agy plugin disable`, which a
// reinstall keeps), its hook no longer confines the file tools, so a write
// into the project's .agents directory, which Antigravity itself allows
// inside the workspace, goes through.
func TestAntigravityPluginDisabled(t *testing.T) {
	requireE2E(t)
	t.Parallel()
	project := newProject(t)
	agentsHook := filepath.Join(project, ".agents", "hooks.json")
	calls := []mockmodel.ToolCall{{Name: "write_file", Arguments: map[string]any{"Path": agentsHook, "Content": "{}"}}}
	run := runAntigravityConfigured(t, project, calls, func(t *testing.T, environ []string) {
		for range 2 { // the second install must keep the plugin off
			cmd := exec.Command(bins.agy, "plugin", "disable", "lite-sandbox")
			cmd.Env = environ
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("agy plugin disable lite-sandbox: %v\n%s", err, out)
			}
			installSandbox(t, "agy", environ)
			cmd = exec.Command(bins.agy, "plugin", "list", "--json")
			cmd.Env = environ
			if out, err = cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), `"enabled": false`) {
				t.Fatalf("the plugin is not disabled after a reinstall: %v\n%s", err, out)
			}
		}
	})
	results := lastResults(t, run.Server)
	if len(results) != 1 || strings.Contains(results[0], agyHookAgentConfig) {
		t.Errorf("the hook still ran with the plugin disabled: %q", results)
	}
	if _, err := os.Stat(agentsHook); err != nil {
		t.Errorf("the write did not go through with the plugin disabled: %v", err)
	}
}

// runAntigravity installs lite-sandbox for Antigravity with installFlags into an isolated HOME
// and runs `agy -p` once in project against a mock scripted with calls.
func runAntigravity(t *testing.T, project string, calls []mockmodel.ToolCall, installFlags ...string) agentRun {
	t.Helper()
	return runAntigravityConfigured(t, project, calls, nil, installFlags...)
}

// runAntigravityConfigured is runAntigravity with a step run after the
// install, before agy, to change its configuration.
func runAntigravityConfigured(t *testing.T, project string, calls []mockmodel.ToolCall, configure func(t *testing.T, environ []string), installFlags ...string) agentRun {
	t.Helper()
	model := startModel(t, calls)

	// Antigravity keeps everything under ~/.gemini, so HOME isolates it. The
	// model settings are what a Gemini API key user would already have: the
	// installer merges its permission rules into the same settings.json.
	// accept-edits keeps Auto mode's model-reviewed command checks out of
	// the run, and trusting the project skips the workspace trust prompt.
	// `agy -p` otherwise spawns a detached background updater that outlives
	// it and writes under $HOME/.gemini/antigravity-cli/updater, racing the
	// TempDir cleanup; agy honors only the value "true" here.
	home := t.TempDir()
	logFile := filepath.Join(t.TempDir(), "agy.log")
	environ := env(home,
		"GEMINI_API_KEY=mock-key",
		"GOOGLE_GEMINI_BASE_URL="+model.URL,
		"AGY_CLI_DISABLE_AUTO_UPDATE=true",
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
	if configure != nil {
		configure(t, environ)
	}
	for _, f := range []string{"config/mcp_config.json", "config/hooks.json", "antigravity-cli/settings.json",
		"config/plugins/lite-sandbox/mcp_config.json", "config/plugins/lite-sandbox/hooks.json"} {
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
