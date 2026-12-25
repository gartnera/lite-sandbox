package mockedserver

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/gartnera/lite-sandbox/e2e/mockedserver/mockmodel"
	"github.com/pelletier/go-toml/v2"
)

// grokSandboxTool is the sandbox bash tool under Grok's MCP tool naming. Grok
// does not offer MCP tools to the model directly: it calls them through the
// use_tool dispatcher with this qualified name.
const (
	grokSandboxTool = "lite-sandbox__bash"
	grokUseTool     = "use_tool"
)

// grokSandboxCalls scripts the sandbox scenario as use_tool calls.
func grokSandboxCalls() []mockmodel.ToolCall {
	var calls []mockmodel.ToolCall
	for _, c := range sandboxCalls(grokSandboxTool) {
		calls = append(calls, mockmodel.ToolCall{Name: grokUseTool, Arguments: map[string]any{"tool_name": c.Name, "tool_input": c.Arguments}})
	}
	return calls
}

func grokShell(command string) mockmodel.ToolCall {
	return mockmodel.ToolCall{Name: "run_terminal_command", Arguments: map[string]any{"command": command, "description": "run it"}}
}

// TestGrok drives Grok Build through `lite-sandbox install grok` and a
// headless `grok -p`, in each install mode:
//
//   - default: the mock first asks for the built-in shell and for a file read
//     outside the project, and the test checks the hook denied both; then the
//     sandbox scenario runs through use_tool (which the installer's permission
//     rule must approve, since headless Grok cannot prompt), and the rules-file
//     directive must have reached the model;
//   - --bash-ast-hook-mode: no MCP server; the hook validates shell commands in
//     place, rejecting curl and letting echo run, and still confines file reads;
//   - a hook that can't start: the file read is refused, not run.
//
// Each runs with lite-sandbox's plugin (the default), which carries the MCP
// server and hook, and with --plugin=false, which writes them into Grok's
// own config. A plugin-disabled run checks the plugin is what governs the
// session: with it turned off, the hook no longer runs.
func TestGrok(t *testing.T) {
	requireE2E(t)
	t.Parallel()
	for _, mode := range []struct {
		name  string
		flags []string
	}{
		{"plugin", nil},
		{"plugin=false", []string{"--plugin=false"}},
	} {
		t.Run(mode.name, func(t *testing.T) {
			t.Parallel()
			testGrokModes(t, mode.flags)
		})
	}
	// A [plugins].disabled entry turns the plugin off (`grok plugin disable`
	// only manages plugins installed with `grok plugin install`): the
	// built-in shell is then left to the permission deny rule, and the file
	// tools to Grok, so the read outside the project goes through.
	t.Run("plugin disabled", func(t *testing.T) {
		t.Parallel()
		calls := []mockmodel.ToolCall{{Name: "read_file", Arguments: map[string]any{"target_file": outsideReadable}}}
		model := runGrokConfigured(t, calls, func(t *testing.T, grokHome string, environ []string) {
			path := filepath.Join(grokHome, "config.toml")
			config := readFile(t, path)
			if !strings.Contains(config, "[plugins]\n") {
				t.Fatalf("the install wrote no [plugins] table:\n%s", config)
			}
			writeFile(t, path, strings.Replace(config, "[plugins]\n", "[plugins]\ndisabled = [\"lite-sandbox\"]\n", 1))
		})
		results := lastResults(t, model.Server)
		if len(results) != 1 || strings.Contains(results[0], hookOutsideReadable) || !strings.Contains(results[0], "localhost") {
			t.Errorf("want %s read with the plugin disabled, got %q", outsideReadable, results)
		}
	})
}

func testGrokModes(t *testing.T, flags []string) {
	t.Run("default", func(t *testing.T) {
		t.Parallel()
		calls := append([]mockmodel.ToolCall{
			grokShell("echo built-in-shell"),
			{Name: "read_file", Arguments: map[string]any{"target_file": outsideReadable}},
			// Over Grok's 128 KiB hook payload limit, so the hook gets a
			// clipped string instead of the path and must deny.
			{Name: "write", Arguments: map[string]any{"file_path": outsidePath, "content": strings.Repeat("x", 140*1024)}},
		}, grokSandboxCalls()...)
		model := runGrok(t, calls, flags...)
		assertConversation(t, model.output, model.Server, calls, grokUseTool, true)
		results := lastResults(t, model.Server)
		assertResult(t, results, 0, grokHookBlockedShell)
		assertResult(t, results, 1, hookOutsideReadable)
		assertResult(t, results, 2, grokHookTruncated)
		if _, err := os.Stat(outsidePath); err == nil {
			t.Errorf("%s was written despite the hook", outsidePath)
		}
		assertDirective(t, model.Server, "lite-sandbox__bash")
	})
	t.Run("bash-ast-hook-mode", func(t *testing.T) {
		t.Parallel()
		calls := []mockmodel.ToolCall{
			{Name: "read_file", Arguments: map[string]any{"target_file": outsideReadable}},
			grokShell(blockedCommand),
			grokShell(allowedCommand),
		}
		model := runGrok(t, calls, append([]string{"--bash-ast-hook-mode"}, flags...)...)
		results := lastResults(t, model.Server)
		t.Logf("tool results fed back: %q", results)
		if len(results) != len(calls) {
			t.Fatalf("expected %d tool results, got %d", len(calls), len(results))
		}
		assertResult(t, results, 0, hookOutsideReadable)
		assertResult(t, results, 1, hookRejectedCommand)
		assertResult(t, results, 2, allowedOutput)
	})
	t.Run("hook fails closed", func(t *testing.T) {
		t.Parallel()
		// The hook is all that confines Grok's file tools, so it is registered
		// with "failClosed": true. Point it at a binary that doesn't exist:
		// the read outside the project must be refused rather than run.
		calls := []mockmodel.ToolCall{{Name: "read_file", Arguments: map[string]any{"target_file": outsideReadable}}}
		model := runGrokConfigured(t, calls, breakGrokHook, flags...)
		results := lastResults(t, model.Server)
		if len(results) != 1 {
			t.Fatalf("tool results = %q, want one for the read", results)
		}
		if strings.Contains(results[0], "localhost") {
			t.Errorf("%s was read although the hook could not start: %q", outsideReadable, results[0])
		}
		// Refused for the right reason: the hook's failure, not something else.
		assertResult(t, results, 0, grokHookFailedClosed)
	})
}

// grokHookCommand matches the command of the hook the install registers.
var grokHookCommand = regexp.MustCompile(`"command": "[^"]* hook"`)

// breakGrokHook points the installed hook's command, in the plugin's
// hooks.json or the --plugin=false hook file, at a binary that doesn't exist,
// leaving the rest of the hook (its failClosed in particular) as installed.
func breakGrokHook(t *testing.T, grokHome string, _ []string) {
	t.Helper()
	broken := 0
	for _, f := range []string{"hooks/lite-sandbox.json", "plugins/lite-sandbox/hooks/hooks.json"} {
		path := filepath.Join(grokHome, f)
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		broken += len(grokHookCommand.FindAll(data, -1))
		writeFile(t, path, grokHookCommand.ReplaceAllString(string(data), `"command": "/nonexistent/lite-sandbox hook"`))
	}
	if broken != 1 {
		t.Fatalf("found %d hook commands under %s, want 1", broken, grokHome)
	}
}

// Grok-specific fragments of the hook's deny reasons (see cmd/hook.go).
const (
	grokHookBlockedShell = "the built-in run_terminal_command tool is disabled"
	hookOutsideReadable  = "outside the sandbox's readable paths"
	grokHookTruncated    = "over Grok's 128 KiB hook limit"
)

// grokHookFailedClosed is a fragment of Grok's own denial when a failClosed
// hook's run fails.
const grokHookFailedClosed = "fail-closed hook"

// outsideReadable is an existing file no default config lets the sandbox
// read. It can't be a temp file: on macOS t.TempDir() is under the per-user
// $TMPDIR, which the sandbox grants.
const outsideReadable = "/etc/hosts"

// runGrok installs lite-sandbox for Grok with installFlags into an isolated
// GROK_HOME and runs `grok -p` once against a mock scripted with calls.
func runGrok(t *testing.T, calls []mockmodel.ToolCall, installFlags ...string) agentRun {
	t.Helper()
	return runGrokConfigured(t, calls, nil, installFlags...)
}

// runGrokConfigured is runGrok with a step run after the install, before
// Grok, to change its configuration.
func runGrokConfigured(t *testing.T, calls []mockmodel.ToolCall, configure func(t *testing.T, grokHome string, environ []string), installFlags ...string) agentRun {
	t.Helper()
	model := startModel(t, calls)

	// GROK_HOME isolates Grok's config, hooks, rules, sessions, and logs. The
	// model half of config.toml is what a user would already have; the
	// installer adds its MCP server and permission rules to the same file.
	grokHome := t.TempDir()
	home := t.TempDir()
	project := newProject(t)
	environ := env(home,
		"GROK_HOME="+grokHome,
		"MOCK_API_KEY=dummy",
	)
	cfg := map[string]any{
		"models": map[string]any{"default": "mock"},
		"model": map[string]any{
			"mock": map[string]any{
				"model":       model.ModelID,
				"base_url":    model.BaseURL,
				"env_key":     "MOCK_API_KEY",
				"api_backend": "chat_completions",
			},
		},
	}
	b, err := toml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(grokHome, "config.toml"), string(b))

	installSandbox(t, "grok", environ, installFlags...)
	if configure != nil {
		configure(t, grokHome, environ)
	}
	for _, f := range []string{"config.toml", "hooks/lite-sandbox.json", "plugins/lite-sandbox/.mcp.json", "plugins/lite-sandbox/hooks/hooks.json"} {
		if data, err := os.ReadFile(filepath.Join(grokHome, f)); err == nil {
			t.Logf("%s:\n%s", f, data)
		}
	}

	output := runAgent(t, project, environ, bins.grok, "-p", prompt, "--cwd", project)
	return agentRun{model, output}
}
