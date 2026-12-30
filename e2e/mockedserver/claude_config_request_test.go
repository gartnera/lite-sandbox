package mockedserver

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gartnera/lite-sandbox/config"
	"github.com/gartnera/lite-sandbox/e2e/mockedserver/mockmodel"
)

// configRequest is the config request the agent makes: `lite-sandbox config`
// on its own, which the sandbox runs only with the user's approval.
const configRequest = "lite-sandbox config commands allow make"

// TestClaudeCodeConfigRequest drives a config request through a real Claude
// Code. lite-sandbox's PreToolUse hook answers "ask" for it, and a `claude -p`
// run settles that prompt the way its permission flow does:
//
//   - declined: nothing can answer the prompt, so Claude Code denies the call,
//     feeding lite-sandbox's reason back to the model, and the config is left
//     alone;
//   - approved: the approver (see serveApprover), passed as
//     --permission-prompt-tool, answers the prompt as the user would. It is
//     asked about the command the agent ran, and the MCP server, holding the
//     ticket the hook recorded, applies it for its session only: the config
//     file is left alone.
//
// Each run then runs an ordinary command, which must still go through, and
// repeats the request with --save. Declined, the hook refuses the save, which
// needs the request approved first. Approved, the save runs without another
// prompt: the project's override in the config file now allows make. Both
// are run with lite-sandbox set up by `install claude`'s plugins and by its
// settings-file install (--plugin=false), whose MCP server and hooks go by
// other names.
func TestClaudeCodeConfigRequest(t *testing.T) {
	requireE2E(t)
	t.Parallel()
	for _, setup := range []struct {
		name   string
		plugin bool
		tool   string
	}{
		{"install", false, claudeSandboxTool},
		{"plugin", true, claudePluginSandboxTool},
	} {
		t.Run(setup.name, func(t *testing.T) {
			t.Parallel()
			testClaudeCodeConfigRequest(t, setup.tool, setup.plugin)
		})
	}
}

func testClaudeCodeConfigRequest(t *testing.T, tool string, plugin bool) {
	calls := []mockmodel.ToolCall{
		{Name: tool, Arguments: map[string]string{"command": configRequest}},
		{Name: tool, Arguments: map[string]string{"command": allowedCommand}},
		{Name: tool, Arguments: map[string]string{"command": configRequest + " --save"}},
	}

	t.Run("declined", func(t *testing.T) {
		t.Parallel()
		run := runConfigRequest(t, calls, false, plugin)
		results := lastResults(t, run.model)
		if len(results) != len(calls) {
			t.Fatalf("results = %q, want one per call", results)
		}
		// The model reads lite-sandbox's reason for asking: the command and
		// the scope it lands in.
		assertResult(t, results, 0, configRequest+"\n✓ this project (")
		if strings.Contains(results[0], "Scoped to") {
			t.Errorf("the config request ran without approval: %q", results[0])
		}
		assertResult(t, results, 1, allowedOutput)
		assertResult(t, results, 2, "Run `"+configRequest+"` first")
		if allowsMake(t, run.configPath, run.project) {
			t.Error("the config allows make although the request was never approved")
		}
	})

	t.Run("approved", func(t *testing.T) {
		t.Parallel()
		run := runConfigRequest(t, calls, true, plugin)
		results := lastResults(t, run.model)
		if len(results) != len(calls) {
			t.Fatalf("results = %q, want one per call", results)
		}

		// One permission prompt was raised, for the sandbox's bash tool and
		// the command the agent ran; the ordinary command and the --save
		// needed none.
		data, err := os.ReadFile(run.promptLog)
		if err != nil {
			t.Fatalf("no permission prompt was raised: %v", err)
		}
		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		if len(lines) != 1 {
			t.Fatalf("permission prompts = %q, want one", lines)
		}
		var prompt struct {
			ToolName string `json:"tool_name"`
			Input    struct {
				Command string `json:"command"`
			} `json:"input"`
		}
		if err := json.Unmarshal([]byte(lines[0]), &prompt); err != nil {
			t.Fatalf("parse the permission prompt: %v\n%s", err, lines[0])
		}
		if prompt.ToolName != tool || prompt.Input.Command != configRequest {
			t.Errorf("prompt for %s %q, want %s %q", prompt.ToolName, prompt.Input.Command, tool, configRequest)
		}

		// The server applied it for the session, scoped to the project, and
		// the next command still runs. The --save wrote it to the config
		// file.
		assertResult(t, results, 0, "Applied for this session only")
		assertResult(t, results, 1, allowedOutput)
		assertResult(t, results, 2, "Saved to the config file")
		if !allowsMake(t, run.configPath, run.project) {
			data, _ := os.ReadFile(run.configPath)
			t.Errorf("the saved request did not allow make for %s; config:\n%s", run.project, data)
		}
	})
}

// configRequestRun is one `claude -p` run that made a config request.
type configRequestRun struct {
	model      *mockmodel.Server
	configPath string // lite-sandbox's config file for the run
	project    string // the agent's working directory
	promptLog  string // the approver's log of the prompts it answered, when approve is set
}

// runConfigRequest installs lite-sandbox for Claude Code with a config file of
// its own and runs `claude -p` once against a mock scripted with calls. With
// approve, the run gets the approver as its permission prompt tool. With
// plugin, install writes lite-sandbox's Claude Code plugins (the default);
// without, it writes Claude Code's settings files (--plugin=false).
func runConfigRequest(t *testing.T, calls []mockmodel.ToolCall, approve, plugin bool) configRequestRun {
	t.Helper()
	model := startModel(t, calls)
	_, environ := claudeEnv(t, model)
	run := configRequestRun{
		model:      model,
		configPath: filepath.Join(t.TempDir(), "config.yaml"),
		project:    newProject(t),
	}
	environ = append(environ, "LITE_SANDBOX_CONFIG="+run.configPath)
	args := []string{"-p", "--output-format", "json"}
	if plugin {
		installSandbox(t, "claude", environ)
	} else {
		installSandbox(t, "claude", environ, "--plugin=false")
	}
	if approve {
		run.promptLog = filepath.Join(t.TempDir(), "permission-prompts.jsonl")
		self, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		mcpConfig, err := json.Marshal(map[string]any{"mcpServers": map[string]any{
			"approver": map[string]any{"command": self, "env": map[string]string{approverLogEnv: run.promptLog}},
		}})
		if err != nil {
			t.Fatal(err)
		}
		// --mcp-config is variadic: the = form keeps it from taking the
		// prompt as a second config.
		args = append(args, "--permission-prompt-tool", approverTool, "--mcp-config="+string(mcpConfig))
	}

	runAgent(t, run.project, environ, bins.claude, append(args, prompt)...)
	return run
}

// allowsMake reports whether the config at configPath allows make in project.
// The override is looked up by the directory it names, symlinks resolved: the
// server records the directory as it spells its working directory, which may
// differ from the test's spelling (/var against /private/var on macOS).
func allowsMake(t *testing.T, configPath, project string) bool {
	t.Helper()
	// Read and parse the file directly rather than pointing config.Load at it
	// through LITE_SANDBOX_CONFIG: t.Setenv cannot be used in parallel tests.
	data, err := os.ReadFile(configPath)
	if errors.Is(err, fs.ErrNotExist) {
		return false
	}
	if err != nil {
		t.Fatalf("read %s: %v", configPath, err)
	}
	cfg, err := config.Parse(data)
	if err != nil {
		t.Fatalf("parse %s: %v", configPath, err)
	}
	want := realPath(project)
	for _, o := range cfg.Overrides {
		if realPath(o.Path) != want {
			continue
		}
		for _, e := range cfg.ForDirectory(o.Path).AllCommandEntries() {
			if e.Command == "make" && e.Allow != nil && *e.Allow {
				return true
			}
		}
	}
	return false
}

func realPath(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return filepath.Clean(p)
}
