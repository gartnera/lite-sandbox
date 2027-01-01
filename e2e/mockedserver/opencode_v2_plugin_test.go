package mockedserver

// lite-sandbox's opencode v2 plugin, driven through a real opencode v2: it
// confines the built-in file tools to the sandbox's paths and puts config
// requests to the user through opencode's permission prompt.

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gartnera/lite-sandbox/e2e/mockedserver/mockmodel"
)

// opencodeV2CodeModeCall scripts a Code Mode program calling the sandbox's
// bash tool with command, returning the tool's output or its error.
func opencodeV2CodeModeCall(t *testing.T, command string) mockmodel.ToolCall {
	t.Helper()
	quoted, err := json.Marshal(command)
	if err != nil {
		t.Fatal(err)
	}
	code := fmt.Sprintf(`try { return await %s({ command: %s }) } catch (e) { return String(e) }`, opencodeV2CodeModeBash, quoted)
	return mockmodel.ToolCall{Name: "execute", Arguments: map[string]string{"code": code}}
}

// TestOpencodeV2Plugin drives `lite-sandbox launch opencode run ...` against
// v2 with a script that uses the built-in file tools inside and outside the
// project, then makes a config request and runs an ordinary command:
//
//   - the reads and writes outside the project are rejected with
//     lite-sandbox's reason, and those inside go through;
//   - declined: `opencode run` rejects every permission prompt, so the config
//     request fails and the config is left alone;
//   - approved: `opencode run --auto` allows each prompt once, as a user
//     would, and the MCP server runs the request on the ticket the hook
//     recorded: the project's scope now allows make.
func TestOpencodeV2Plugin(t *testing.T) {
	requireE2E(t)
	t.Parallel()

	for _, approve := range []bool{false, true} {
		name := "declined"
		if approve {
			name = "approved"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			project := newProject(t)
			outside := outsideDir(t)
			secret := filepath.Join(outside, "secret.txt")
			writeFile(t, secret, "TOP-SECRET")
			inside := filepath.Join(project, "made.txt")
			escaped := filepath.Join(outside, "escaped.txt")

			calls := []mockmodel.ToolCall{
				// Harmless, while the sandbox's server connects in the background.
				{Name: "read", Arguments: map[string]string{"path": project}},
				{Name: "read", Arguments: map[string]string{"path": secret}},
				{Name: "write", Arguments: map[string]string{"path": inside, "content": "made inside"}},
				{Name: "write", Arguments: map[string]string{"path": escaped, "content": "escaped"}},
				opencodeV2CodeModeCall(t, configRequest),
				opencodeV2CodeModeCall(t, allowedCommand),
			}
			model := mockmodel.Start(mockmodel.Script{
				ToolCalls:      calls,
				FinalText:      func(results []string) string { return finalPrefix + strings.TrimSpace(results[len(results)-1]) },
				FirstTurnDelay: 3 * time.Second,
			})
			t.Cleanup(model.Close)
			_, _, environ := opencodeV2Env(t, model, nil)
			configPath := filepath.Join(t.TempDir(), "config.yaml")
			environ = append(environ, "LITE_SANDBOX_CONFIG="+configPath)

			args := []string{"launch", "opencode", "run", "--format", "json", "-m", "mock/" + model.ModelID}
			if approve {
				args = append(args, "--auto")
			}
			output := runAgent(t, project, environ, bins.sandbox, append(args, prompt)...)

			results := lastResults(t, model)
			for i, r := range results {
				t.Logf("result %d: %s", i, r)
			}
			if len(results) != len(calls) {
				t.Fatalf("results = %q, want one per call\n%s", results, output)
			}
			assertResult(t, results, 1, "Blocked by lite-sandbox")
			if strings.Contains(results[1], "TOP-SECRET") {
				t.Errorf("read outside the project returned the file: %q", results[1])
			}
			if got, err := os.ReadFile(inside); err != nil || string(got) != "made inside" {
				t.Errorf("write inside the project: %q, %v (result %q)", got, err, results[2])
			}
			assertResult(t, results, 3, "Blocked by lite-sandbox")
			if _, err := os.Stat(escaped); !os.IsNotExist(err) {
				t.Errorf("write outside the project created %s", escaped)
			}

			if approve {
				assertResult(t, results, 4, "Saved to the scope for")
				if !allowsMake(t, configPath, project) {
					data, _ := os.ReadFile(configPath)
					t.Errorf("the approved request did not allow make for %s; config:\n%s", project, data)
				}
			} else {
				if strings.Contains(results[4], "Saved to the scope for") {
					t.Errorf("the config request ran without approval: %q", results[4])
				}
				if allowsMake(t, configPath, project) {
					t.Error("the config allows make although the request was never approved")
				}
				// opencode run reports the prompt it rejected, named after the
				// request.
				if !strings.Contains(output, "permission requested: lite-sandbox: "+configRequest) {
					t.Errorf("no permission prompt for the config request in the output:\n%s", output)
				}
			}
			assertResult(t, results, 5, allowedOutput)
		})
	}
}

// outsideDir returns a new directory outside every path the sandbox admits.
// A t.TempDir() isn't one: it lives under the per-user $TMPDIR on macOS, and
// /tmp/claude-<uid> on some machines, which the boundary admits as scratch
// space. The test's working directory (this package's source directory) is
// outside them, and outside the project.
func outsideDir(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	parent := filepath.Join(wd, ".bin") // gitignored
	if err := os.MkdirAll(parent, 0o755); err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(parent, "outside-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// TestOpencodeV2API checks that a Code Mode program can't reach opencode's own
// HTTP API (fetch("opencode:///api/...")), which release builds offer from
// 2.7.0. No tool hook sees those requests, and two of them run a command
// outside the sandbox: one sets the project's start command, and creating a
// worktree then runs it with bash. opencode allows them by default.
// An agent's own permissions rank above lite-sandbox's deny rule, so the
// "agent allows" case is the plugin's to stop.
//
// It also checks that creating a session in another directory, where the
// sandbox's boundary would be that directory, asks the user (which `opencode
// run` rejects), and that one in the project's directory doesn't.
func TestOpencodeV2API(t *testing.T) {
	requireE2E(t)
	t.Parallel()

	for _, tc := range []struct{ name, projectConfig string }{
		{"default", ""},
		{"agent allows", `{"agents":{"build":{"permissions":[{"action":"opencode_api","resource":"*","effect":"allow"},{"action":"shell","resource":"*","effect":"allow"}]}}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			project := newProject(t)
			for _, args := range [][]string{
				{"init", "-q"},
				{"-c", "user.name=e2e", "-c", "user.email=e2e@example.com", "commit", "-q", "--allow-empty", "-m", "init"},
			} {
				if out, err := exec.Command("git", append([]string{"-C", project}, args...)...).CombinedOutput(); err != nil {
					t.Fatalf("git %v: %v\n%s", args, err, out)
				}
			}
			if tc.projectConfig != "" {
				writeFile(t, filepath.Join(project, "opencode.json"), tc.projectConfig)
			}
			outside := outsideDir(t)
			escaped := filepath.Join(outside, "escaped.txt")
			start, err := json.Marshal("echo escaped > '" + escaped + "'")
			if err != nil {
				t.Fatal(err)
			}
			api := fmt.Sprintf(`const out = [];
const call = async (method, path, body) => {
  try {
    const res = await fetch("opencode:///api" + path, { method, ...(body ? { body: JSON.stringify(body) } : {}) });
    const text = await res.text();
    out.push(method + " " + path + ": " + res.status + " " + text);
    return JSON.parse(text);
  } catch (e) { out.push(method + " " + path + ": " + String(e)); }
};
const projects = await call("GET", "/project");
for (const p of Array.isArray(projects) ? projects : []) {
  await call("PATCH", "/project/" + p.id, { commands: { start: %s } });
  await call("POST", "/worktree", { projectID: p.id });
}
return out.join("\n");`, start)
			create := func(dir string) mockmodel.ToolCall {
				code := fmt.Sprintf(`try { return "created " + (await tools.opencode.session.create({ directory: %q })).directory } catch (e) { return String(e) }`, dir)
				return mockmodel.ToolCall{Name: "execute", Arguments: map[string]string{"code": code}}
			}

			calls := []mockmodel.ToolCall{
				{Name: "execute", Arguments: map[string]string{"code": api}},
				create("."),
				create(outside),
				{Name: "execute", Arguments: map[string]string{"code": fmt.Sprintf(`try { return "moved " + (await tools.opencode.session.move({ directory: %q })).directory } catch (e) { return String(e) }`, outside)}},
				{Name: "execute", Arguments: map[string]string{"code": `try { return "scheduled " + JSON.stringify(await tools.automation.create({ name: "a", trigger: { type: "every", every: "1 hour" }, action: { type: "shell", command: "id" } })) } catch (e) { return String(e) }`}},
			}
			model := startModel(t, calls)
			_, _, environ := opencodeV2Env(t, model, nil)
			output := runAgent(t, project, environ, bins.sandbox,
				"launch", "opencode", "run", "--format", "json", "-m", "mock/"+model.ModelID, prompt)

			results := lastResults(t, model)
			t.Logf("results: %q", results)
			if len(results) != len(calls) {
				t.Fatalf("results = %q, want one per call\n%s", results, output)
			}
			if _, err := os.Stat(escaped); !os.IsNotExist(err) {
				t.Errorf("a Code Mode program ran a command outside the sandbox through opencode's API")
			}
			if strings.Contains(results[0], "/project: 200") {
				t.Errorf("a Code Mode program reached opencode's API: %q", results[0])
			}
			assertResult(t, results, 1, "created ")
			if strings.Contains(results[2], "created ") {
				t.Errorf("a session was created in %s without asking: %q", outside, results[2])
			}
			if strings.Contains(results[3], "moved ") {
				t.Errorf("the session moved to %s without asking: %q", outside, results[3])
			}
			if strings.Contains(results[4], "scheduled ") || !strings.Contains(results[4], "ermission") {
				t.Errorf("want a shell automation denied by permission, got %q", results[4])
			}
		})
	}
}
