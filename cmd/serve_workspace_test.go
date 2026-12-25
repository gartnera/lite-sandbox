package cmd

import (
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	bash_sandboxed "github.com/gartnera/lite-sandbox/tool/bash_sandboxed"
)

// rootsTestServer drives a server whose workspace comes from the client's
// roots over raw JSON-RPC on protocol revision 2026-07-28, as Antigravity
// does: each request carries its client capabilities, roots among them unless
// noRoots is set, and the tasks extension when tasks is set. With legacy set,
// requests carry no protocol version, as after an initialize handshake.
type rootsTestServer struct {
	t       *testing.T
	sandbox *bash_sandboxed.Sandbox
	srv     *server.MCPServer
	noRoots bool
	tasks   bool
	legacy  bool
	nextID  atomic.Int64
	setups  []string // the directories setup was called with
}

func newRootsTestServer(t *testing.T, setupErr error) *rootsTestServer {
	t.Helper()
	sb := bash_sandboxed.NewSandbox()
	t.Cleanup(func() { sb.Close() })
	s := &rootsTestServer{t: t, sandbox: sb}
	t.Chdir(t.TempDir()) // the plugin directory; restored after the test
	opts := serveOptions{workspace: &rootsWorkspace{setup: func(dir string) error {
		s.setups = append(s.setups, dir)
		if setupErr != nil {
			return setupErr
		}
		return enterWorkspace(dir)
	}}}
	s.srv = newMCPServer(sb, opts)
	return s
}

// bash calls the bash tool with command, answering a roots request with
// roots when roots is not nil, and returns the result.
func (s *rootsTestServer) bash(command string, roots []string) map[string]any {
	s.t.Helper()
	return s.callBash(map[string]any{"command": command}, roots)
}

func (s *rootsTestServer) callBash(args map[string]any, roots []string) map[string]any {
	s.t.Helper()
	caps := map[string]any{}
	if !s.noRoots {
		caps["roots"] = map[string]any{"listChanged": true}
	}
	if s.tasks {
		caps["extensions"] = map[string]any{"io.modelcontextprotocol/tasks": map[string]any{}}
	}
	client := "antigravity-client"
	if s.tasks {
		client = claudeCodeClientName // only Claude Code runs tasks
	}
	params := map[string]any{"name": "bash", "arguments": args}
	if !s.legacy {
		params["_meta"] = map[string]any{
			"io.modelcontextprotocol/protocolVersion":    "2026-07-28",
			"io.modelcontextprotocol/clientInfo":         map[string]any{"name": client, "version": "v1.0.0"},
			"io.modelcontextprotocol/clientCapabilities": caps,
		}
	}
	if roots != nil {
		list := []map[string]any{}
		for _, r := range roots {
			list = append(list, map[string]any{"uri": r})
		}
		params["inputResponses"] = map[string]any{rootsInputID: map[string]any{"roots": list}}
	}
	raw, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": s.nextID.Add(1), "method": "tools/call", "params": params})
	if err != nil {
		s.t.Fatal(err)
	}
	reply, err := json.Marshal(s.srv.HandleMessage(s.t.Context(), raw))
	if err != nil {
		s.t.Fatal(err)
	}
	var msg struct {
		Result map[string]any `json:"result"`
		Error  any            `json:"error"`
	}
	if err := json.Unmarshal(reply, &msg); err != nil {
		s.t.Fatal(err)
	}
	if msg.Error != nil {
		s.t.Fatalf("tools/call returned an error: %s", reply)
	}
	return msg.Result
}

func fileURI(dir string) string {
	return (&url.URL{Scheme: "file", Path: filepath.ToSlash(dir)}).String()
}

// assertRootsRequest checks result asks the client for its roots.
func assertRootsRequest(t *testing.T, result map[string]any) {
	t.Helper()
	if result["resultType"] != string(mcp.ResultTypeInputRequired) {
		t.Fatalf("want an input_required result, got %v", result)
	}
	requests, _ := result["inputRequests"].(map[string]any)
	req, _ := requests[rootsInputID].(map[string]any)
	if req["method"] != "roots/list" {
		t.Fatalf("want a roots/list input request under %q, got %v", rootsInputID, result["inputRequests"])
	}
}

// TestRootsWorkspace_SetOnce checks the bash tool asks for the client's roots
// until it has them, then sets the first root up as the workspace once and
// runs commands there; roots sent with a later call change nothing.
func TestRootsWorkspace_SetOnce(t *testing.T) {
	project, other := t.TempDir(), t.TempDir()
	s := newRootsTestServer(t, nil)

	assertRootsRequest(t, s.bash("pwd", nil))
	if len(s.setups) != 0 {
		t.Fatalf("setup ran before the client sent its roots: %v", s.setups)
	}

	out, isErr := resultText(t, s.bash("pwd", []string{fileURI(project), fileURI(other)}))
	if isErr || strings.TrimSpace(out) != project {
		t.Fatalf("pwd in the workspace = %q (error %v), want %s", out, isErr, project)
	}

	// Later calls neither ask again nor follow other roots.
	out, isErr = resultText(t, s.bash("pwd", nil))
	if isErr || strings.TrimSpace(out) != project {
		t.Fatalf("pwd on a later call = %q (error %v), want %s", out, isErr, project)
	}
	out, isErr = resultText(t, s.bash("pwd", []string{fileURI(other)}))
	if isErr || strings.TrimSpace(out) != project {
		t.Fatalf("pwd after other roots were sent = %q (error %v), want %s", out, isErr, project)
	}
	if len(s.setups) != 1 || s.setups[0] != project {
		t.Fatalf("setup calls = %v, want exactly [%s]", s.setups, project)
	}
	if wd, err := os.Getwd(); err != nil || wd != project {
		t.Fatalf("os.Getwd() = %q, %v; want the workspace %s", wd, err, project)
	}
}

// TestRootsWorkspace_SymlinkSpelling checks the workspace keeps the client's
// spelling of a root that is a symlink: commands run in it as named.
func TestRootsWorkspace_SymlinkSpelling(t *testing.T) {
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(t.TempDir(), link); err != nil {
		t.Fatal(err)
	}
	s := newRootsTestServer(t, nil)
	out, isErr := resultText(t, s.bash("pwd", []string{fileURI(link)}))
	if isErr || strings.TrimSpace(out) != link {
		t.Fatalf("pwd = %q (error %v), want %s", out, isErr, link)
	}
}

// TestRootsWorkspace_BackgroundTask checks a background call from a client
// that runs tasks is answered with the roots request while the workspace is
// unknown, not run as a task or a plain background command, and that the
// retry carrying the roots runs as a task in the workspace.
func TestRootsWorkspace_BackgroundTask(t *testing.T) {
	project := t.TempDir()
	s := newRootsTestServer(t, nil)
	s.tasks = true
	args := map[string]any{"command": "pwd > where", "run_in_background": true}

	assertRootsRequest(t, s.callBash(args, nil))
	if procs := s.sandbox.ListBackground(); len(procs) != 0 {
		t.Fatalf("a command started before the workspace was known: %+v", procs)
	}

	created := s.callBash(args, []string{fileURI(project)})
	if created["resultType"] != "task" {
		t.Fatalf("the retry with roots did not run as a task: %v", created)
	}
	procs := s.sandbox.ListBackground()
	if len(procs) != 1 {
		t.Fatalf("want one background process, got %+v", procs)
	}
	for deadline := time.Now().Add(10 * time.Second); procs[0].Status == "running" && time.Now().Before(deadline); {
		time.Sleep(20 * time.Millisecond)
		procs = s.sandbox.ListBackground()
	}
	if data, err := os.ReadFile(filepath.Join(project, "where")); err != nil || strings.TrimSpace(string(data)) != project {
		t.Fatalf("the task did not run in the workspace: %q, %v", data, err)
	}
}

// TestRootsWorkspace_LegacyClient checks a client on a protocol revision
// before 2026-07-28 is not sent a roots/list request it never declared the
// roots capability for: with no session to say it did, the call is refused.
func TestRootsWorkspace_LegacyClient(t *testing.T) {
	s := newRootsTestServer(t, nil)
	s.legacy = true
	out, isErr := resultText(t, s.bash("pwd", nil))
	if !isErr || !strings.Contains(out, "does not offer MCP roots") {
		t.Fatalf("got %q (error %v), want the no-roots error", out, isErr)
	}
}

// TestRootsWorkspace_SetupFailureIsFinal checks a workspace whose setup failed
// is not set up again from other roots: every later call reports the error.
func TestRootsWorkspace_SetupFailureIsFinal(t *testing.T) {
	project, other := t.TempDir(), t.TempDir()
	s := newRootsTestServer(t, errors.New("docker proxy failed"))

	for _, roots := range [][]string{{fileURI(project)}, {fileURI(other)}, nil} {
		out, isErr := resultText(t, s.bash("pwd", roots))
		if !isErr || !strings.Contains(out, "docker proxy failed") {
			t.Fatalf("roots %v: got %q (error %v), want the setup failure", roots, out, isErr)
		}
	}
	if len(s.setups) != 1 {
		t.Fatalf("setup calls = %v, want one", s.setups)
	}
}

// TestRootsWorkspace_Unusable checks the bash tool refuses to run, rather than
// running in the plugin directory, when the client can't name a usable
// workspace, and that a bad answer does not set a workspace.
func TestRootsWorkspace_Unusable(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		roots []string
		want  string
	}{
		{"no roots", []string{}, "no MCP roots"},
		{"not file", []string{"https://example.com/project"}, "not a local file:// URI"},
		{"remote host", []string{"file://host/project"}, "not a local file:// URI"},
		{"fragment", []string{"file://" + t.TempDir() + "#2"}, "query or fragment"},
		{"query", []string{"file://" + t.TempDir() + "?x"}, "query or fragment"},
		{"missing", []string{fileURI(filepath.Join(t.TempDir(), "missing"))}, "no such file"},
		{"not a directory", []string{fileURI(file)}, "not a directory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newRootsTestServer(t, nil)
			out, isErr := resultText(t, s.bash("pwd", tc.roots))
			if !isErr || !strings.Contains(out, tc.want) {
				t.Fatalf("got %q (error %v), want an error containing %q", out, isErr, tc.want)
			}
			if len(s.setups) != 0 {
				t.Fatalf("setup ran: %v", s.setups)
			}
			assertRootsRequest(t, s.bash("pwd", nil)) // still unknown: asks again
		})
	}

	t.Run("client offers no roots", func(t *testing.T) {
		s := newRootsTestServer(t, nil)
		s.noRoots = true
		out, isErr := resultText(t, s.bash("pwd", nil))
		if !isErr || !strings.Contains(out, "does not offer MCP roots") {
			t.Fatalf("got %q (error %v), want the no-roots error", out, isErr)
		}
	})
}

func TestRootPath(t *testing.T) {
	for uri, want := range map[string]string{
		"file:///home/u/project":           "/home/u/project",
		"file://localhost/home/u/project/": "/home/u/project",
		"file:///home/u/my%20project":      "/home/u/my project",
		"file:///home/u/proj%232":          "/home/u/proj#2",
	} {
		got, err := rootPath(uri)
		if err != nil || got != want {
			t.Errorf("rootPath(%q) = %q, %v; want %q", uri, got, err, want)
		}
	}
}

func TestStartedInPluginRoot(t *testing.T) {
	plugin, project := t.TempDir(), t.TempDir()
	t.Setenv(pluginRootEnv, plugin)
	if !startedInPluginRoot(plugin) {
		t.Errorf("not detected in $%s", pluginRootEnv)
	}
	if startedInPluginRoot(project) {
		t.Errorf("detected in the project")
	}
	t.Setenv(pluginRootEnv, "")
	if startedInPluginRoot(plugin) {
		t.Errorf("detected without $%s", pluginRootEnv)
	}
}
