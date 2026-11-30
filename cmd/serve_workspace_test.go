package cmd

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	bash_sandboxed "github.com/gartnera/lite-sandbox/tool/bash_sandboxed"
)

// rootsTestServer drives a server whose workspace comes from the client's
// roots over raw JSON-RPC on protocol revision 2026-07-28, as Antigravity
// does: each request carries its client capabilities, roots among them unless
// noRoots is set.
type rootsTestServer struct {
	t       *testing.T
	srv     *server.MCPServer
	noRoots bool
	nextID  atomic.Int64
	setups  []string // the directories setup was called with
}

func newRootsTestServer(t *testing.T, setupErr error) *rootsTestServer {
	t.Helper()
	sb := bash_sandboxed.NewSandbox()
	t.Cleanup(func() { sb.Close() })
	s := &rootsTestServer{t: t}
	opts := serveOptions{workspace: &rootsWorkspace{setup: func(dir string) error {
		s.setups = append(s.setups, dir)
		if setupErr != nil {
			return setupErr
		}
		t.Chdir(dir)
		return nil
	}}}
	s.srv = newMCPServer(sb, opts)
	return s
}

// bash calls the bash tool with command, answering a roots request with
// roots when roots is not nil, and returns the result.
func (s *rootsTestServer) bash(command string, roots []string) map[string]any {
	s.t.Helper()
	caps := map[string]any{}
	if !s.noRoots {
		caps["roots"] = map[string]any{"listChanged": true}
	}
	params := map[string]any{
		"name":      "bash",
		"arguments": map[string]any{"command": command},
		"_meta": map[string]any{
			"io.modelcontextprotocol/protocolVersion":    "2026-07-28",
			"io.modelcontextprotocol/clientInfo":         map[string]any{"name": "antigravity-client", "version": "v1.0.0"},
			"io.modelcontextprotocol/clientCapabilities": caps,
		},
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

func fileURI(dir string) string { return "file://" + filepath.ToSlash(dir) }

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
	t.Chdir(t.TempDir()) // the plugin directory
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
