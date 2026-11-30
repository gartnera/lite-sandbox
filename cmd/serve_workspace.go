package cmd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

// pluginRootEnv is the variable Antigravity sets, for the MCP servers and
// hooks of a plugin, to the plugin's directory.
const pluginRootEnv = "PLUGIN_ROOT"

// rootsInputID keys the roots request in the input_required result the bash
// tool returns while the workspace is unknown, and the answer in the retry.
const rootsInputID = "workspace"

// startedInPluginRoot reports whether the server was started in the directory
// of the agent plugin that runs it ($PLUGIN_ROOT). Antigravity starts a
// plugin's MCP servers there, not in the workspace, and expands no workspace
// variable in a plugin server's cwd, so that directory says nothing about the
// project: the server learns it from the client's MCP roots instead
// (rootsWorkspace). Every other agent, and Antigravity's --plugin=false
// install, starts the server in the project.
func startedInPluginRoot(cwd string) bool {
	root := os.Getenv(pluginRootEnv)
	if root == "" {
		return false
	}
	a, err := os.Stat(root)
	if err != nil {
		return false
	}
	b, err := os.Stat(cwd)
	return err == nil && os.SameFile(a, b)
}

// rootsWorkspace holds off the server's workspace setup until the client says,
// through MCP roots, which directory it works in. The first bash call answers
// with an input_required result asking for the roots (SEP-2322; for a client on
// an older protocol revision mcp-go sends it a roots/list request instead); the
// retry carries them, and the first root becomes the workspace: setup runs
// once with it, and every command runs there. The workspace is set once and
// never changes: once set, the client is not asked again and roots that come
// with a later call are ignored, and a setup that failed is not retried with
// other roots.
type rootsWorkspace struct {
	// setup makes dir the server's workspace: it moves the process into dir
	// and runs what runServe runs for the startup directory otherwise.
	setup func(dir string) error

	mu  sync.Mutex
	dir string // the workspace, once known
	err error  // setup's failure, which every later call reports
}

// resolve returns nil once the workspace is set up, so the call can go ahead in
// it. Otherwise it returns the result to answer the call with: the request
// for the client's roots, or the error that keeps the workspace unknown. A
// nil w (the server started in the project) is always resolved.
func (w *rootsWorkspace) resolve(ctx context.Context, request mcp.CallToolRequest) *mcp.CallToolResult {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.dir != "" {
		if roots := server.RootsResponse(request.Params.InputResponses, rootsInputID); roots != nil {
			slog.Warn("ignoring roots sent after the workspace was set", "workspace", w.dir, "roots", roots.Roots)
		}
		return nil
	}
	if w.err != nil {
		return mcp.NewToolResultError(w.err.Error())
	}
	roots := server.RootsResponse(request.Params.InputResponses, rootsInputID)
	if roots == nil {
		if !clientOffersRoots(ctx) {
			return mcp.NewToolResultError("lite-sandbox's MCP server was started in its plugin directory, not in the workspace, and the client does not offer MCP roots to say which directory that is, so it cannot run commands")
		}
		return server.NewInputRequestBuilder("").Roots(rootsInputID).ToolResult()
	}
	dir, err := workspaceFromRoots(roots.Roots)
	if err != nil {
		return mcp.NewToolResultError("cannot tell which directory to run commands in: " + err.Error())
	}
	if err := w.setup(dir); err != nil {
		w.err = fmt.Errorf("failed to set up the workspace %s: %w", dir, err)
		return mcp.NewToolResultError(w.err.Error())
	}
	slog.Info("workspace from the client's roots", "dir", dir)
	w.dir = dir
	return nil
}

// clientOffersRoots reports whether the client declared the roots capability:
// a client on protocol revision 2026-07-28 or later declares its capabilities
// with each request; an older one declared them at initialize, and mcp-go asks
// it with a roots/list request.
func clientOffersRoots(ctx context.Context) bool {
	if info := server.RequestProtocolInfoFromContext(ctx); info != nil && info.Modern {
		return info.ClientCapabilities != nil && info.ClientCapabilities.Roots != nil
	}
	session, ok := server.ClientSessionFromContext(ctx).(server.SessionWithClientInfo)
	return ok && session.GetClientCapabilities().Roots != nil
}

// workspaceFromRoots picks the workspace from the client's roots: the first
// one, which must be a file:// URI of an existing directory. It is the same
// choice the hook makes when an Antigravity event carries no cwd: the first of
// its workspacePaths.
func workspaceFromRoots(roots []mcp.Root) (string, error) {
	if len(roots) == 0 {
		return "", errors.New("the client reported no MCP roots (workspace folders)")
	}
	if len(roots) > 1 {
		slog.Info("the client reported several roots; using the first", "roots", roots)
	}
	dir, err := rootPath(roots[0].URI)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(dir)
	if err != nil {
		return "", fmt.Errorf("root %s: %w", roots[0].URI, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("root %s is not a directory", roots[0].URI)
	}
	return dir, nil
}

// rootPath is the local path of a root's file:// URI.
func rootPath(uri string) (string, error) {
	u, err := url.Parse(uri)
	if err != nil {
		return "", fmt.Errorf("root %q: %w", uri, err)
	}
	if u.Scheme != "file" || (u.Host != "" && u.Host != "localhost") || u.Path == "" {
		return "", fmt.Errorf("root %q is not a local file:// URI", uri)
	}
	// A path's '#' or '?' must be escaped in a URI: a fragment or query is
	// refused rather than dropped, which would name another directory.
	if u.Fragment != "" || u.RawQuery != "" || u.ForceQuery || strings.Contains(uri, "#") {
		return "", fmt.Errorf("root %q has a query or fragment", uri)
	}
	dir := filepath.Clean(filepath.FromSlash(u.Path))
	if !filepath.IsAbs(dir) {
		return "", fmt.Errorf("root %q is not an absolute path", uri)
	}
	return dir, nil
}

// enterWorkspace moves the process into dir, and sets PWD to it so that
// os.Getwd, which every call takes its working directory from, returns dir as
// the client spelled it rather than with its symlinks resolved.
func enterWorkspace(dir string) error {
	if err := os.Chdir(dir); err != nil {
		return err
	}
	return os.Setenv("PWD", dir)
}
