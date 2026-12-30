package cmd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/mark3labs/mcp-go/mcp"

	"github.com/gartnera/lite-sandbox/config"
	"github.com/gartnera/lite-sandbox/internal/configrequest"
	bash_sandboxed "github.com/gartnera/lite-sandbox/tool/bash_sandboxed"
)

// configCommandTimeout bounds a `lite-sandbox config` run. Every subcommand a
// config request may run edits a small file and returns.
const configCommandTimeout = time.Minute

// configRun is one run of `lite-sandbox config`: its arguments, the
// directory it runs in, the scope the user approved (scopeDir, "" for a
// read-only request, which has none; global for --global), and the config
// file it edits (configFile, "" for the real one).
type configRun struct {
	dir, scopeDir string
	args          []string
	global        bool
	configFile    string
}

// runConfigCommand runs `lite-sandbox config <args>` and returns its combined
// output. It runs as a separate process because the config subcommands print
// to stdout, which in this process is the MCP transport.
// configrequest.DirEnv and GlobalEnv hand the subprocess the approved scope:
// it scopes the change to scopeDir, the project directory the user saw,
// rather than resolving its own, and refuses to run if what it parsed is not
// that scope (or the base config when global). A read-only request has no
// approved scope; its scopeDir is "" and neither variable is set. With
// configFile set, the subprocess edits that file (LITE_SANDBOX_CONFIG) rather
// than the config file: the session's private copy a temporary request is
// applied to (configSession.overlay).
// A variable so tests can stand in for the binary.
var runConfigCommand = func(ctx context.Context, run configRun) (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("locating the lite-sandbox binary: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, configCommandTimeout)
	defer cancel()
	c := exec.CommandContext(ctx, exe, append([]string{"config"}, run.args...)...)
	c.Dir = run.dir
	globalEnv := "0"
	if run.global {
		globalEnv = "1"
	}
	c.Env = append(c.Environ(), "PWD="+run.dir)
	if run.scopeDir != "" {
		c.Env = append(c.Env, configrequest.DirEnv+"="+run.scopeDir, configrequest.GlobalEnv+"="+globalEnv)
	}
	if run.configFile != "" {
		c.Env = append(c.Env, "LITE_SANDBOX_CONFIG="+run.configFile)
	}
	out, err := c.CombinedOutput()
	return string(out), err
}

// runConfigRequest runs a config request — a bash tool command that is just
// `lite-sandbox config ...` (configrequest.Parse). It runs on the host, not in
// the sandbox, whose deny list exists to stop exactly this command. It is
// parsed as the config command will parse it (parseConfigRequest): the change
// lands in the project's per-directory override (configrequest.DefaultDir),
// or the base config with --global, and --dir and whole-file commands are
// refused. A read-only request (Scope.ReadOnly: help, or a `show`, `list` or
// `path` subcommand) changes nothing, so it runs as is.
//
// A change runs in two steps. First the request as the agent wrote it, once
// the user approved it: the approval is the ticket the PreToolUse hook
// records when it asks the user (see internal/configrequest); a request
// without one was never shown to the user and is refused. It is applied for
// this server's session only (configSession), on top of the config file,
// which is left alone. Then, if the agent repeats it with --save, it is
// written to the config file — without asking again, but only for a request
// approved in this session; any other --save is refused.
func runConfigRequest(ctx context.Context, sandbox *bash_sandboxed.Sandbox, opts serveOptions, cwd string, req configrequest.Request, background bool) *mcp.CallToolResult {
	if background {
		return mcp.NewToolResultError("`lite-sandbox config` cannot run in the background; run it with run_in_background false")
	}
	scope, err := parseConfigRequest(req)
	if err != nil {
		return mcp.NewToolResultError(err.Error())
	}
	if scope.ReadOnly {
		// A read runs without the user's approval and leaves the config, and
		// so the sandbox, as it was. It runs as the user would run it, with
		// no approved scope to hold it to: --global and --dir only choose
		// what it shows. It reads the config file, not the session's
		// temporary changes.
		out, err := runConfigCommand(ctx, configRun{dir: cwd, args: req.Args})
		if err != nil {
			return mcp.NewToolResultError(fmt.Sprintf("`%s` failed: %v\n%s", req.Command(), err, out))
		}
		return mcp.NewToolResultText(out)
	}
	// Resolved once and bound to the ticket: the request runs only for the
	// directory the hook showed, and the subprocess is handed this one
	// rather than resolving it again.
	base, _ := req.SplitSave()
	run := sessionRequest{req: base, cwd: cwd, scopeDir: configrequest.DefaultDir(cwd), global: scope.Global}
	if scope.Save {
		return saveConfigRequest(ctx, sandbox, opts, run)
	}
	if err := configrequest.Consume(cwd, run.scopeDir, req); err != nil {
		if errors.Is(err, configrequest.ErrNoTicket) {
			return mcp.NewToolResultError(fmt.Sprintf(
				"Refused: `%s` was not approved. lite-sandbox runs config changes only after its PreToolUse hook "+
					"asks the user to approve them, and the hook did not run for this call, the approval expired, "+
					"or the project directory changed since the user was asked. "+
					"Ask the user to run the command themselves, or to re-run `lite-sandbox install` so the hook is registered.",
				req.Command()))
		}
		return mcp.NewToolResultError("checking the approval: " + err.Error())
	}

	// Run the request on a copy of the config in effect (the file with the
	// session's earlier requests applied) before keeping it for the session:
	// one that fails is reported, not replayed on every reload.
	session := opts.configSession()
	raw, err := config.Load()
	if err == nil {
		raw, err = session.overlay(ctx, raw)
	}
	if err != nil {
		return mcp.NewToolResultError("loading the config: " + err.Error())
	}
	_, out, err := replay(ctx, raw, []sessionRequest{run}, true)
	out = strings.TrimRight(out, "\n")
	if err != nil {
		msg := fmt.Sprintf("`%s` failed: %v", req.Command(), err)
		if out != "" {
			msg += "\n" + out
		}
		return mcp.NewToolResultError(msg)
	}
	session.approve(run)
	applyConfigChange(opts, sandbox, cwd)
	return mcp.NewToolResultText(out + "\n\n" + fmt.Sprintf(
		"Applied for this session only: the config file is unchanged, and the change ends when the agent session does. "+
			"If the change should last, ask the user whether to keep it; to keep it, run `%s %s`, which needs no further approval.",
		req.Command(), configrequest.SaveFlag))
}

// saveConfigRequest writes run, a request the agent repeated with --save, to
// the config file. It runs without a ticket, but only for a request the user
// approved in this session.
func saveConfigRequest(ctx context.Context, sandbox *bash_sandboxed.Sandbox, opts serveOptions, run sessionRequest) *mcp.CallToolResult {
	session := opts.configSession()
	if !session.isApproved(run) {
		return mcp.NewToolResultError(fmt.Sprintf(
			"Refused: `%s %s` keeps a change the user approved in this session, and `%s` was not. "+
				"Run `%s` first, without %s, so the user is asked to approve it; once approved, re-run it with %s to keep it.",
			run.req.Command(), configrequest.SaveFlag, run.req.Command(), run.req.Command(), configrequest.SaveFlag, configrequest.SaveFlag))
	}
	out, err := runConfigCommand(ctx, configRun{dir: run.cwd, scopeDir: run.scopeDir, args: run.req.Args, global: run.global})
	out = strings.TrimRight(out, "\n")
	if err != nil {
		msg := fmt.Sprintf("`%s %s` failed: %v", run.req.Command(), configrequest.SaveFlag, err)
		if out != "" {
			msg += "\n" + out
		}
		return mcp.NewToolResultError(msg)
	}
	session.saved(run)
	applyConfigChange(opts, sandbox, run.cwd)
	return mcp.NewToolResultText(out + "\n\nSaved to the config file.\n")
}

// applyConfigChange applies the config now rather than wait for the file
// watcher, so the very next command runs under it.
func applyConfigChange(opts serveOptions, sandbox *bash_sandboxed.Sandbox, cwd string) {
	if opts.reload != nil {
		opts.reload()
		return
	}
	raw, err := config.Load()
	if err == nil {
		raw, err = opts.configSession().overlay(context.Background(), raw)
	}
	if err != nil {
		slog.Error("failed to apply the config after a config request", "error", err)
		return
	}
	sandbox.UpdateConfig(raw.ForDirectory(cwd).Effective(), cwd)
}

// configRequestHint is appended to an error that names a `lite-sandbox config`
// fix when this agent can make config requests, so the agent runs the change
// itself (with the user's approval) instead of only relaying it.
const configRequestHint = "\n\nYou can make this config change yourself: run the `lite-sandbox config ...` command " +
	"with the lite-sandbox MCP server's `bash` tool, as a command of its own. The user is asked to approve it, " +
	"and it applies to the next command, for this session only; to keep it, run it again with --save appended."

// configRequestAloneHint replaces configRequestHint when the error is the deny
// list refusing `lite-sandbox config` itself: the command was run, just not on
// its own, and lifting the deny entry (the fix the error names) is not what
// the agent wants.
const configRequestAloneHint = "\n\n`lite-sandbox config` runs only as a command of its own: " +
	"a single `lite-sandbox config ...` invocation with literal arguments — no pipes, `&&`, `;`, " +
	"redirections, variables or globs. Run it that way and the user is asked to approve it."

// withConfigRequestHint appends the config request hint to msg when it names a
// `lite-sandbox config` command. A command deny list error gets none: its fix
// lifts a denial the user (or lite-sandbox, for its own subcommands) made on
// purpose, which is not a change to steer the agent toward. The one exception
// is the denial of `lite-sandbox config` itself, which a config request that
// was not run on its own hits; that one is told how to run it.
func withConfigRequestHint(msg string) string {
	if strings.Contains(msg, `deny list entry "lite-sandbox config"`) {
		return msg + configRequestAloneHint
	}
	if strings.Contains(msg, "command deny list entry") {
		return msg
	}
	if strings.Contains(msg, "lite-sandbox config ") {
		return msg + configRequestHint
	}
	return msg
}

// bashToolArgs reads the bash tool's command and run_in_background from the
// tool's arguments. The tool handler and the hook both read a call through it,
// so they agree on what a call runs: in particular on whether it is a config
// request, which the hook must ask the user about and the server only runs
// when the hook did. (Decoding into a struct, the hook would match keys case
// insensitively and read {"command": ..., "Command": "ls"} as "ls".)
func bashToolArgs(args map[string]any) (command string, background, ok bool) {
	command, ok = args["command"].(string)
	background, _ = args["run_in_background"].(bool)
	return command, background, ok
}
