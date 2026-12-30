package cmd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/spf13/cobra"

	"github.com/gartnera/lite-sandbox/config"
	"github.com/gartnera/lite-sandbox/internal/approval"
	"github.com/gartnera/lite-sandbox/internal/configrequest"
	"github.com/gartnera/lite-sandbox/internal/dockerproxy"
	"github.com/gartnera/lite-sandbox/internal/incusproxy"
	"github.com/gartnera/lite-sandbox/internal/sshagent"
	bash_sandboxed "github.com/gartnera/lite-sandbox/tool/bash_sandboxed"
)

var serveCmd = &cobra.Command{
	Use:   "serve-mcp",
	Short: "Start the MCP server over stdio",
	RunE: func(cmd *cobra.Command, args []string) error {
		return runServe(serveFlags)
	},
}

// serveOptions are serve-mcp's flags, fixed by the installer when it registers
// the server.
type serveOptions struct {
	// configRequests lets the agent change the sandbox's own config by running
	// `lite-sandbox config ...` with the bash tool, which then runs on the host
	// instead of being refused by the deny list — but only a request the
	// PreToolUse hook (hook --config-requests) asked the user to approve. It
	// likewise lets a command run whose commands entry has ask: true, once
	// the hook asked the user about the call (approveCall). Set by
	// --config-requests.
	configRequests bool
	// reload applies the config file to the running server after a config
	// request changed it, exactly as the file watcher does (the sandbox and
	// the IMDS servers), so the next command runs under it. runServe sets it;
	// without it only the sandbox is updated.
	reload func()
	// workspace, when set, is where the bash tool learns its working
	// directory from the client's MCP roots, because the server was started
	// in its plugin directory (see startedInPluginRoot). runServe sets it;
	// with it nil, the server's working directory is the workspace.
	workspace *rootsWorkspace
	// session holds the config requests approved while the server runs,
	// which apply on top of the config file until it exits or the agent
	// saves them (see configSession). newMCPServer sets one when it is nil.
	session *configSession
}

// configSession returns the server's config request session.
func (o serveOptions) configSession() *configSession { return o.session }

var serveFlags serveOptions

func init() {
	serveCmd.Flags().BoolVar(&serveFlags.configRequests, "config-requests", false,
		"run `lite-sandbox config ...` bash commands, and commands whose commands entry has ask: true, that the user approved (requires the PreToolUse hook registered with --config-requests)")
	rootCmd.AddCommand(serveCmd)
}

// NewMCPServer creates and configures the MCP server with all tools registered.
func NewMCPServer() *server.MCPServer {
	sandbox := bash_sandboxed.NewSandbox()
	return newMCPServer(sandbox, serveOptions{})
}

// backgroundControlTools are the tools that follow and stop background
// commands. A client that runs background commands as MCP tasks does both
// through the task itself, so they are hidden from it (hideBackgroundControls).
var backgroundControlTools = map[string]bool{"kill_shell": true, "list_shells": true}

// taskOutputTailBytes bounds how much of a background command's output the
// result of its MCP task carries; the rest stays in its output file.
const taskOutputTailBytes = 8 << 10

// claudeCodeClientName is the clientInfo name Claude Code sends, in every app
// that embeds it.
const claudeCodeClientName = "claude-code"

// clientRunsTasks reports whether the request comes from a client that gets
// background commands as MCP tasks: one that declared the tasks extension
// (io.modelcontextprotocol/tasks) in this request's capabilities, and that is
// known to hand control back to the agent while a task runs, tell it when the
// task finishes, and let it stop the task.
//
// The extension says nothing about that second part, and only Claude Code is
// known to do it. Codex (0.180.0) declares the extension too, but waits for
// the task inside the tool call, so a background command would block the
// agent until it exits (a dev server, forever). Clients other than Claude Code
// therefore get the shell id reply and the control tools, which work
// everywhere.
func clientRunsTasks(ctx context.Context) bool {
	info := server.RequestProtocolInfoFromContext(ctx)
	return info != nil && info.Modern && info.ClientCapabilities.HasExtension(mcp.ExtensionTasks) &&
		info.ClientInfo != nil && info.ClientInfo.Name == claudeCodeClientName
}

// agentTaskMetaKey is the _meta key of Claude Code's agent-task metadata. Its
// modelImmediateResponse, on the result that creates an MCP task, is a note
// Claude Code hands the agent alongside the task's ids when the task starts.
const agentTaskMetaKey = "com.anthropic/agent-task"

// backgroundAsTask reports whether a bash call runs as an MCP task: a
// run_in_background call from a client that runs tasks. Config requests never
// run in the background, so they stay plain calls and are refused at once.
func (o serveOptions) backgroundAsTask(ctx context.Context, request mcp.CallToolRequest) bool {
	if request.Params.Name != "bash" || !clientRunsTasks(ctx) {
		return false
	}
	args, _ := request.Params.Arguments.(map[string]any)
	command, background, ok := bashToolArgs(args)
	if !ok || !background {
		return false
	}
	if o.configRequests {
		if _, isConfig := configrequest.Parse(command); isConfig {
			return false
		}
	}
	return true
}

// startedTaskKey carries what startBackgroundTask did for a call to the bash
// handler: the command it started, or the error result refusing it.
type startedTaskKey struct{}

type startedTask struct {
	proc    *bash_sandboxed.BackgroundProcess
	refusal *mcp.CallToolResult
}

// bashToolTimeout returns the bash tool's timeout argument in milliseconds
// (default 120000), or the error result for an out-of-range one. A
// background command does not use it, but is refused for a bad one all the
// same, whether or not it runs as a task.
func bashToolTimeout(args map[string]any) (float64, *mcp.CallToolResult) {
	timeout, ok := args["timeout"].(float64)
	if !ok {
		return 120000, nil
	}
	if timeout > 600000 {
		return 0, mcp.NewToolResultError("timeout exceeds maximum of 600000ms (10 minutes)")
	}
	if timeout < 0 {
		return 0, mcp.NewToolResultError("timeout must be positive")
	}
	return timeout, nil
}

// startBackgroundTask is the server's per-request task start
// (server.WithTaskStart). It runs before any task exists, so a background
// command from a client that runs tasks is validated and started here: a
// command the sandbox refuses is answered at once with the error, as a plain
// call (the handler reports it), and one that starts becomes a task whose
// first status message, and Claude Code's start note, name its output file,
// so the agent can read the output while the command runs. If the task then
// cannot be created, the command is killed. Every other call is a plain call
// that the handler runs as usual.
func (o serveOptions) startBackgroundTask(sandbox *bash_sandboxed.Sandbox) server.TaskStartFunc {
	return func(ctx context.Context, request mcp.CallToolRequest) server.TaskStart {
		if !o.backgroundAsTask(ctx, request) {
			return server.TaskStart{}
		}
		refuse := func(ctx context.Context, result *mcp.CallToolResult) server.TaskStart {
			return server.TaskStart{Context: context.WithValue(ctx, startedTaskKey{}, startedTask{refusal: result})}
		}
		args, _ := request.Params.Arguments.(map[string]any)
		command, _, _ := bashToolArgs(args)
		if _, bad := bashToolTimeout(args); bad != nil {
			return refuse(ctx, bad)
		}
		// Until the workspace is known the call is answered with the request
		// for the client's roots (or the error that keeps it unknown); the
		// retry that brings them can be a task.
		if result := o.workspace.resolve(ctx, request); result != nil {
			return refuse(ctx, result)
		}
		cwd, err := os.Getwd()
		if err != nil {
			return refuse(ctx, mcp.NewToolResultError("failed to get working directory: "+err.Error()))
		}
		readPaths, writePaths := sandboxPaths(sandbox, cwd)
		ctx = o.approveCall(ctx, sandbox, cwd, command)
		proc, err := sandbox.ExecuteBackgroundContext(ctx, command, cwd, readPaths, writePaths)
		if err != nil {
			return refuse(ctx, mcp.NewToolResultError(o.errorText(err)))
		}
		return server.TaskStart{
			AsTask:  true,
			Context: context.WithValue(ctx, startedTaskKey{}, startedTask{proc: proc}),
			// Already exited is fine: no task follows it either way.
			Abort:         func() { _ = sandbox.KillBackground(proc.ID) },
			StatusMessage: "Running. Output file: " + proc.OutputPath,
			Meta: &mcp.Meta{AdditionalFields: map[string]any{
				agentTaskMetaKey: map[string]any{
					"modelImmediateResponse": fmt.Sprintf(
						"The command is running. Its output is being written to %s; read it with the bash tool (e.g. `tail -n 50 %s`) to check on it before it finishes.",
						proc.OutputPath, proc.OutputPath,
					),
				},
			}},
		}
	}
}

// hideBackgroundControls drops kill_shell and list_shells for a client that
// runs background commands as MCP tasks. The filter also applies to
// tools/call, so such a client cannot call them either.
func hideBackgroundControls(ctx context.Context, tools []mcp.Tool) []mcp.Tool {
	if !clientRunsTasks(ctx) {
		return tools
	}
	out := tools[:0:0]
	for _, t := range tools {
		if !backgroundControlTools[t.Name] {
			out = append(out, t)
		}
	}
	return out
}

// longTaskTimeoutMs is config.LongTaskTimeout in the bash tool's unit.
var longTaskTimeoutMs = float64(config.LongTaskTimeout.Milliseconds())

// longTaskGuidance tells the agent, when background_long_tasks applies, to run
// a command that may take longer than config.LongTaskTimeout in the
// background, and how to follow it from there without blocking on it. It is
// only given to clients that run background commands as MCP tasks, which wake
// the agent when they exit (see longTasksApply).
func longTaskGuidance() string {
	return "Commands that may run longer than " + config.LongTaskTimeout.String() + " must run in the background: " +
		"call bash with run_in_background: true (timeout does not apply there). " +
		"Then, instead of blocking on it, follow it one of these ways:\n" +
		"1. Wake up on an interval: if you can schedule a wakeup, use it to read the output file " +
		"(e.g. `tail -n 50 <output file>`) at an interval that fits how fast the command progresses.\n" +
		"2. Let the command's exit wake you: you are told when it finishes, with its exit code and the " +
		"end of its output, so carry on with other work or end your turn until then.\n" +
		"3. Wait for a condition: start a second background bash call that exits once the condition you care about holds, " +
		"e.g. `until grep -q 'listening on' <output file>; do sleep 2; done; echo ready` " +
		"(if the condition may never hold, bound it so its exit code tells which happened, e.g. " +
		"`for i in $(seq 150); do grep -q 'listening on' <output file> && exit 0; sleep 2; done; exit 1`). " +
		"Its exit wakes you as soon as the condition holds, without waiting for the main command to finish."
}

// longTasksApply reports whether background_long_tasks governs this request:
// the option is on and the client runs background commands as MCP tasks. Only
// such a client wakes the agent when a background command exits; any other
// would leave an agent that ended its turn with nothing to bring it back, so
// it keeps the usual foreground timeouts.
func longTasksApply(ctx context.Context, sandbox *bash_sandboxed.Sandbox) bool {
	return clientRunsTasks(ctx) && sandbox.RequiresBackgroundLongTasks()
}

// describeLongTasks rewrites the bash tool's description when
// background_long_tasks applies (longTasksApply), so the agent learns the limit, and how
// to follow a background command, before its first long call is refused. The
// config can change while the server runs, so this is decided per tools/list.
func describeLongTasks(sandbox *bash_sandboxed.Sandbox) server.ToolFilterFunc {
	return func(ctx context.Context, tools []mcp.Tool) []mcp.Tool {
		if !longTasksApply(ctx, sandbox) {
			return tools
		}
		out := make([]mcp.Tool, len(tools))
		copy(out, tools)
		for i, t := range out {
			if t.Name != "bash" {
				continue
			}
			t.Description += "\n\n" + longTaskGuidance()
			props := make(map[string]any, len(t.InputSchema.Properties))
			for k, v := range t.InputSchema.Properties {
				props[k] = v
			}
			props["timeout"] = map[string]any{
				"type": "number",
				"description": fmt.Sprintf("Optional timeout in milliseconds (max %gms, default %gms). Ignored when run_in_background is true; run anything that may take longer in the background.",
					longTaskTimeoutMs, longTaskTimeoutMs),
			}
			t.InputSchema.Properties = props
			out[i] = t
		}
		return out
	}
}

func newMCPServer(sandbox *bash_sandboxed.Sandbox, opts serveOptions) *server.MCPServer {
	if opts.session == nil {
		opts.session = newConfigSession()
	}
	s := server.NewMCPServer(
		"lite-sandbox",
		"0.1.0",
		// Background commands run as MCP tasks for the clients
		// clientRunsTasks names; every other call is answered directly.
		server.WithTaskCapabilities(false, true, true),
		server.WithTasksExtension(),
		server.WithTaskStart(opts.startBackgroundTask(sandbox)),
		server.WithToolFilter(hideBackgroundControls),
		server.WithToolFilter(describeLongTasks(sandbox)),
	)

	bashTool := mcp.NewTool(
		"bash",
		mcp.WithDescription("Execute a bash command in a lightweight sandbox. The command is parsed and validated before execution.\n\nSet run_in_background to true to start a long-running command without blocking. If your client runs it as a background task, you are told the file its output is written to when it starts, and its exit code and the end of its output when it finishes. Otherwise the call returns a shell id and the path of a file its output is written to: read that file with this tool (e.g. `tail -n 50 <file>`), check whether the command has finished with the list_shells tool, and stop it with the kill_shell tool."),
		mcp.WithTaskSupport(mcp.TaskSupportOptional),
		mcp.WithString("command",
			mcp.Description("The bash command to execute"),
			mcp.Required(),
		),
		mcp.WithNumber("timeout",
			mcp.Description("Optional timeout in milliseconds (max 600000ms, default 120000ms). Ignored when run_in_background is true."),
		),
		mcp.WithBoolean("run_in_background",
			mcp.Description("Run the command in the background and return a shell id immediately instead of waiting for it to finish."),
		),
	)

	s.AddTool(bashTool, func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		// A background command startBackgroundTask already started (this
		// call is its task) or refused (this call answers with the error).
		if started, ok := ctx.Value(startedTaskKey{}).(startedTask); ok {
			if started.refusal != nil {
				return started.refusal, nil
			}
			return awaitBackgroundTask(ctx, sandbox, started.proc)
		}

		args, _ := request.Params.Arguments.(map[string]any)
		command, runInBackground, ok := bashToolArgs(args)
		if !ok {
			return mcp.NewToolResultError("missing required parameter: command"), nil
		}

		timeoutMs, bad := bashToolTimeout(args)
		if bad != nil {
			return bad, nil
		}

		if result := opts.workspace.resolve(ctx, request); result != nil {
			return result, nil
		}

		cwd, err := os.Getwd()
		if err != nil {
			return mcp.NewToolResultError("failed to get working directory: " + err.Error()), nil
		}

		if opts.configRequests {
			if req, ok := configrequest.Parse(command); ok {
				return runConfigRequest(ctx, sandbox, opts, cwd, req, runInBackground), nil
			}
		}

		// With background_long_tasks on, a foreground command from a client
		// that runs MCP tasks gets at most config.LongTaskTimeout; asking for
		// more is refused with how to run it in the background instead.
		longTasks := !runInBackground && longTasksApply(ctx, sandbox)
		if longTasks {
			if _, set := args["timeout"].(float64); !set {
				timeoutMs = longTaskTimeoutMs
			} else if timeoutMs > longTaskTimeoutMs {
				return mcp.NewToolResultError(fmt.Sprintf(
					"timeout %gms exceeds the %gms foreground limit (background_long_tasks is enabled).\n%s",
					timeoutMs, longTaskTimeoutMs, longTaskGuidance())), nil
			}
		}

		readPaths, writePaths := sandboxPaths(sandbox, cwd)
		ctx = opts.approveCall(ctx, sandbox, cwd, command)

		if runInBackground {
			proc, err := sandbox.ExecuteBackgroundContext(ctx, command, cwd, readPaths, writePaths)
			if err != nil {
				return mcp.NewToolResultError(opts.errorText(err)), nil
			}
			msg := fmt.Sprintf(
				"Started background process with shell id %q.\nIts output is being written to %s; read it with this tool (e.g. `tail -n 50 %s`). Use the list_shells tool to see whether it has finished and its exit code, and the kill_shell tool (shell_id=%q) to stop it.",
				proc.ID, proc.OutputPath, proc.OutputPath, proc.ID,
			)
			return mcp.NewToolResultText(msg), nil
		}

		// Create a context with timeout
		timeoutCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMs)*time.Millisecond)
		defer cancel()

		output, err := sandbox.Execute(timeoutCtx, command, cwd, readPaths, writePaths)
		if err != nil {
			text := opts.errorText(err)
			// Only when the limit itself stopped it: a shorter timeout the
			// agent chose says nothing about whether the command is long.
			if longTasks && timeoutMs >= longTaskTimeoutMs && ctx.Err() == nil && errors.Is(timeoutCtx.Err(), context.DeadlineExceeded) {
				text += "\n\nThe command ran past the foreground limit (background_long_tasks is enabled). " +
					"Run it again with run_in_background: true.\n" + longTaskGuidance()
			}
			return mcp.NewToolResultError(text), nil
		}

		return mcp.NewToolResultText(output), nil
	})

	killShellTool := mcp.NewTool(
		"kill_shell",
		mcp.WithDescription("Stop a background command started with the bash tool (run_in_background=true)."),
		mcp.WithString("shell_id",
			mcp.Description("The shell id of the background process to stop"),
			mcp.Required(),
		),
	)

	s.AddTool(killShellTool, func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		shellID, err := request.RequireString("shell_id")
		if err != nil {
			return mcp.NewToolResultError("missing required parameter: shell_id"), nil
		}
		if err := sandbox.KillBackground(shellID); err != nil {
			return mcp.NewToolResultError(err.Error()), nil
		}
		return mcp.NewToolResultText(fmt.Sprintf("Killed background process %q.", shellID)), nil
	})

	listShellsTool := mcp.NewTool(
		"list_shells",
		mcp.WithDescription("List all background commands started with the bash tool (run_in_background=true), with their shell id, status (running, completed, failed, or killed), exit code once finished, and output file."),
	)

	s.AddTool(listShellsTool, func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		procs := sandbox.ListBackground()
		if len(procs) == 0 {
			return mcp.NewToolResultText("No background processes."), nil
		}
		var b strings.Builder
		for _, p := range procs {
			fmt.Fprintf(&b, "%s\t%s", p.ID, p.Status)
			if p.Status != "running" {
				fmt.Fprintf(&b, " (exit %d)", p.ExitCode)
			}
			fmt.Fprintf(&b, "\t%s\t%s\n", p.OutputPath, p.Command)
		}
		return mcp.NewToolResultText(strings.TrimRight(b.String(), "\n")), nil
	})

	return s
}

// awaitBackgroundTask is the body of a background command run as an MCP task:
// it waits for proc to exit and returns what the client hands the agent when
// the task ends — the exit status, the output file, and the end of the output.
// It leaves out the shell id: a client that runs tasks follows and stops the
// command through the task and has no tool that takes the id. The task's
// context ends when the client cancels the task (tasks/cancel), which stops
// the command.
func awaitBackgroundTask(ctx context.Context, sandbox *bash_sandboxed.Sandbox, proc *bash_sandboxed.BackgroundProcess) (*mcp.CallToolResult, error) {
	select {
	case <-proc.Done():
	case <-ctx.Done():
		// Already exited is fine: the task is cancelled either way.
		_ = sandbox.KillBackground(proc.ID)
		<-proc.Done()
		return nil, ctx.Err()
	}
	st := proc.Summary()
	var b strings.Builder
	switch st.Status {
	case "killed":
		b.WriteString("Background command was killed.\n")
	default:
		fmt.Fprintf(&b, "Background command exited with code %d.\n", st.ExitCode)
	}
	fmt.Fprintf(&b, "Command: %s\nOutput file: %s\n", st.Command, st.OutputPath)
	if tail := proc.OutputTail(taskOutputTailBytes); tail != "" {
		fmt.Fprintf(&b, "End of output:\n%s", tail)
	} else {
		b.WriteString("It produced no output.")
	}
	result := mcp.NewToolResultText(strings.TrimRight(b.String(), "\n"))
	result.IsError = st.Status != "completed" || st.ExitCode != 0
	return result, nil
}

// approveCall returns ctx marked approved (bash_sandboxed.WithApproval) when
// the user approved this bash tool call in the agent's permission prompt: the
// PreToolUse hook asked about it, because it runs a command whose commands
// entry has ask: true, and recorded the ticket this consumes. Without
// config requests no hook asks, so no call is approved and the sandbox refuses
// every prompted command.
func (o serveOptions) approveCall(ctx context.Context, sandbox *bash_sandboxed.Sandbox, cwd, command string) context.Context {
	if !o.configRequests || !sandbox.HasAskCommands() {
		return ctx
	}
	if err := approval.Consume(cwd, approval.CommandSubject(command)); err != nil {
		if !errors.Is(err, approval.ErrNoTicket) {
			slog.Warn("checking the approval of a prompted command", "error", err)
		}
		return ctx
	}
	return bash_sandboxed.WithApproval(ctx)
}

// errorText is a bash tool error as the agent reads it: with the config
// request hint when the agent can make config requests.
func (o serveOptions) errorText(err error) string {
	if !o.configRequests {
		return err.Error()
	}
	return withConfigRequestHint(err.Error())
}

// sandboxPaths computes the read- and write-allowed path lists for a command
// executed from cwd, combining the working directory, the configured paths
// (profiles' included), the Claude Code scratchpad root (claudeScratchpadPath),
// the per-user system temp dir (systemTempPath), any git worktree parent, and
// (read-only) the background output directory. Writable paths are also
// readable, so they are folded into the read set. This is the single source of
// truth shared with the PreToolUse hook (cmd/hook.go) so the bash tool and the
// built-in file tools enforce the same boundary.
//
// internal_readable_paths / internal_writable_paths are deliberately excluded:
// they only loosen the OS sandbox worker's profile (see getOrCreateWorker) so
// spawned programs can reach their own data. Keeping them out of these lists is
// what makes the AST validators, the file-tool hook, the docker proxy's bind
// checks, and Deno's injected --allow-read/--allow-write all continue to deny
// them — Deno especially, since scoping --allow-write to an internal path would
// hand executed code a trivial sandbox workaround.
func sandboxPaths(sandbox *bash_sandboxed.Sandbox, cwd string) (readPaths, writePaths []string) {
	readPaths = append([]string{cwd}, sandbox.ConfigReadPaths()...)
	readPaths = append(readPaths, sandbox.ConfigWritePaths()...)
	writePaths = append([]string{cwd}, sandbox.ConfigWritePaths()...)
	if scratch := claudeScratchpadPath(); scratch != "" {
		readPaths = append(readPaths, scratch)
		writePaths = append(writePaths, scratch)
	}
	if tmp := systemTempPath(); tmp != "" {
		readPaths = append(readPaths, tmp)
		writePaths = append(writePaths, tmp)
	}
	if parent := sandbox.WorktreeParentPath(cwd); parent != "" {
		readPaths = append(readPaths, parent)
		writePaths = append(writePaths, parent)
	}
	// Read-only: background commands' output files, which the agent reads
	// with the bash tool or the built-in file tools in place of a dedicated
	// output tool.
	if bgOut := bash_sandboxed.BackgroundOutputReadPath(); bgOut != "" {
		readPaths = append(readPaths, bgOut)
	}
	return readPaths, writePaths
}

// claudeScratchpadPath returns the Claude Code per-user scratchpad root, which
// the harness places under the system temp dir as claude-<uid> (e.g.
// /tmp/claude-501, resolved to /private/tmp/claude-501 on macOS). It is always
// allowed so agents can use their scratchpad for temporary files without a
// writable_paths config entry. The path is uid-scoped and already writable at
// the OS-sandbox layer; this only opens the AST/file-tool boundary to match.
// Symlink resolution of the allowed set (resolveAllowedPaths) maps /tmp to
// /private/tmp on macOS, so returning the /tmp form matches either spelling.
func claudeScratchpadPath() string {
	return filepath.Join("/tmp", "claude-"+strconv.Itoa(os.Getuid()))
}

// sharedTempDirs are the well-known world-writable temp directories that must
// NOT be granted wholesale: doing so would open the AST/file-tool boundary to a
// directory every user on the host can write to. os.TempDir() lands on one of
// these on the common Linux default (no $TMPDIR); there the uid-scoped
// claudeScratchpadPath still covers /tmp/claude-<uid>.
var sharedTempDirs = map[string]bool{
	"/tmp":             true,
	"/private/tmp":     true,
	"/var/tmp":         true,
	"/private/var/tmp": true,
}

// systemTempPath returns the per-user system temp directory (os.TempDir(),
// which honors $TMPDIR) when it is a private, per-user location rather than a
// world-shared temp dir. On macOS this is $TMPDIR (/var/folders/<...>/T), the
// default scratch location for many tools; granting it read+write keeps the
// AST/file-tool boundary in step with the OS-sandbox layer, which already
// allows /var/folders (see os_sandbox/pool.go). It returns "" when os.TempDir()
// resolves to a shared temp dir (the common Linux default), so the boundary is
// never widened to a world-writable directory.
func systemTempPath() string {
	tmp := filepath.Clean(os.TempDir())
	if sharedTempDirs[tmp] {
		return ""
	}
	return tmp
}

// socketBaseDir returns the base directory for the sockets the server serves
// (the docker proxy's, the restricted ssh agent's).
// XDG_RUNTIME_DIR is the standard per-user runtime socket location (user-owned
// 0700, tmpfs on Linux, auto-cleaned on logout); its short path also keeps the
// socket well under macOS's ~104-byte sun_path limit. Falls back to the system
// temp dir when it is unset or missing (e.g. on macOS).
func socketBaseDir() string {
	if d := os.Getenv("XDG_RUNTIME_DIR"); d != "" && dirExists(d) {
		return d
	}
	return os.TempDir()
}

// startDockerProxy starts the docker filtering proxy for sandbox: it creates a
// temporary socket directory, serves the proxy from it with bind mounts checked
// against readPaths/writePaths and workDir, and points the sandbox at the
// resulting endpoint. logStart runs in the serving goroutine just before the
// proxy accepts connections, so each caller keeps its own log line verbatim.
//
// The returned cleanup shuts the proxy down (5s grace) and then removes the
// socket directory, matching the LIFO order of the defers it replaces; callers
// must `defer cleanup()` immediately, so it unwinds at the same point in their
// teardown as before.
func startDockerProxy(cfg *config.Config, sandbox *bash_sandboxed.Sandbox, readPaths, writePaths []string, workDir string, logStart func(endpoint string)) (string, func(), error) {
	// Resolve the upstream socket once and reuse it for both the proxy and
	// the OS-sandbox mask so they can't disagree.
	upstream := cfg.Docker.UpstreamSocket()
	socketDir, err := os.MkdirTemp(socketBaseDir(), "ls-docker-")
	if err != nil {
		return "", nil, fmt.Errorf("failed to create docker proxy socket dir: %w", err)
	}

	dockerSrv, err := dockerproxy.NewServer(socketDir, upstream,
		readPaths, writePaths, workDir, cfg.Docker.AllowsPrivileged(), cfg.Docker.AllowsHostNamespaces())
	if err != nil {
		os.RemoveAll(socketDir)
		return "", nil, fmt.Errorf("failed to create docker proxy: %w", err)
	}

	go func() {
		logStart(dockerSrv.Endpoint())
		if err := dockerSrv.Start(); err != nil && err != http.ErrServerClosed {
			slog.Error("docker proxy failed", "error", err)
		}
	}()

	sandbox.SetDockerHost(dockerSrv.Endpoint(), dockerSrv.SocketDir(), upstream)

	cleanup := func() {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		if err := dockerSrv.Shutdown(shutdownCtx); err != nil {
			slog.Error("failed to shutdown docker proxy", "error", err)
		}
		os.RemoveAll(socketDir)
	}
	return dockerSrv.Endpoint(), cleanup, nil
}

// startIncusProxy starts the incus/lxd filtering proxy for sandbox, like
// startDockerProxy: a temporary directory holds its socket and the incus and
// lxc CLIs' per-session config directories, disk devices are checked against
// readPaths/writePaths and workDir, and the sandbox is pointed at the socket
// with the daemon's real sockets masked. The returned cleanup must be
// deferred immediately.
func startIncusProxy(cfg *config.Config, sandbox *bash_sandboxed.Sandbox, readPaths, writePaths []string, workDir string, logStart func(socket string)) (string, func(), error) {
	upstream := cfg.Incus.UpstreamSocket()
	socketDir, err := os.MkdirTemp(socketBaseDir(), "ls-incus-")
	if err != nil {
		return "", nil, fmt.Errorf("failed to create incus proxy socket dir: %w", err)
	}
	for _, d := range []string{"incus-conf", "lxc-conf"} {
		if err := os.Mkdir(filepath.Join(socketDir, d), 0o700); err != nil {
			os.RemoveAll(socketDir)
			return "", nil, fmt.Errorf("failed to create incus client config dir: %w", err)
		}
	}
	tagKey := ""
	if cfg.Incus.RequiresTag() {
		tagKey = config.IncusTagKey
	}
	srv, err := incusproxy.NewServer(incusproxy.Options{
		SocketDir: socketDir,
		Upstream:  upstream,
		Project:   cfg.Incus.ProjectName(),
		TagKey:    tagKey,
		Policy: incusproxy.Policy{
			AllowPrivileged: cfg.Incus.AllowsPrivileged(),
			AllowNesting:    cfg.Incus.AllowsNesting(),
			WorkDir:         workDir,
			ReadPaths:       readPaths,
			WritePaths:      writePaths,
			OSWritePaths:    append(append([]string(nil), writePaths...), sandbox.WorkerWritablePaths()...),
		},
	})
	if err != nil {
		os.RemoveAll(socketDir)
		return "", nil, fmt.Errorf("failed to create incus proxy: %w", err)
	}
	go func() {
		logStart(srv.SocketPath())
		if err := srv.Start(); err != nil && err != http.ErrServerClosed {
			slog.Error("incus proxy failed", "error", err)
		}
	}()

	sandbox.SetIncusSocket(srv.SocketPath(), srv.SocketDir(), bash_sandboxed.IncusMasks{
		Sockets: config.IncusMaskSockets(upstream),
		Dirs:    append(config.IncusDaemonDirs(), config.IncusClientConfigDirs()...),
	})

	cleanup := func() {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			slog.Error("failed to shutdown incus proxy", "error", err)
		}
		os.RemoveAll(socketDir)
	}
	return srv.SocketPath(), cleanup, nil
}

// startSSHAgentProxy serves the restricted ssh agent (internal/sshagent) in
// front of the user's agent ($SSH_AUTH_SOCK) and hands both sockets to the
// sandbox, which gives one of them to ssh, sshpass, and git's remote commands
// when the config's ssh section asks for it, and masks both from every other
// command. It runs whether or not the config has an ssh section now, so one
// added later (the config is hot-reloaded) applies without a restart. The
// returned cleanup stops it; it is a no-op when there is no agent.
func startSSHAgentProxy(sandbox *bash_sandboxed.Sandbox) func() {
	upstream := config.SSHAuthSock()
	if upstream == "" {
		return func() {}
	}
	proxy, err := sshagent.Start(socketBaseDir(), upstream)
	if err != nil {
		// unrestricted_agent can still hand over the real socket.
		slog.Warn("restricted ssh agent unavailable", "error", err)
		sandbox.SetSSHAgent(nil, upstream)
		return func() {}
	}
	slog.Info("restricted ssh agent", "socket", proxy.Socket(), "upstream", upstream)
	sandbox.SetSSHAgent(proxy, upstream)
	return func() { proxy.Close() }
}

func runServe(opts serveOptions) error {
	slog.Info("starting MCP server")

	sandbox := bash_sandboxed.NewSandbox()
	defer startSSHAgentProxy(sandbox)()

	cwd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("failed to get working directory: %w", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer sandbox.Close() // Clean up worker pool on exit

	opts.session = newConfigSession()
	defer opts.session.close()
	ws := &serveWorkspace{ctx: ctx, sandbox: sandbox, session: opts.session}
	defer ws.close()
	opts.reload = ws.reload

	if startedInPluginRoot(cwd) {
		// Started in its plugin directory (Antigravity): the workspace comes
		// from the client's roots on the first bash call.
		slog.Info("started in the plugin directory; the workspace will come from the client's MCP roots", "dir", cwd)
		opts.workspace = &rootsWorkspace{setup: func(dir string) error {
			if err := enterWorkspace(dir); err != nil {
				return err
			}
			return ws.start(dir)
		}}
	} else if err := ws.start(cwd); err != nil {
		return err
	}

	s := newMCPServer(sandbox, opts)
	return server.ServeStdio(s)
}

// serveWorkspace is what the MCP server sets up for its workspace — the
// directory commands run in, whose per-directory config overrides apply: the
// sandbox's config, the IMDS server, the docker and incus proxies, and the
// config watcher. runServe starts it for its working directory, or, when the
// workspace comes from the client's roots, on the first bash call.
type serveWorkspace struct {
	ctx     context.Context
	sandbox *bash_sandboxed.Sandbox
	// session's temporary config requests are applied on top of every
	// config the workspace loads.
	session *configSession

	mu       sync.Mutex
	cleanups []func()
	closed   bool                        // close ran: later cleanups run at once
	apply    func(newCfg *config.Config) // set by start
}

// start sets the server up for the workspace dir. It runs at most once.
func (w *serveWorkspace) start(dir string) error {
	sandbox := w.sandbox

	// Resolve per-directory overrides once, here at the entrypoint, so the sandbox
	// and the startup lifecycle (IMDS, docker) are all handed the same effective
	// config for dir and none has to re-resolve.
	cfg, err := config.LoadForDirectory(dir)
	if err != nil {
		slog.Warn("failed to load config, using defaults", "error", err)
	} else {
		sandbox.UpdateConfig(cfg, dir)
		slog.Info("loaded config", "dir", dir, "profiles", profileNames(cfg), "allowed_commands", cfg.ExtraCommandList(), "unsandboxed_commands", cfg.UnsandboxedCommandList(), "denied_commands", cfg.EffectiveDeniedCommands())
	}

	// Start IMDS server if AWS uses IMDS (force_profile is set). cfg is already
	// resolved for dir, so per-directory AWS overrides take effect. The lifecycle
	// also reacts to config reloads below, starting or stopping the server as AWS
	// settings change.
	var awsCfg *config.AWSConfig
	if cfg != nil {
		awsCfg = cfg.AWS
	}
	imdsLC := &imdsLifecycle{sandbox: sandbox}
	if err := imdsLC.apply(awsCfg); err != nil {
		return err
	}
	w.onClose(imdsLC.stop)

	// Start docker proxy if docker is enabled and usable (the docker command is
	// only permitted under the OS sandbox, unless allow_unsandboxed is set). cfg is
	// already resolved for dir, so a per-directory docker/os_sandbox override is
	// honored here too.
	if cfg != nil && cfg.Docker.DockerEnabled() && (cfg.OSSandboxEnabled() || cfg.Docker.AllowsUnsandboxed()) {
		readPaths, writePaths := sandboxPaths(sandbox, dir)
		_, cleanup, err := startDockerProxy(cfg, sandbox, readPaths, writePaths, dir, func(endpoint string) {
			slog.Info("docker proxy endpoint", "host", endpoint)
		})
		if err != nil {
			return err
		}
		w.onClose(cleanup)
	}

	// Start the incus/lxd proxy likewise.
	if cfg != nil && cfg.Incus.IncusEnabled() && (cfg.OSSandboxEnabled() || cfg.Incus.AllowsUnsandboxed()) {
		readPaths, writePaths := sandboxPaths(sandbox, dir)
		_, cleanup, err := startIncusProxy(cfg, sandbox, readPaths, writePaths, dir, func(socket string) {
			slog.Info("incus proxy socket", "socket", socket)
		})
		if err != nil {
			return err
		}
		w.onClose(cleanup)
	}

	// applyConfig brings the running server in line with a reloaded config,
	// for the file watcher and for a config request alike.
	applyConfig := func(newCfg *config.Config) {
		// The raw config file: apply the session's temporary config requests
		// to it, then resolve it for dir and merge it into its one paths and
		// commands lists once, so the sandbox and IMDS below both see the
		// effective config.
		if overlaid, err := w.session.overlay(w.ctx, newCfg); err != nil {
			slog.Error("failed to apply this session's config requests; using the config file alone", "error", err)
		} else {
			newCfg = overlaid
		}
		newCfg = newCfg.ForDirectory(dir).Effective()
		sandbox.UpdateConfig(newCfg, dir)
		slog.Info("reloaded config", "profiles", profileNames(newCfg), "allowed_commands", newCfg.ExtraCommandList(), "unsandboxed_commands", newCfg.UnsandboxedCommandList(), "denied_commands", newCfg.EffectiveDeniedCommands())

		// Start, stop, or restart the IMDS server to match the new AWS settings.
		if err := imdsLC.apply(newCfg.AWS); err != nil {
			slog.Error("failed to apply AWS config change", "error", err)
		}
	}
	w.mu.Lock()
	w.apply = applyConfig
	w.mu.Unlock()

	go func() {
		err := config.Watch(w.ctx, applyConfig)
		if err != nil && w.ctx.Err() == nil {
			slog.Error("config watcher failed", "error", err)
		}
	}()
	return nil
}

// reload applies the config file to the running server after a config request
// changed it, exactly as the file watcher does. Config requests run only in a
// workspace that is set up.
func (w *serveWorkspace) reload() {
	w.mu.Lock()
	apply := w.apply
	w.mu.Unlock()
	if apply == nil {
		return
	}
	newCfg, err := config.Load()
	if err != nil {
		slog.Error("failed to reload config after a config request", "error", err)
		return
	}
	apply(newCfg)
}

// onClose registers f to run when the server exits, or runs it now if the
// server is already exiting (a setup still running when stdin closed).
func (w *serveWorkspace) onClose(f func()) {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		f()
		return
	}
	w.cleanups = append(w.cleanups, f)
	w.mu.Unlock()
}

// close stops what start started, in reverse order.
func (w *serveWorkspace) close() {
	w.mu.Lock()
	cleanups := w.cleanups
	w.cleanups = nil
	w.closed = true
	w.mu.Unlock()
	for i := len(cleanups) - 1; i >= 0; i-- {
		cleanups[i]()
	}
}

// profileNames lists the enabled profiles, for the config log lines.
func profileNames(cfg *config.Config) []string {
	var out []string
	for _, p := range cfg.EnabledProfiles() {
		out = append(out, p.Name)
	}
	return out
}
