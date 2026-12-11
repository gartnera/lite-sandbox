//go:build quickjs

package bash_sandboxed

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/evanw/esbuild/pkg/api"
	"modernc.org/quickjs"
	"mvdan.cc/sh/v3/interp"
	"mvdan.cc/sh/v3/syntax"

	"github.com/gartnera/lite-sandbox/config"
)

// js is a JavaScript/TypeScript runtime compiled in with the quickjs build tag
// and enabled by the quickjs profile. It runs on modernc.org/quickjs (QuickJS
// translated to Go), in-process, like python on monty — but where monty's file
// I/O is served host-side, this runtime has no host access at all except one:
// sh(), which runs a bash command string through this sandbox exactly as
// `bash -c` would (parse, every static check, then the runtime handlers). A
// program can therefore do nothing a bash command line could not.
//
// The engine itself has no I/O. No std/os module and no module loader is
// installed, so there is no require, import, fs, process or network; the
// globals the program gets are the ECMAScript built-ins plus what jsPrelude
// defines over the native functions registered in newJSRun.
//
// TypeScript is accepted by stripping types with esbuild before evaluation (a
// .ts/.mts/.cts file always, other code when it does not parse as JavaScript).
// Nothing is type-checked.

const (
	// jsMaxMemoryBytes caps the engine's heap. The VM runs in the server
	// process, so this is what stops a runaway program from growing it.
	jsMaxMemoryBytes = 256 << 20

	// jsMaxConcurrentCommands bounds how many sh() commands run at once; the
	// rest wait their turn.
	jsMaxConcurrentCommands = 8

	// jsMaxCommands bounds how many commands one run may start, the
	// counterpart of monty's suspension budget: a program that loops on sh()
	// is stopped, not left to spin until the timeout.
	jsMaxCommands = 10_000

	// jsMaxCapturedOutput caps what one command's stdout or stderr may hold
	// in memory for the program. A command that writes more fails its write.
	jsMaxCapturedOutput = 16 << 20
)

func init() {
	optionalCommands["js"] = commandSpec{
		validate:    validateJSArgs,
		nonPathArgs: jsNonPathArgIndices,
		// A wrapper would spawn a host `js` instead of this runtime.
		notWrappable: true,
		inProcess:    true,
		run:          runJSHook,
	}
	optionalToolNotes = append(optionalToolNotes, func(s *Sandbox) string {
		if !s.getConfig().ProfileEnabled(config.QuickJSProfile) {
			return ""
		}
		return "`js` runs JavaScript/TypeScript (js -e '...', js file.ts, or a heredoc on stdin) in an embedded runtime whose only host access is sh(cmd), which runs a bash command through this sandbox and returns a Promise of {stdout, stderr, code}. Run `js --help` for the API."
	})
}

// jsUsage is printed by `js --help`, which is how an agent finds the API.
const jsUsage = `usage: js [--ts] (-e CODE | FILE | -) [ARG...]

Runs JavaScript or TypeScript (types are stripped, not checked) in lite-sandbox's
embedded runtime. There is no require, import, fs, process or network: the only
host access is running bash commands, each validated by the sandbox like any
other command. A command the sandbox refuses ends the program.

  sh(cmd, {stdin, check})  run cmd (a string, or an array of words that are
                           quoted for you); returns a Promise of
                           {stdout, stderr, code}. With check: true it rejects
                           on a non-zero exit. Commands run concurrently:
                           await Promise.all([sh("a"), sh("b")]).
  sh.sync(cmd, opts)       the same, blocking; returns the result directly.
  $` + "`cmd ${x}`" + `            tagged template: interpolated values are quoted,
                           rejects on a non-zero exit, resolves to stdout.
  $.sync` + "`...`" + `              the same, blocking.
  console.log/info/debug   write to stdout; console.error/warn to stderr.
  setTimeout/clearTimeout  timers.
  argv                     the arguments after the program.
  exit(code)               stop with that exit status.

Top-level await works. Examples:
  js -e 'const files = (await $` + "`git ls-files`" + `).trim().split("\n"); console.log(files.length)'
  js -e 'for (const r of await Promise.all(["a", "b"].map(d => sh(["ls", d])))) console.log(r.code)'
`

// jsInvocation is a parsed js argv.
type jsInvocation struct {
	code string
	name string
	argv []string
	ts   bool
	help bool
}

// parseJSArgs turns a js argv into the program to run. readScript reads a
// script-file operand through the read boundary.
func parseJSArgs(args []string, stdin io.Reader, readScript func(string) (string, error)) (*jsInvocation, error) {
	inv := &jsInvocation{}
	rest := args[1:]
	for i := 0; i < len(rest); i++ {
		arg := rest[i]
		switch {
		case arg == "--ts":
			inv.ts = true
		case arg == "-h", arg == "--help":
			inv.help = true
			return inv, nil
		case arg == "-v", arg == "--version":
			inv.code, inv.name = `console.log("js (QuickJS) [lite-sandbox]")`, "--version"
			return inv, nil
		case arg == "-e", arg == "--eval":
			if i+1 >= len(rest) {
				return nil, fmt.Errorf("js: %s requires an argument", arg)
			}
			inv.code, inv.name, inv.argv = rest[i+1], "<eval>", rest[i+2:]
			return inv, nil
		case arg == "-":
			if stdin == nil {
				return nil, fmt.Errorf("js: - reads the program from stdin, but nothing is piped in")
			}
			return inv.fromStdin(stdin, rest[i+1:])
		case arg == "--":
			if i+1 < len(rest) {
				return inv.fromFile(rest[i+1], rest[i+2:], readScript)
			}
			i = len(rest)
		case strings.HasPrefix(arg, "-"):
			return nil, fmt.Errorf("js: unknown option %q (see js --help)", arg)
		default:
			return inv.fromFile(arg, rest[i+1:], readScript)
		}
	}
	if stdin != nil {
		return inv.fromStdin(stdin, nil)
	}
	return nil, fmt.Errorf("js: no program given and there is no interactive mode. Pass -e CODE, a file, or a program on stdin (see js --help)")
}

func (inv *jsInvocation) fromStdin(stdin io.Reader, argv []string) (*jsInvocation, error) {
	data, err := io.ReadAll(stdin)
	if err != nil {
		return nil, fmt.Errorf("js: cannot read program from stdin: %w", err)
	}
	inv.code, inv.name, inv.argv = string(data), "<stdin>", argv
	return inv, nil
}

func (inv *jsInvocation) fromFile(path string, argv []string, readScript func(string) (string, error)) (*jsInvocation, error) {
	code, err := readScript(path)
	if err != nil {
		return nil, err
	}
	inv.code, inv.name, inv.argv = stripShebang(code), path, argv
	for _, ext := range []string{".ts", ".mts", ".cts"} {
		if strings.HasSuffix(path, ext) {
			inv.ts = true
		}
	}
	return inv, nil
}

// validateJSArgs is the quickjs profile's hook: it refuses js when the profile
// is off and rejects option shapes parseJSArgs would, early. Like
// validatePythonArgs, it is a fail-fast pass: the runtime re-parses the
// expanded argv, and everything the program does goes through sh(), which
// validates each command itself.
func validateJSArgs(s *Sandbox, args []*syntax.Word) error {
	if name := wordOrDefault(args, 0, "js"); !s.commandWhitelisted(name) {
		return fmt.Errorf("command %q is not allowed (the quickjs profile is disabled)", name)
	}
	for _, arg := range wordLits(args)[1:] {
		switch {
		case arg == "--ts":
		case arg == "", arg == "-", arg == "--", !strings.HasPrefix(arg, "-"),
			arg == "-e", arg == "--eval", arg == "-h", arg == "--help", arg == "-v", arg == "--version":
			// A non-literal word, the program, or what follows it.
			return nil
		default:
			return fmt.Errorf("js: unknown option %q (see js --help)", arg)
		}
	}
	return nil
}

// jsNonPathArgIndices skips the program text after -e, and the arguments
// after it, which belong to the program; a script file stays path-checked.
func jsNonPathArgIndices(args []string) map[int]bool {
	skip := map[int]bool{}
	for i := 1; i < len(args); i++ {
		if (args[i] == "-e" || args[i] == "--eval") && i+1 < len(args) {
			for j := i + 1; j < len(args); j++ {
				skip[j] = true
			}
			break
		}
	}
	return skip
}

// runJSHook dispatches js to the embedded runtime, unless a commands allow
// entry names js, which asks for the host program instead (as for python).
func runJSHook(ctx context.Context, s *Sandbox, args []string, x execEnv) (bool, error) {
	if s.pythonExplicitlyRequested(args) {
		return false, nil
	}
	return true, s.executeJS(ctx, args, x.sets)
}

// executeJS runs one js invocation.
func (s *Sandbox) executeJS(ctx context.Context, args []string, sets resolvedPathSets) error {
	hc := interp.HandlerCtx(ctx)
	paths, ok := ctx.Value(sandboxPathsKey).(*sandboxPaths)
	if !ok || paths == nil {
		return fmt.Errorf("js: sandbox paths not available in context")
	}

	fs := newMontyFS(hc.Dir, sets)
	fs.cfg = s.getConfig()
	defer fs.close()
	inv, err := parseJSArgs(args, hc.Stdin, func(path string) (string, error) {
		root, rel, err := fs.authorize(path, false)
		if err != nil {
			return "", fmt.Errorf("js: %w", err)
		}
		data, err := root.ReadFile(rel)
		if err != nil {
			return "", fmt.Errorf("js: cannot open %s: %v", path, cleanFSError(err, path))
		}
		return string(data), nil
	})
	if err != nil {
		fmt.Fprintln(hc.Stderr, err.Error())
		return interp.ExitStatus(2)
	}
	if inv.help {
		io.WriteString(hc.Stdout, jsUsage)
		return nil
	}

	depth, _ := ctx.Value(bashDepthKey).(int)
	r, err := newJSRun(ctx, s, hc, paths, depth)
	if err != nil {
		return err
	}
	defer r.close()
	return r.run(inv)
}

// jsCompletion is a finished asynchronous operation, delivered to the event
// loop: the id the program awaits and the JSON value it resolves with, or a
// fatal error that ends the run.
type jsCompletion struct {
	id    int
	value string
	fatal error
	// command marks a command's result, which frees its slot.
	command bool
}

// jsRun is one program's VM and event loop. The VM is used only from the
// goroutine running run, so the fields below are touched only there, except
// that commands started by sh() run on goroutines of their own and report
// back through completions.
type jsRun struct {
	s     *Sandbox
	ctx   context.Context
	hc    interp.HandlerContext
	paths *sandboxPaths
	depth int
	vm    *quickjs.VM

	// cmdCtx is cancelled when the run ends, stopping commands still going.
	cmdCtx    context.Context
	cancelCmd context.CancelFunc
	cmds      sync.WaitGroup
	running   int
	queue     []jsQueued

	completions chan jsCompletion
	outstanding int
	nextID      int
	timers      map[int]*time.Timer
	commands    int

	// stopped ends the run: fatal is a sandbox refusal or limit, exitCode a
	// call to exit(). Once set, no more JavaScript runs.
	stopped  bool
	fatal    error
	exitCode int

	// settled is set when the program's top-level async function settles.
	settled   bool
	failure   string
	hasFailed bool

	stopWatch chan struct{}

	// asyncFatal is a refusal met by a command goroutine, read by the loop
	// once cmdCtx (which that goroutine cancels) is done.
	fatalMu    sync.Mutex
	asyncFatal error
}

func newJSRun(ctx context.Context, s *Sandbox, hc interp.HandlerContext, paths *sandboxPaths, depth int) (*jsRun, error) {
	vm, err := quickjs.NewVM()
	if err != nil {
		return nil, fmt.Errorf("js: cannot start the runtime: %w", err)
	}
	vm.SetMemoryLimit(jsMaxMemoryBytes)
	cmdCtx, cancel := context.WithCancel(ctx)
	r := &jsRun{
		s: s, ctx: ctx, hc: hc, paths: paths, depth: depth, vm: vm,
		cmdCtx: cmdCtx, cancelCmd: cancel,
		completions: make(chan jsCompletion, jsMaxConcurrentCommands),
		timers:      map[int]*time.Timer{},
		stopWatch:   make(chan struct{}),
	}
	// The command timeout arrives as ctx's deadline. A program computing in
	// JavaScript is interrupted; one waiting in the loop sees ctx.Done there.
	// The engine clears a pending interrupt on every top-level call into
	// JavaScript, so a single Interrupt could be lost to a call the loop makes
	// just as the deadline passes: keep interrupting until the run is over.
	go func() {
		select {
		case <-ctx.Done():
		case <-r.stopWatch:
			return
		}
		t := time.NewTicker(10 * time.Millisecond)
		defer t.Stop()
		for {
			vm.Interrupt()
			select {
			case <-t.C:
			case <-r.stopWatch:
				return
			}
		}
	}()
	for name, fn := range map[string]quickjs.HostFunc{
		"__lite_write":        r.write,
		"__lite_start":        r.start,
		"__lite_sh_sync":      r.shSync,
		"__lite_timer":        r.timer,
		"__lite_cancel_timer": r.cancelTimer,
		"__lite_exit":         r.exit,
		"__lite_done":         r.done,
	} {
		if err := vm.RegisterHostFunc(name, fn); err != nil {
			r.close()
			return nil, fmt.Errorf("js: %w", err)
		}
	}
	return r, nil
}

// close stops what is still running and releases the VM. It waits for every
// command goroutine, so none outlives the call.
func (r *jsRun) close() {
	close(r.stopWatch)
	r.cancelCmd()
	for _, t := range r.timers {
		t.Stop()
	}
	r.cmds.Wait()
	r.vm.Close()
}

// stop ends the run and interrupts the JavaScript running now, which cannot
// catch the interruption.
func (r *jsRun) stop(fatal error, code int) {
	if r.stopped {
		return
	}
	r.stopped, r.fatal, r.exitCode = true, fatal, code
	r.vm.Interrupt()
}

func (r *jsRun) run(inv *jsInvocation) error {
	if _, err := r.vm.Eval(jsPrelude, quickjs.EvalGlobal); err != nil {
		return fmt.Errorf("js: prelude: %w", err)
	}
	argv, _ := json.Marshal(append([]string{}, inv.argv...))
	if _, err := r.vm.Eval("globalThis.argv = "+string(argv)+";", quickjs.EvalGlobal); err != nil {
		return fmt.Errorf("js: %w", err)
	}

	if err := r.evalMain(inv); err != nil {
		var se jsSyntaxError
		if errors.As(err, &se) {
			fmt.Fprintln(r.hc.Stderr, se.msg)
			return interp.ExitStatus(1)
		}
		if !r.stopped && r.ctx.Err() == nil {
			return fmt.Errorf("js: %w", err)
		}
	}
	r.loop()
	return r.result()
}

// jsSyntaxError is a program that does not compile, as JavaScript or as
// TypeScript.
type jsSyntaxError struct{ msg string }

func (e jsSyntaxError) Error() string { return e.msg }

// evalMain starts the program: its code wrapped in an async function, so
// top-level await works, whose settling is reported to done. The wrapper
// opens on the program's first line so its line numbers stay its own.
func (r *jsRun) evalMain(inv *jsInvocation) error {
	src := inv.code
	if inv.ts {
		out, err := stripTypes(src, inv.name)
		if err != nil {
			return jsSyntaxError{err.Error()}
		}
		src = out
	}
	_, err := r.vm.Eval(wrapMain(src), quickjs.EvalGlobal)
	var qe *quickjs.Error
	if !inv.ts && errors.As(err, &qe) && qe.Name == "SyntaxError" {
		// A syntax error means nothing ran. It may be TypeScript.
		out, tsErr := stripTypes(src, inv.name)
		if tsErr != nil {
			return jsSyntaxError{fmt.Sprintf("%s: %s", inv.name, err)}
		}
		_, err = r.vm.Eval(wrapMain(out), quickjs.EvalGlobal)
		if errors.As(err, &qe) && qe.Name == "SyntaxError" {
			return jsSyntaxError{fmt.Sprintf("%s: %s%s", inv.name, err, jsModuleNote(src))}
		}
	} else if errors.As(err, &qe) && qe.Name == "SyntaxError" {
		return jsSyntaxError{fmt.Sprintf("%s: %s%s", inv.name, err, jsModuleNote(src))}
	}
	return err
}

func wrapMain(src string) string {
	return "(async () => {" + src + "\n})().then(() => __lite_done(true, null), (e) => __lite_done(false, __lite_format_error(e)));"
}

// jsModuleNote explains a syntax error caused by import/export, which have
// nothing to load here.
func jsModuleNote(src string) string {
	for _, line := range strings.Split(src, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "import ") || strings.HasPrefix(t, "export ") || strings.Contains(t, "require(") {
			return "\nnote: there are no modules here (no import, export or require); use sh() to run commands"
		}
	}
	return ""
}

// stripTypes turns TypeScript into JavaScript with esbuild, lowering syntax
// newer than the engine knows.
func stripTypes(src, name string) (string, error) {
	res := api.Transform(src, api.TransformOptions{
		Loader:     api.LoaderTS,
		Target:     api.ES2022,
		Sourcefile: name,
		// Keep top-level await: the code runs inside an async function.
		Supported: map[string]bool{"top-level-await": true},
	})
	if len(res.Errors) > 0 {
		msgs := api.FormatMessages(res.Errors, api.FormatMessagesOptions{Kind: api.ErrorMessage})
		return "", errors.New(strings.TrimRight(strings.Join(msgs, ""), "\n"))
	}
	return string(res.Code), nil
}

// loop runs the event loop: the promise jobs the engine has queued, then the
// next finished command or timer, until nothing is left to wait for.
func (r *jsRun) loop() {
	for {
		if r.stopped || r.ctx.Err() != nil {
			return
		}
		if _, err := r.vm.ExecutePendingJobs(); err != nil && !r.stopped && r.ctx.Err() == nil {
			// A job threw outside any promise: report it as uncaught.
			r.settled, r.hasFailed, r.failure = true, true, "Uncaught "+err.Error()
			return
		}
		if r.stopped || r.outstanding == 0 {
			return
		}
		select {
		case c := <-r.completions:
			r.outstanding--
			delete(r.timers, c.id)
			if c.command {
				r.running--
				r.dispatch()
			}
			if c.fatal != nil {
				r.stop(c.fatal, 0)
				return
			}
			if r.ctx.Err() != nil {
				return
			}
			if _, err := r.vm.Call("__lite_complete", c.id, c.value); err != nil && !r.stopped && r.ctx.Err() == nil {
				r.settled, r.hasFailed, r.failure = true, true, "Uncaught "+err.Error()
				return
			}
		case <-r.cmdCtx.Done():
			if f := r.getAsyncFatal(); f != nil {
				r.stop(f, 0)
			}
			return
		}
	}
}

// setAsyncFatal records the first refusal a command goroutine meets.
func (r *jsRun) setAsyncFatal(err error) {
	r.fatalMu.Lock()
	defer r.fatalMu.Unlock()
	if r.asyncFatal == nil {
		r.asyncFatal = err
	}
}

func (r *jsRun) getAsyncFatal() error {
	r.fatalMu.Lock()
	defer r.fatalMu.Unlock()
	return r.asyncFatal
}

// result turns how the run ended into the command's outcome.
func (r *jsRun) result() error {
	switch {
	case r.fatal != nil:
		return fmt.Errorf("js: %w", r.fatal)
	case r.stopped:
		return jsExitStatus(r.exitCode)
	case r.ctx.Err() != nil:
		return fmt.Errorf("js: the program was stopped at the command timeout (long-running work belongs in a background command): %w", r.ctx.Err())
	case r.hasFailed:
		fmt.Fprintln(r.hc.Stderr, r.failure)
		return interp.ExitStatus(1)
	case !r.settled:
		fmt.Fprintln(r.hc.Stderr, "js: the program ended while still awaiting a promise that nothing can settle")
		return interp.ExitStatus(1)
	}
	return nil
}

func jsExitStatus(code int) error {
	if code == 0 {
		return nil
	}
	return interp.ExitStatus(uint8(code))
}

// Native functions. Each is called from JavaScript on the run goroutine.

func (r *jsRun) write(args []any) (any, error) {
	if r.stopped || len(args) < 2 {
		return nil, nil
	}
	s, _ := args[1].(string)
	w := r.hc.Stdout
	if jsInt(args[0]) == 2 {
		w = r.hc.Stderr
	}
	io.WriteString(w, s)
	return nil, nil
}

func (r *jsRun) done(args []any) (any, error) {
	if len(args) < 2 {
		return nil, nil
	}
	r.settled = true
	if ok, _ := args[0].(bool); !ok {
		r.hasFailed = true
		r.failure, _ = args[1].(string)
	}
	return nil, nil
}

func (r *jsRun) exit(args []any) (any, error) {
	code := 0
	if len(args) > 0 {
		code = jsInt(args[0])
	}
	r.stop(nil, code&0xff)
	return nil, nil
}

func (r *jsRun) timer(args []any) (any, error) {
	ms := 0
	if len(args) > 0 {
		ms = max(jsInt(args[0]), 0)
	}
	id := r.newID()
	r.outstanding++
	r.timers[id] = time.AfterFunc(time.Duration(ms)*time.Millisecond, func() {
		select {
		case r.completions <- jsCompletion{id: id, value: "null"}:
		case <-r.cmdCtx.Done():
		}
	})
	return id, nil
}

func (r *jsRun) cancelTimer(args []any) (any, error) {
	if len(args) == 0 {
		return nil, nil
	}
	id := jsInt(args[0])
	if t, ok := r.timers[id]; ok {
		delete(r.timers, id)
		if t.Stop() {
			r.outstanding--
		}
	}
	return nil, nil
}

// start queues a command and returns the id its result is delivered under.
// Commands start in the order the program asked for them, at most
// jsMaxConcurrentCommands at a time; the loop starts the next queued one each
// time a result is delivered.
func (r *jsRun) start(args []any) (any, error) {
	cmd, stdin, err := r.shArgs(args)
	if err != nil {
		return nil, err
	}
	id := r.newID()
	r.outstanding++
	r.queue = append(r.queue, jsQueued{id: id, cmd: cmd, stdin: stdin})
	r.dispatch()
	return id, nil
}

// jsQueued is a command waiting for a free slot.
type jsQueued struct {
	id    int
	cmd   string
	stdin *string
}

// dispatch starts queued commands while slots are free. A slot stays taken
// until the loop has delivered the command's result, which bounds the
// finished output waiting in memory to the concurrency limit.
func (r *jsRun) dispatch() {
	for r.running < jsMaxConcurrentCommands && len(r.queue) > 0 && r.cmdCtx.Err() == nil {
		q := r.queue[0]
		r.queue = r.queue[1:]
		r.running++
		r.cmds.Add(1)
		go func() {
			defer r.cmds.Done()
			if r.cmdCtx.Err() != nil {
				return
			}
			c := r.runCommand(r.cmdCtx, q.cmd, q.stdin)
			if c.fatal != nil {
				// Record the refusal for the loop, which sees cmdCtx end,
				// and cancel at once so no other command starts after it.
				r.setAsyncFatal(c.fatal)
				r.cancelCmd()
				return
			}
			c.id, c.command = q.id, true
			select {
			case r.completions <- c:
			case <-r.cmdCtx.Done():
			}
		}()
	}
}

// shSync runs a command to completion and returns its result as JSON.
func (r *jsRun) shSync(args []any) (any, error) {
	cmd, stdin, err := r.shArgs(args)
	if err != nil {
		return nil, err
	}
	c := r.runCommand(r.cmdCtx, cmd, stdin)
	if f := r.getAsyncFatal(); f != nil {
		c.fatal = f
	}
	if c.fatal != nil {
		r.stop(c.fatal, 0)
		return nil, c.fatal
	}
	return c.value, nil
}

func (r *jsRun) shArgs(args []any) (cmd string, stdin *string, err error) {
	if r.stopped {
		return "", nil, errors.New("the program is stopping")
	}
	if len(args) == 0 {
		return "", nil, errors.New("sh: missing command")
	}
	cmd, ok := args[0].(string)
	if !ok {
		return "", nil, errors.New("sh: command must be a string")
	}
	if len(args) > 1 {
		if s, ok := args[1].(string); ok {
			stdin = &s
		}
	}
	r.commands++
	if r.commands > jsMaxCommands {
		err := fmt.Errorf("the program started more than %d commands, the limit for one js run", jsMaxCommands)
		r.stop(err, 0)
		return "", nil, err
	}
	return cmd, stdin, nil
}

func (r *jsRun) newID() int {
	r.nextID++
	return r.nextID
}

// runCommand runs cmd the way `bash -c cmd` runs inside the sandbox: parsed,
// validated as a command line, then run by a nested interpreter with the
// sandbox's handlers, under the same path sets. It may run on any goroutine.
//
// A command that runs and exits non-zero is an ordinary result. A refusal
// (failed validation, or a runtime handler denying a command) is fatal and
// ends the program, as a denied OS call ends a Python program: there is no
// retrying around the boundary.
func (r *jsRun) runCommand(ctx context.Context, cmd string, stdin *string) jsCompletion {
	if r.depth >= maxBashDepth {
		return jsCompletion{fatal: fmt.Errorf("sh: nesting depth exceeded (max %d)", maxBashDepth)}
	}
	var stdout, stderr cappedBuffer
	result := func(code int) jsCompletion {
		v, _ := json.Marshal(struct {
			Stdout string `json:"stdout"`
			Stderr string `json:"stderr"`
			Code   int    `json:"code"`
		}{stdout.String(), stderr.String(), code})
		return jsCompletion{value: string(v)}
	}
	f, err := ParseBash(cmd)
	if err != nil {
		fmt.Fprintf(&stderr, "sh: %v\n", err)
		return result(2)
	}
	// The call's approval covers the js command line the user saw, not the
	// commands the program computes.
	ctx = withoutApproval(ctx)
	if err := r.s.validateFileCtx(ctx, f, r.hc.Dir, r.paths.readAllowedPaths, r.paths.writeAllowedPaths); err != nil {
		return jsCompletion{fatal: fmt.Errorf("sh: %q: validation failed: %w", cmd, err)}
	}
	hc := r.hc
	hc.Stdin = nil
	if stdin != nil {
		hc.Stdin = strings.NewReader(*stdin)
	}
	hc.Stdout, hc.Stderr = &stdout, &stderr
	nested := context.WithValue(ctx, bashDepthKey, r.depth+1)
	nested = context.WithValue(nested, sandboxPathsKey, r.paths)
	err = r.s.runNestedInterp(nested, f, hc, r.paths, "", nil)
	var es interp.ExitStatus
	switch {
	case err == nil:
		return result(0)
	case errors.As(err, &es):
		return result(int(es))
	case ctx.Err() != nil:
		return jsCompletion{fatal: ctx.Err()}
	}
	return jsCompletion{fatal: fmt.Errorf("sh: %q: %w", cmd, err)}
}

// cappedBuffer collects a command's output up to jsMaxCapturedOutput.
type cappedBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.b.Len()+len(p) > jsMaxCapturedOutput {
		return 0, fmt.Errorf("output exceeds the %d MiB a js program can capture from one command", jsMaxCapturedOutput>>20)
	}
	return c.b.Write(p)
}

func (c *cappedBuffer) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.b.String()
}

// jsInt reads a JavaScript number the engine handed over as int or float64.
func jsInt(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	}
	return 0
}

// jsPrelude defines the program's API over the native functions. Nothing in
// it is a security boundary: the program can replace any of it, and still
// reaches the host only through the native functions, each of which checks
// what it is given.
const jsPrelude = `(() => {
const g = globalThis;
const n = {
  write: __lite_write, start: __lite_start, sync: __lite_sh_sync,
  timer: __lite_timer, cancel: __lite_cancel_timer, exit: __lite_exit,
};
for (const k of ["__lite_write", "__lite_start", "__lite_sh_sync", "__lite_timer", "__lite_cancel_timer", "__lite_exit"]) delete g[k];

const pending = new Map();
Object.defineProperty(g, "__lite_complete", { value: (id, json) => {
  const f = pending.get(id);
  pending.delete(id);
  if (f) f(JSON.parse(json));
}});
const wait = (id) => new Promise((resolve) => pending.set(id, resolve));

const quote = (w) => {
  const s = String(w);
  return /^[A-Za-z0-9_@%+=:,.\/-]+$/.test(s) ? s : "'" + s.replace(/'/g, "'\\''") + "'";
};
const command = (cmd) => {
  if (Array.isArray(cmd)) {
    if (cmd.length === 0) throw new TypeError("sh: empty argv");
    return cmd.map(quote).join(" ");
  }
  if (typeof cmd !== "string") throw new TypeError("sh: the command must be a string or an array of words");
  return cmd;
};
const stdinOf = (o) => (o == null || o.stdin == null ? undefined : String(o.stdin));

class ShellError extends Error {
  constructor(cmd, r) {
    super("command exited with status " + r.code + ": " + cmd + (r.stderr ? "\n" + r.stderr.trimEnd() : ""));
    this.name = "ShellError";
    this.command = cmd;
    this.stdout = r.stdout;
    this.stderr = r.stderr;
    this.code = r.code;
  }
}
const finish = (cmd, r, o) => {
  if (o && o.check && r.code !== 0) throw new ShellError(cmd, r);
  return r;
};

function sh(cmd, opts) {
  const c = command(cmd);
  return wait(n.start(c, stdinOf(opts))).then((r) => finish(c, r, opts));
}
sh.sync = (cmd, opts) => {
  const c = command(cmd);
  return finish(c, JSON.parse(n.sync(c, stdinOf(opts))), opts);
};
const template = (strings, vals) => {
  let out = strings[0];
  vals.forEach((v, i) => {
    out += (Array.isArray(v) ? v.map(quote).join(" ") : quote(v)) + strings[i + 1];
  });
  return out;
};
const $ = (strings, ...vals) => sh(template(strings, vals), { check: true }).then((r) => r.stdout);
$.sync = (strings, ...vals) => sh.sync(template(strings, vals), { check: true }).stdout;

const formatError = (e) => {
  if (e instanceof Error) {
    const head = e.name + (e.message ? ": " + e.message : "");
    return e.stack ? head + "\n" + String(e.stack).replace(/\n$/, "") : head;
  }
  return "Uncaught " + fmt(e);
};
const fmt = (a) => {
  if (typeof a === "string") return a;
  if (a instanceof Error) return formatError(a);
  if (typeof a === "function" || typeof a === "symbol" || typeof a === "bigint" || a === undefined) return String(a);
  try {
    const j = JSON.stringify(a, null, 2);
    return j === undefined ? String(a) : j;
  } catch {
    return String(a);
  }
};
const line = (a) => a.map(fmt).join(" ") + "\n";
const out = (...a) => n.write(1, line(a));
const err = (...a) => n.write(2, line(a));
Object.defineProperty(g, "__lite_format_error", { value: formatError });

const timers = new Set();
function setTimeout(fn, ms, ...args) {
  if (typeof fn !== "function") throw new TypeError("setTimeout: callback must be a function");
  const id = n.timer(Number(ms) || 0);
  timers.add(id);
  pending.set(id, () => {
    if (timers.delete(id)) fn(...args);
  });
  return id;
}
function clearTimeout(id) {
  if (timers.delete(id)) {
    pending.delete(id);
    n.cancel(id);
  }
}

Object.assign(g, {
  sh, $, ShellError, setTimeout, clearTimeout,
  console: { log: out, info: out, debug: out, error: err, warn: err },
  exit: (code = 0) => {
    n.exit(Number(code) | 0);
    throw new Error("exit");
  },
});
})();
`
