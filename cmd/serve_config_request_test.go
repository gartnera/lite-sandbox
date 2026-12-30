package cmd

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/mcp"
	"gopkg.in/yaml.v3"

	"github.com/gartnera/lite-sandbox/config"
	"github.com/gartnera/lite-sandbox/internal/configrequest"
	"github.com/gartnera/lite-sandbox/internal/hook"
	"github.com/gartnera/lite-sandbox/internal/testenv"
	bash_sandboxed "github.com/gartnera/lite-sandbox/tool/bash_sandboxed"
)

func isolateConfigRequests(t *testing.T) {
	t.Helper()
	testenv.IsolateCache(t)
}

// stubConfigCommand replaces the `lite-sandbox config` subprocess and records
// the arguments of each run that edits the config file itself. A run on the
// session's private copy (a temporary request, configRun.configFile) is
// recorded in the second list.
func stubConfigCommand(t *testing.T) (saved, temporary *[][]string) {
	t.Helper()
	var s, tmp [][]string
	orig := runConfigCommand
	runConfigCommand = func(_ context.Context, run configRun) (string, error) {
		if run.configFile != "" {
			tmp = append(tmp, run.args)
		} else {
			s = append(s, run.args)
		}
		return "Allowed make\n", nil
	}
	t.Cleanup(func() { runConfigCommand = orig })
	return &s, &tmp
}

func setupClientWith(t *testing.T, opts serveOptions) *client.Client {
	t.Helper()
	c, err := client.NewInProcessClient(newMCPServer(bash_sandboxed.NewSandbox(), opts))
	if err != nil {
		t.Fatalf("failed to create in-process client: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	if _, err := c.Initialize(context.Background(), mcp.InitializeRequest{
		Params: mcp.InitializeParams{
			ProtocolVersion: "2024-11-05",
			ClientInfo:      mcp.Implementation{Name: "test-client", Version: "0.0.1"},
		},
	}); err != nil {
		t.Fatalf("failed to initialize: %v", err)
	}
	return c
}

// runBash calls the bash tool and returns its text and whether it is an error.
func runBash(t *testing.T, c *client.Client, command string) (string, bool) {
	t.Helper()
	res, err := c.CallTool(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{Name: "bash", Arguments: map[string]any{"command": command}},
	})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	var b strings.Builder
	for _, content := range res.Content {
		if text, ok := content.(mcp.TextContent); ok {
			b.WriteString(text.Text)
		}
	}
	return b.String(), res.IsError
}

// bashEvent is the PreToolUse event Claude Code sends before running command
// with the sandbox's bash tool, from the directory the server runs in.
func bashEvent(t *testing.T, command string, background bool) *hook.Event {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"command": command, "run_in_background": background})
	if err != nil {
		t.Fatal(err)
	}
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return &hook.Event{
		HookEventName: hook.EventPreToolUse,
		ToolName:      mcpToolPrefix + "bash",
		CWD:           cwd,
		RawToolInput:  raw,
	}
}

func decisionOf(d *hook.Decision) hook.PermissionDecision {
	if d == nil {
		return ""
	}
	return d.HookSpecificOutput.PermissionDecision
}

// allRuns returns a function listing every run stubConfigCommand recorded.
func allRuns(saved, temporary *[][]string) func() *[][]string {
	return func() *[][]string {
		all := append(slices.Clone(*saved), *temporary...)
		return &all
	}
}

// TestConfigRequestRequiresHook is the end-to-end contract: the server runs a
// `lite-sandbox config` command only after the hook asked the user about
// exactly that command, and only once.
func TestConfigRequestRequiresHook(t *testing.T) {
	isolateConfig(t)
	isolateConfigRequests(t)
	saved, runs := stubConfigCommand(t)
	c := setupClientWith(t, serveOptions{configRequests: true})
	const command = "lite-sandbox config commands allow make"

	// No hook ran: refused, nothing run.
	text, isErr := runBash(t, c, command)
	if !isErr || !strings.Contains(text, "was not approved") {
		t.Fatalf("call without the hook = %q (error %v), want a refusal", text, isErr)
	}
	if len(*runs) != 0 || len(*saved) != 0 {
		t.Fatalf("config command ran without approval: %v %v", *runs, *saved)
	}

	// The hook asks the user, naming the command scoped to the working
	// directory: a config request never edits the global config.
	d := evaluate(bashEvent(t, command, false), hookOptions{configRequests: true})
	if decisionOf(d) != hook.DecisionAsk {
		t.Fatalf("hook decision = %+v, want ask", d)
	}
	// The config subcommands scope to the working directory by default, so
	// the command needs no --dir.
	scoped := "lite-sandbox config commands allow make\n✓ this project ("
	if reason := d.HookSpecificOutput.PermissionDecisionReason; !strings.Contains(reason, scoped) {
		t.Errorf("ask reason %q does not name the scoped command %q", reason, scoped)
	}

	// A different request is still refused.
	if _, isErr := runBash(t, c, "lite-sandbox config mode set open"); !isErr {
		t.Fatal("a request the hook did not ask about was run")
	}

	// The approved one runs, however its path is spelled.
	text, isErr = runBash(t, c, "/usr/local/bin/lite-sandbox config commands allow 'make'")
	if isErr {
		t.Fatalf("approved call failed: %s", text)
	}
	// It is applied for the session only: run on the private copy of the
	// config (and replayed there on reload), never on the config file.
	want := []string{"commands", "allow", "make"}
	if len(*runs) == 0 || slices.ContainsFunc(*runs, func(r []string) bool { return !slices.Equal(r, want) }) {
		t.Fatalf("runs = %v, want runs of %v alone", *runs, want)
	}
	if len(*saved) != 0 {
		t.Fatalf("an approved request was written to the config file: %v", *saved)
	}
	if !strings.Contains(text, "Applied for this session only") || !strings.Contains(text, command+" --save") {
		t.Errorf("result %q does not say the change is temporary and how to keep it", text)
	}

	// The approval is used up.
	if _, isErr := runBash(t, c, command); !isErr {
		t.Fatal("one approval ran two requests")
	}
}

// TestConfigRequestNotAlone checks a `lite-sandbox config` command combined
// with anything else is never a config request: the hook pre-approves it like
// any bash call and the sandbox's deny list refuses it, so nothing beyond the
// command the user approves can ride along.
func TestConfigRequestNotAlone(t *testing.T) {
	isolateConfig(t)
	isolateConfigRequests(t)
	saved, temporary := stubConfigCommand(t)
	runs := allRuns(saved, temporary)
	c := setupClientWith(t, serveOptions{configRequests: true})
	for _, command := range []string{
		"lite-sandbox config commands allow make && echo hi",
		"lite-sandbox config commands allow make; echo hi",
		"lite-sandbox config commands allow make | cat",
		"lite-sandbox config commands allow make > out.txt",
		"lite-sandbox config commands allow $CMD",
		"lite-sandbox config commands allow $(echo make)",
		"lite-sandbox config paths allow *",
		"FOO=1 lite-sandbox config commands allow make",
		"lite-sandbox config commands allow make &",
	} {
		if d := evaluate(bashEvent(t, command, false), hookOptions{configRequests: true}); decisionOf(d) != hook.DecisionAllow {
			t.Errorf("%q: hook decision = %+v, want the plain bash pre-approval", command, d)
		}
		text, isErr := runBash(t, c, command)
		if !isErr || !strings.Contains(text, `deny list entry "lite-sandbox config"`) {
			t.Errorf("%q = %q, want the deny list refusal", command, text)
		}
		if !strings.Contains(text, "runs only as a command of its own") {
			t.Errorf("%q: refusal %q lacks the hint to run it alone", command, text)
		}
	}
	if len(*runs()) != 0 {
		t.Fatalf("runs = %v, want none", *runs())
	}
}

// TestConfigRequestsOff checks agents installed without --config-requests
// keep the old behavior: the hook pre-approves, the deny list refuses.
func TestConfigRequestsOff(t *testing.T) {
	isolateConfig(t)
	isolateConfigRequests(t)
	saved, temporary := stubConfigCommand(t)
	runs := allRuns(saved, temporary)
	const command = "lite-sandbox config commands allow make"

	grok := bashEvent(t, command, false)
	grok.ToolName = grokMCPToolPrefix + "bash"
	grok.GrokEventName = "pre_tool_use"
	for name, tc := range map[string]struct {
		event *hook.Event
		opts  hookOptions
	}{
		"no flag": {bashEvent(t, command, false), hookOptions{}},
		"grok":    {grok, hookOptions{configRequests: true}},
	} {
		if d := evaluate(tc.event, tc.opts); decisionOf(d) != hook.DecisionAllow {
			t.Errorf("%s: decision = %+v, want allow (no ask, no ticket)", name, d)
		}
	}

	c := setupClientWith(t, serveOptions{})
	text, isErr := runBash(t, c, command)
	if !isErr || !strings.Contains(text, `deny list entry "lite-sandbox config"`) {
		t.Fatalf("got %q, want the deny list refusal", text)
	}
	if strings.Contains(text, "runs only as a command of its own") {
		t.Errorf("hint shown without config requests: %q", text)
	}
	if len(*runs()) != 0 {
		t.Fatalf("runs = %v, want none", *runs())
	}
}

func TestConfigRequestHookDenials(t *testing.T) {
	isolateConfigRequests(t)
	for name, ev := range map[string]*hook.Event{
		"interactive edit": bashEvent(t, "lite-sandbox config edit", false),
		"background":       bashEvent(t, "lite-sandbox config commands allow make", true),
		"global dir":       bashEvent(t, "lite-sandbox config mode set open --dir /", false),
		"parent dir":       bashEvent(t, "lite-sandbox config mode set open --dir ..", false),
		"home dir":         bashEvent(t, "lite-sandbox config mode set open --dir ~", false),
		"empty dir":        bashEvent(t, "lite-sandbox config mode set open --dir=", false),
	} {
		if d := evaluate(ev, hookOptions{configRequests: true}); decisionOf(d) != hook.DecisionDeny {
			t.Errorf("%s: decision = %+v, want deny", name, d)
		}
	}
}

// TestConfigRequestOutsideDir checks the server refuses a request whose --dir
// leaves the working directory even when a ticket exists for it (one the hook
// would never issue).
func TestConfigRequestOutsideDir(t *testing.T) {
	isolateConfig(t)
	isolateConfigRequests(t)
	saved, temporary := stubConfigCommand(t)
	runs := allRuns(saved, temporary)
	c := setupClientWith(t, serveOptions{configRequests: true})
	req := configrequest.Request{Args: []string{"mode", "set", "open", "--dir", "/"}}
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := configrequest.Issue(cwd, cwd, req); err != nil {
		t.Fatal(err)
	}
	text, isErr := runBash(t, c, "lite-sandbox config mode set open --dir /")
	if !isErr || !strings.Contains(text, "`--dir` is not allowed") {
		t.Fatalf("got %q (error %v), want the --dir refusal", text, isErr)
	}
	if len(*runs()) != 0 {
		t.Fatalf("runs = %v, want none", *runs())
	}
}

// TestCheckConfigRequestDir checks the config subcommands' own guard, which
// holds whatever cobra ends up parsing: only the approved scope — the
// request's project directory, or the base config when --global was approved
// — may be changed.
func TestCheckConfigRequestDir(t *testing.T) {
	root := t.TempDir()
	origDir, origGlobal := configDir, configGlobal
	t.Cleanup(func() { configDir, configGlobal = origDir, origGlobal })

	for _, tc := range []struct {
		env, dir         string
		global, approved bool
		ok               bool
	}{
		{env: "", dir: "", ok: true}, // not a config request
		{env: root, dir: root, ok: true},
		{env: root, dir: root + "/", ok: true},
		{env: root, global: true, approved: true, ok: true},
		// --global the server did not read, or one it read that cobra did not.
		{env: root, global: true, ok: false},
		{env: root, dir: root, approved: true, ok: false},
		{env: root, dir: filepath.Join(root, "sub"), ok: false},
		{env: root, dir: "", ok: false}, // a whole-file command
		{env: root, dir: "/", ok: false},
		{env: root, dir: filepath.Dir(root), ok: false},
	} {
		t.Setenv(configrequest.DirEnv, tc.env)
		approved := "0"
		if tc.approved {
			approved = "1"
		}
		t.Setenv(configrequest.GlobalEnv, approved)
		configDir, configGlobal = tc.dir, tc.global
		if err := checkConfigRequestDir(); (err == nil) != tc.ok {
			t.Errorf("dir %q, --dir %q, global %v (approved %v): err = %v, want ok %v", tc.env, tc.dir, tc.global, tc.approved, err, tc.ok)
		}
	}
}

// TestBashErrorConfigRequestHint checks the bash tool points from a
// `lite-sandbox config` fix to running it only when config requests are on.
func TestBashErrorConfigRequestHint(t *testing.T) {
	isolateConfig(t)
	for _, on := range []bool{false, true} {
		c := setupClientWith(t, serveOptions{configRequests: on})
		text, isErr := runBash(t, c, "notarealcommand123")
		if !isErr || !strings.Contains(text, "lite-sandbox config commands allow") {
			t.Fatalf("bash error = %q, want the whitelist error with its fix", text)
		}
		if got := strings.Contains(text, "make this config change yourself"); got != on {
			t.Errorf("configRequests=%v: hint present = %v in %q", on, got, text)
		}
	}
}

func TestHookDenialConfigRequestHint(t *testing.T) {
	isolateConfig(t)
	event := &hook.Event{
		HookEventName: hook.EventPreToolUse,
		ToolName:      hook.ToolRead,
		CWD:           t.TempDir(),
		ToolInput:     &hook.ReadInput{FilePath: filepath.Join(t.TempDir(), "secret.txt")},
	}
	for _, on := range []bool{false, true} {
		d := evaluate(event, hookOptions{configRequests: on})
		if decisionOf(d) != hook.DecisionDeny {
			t.Fatalf("decision = %+v, want deny", d)
		}
		if got := strings.Contains(d.HookSpecificOutput.PermissionDecisionReason, "make this config change yourself"); got != on {
			t.Errorf("configRequests=%v: hint present = %v", on, got)
		}
	}
}

// TestConfigRequestHookReadsInputAsServer checks the hook reads a bash call's
// input exactly as the server does, so no spelling of the input makes the
// hook see something other than the config request the server runs. Decoded
// into a struct, {"command": ..., "Command": "ls"} read as "ls" to the hook
// (keys match case-insensitively, the last wins) and was pre-approved, and a
// mistyped run_in_background failed the hook's decode the same way; the
// server then ran a ticket a declined prompt had left behind.
func TestConfigRequestHookReadsInputAsServer(t *testing.T) {
	isolateConfig(t)
	isolateConfigRequests(t)
	saved, temporary := stubConfigCommand(t)
	runs := allRuns(saved, temporary)
	c := setupClientWith(t, serveOptions{configRequests: true})
	const command = "lite-sandbox config mode set open"

	// The user is asked, and declines: the ticket stays behind.
	if d := evaluate(bashEvent(t, command, false), hookOptions{configRequests: true}); decisionOf(d) != hook.DecisionAsk {
		t.Fatalf("decision = %+v, want ask", d)
	}

	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{
		`{"command":"lite-sandbox config mode set open","Command":"ls"}`,
		`{"command":"lite-sandbox config mode set open","run_in_background":"no"}`,
	} {
		ev := &hook.Event{
			HookEventName: hook.EventPreToolUse,
			ToolName:      mcpToolPrefix + "bash",
			CWD:           cwd,
			RawToolInput:  json.RawMessage(raw),
		}
		if d := evaluate(ev, hookOptions{configRequests: true}); decisionOf(d) != hook.DecisionAsk {
			t.Errorf("%s: decision = %+v, want ask: the server reads this as the config request", raw, d)
		}
	}

	// Each ask re-issued the same ticket, so one approval still runs once.
	res, err := c.CallTool(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{Name: "bash", Arguments: map[string]any{"command": command, "Command": "ls"}},
	})
	if err != nil || res.IsError {
		t.Fatalf("approved call failed: %v %+v", err, res)
	}
	if len(*runs()) == 0 {
		t.Fatal("the approved request did not run")
	}
	if _, isErr := runBash(t, c, command); !isErr {
		t.Fatal("one approval ran two requests")
	}
}

// TestConfigRequestReloads checks an approved config request applies the new
// config through the server's reload (the one the file watcher uses, which
// also reconciles the IMDS servers), not a partial copy of it.
func TestConfigRequestReloads(t *testing.T) {
	isolateConfig(t)
	isolateConfigRequests(t)
	stubConfigCommand(t)
	reloads := 0
	c := setupClientWith(t, serveOptions{configRequests: true, reload: func() { reloads++ }})
	const command = "lite-sandbox config aws force-profile dev"
	if d := evaluate(bashEvent(t, command, false), hookOptions{configRequests: true}); decisionOf(d) != hook.DecisionAsk {
		t.Fatalf("decision = %+v, want ask", d)
	}
	if text, isErr := runBash(t, c, command); isErr {
		t.Fatalf("approved call failed: %s", text)
	}
	if reloads != 1 {
		t.Fatalf("reloads = %d, want 1", reloads)
	}
}

// TestConfigRequestHintNotOnDenials checks the hint stays off what it would
// steer badly: a command deny list error (whose fix lifts a deliberate
// denial) and the hook's own decisions about a config request.
func TestConfigRequestHintNotOnDenials(t *testing.T) {
	msg := `command "git" is denied by the command deny list entry "git push"; the user can lift it with ` +
		"`lite-sandbox config commands remove \"git push\"`"
	if got := withConfigRequestHint(msg); got != msg {
		t.Errorf("deny list error got a hint: %q", got)
	}

	isolateConfigRequests(t)
	d := evaluate(bashEvent(t, "lite-sandbox config commands allow make", true), hookOptions{configRequests: true})
	if decisionOf(d) != hook.DecisionDeny {
		t.Fatalf("decision = %+v, want deny", d)
	}
	if reason := d.HookSpecificOutput.PermissionDecisionReason; strings.Contains(reason, "make this config change yourself") {
		t.Errorf("the hook's refusal of a config request suggests making one: %q", reason)
	}
}

// TestConfigRequestReadOnly checks a config request that changes nothing
// (help, or a subcommand marked read-only) is neither put to the user nor
// held for a ticket, and runs exactly as written: no --dir is added and no
// approved scope is handed over, so --global and --dir only choose what it
// shows.
func TestConfigRequestReadOnly(t *testing.T) {
	isolateConfig(t)
	isolateConfigRequests(t)
	var runs [][]string
	orig := runConfigCommand
	runConfigCommand = func(_ context.Context, run configRun) (string, error) {
		if run.scopeDir != "" || run.global || run.configFile != "" {
			t.Errorf("%q ran with approved scope %q (global %v, file %q), want none", run.args, run.scopeDir, run.global, run.configFile)
		}
		runs = append(runs, run.args)
		return "ok\n", nil
	}
	t.Cleanup(func() { runConfigCommand = orig })
	c := setupClientWith(t, serveOptions{configRequests: true})

	commands := []string{
		"lite-sandbox config --help",
		"lite-sandbox config paths allow -h",
		"lite-sandbox config show",
		"lite-sandbox config show --global",
		"lite-sandbox config paths list --dir /elsewhere",
		"lite-sandbox config mode show",
	}
	for _, command := range commands {
		if d := evaluate(bashEvent(t, command, false), hookOptions{configRequests: true}); decisionOf(d) != hook.DecisionAllow {
			t.Errorf("%s: hook decision = %+v, want allow", command, d)
		}
		if text, isErr := runBash(t, c, command); isErr {
			t.Errorf("%s: %s", command, text)
		}
	}
	var want [][]string
	for _, command := range commands {
		want = append(want, strings.Fields(command)[2:])
	}
	if !slices.EqualFunc(runs, want, slices.Equal) {
		t.Fatalf("runs = %q, want %q", runs, want)
	}
	runCount := len(runs)

	// --help turned off by another flag is a change to approve.
	const change = "lite-sandbox config mode set open --help=false"
	if _, isErr := runBash(t, c, change); !isErr {
		t.Errorf("%s: ran without approval", change)
	}
	if len(runs) != runCount {
		t.Fatalf("runs = %q, want no new run", runs)
	}
	if d := evaluate(bashEvent(t, change, false), hookOptions{configRequests: true}); decisionOf(d) != hook.DecisionAsk {
		t.Errorf("%s: hook decision = %+v, want ask", change, d)
	}
}

// TestConfigRequestTemporaryThenSave is the two-step contract: an approved
// request applies for the server's session only, and the agent keeps it by
// repeating it with --save, which is not put to the user again but runs only
// for a request approved in this session.
func TestConfigRequestTemporaryThenSave(t *testing.T) {
	isolateConfig(t)
	isolateConfigRequests(t)
	saved, temporary := stubConfigCommand(t)
	opts := hookOptions{configRequests: true}
	session := newConfigSession()
	c := setupClientWith(t, serveOptions{configRequests: true, session: session})
	const command = "lite-sandbox config commands allow make"
	const save = command + " --save"
	want := []string{"commands", "allow", "make"}

	// --save first: the hook refuses it, pointing at the request without
	// --save, and so does the server.
	d := evaluate(bashEvent(t, save, false), opts)
	if decisionOf(d) != hook.DecisionDeny || !strings.Contains(d.HookSpecificOutput.PermissionDecisionReason, "Run `"+command+"` first") {
		t.Fatalf("hook decision for an unapproved --save = %+v, want a deny naming the request to make first", d)
	}
	if text, isErr := runBash(t, c, save); !isErr || !strings.Contains(text, "was not") {
		t.Fatalf("unapproved --save = %q (error %v), want a refusal", text, isErr)
	}
	if len(*saved)+len(*temporary) != 0 {
		t.Fatalf("an unapproved --save ran: %v %v", *saved, *temporary)
	}

	// The request itself is put to the user, who is told it is temporary and
	// what approving it allows.
	d = evaluate(bashEvent(t, command, false), opts)
	if decisionOf(d) != hook.DecisionAsk || !strings.Contains(d.HookSpecificOutput.PermissionDecisionReason, configrequest.TemporaryNote) {
		t.Fatalf("hook decision = %+v, want an ask with the temporary note", d)
	}
	if text, isErr := runBash(t, c, command); isErr {
		t.Fatalf("approved request failed: %s", text)
	}
	if len(*saved) != 0 || len(*temporary) == 0 {
		t.Fatalf("approved request: saved %v, temporary %v; want it on the session's copy only", *saved, *temporary)
	}

	// Its --save is allowed without asking, and written to the config file.
	if d := evaluate(bashEvent(t, save, false), opts); decisionOf(d) != hook.DecisionAllow {
		t.Fatalf("hook decision for an approved --save = %+v, want allow", d)
	}
	if text, isErr := runBash(t, c, save); isErr || !strings.Contains(text, "Saved to the config file") {
		t.Fatalf("approved --save = %q (error %v)", text, isErr)
	}
	if len(*saved) != 1 || !slices.Equal((*saved)[0], want) {
		t.Fatalf("saved = %v, want one run of %v (without --save)", *saved, want)
	}
	// Saved, it is no longer replayed onto the config.
	session.mu.Lock()
	n := len(session.temporary)
	session.mu.Unlock()
	if n != 0 {
		t.Errorf("session still replays %d requests after the save", n)
	}

	// Another session (another server) cannot save it: it was not approved
	// there, whatever the hook's grant says.
	other := setupClientWith(t, serveOptions{configRequests: true})
	if text, isErr := runBash(t, other, save); !isErr || !strings.Contains(text, "was not") {
		t.Fatalf("--save in another session = %q (error %v), want a refusal", text, isErr)
	}

	// Once the session ends, the hook no longer pre-approves the --save.
	session.close()
	if d := evaluate(bashEvent(t, save, false), opts); decisionOf(d) != hook.DecisionDeny {
		t.Fatalf("hook decision for --save after the session ended = %+v, want deny", d)
	}
}

// TestConfigSessionOverlay checks the session's temporary requests are
// replayed, in order, on a private copy of the config file, and that the
// config file itself is left alone.
func TestConfigSessionOverlay(t *testing.T) {
	allow := true
	isolateConfig(t)
	isolateConfigRequests(t)
	orig := runConfigCommand
	runConfigCommand = func(_ context.Context, run configRun) (string, error) {
		if run.configFile == "" {
			t.Errorf("%v ran on the config file", run.args)
			return "", nil
		}
		// Stand in for `config commands allow <name>`.
		data, err := os.ReadFile(run.configFile)
		if err != nil {
			return "", err
		}
		cfg, err := config.Parse(data)
		if err != nil {
			return "", err
		}
		cfg.Commands = append(cfg.Commands, config.CommandEntry{Command: run.args[2], Allow: &allow})
		out, err := yaml.Marshal(cfg)
		if err != nil {
			return "", err
		}
		return "", os.WriteFile(run.configFile, out, 0o600)
	}
	t.Cleanup(func() { runConfigCommand = orig })

	s := newConfigSession()
	cfg := &config.Config{Commands: []config.CommandEntry{{Command: "jq", Allow: &allow}}}
	got, err := s.overlay(context.Background(), cfg)
	if err != nil || got != cfg {
		t.Fatalf("overlay with no requests = %v, %v; want cfg unchanged", got, err)
	}
	for _, name := range []string{"make", "cmake"} {
		s.approve(sessionRequest{req: configrequest.Request{Args: []string{"commands", "allow", name}}, cwd: t.TempDir(), scopeDir: "/x"})
	}
	got, err = s.overlay(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range got.Commands {
		names = append(names, e.Command)
	}
	if want := []string{"jq", "make", "cmake"}; !slices.Equal(names, want) {
		t.Fatalf("overlaid commands = %v, want %v", names, want)
	}
	if len(cfg.Commands) != 1 {
		t.Fatalf("overlay changed the config it was given: %+v", cfg.Commands)
	}
	s.close()
}
