// Package configrequest lets an agent change lite-sandbox's own configuration
// by running `lite-sandbox config ...` with the bash tool, only with the user's
// approval each time.
//
// The sandbox denies `lite-sandbox config` to every sandboxed command, because
// a policy the agent can rewrite governs nothing. A config request is the one
// way past that deny: a bash tool call whose whole command is a single
// `lite-sandbox config` invocation with literal arguments (see Parse), which
// the MCP server runs itself, outside the sandbox — but only once the user has
// approved it. The server cannot see the agent's permission prompt, so the
// approval travels as a ticket (internal/approval): the PreToolUse hook, which
// the agent runs before the tool call, answers "ask" (the agent prompts the
// user) and records a ticket naming the exact arguments. The server runs a
// request only after consuming the matching ticket. With no hook registered
// there is no ticket, so the server refuses instead of making an unapproved
// change.
//
// An approved request is temporary: the server applies it on top of the
// config file for as long as it runs, and writes nothing. To keep it, the
// agent repeats the request with --save as its last argument (SaveFlag). A
// save is never put to the user: the server runs it only for a request it
// applied temporarily, which the user approved, and refuses any other. The
// hook learns which requests those are from the grants the server records
// (Grant), and answers "allow" for their save and "deny" for any other.
package configrequest

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"github.com/gartnera/lite-sandbox/config"
	"github.com/gartnera/lite-sandbox/internal/approval"
	"github.com/gartnera/lite-sandbox/internal/gitworktree"
	"github.com/gartnera/lite-sandbox/internal/shellword"
)

// Request is a config request: the arguments to `lite-sandbox config`.
type Request struct {
	Args []string
}

// Parse reports whether command is a config request: exactly one simple
// command, `lite-sandbox config` (under any name this binary is installed as,
// with or without a path) followed by literal words. Anything more —
// a pipeline, a list, a redirection, an assignment, a substitution, a
// variable — is not, and goes to the sandbox, whose deny list refuses it: the
// user approves the command they see, so it must be all that runs. The binary
// that runs is always this one, never the path the command names.
func Parse(command string) (Request, bool) {
	if !strings.Contains(command, "config") {
		return Request{}, false // the hook's fast path for every other command
	}
	words, ok := shellword.ParseConfig(command)
	if !ok {
		return Request{}, false
	}
	if !slices.Contains(config.SelfCommandNames(), filepath.Base(words[0])) || words[1] != "config" {
		return Request{}, false
	}
	return Request{Args: words[2:]}, true
}

// Validate rejects a request whose arguments the approval prompt cannot show
// faithfully. What the arguments mean is decided by the config command's own
// parser (the cmd package), not here.
func (r Request) Validate() error {
	// The approval prompt shows the arguments; a newline, terminal escape,
	// line separator, bidi override or zero-width character in one could fake,
	// reorder or hide what the prompt says.
	for _, a := range r.Args {
		if !Displayable(a) {
			return fmt.Errorf("argument %q contains a control, format or separator character; config requests take printable arguments only", a)
		}
	}
	return nil
}

// Displayable reports whether s can be shown in the approval prompt as is: it
// has no control characters (C0, DEL, C1), format characters (Unicode Cf:
// bidi overrides and isolates, zero-width characters, U+FEFF) or line and
// paragraph separators (Zl, Zp).
func Displayable(s string) bool {
	return strings.IndexFunc(s, func(c rune) bool {
		return unicode.IsControl(c) || unicode.In(c, unicode.Cf, unicode.Zl, unicode.Zp)
	}) < 0
}

// DirEnv names the environment variable the server sets when it runs a config
// request: the directory the request is scoped to (DefaultDir of the working
// directory it runs in). Under it the config subcommands refuse to run unless
// the scope they parsed is the one the user approved: exactly that directory,
// or the base config when GlobalEnv is "1".
const DirEnv = "LITE_SANDBOX_CONFIG_REQUEST_DIR"

// GlobalEnv names the environment variable that accompanies DirEnv: "1" when
// the approved request edits the base config (--global), "0" otherwise.
const GlobalEnv = "LITE_SANDBOX_CONFIG_REQUEST_GLOBAL"

// DefaultDir is the directory a config command run from cwd is scoped to when
// it has neither --dir nor --global: the root of the git repository cwd is in,
// so a change made from a subdirectory applies to the whole repository —
// inside a linked git worktree, the repository's main worktree, whose override
// every one of its worktrees inherits (config.Config.ForDirectory), so a
// change made from a throwaway worktree reaches the worktrees created later
// too. Outside a git repository it is cwd. A repository rooted at the home
// directory or / (a dotfiles checkout) does not count: every project under it
// would share one override that reaches nearly everything.
func DefaultDir(cwd string) string {
	cwd = filepath.Clean(cwd)
	broad := func(dir string) bool {
		if dir == string(filepath.Separator) {
			return true
		}
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return false
		}
		a, errA := filepath.EvalSymlinks(dir)
		b, errB := filepath.EvalSymlinks(home)
		return dir == filepath.Clean(home) || errA == nil && errB == nil && a == b
	}
	if main := gitworktree.MainWorktree(cwd); main != "" && !broad(main) {
		return filepath.Clean(main)
	}
	if top := gitworktree.Toplevel(cwd); top != "" && !broad(top) {
		return top
	}
	return cwd
}

// Scope is what a config request does, as the config command itself parses
// it (the cmd package fills it in with cobra): whether it only reads, whether
// it edits the base config, and, for `paths allow`, the access it grants.
type Scope struct {
	// ReadOnly is set when the request changes nothing: cobra parses its help
	// flag as set (it prints usage before any hook or the command runs), or
	// it names a subcommand marked read-only, such as `show`, `list` or
	// `path`. It runs without the user's approval, as the user would run it.
	// The other fields are then unset.
	ReadOnly   bool
	Global     bool
	PathsAllow bool
	Write      bool
	Internal   bool
	// Save is set when the request ends in --save (SaveFlag): it asks to write
	// to the config file a change the user approved earlier as a temporary
	// one, the request without --save (Request.SplitSave).
	Save bool
}

// SaveFlag is the flag that turns a request the user approved for the
// server's session into a change written to the config file. A request
// carries it only as its last argument.
const SaveFlag = "--save"

// SplitSave returns r without a trailing SaveFlag, and whether it had one.
func (r Request) SplitSave() (Request, bool) {
	if n := len(r.Args); n > 0 && r.Args[n-1] == SaveFlag {
		return Request{Args: r.Args[: n-1 : n-1]}, true
	}
	return r, false
}

// Summary renders a status line for the approval prompt, a ✓ or ✗ per thing
// the request grants: for `paths allow`, read, write and internal access, and
// for every request its scope, naming the project directory dir.
func (s Scope) Summary(dir string) string {
	mark := func(on bool, label string) string {
		if on {
			return "✓ " + label
		}
		return "✗ " + label
	}
	var parts []string
	if s.PathsAllow {
		parts = append(parts, mark(true, "read"), mark(s.Write, "write"), mark(s.Internal, "internal"))
	}
	parts = append(parts, mark(!s.Global, "this project ("+dir+")"), mark(s.Global, "global"))
	return strings.Join(parts, "  ")
}

// TemporaryNote ends the approval prompt of a request, after Summary: what
// approving it does.
const TemporaryNote = "Applies until this agent session ends. Approving also lets the agent keep it with `" + SaveFlag + "` without asking again."

// Command renders the request as the command line it runs.
func (r Request) Command() string {
	quoted := make([]string, len(r.Args))
	for i, a := range r.Args {
		quoted[i] = shellQuote(a)
	}
	return "lite-sandbox config " + strings.Join(quoted, " ")
}

// shellQuote quotes s for display when it is not a plain word.
func shellQuote(s string) string {
	if s != "" && strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_./:=@~+,", r))
	}) < 0 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// subject is the approval subject of request r: its arguments as the agent
// wrote them, and the project directory the prompt showed (scopeDir, with
// symlinks resolved, since the hook and the server may spell it differently).
// Binding the directory means a request is run only for the directory the
// user saw: if what DefaultDir resolves to changes between the prompt and the
// run (files the agent planted meanwhile), the server finds no ticket. The
// ticket is also keyed on the working directory itself (see approval.Issue).
func (r Request) subject(scopeDir string) approval.Subject {
	if resolved, err := filepath.EvalSymlinks(scopeDir); err == nil {
		scopeDir = resolved
	}
	return append(approval.Subject{"config", "scope=" + scopeDir}, r.Args...)
}

// Issue records a ticket for request r made from cwd, whose project directory
// the prompt showed as scopeDir. The hook calls it as it asks the user to
// approve the call.
func Issue(cwd, scopeDir string, r Request) error {
	return approval.Issue(cwd, r.subject(scopeDir), r.Command())
}

// ErrNoTicket is returned by Consume when no live ticket matches the request:
// the PreToolUse hook did not run for it, so the user was never asked.
var ErrNoTicket = approval.ErrNoTicket

// Consume takes the ticket for request r made from cwd for the project
// directory scopeDir, so each approval runs exactly one request, in the scope
// the user saw. It returns ErrNoTicket when there is none, or only an expired
// one.
func Consume(cwd, scopeDir string, r Request) error {
	return approval.Consume(cwd, r.subject(scopeDir))
}

// Grant records that the user approved request r made from cwd for the
// project directory scopeDir, so the hook can pre-approve its save (see
// approval.Grant). The server calls it once it applied r temporarily.
func Grant(cwd, scopeDir string, r Request) error {
	return approval.Grant(cwd, r.subject(scopeDir), r.Command())
}

// Granted reports whether the user approved request r (without --save) made
// from cwd for scopeDir in a server session that is still running.
func Granted(cwd, scopeDir string, r Request) bool {
	return approval.Granted(cwd, r.subject(scopeDir))
}

// Revoke removes the grant Grant recorded for request r.
func Revoke(cwd, scopeDir string, r Request) {
	approval.Revoke(cwd, r.subject(scopeDir))
}
