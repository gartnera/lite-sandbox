package bash_sandboxed

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/gartnera/lite-sandbox/config"
	"github.com/gartnera/lite-sandbox/internal/audit"
)

// rule identifies a validation check. Every error a validation layer produces
// is classified under one rule, which decides two things: whether the current
// mode enforces it (see rule.blockedIn) and how it is labeled in the audit log.
type rule string

const (
	// ruleCommandWhitelist: the command is not on the allowlist — the built-in
	// whitelist plus the commands of the enabled profiles. Allowlist only.
	ruleCommandWhitelist rule = "command_whitelist"
	// ruleLocalBinary: direct execution of a path (./script, /path/bin) without
	// local_binary_execution enabled. Allowlist only.
	ruleLocalBinary rule = "local_binary"
	// ruleCommandDenylist: the invocation matches an entry in the command deny
	// list (the config's denied commands plus the built-in self-protection
	// entries). Enforced in denylist mode too, and it outranks every allow: a
	// denied command stays denied however it was allowed.
	ruleCommandDenylist rule = "command_denylist"
	// ruleCommandAsk: the invocation matches a commands entry with
	// ask: true and the call was not approved by the user (or it runs
	// where an approval cannot reach it, under a wrapper). Enforced in
	// denylist mode too, like the deny list.
	ruleCommandAsk rule = "command_ask"
	// rulePathBoundary: a path argument, redirection target, or file open
	// resolves outside the readable/writable boundary, or inside .git.
	rulePathBoundary rule = "path_boundary"
	// ruleArgValidator: a per-command argument validator rejected the
	// invocation (find -delete, tar --to-command, git push, publish flags, ...).
	ruleArgValidator rule = "argument_validator"
	// ruleStructural: a construct the sandbox does not run at all — blocked
	// redirection forms, coprocesses, protected environment assignments, shell
	// interpreters in wrapped position, dynamic command names inside wrappers.
	ruleStructural rule = "structural"
	// ruleRedundantCd: a leading `cd` into the working directory the sandbox
	// already runs in (reject_redundant_cd).
	ruleRedundantCd rule = "redundant_cd"
)

// allowlistOnly reports whether the rule is enforced solely in allowlist mode.
// These are the checks that gate *what may run*; every other rule gates *what
// a command may touch* and is enforced in denylist mode too.
func (r rule) allowlistOnly() bool {
	switch r {
	case ruleCommandWhitelist, ruleLocalBinary:
		return true
	}
	return false
}

// blockedIn reports whether a finding under r is enforced in mode m.
func (r rule) blockedIn(m config.Mode) bool {
	switch m {
	case config.ModeOpen:
		return false
	case config.ModeDenylist:
		return !r.allowlistOnly()
	default:
		return true
	}
}

// liftedInTrustedScript reports whether a bare allow of a script lifts r for
// the commands the script runs (see withTrustedScript). The user allowed the
// script as written, so what it may run, how, and with which shell constructs
// (setting PATH, the deny list's commands) is not checked. Ask entries, which
// only the user lifts, are still enforced, and so is the path boundary, which
// is what confines the interpreter's own redirects and file opens (those are
// made by lite-sandbox itself, on the host, outside the OS sandbox). A script
// allowed with no_sandbox never reaches here: it runs natively on the host.
func (r rule) liftedInTrustedScript() bool {
	switch r {
	case ruleCommandAsk, rulePathBoundary:
		return false
	}
	return true
}

// modes lists the modes in which r is enforced, for the audit record.
func (r rule) modes() []string {
	if r.allowlistOnly() {
		return []string{string(config.ModeAllowlist)}
	}
	return []string{string(config.ModeDenylist), string(config.ModeAllowlist)}
}

// ruleError tags a validation error with the rule that produced it and, when
// it can be isolated, the subject the rule fired on (a command name, a resolved
// path). Sites that report an untagged error supply a fallback rule.
type ruleError struct {
	rule    rule
	subject string
	// fix is the exact config command that would permit what the rule
	// rejected, when there is one; it is recorded in the audit log so the
	// report can aggregate remedies without re-deriving them.
	fix string
	err error
}

func (e *ruleError) Error() string { return e.err.Error() }
func (e *ruleError) Unwrap() error { return e.err }

// tagRule wraps err with r and subject; a nil err stays nil.
func tagRule(r rule, subject string, err error) error {
	if err == nil {
		return nil
	}
	return &ruleError{rule: r, subject: subject, err: err}
}

// tagRuleFix is tagRule with the remedying config command attached.
func tagRuleFix(r rule, subject, fix string, err error) error {
	if err == nil {
		return nil
	}
	return &ruleError{rule: r, subject: subject, fix: fix, err: err}
}

// ruleOf returns the rule, subject, and fix err was tagged with, or fallback
// and empty strings when it carries no tag. Wrapped tags
// (fmt.Errorf("...: %w", tagged)) are found.
func ruleOf(err error, fallback rule) (r rule, subject, fix string) {
	var re *ruleError
	if errors.As(err, &re) {
		return re.rule, re.subject, re.fix
	}
	return fallback, "", ""
}

// Validation layers, as recorded in the audit log.
const (
	layerStatic  = "static"
	layerRuntime = "runtime"
)

// auditScope carries the top-level command being validated so runtime
// handlers deep inside the interpreter can attribute their findings. It rides
// on the context, which the interpreter propagates to every handler and to
// nested `bash -c` / script interpreters.
type auditScope struct {
	command string
	cwd     string
	source  string
}

type auditScopeKey struct{}

// withAuditScope returns ctx carrying the command under validation. source is
// audit.Record.Source: "bash" for the MCP bash tool, "hook" for the PreToolUse
// hook's --validate-bash path.
func withAuditScope(ctx context.Context, command, cwd, source string) context.Context {
	return context.WithValue(ctx, auditScopeKey{}, &auditScope{command: command, cwd: cwd, source: source})
}

func auditScopeFrom(ctx context.Context) *auditScope {
	if ctx == nil {
		return nil
	}
	if sc, ok := ctx.Value(auditScopeKey{}).(*auditScope); ok {
		return sc
	}
	return nil
}

// trustedScript marks the context of a shell script a bare allow names
// ("./scripts/build.sh"). The script runs through the sandbox's interpreter
// like any other; what changes is that report does not enforce the rules
// liftedInTrustedScript names for anything it runs, at any depth (the user
// allowed the script, not each command in it), and that where its commands run
// is the script's own routing, not theirs (dispatchExec): the OS sandbox's
// shared worker. So neither another command's no_sandbox entry nor a grant
// scoped to a command applies inside it, and the script cannot reach the host
// or a credential by running, with its checks lifted, a command that would.
//
// A script allowed with no_sandbox is marked too, but is not interpreted: the
// mark only routes the native run of the script to the host (execArgv,
// executeBash).
type trustedScript struct {
	// host: the script is allowed with no_sandbox (and not run by a trusted
	// script without it), so it runs natively on the host.
	host bool
}

type trustedScriptKey struct{}

// withTrustedScript returns ctx marked as running a script a bare allow
// names, routed to the host when host is set. Inside a trusted script the
// outer script's routing holds: a no_sandbox script it runs stays where the
// outer one runs.
func withTrustedScript(ctx context.Context, host bool) context.Context {
	if outer, ok := trustedScriptFrom(ctx); ok {
		host = outer.host
	}
	return context.WithValue(ctx, trustedScriptKey{}, trustedScript{host: host})
}

// trustedScriptFrom returns the trusted script ctx runs, if any.
func trustedScriptFrom(ctx context.Context) (trustedScript, bool) {
	if ctx == nil {
		return trustedScript{}, false
	}
	ts, ok := ctx.Value(trustedScriptKey{}).(trustedScript)
	return ts, ok
}

// report is the single decision point for every validation finding. Given an
// error from a check (nil means the check passed), it classifies the error
// under a rule, writes an audit record when auditing is on, and returns the
// error only if the current mode enforces that rule — otherwise nil, so the
// caller carries on as if the check had passed. Inside a script a bare allow
// names (withTrustedScript), the rules it lifts are not enforced either.
//
// layer is the validation layer the finding surfaced in; fallback is the rule
// to use when err carries no ruleError tag.
func (s *Sandbox) report(ctx context.Context, layer string, fallback rule, err error) error {
	if err == nil {
		return nil
	}
	mode := s.getConfig().EffectiveMode()
	r, subject, fix := ruleOf(err, fallback)
	blocked := r.blockedIn(mode)
	if _, ok := trustedScriptFrom(ctx); ok && r.liftedInTrustedScript() {
		blocked = false
	}

	if logger := s.auditLogger(); logger != nil {
		rec := audit.Record{
			Mode:         string(mode),
			Source:       "bash",
			Layer:        layer,
			Rule:         string(r),
			Message:      err.Error(),
			Subject:      subject,
			Fix:          fix,
			Blocked:      blocked,
			WouldBlockIn: r.modes(),
		}
		if sc := auditScopeFrom(ctx); sc != nil {
			rec.Command = sc.command
			rec.CWD = sc.cwd
			if sc.source != "" {
				rec.Source = sc.source
			}
		}
		if werr := logger.Write(rec); werr != nil {
			slog.Warn("failed to write audit record", "error", werr)
		}
	}

	if blocked {
		// The audit record keeps the bare refusal; the agent also gets the
		// config command that lifts a boundary refusal, if there is one.
		return withBoundaryFix(s.getConfig(), err)
	}
	return nil
}

// auditLogger returns the current audit logger, or nil when auditing is off.
func (s *Sandbox) auditLogger() *audit.Logger {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.audit
}

// enforcesAllowlist reports whether the command whitelist and runtime gates are
// enforced (mode allowlist). Used by sites that must decide before validating
// further whether an unlisted command may proceed.
func (s *Sandbox) enforcesAllowlist() bool {
	return s.getConfig().EffectiveMode() == config.ModeAllowlist
}

// commandNotAllowed builds the tagged whitelist error for name, with a hint
// naming the config change that would permit it. The hint is what the agent
// relays to the user, so it names only the narrow remedy — never a mode
// change, which is the user's decision to make from the audit report.
func commandNotAllowed(name string) error {
	// A command a config section whitelists (ssh, scp, rsync) comes from
	// setting that section up, not an allow that would skip its checks.
	if sc, ok := config.SectionCommandFor(name); ok {
		return tagRuleFix(ruleCommandWhitelist, name, sc.Fix, fmt.Errorf("command %q is not allowed (%s); the user can %s with `%s`", name, sc.Missing, sc.Remedy, sc.Fix))
	}
	// A toolchain command comes from a profile: enabling the profile whitelists
	// it with its validators, which is the remedy to offer rather than an allow
	// that would skip them.
	if profiles := config.ProfilesForCommand(name); len(profiles) > 0 {
		fix := "lite-sandbox config profiles enable " + profiles[0]
		return tagRuleFix(ruleCommandWhitelist, name, fix, fmt.Errorf("command %q is not allowed (the %s profile is not enabled); the user can enable it with `%s`", name, profiles[0], fix))
	}
	fix := fmt.Sprintf("lite-sandbox config commands allow %s", name)
	return tagRuleFix(ruleCommandWhitelist, name, fix, fmt.Errorf("command %q is not allowed; the user can allow it with `%s`", name, fix))
}

// commandDeniedError builds the tagged deny-list error for an invocation of
// name that matched entry. Unlike the whitelist error, the remedy it names
// lifts a deny-list entry — an allow of the same text for a built-in one,
// removal for a user's own — which is a deliberate user decision: the agent
// relays it, it cannot act on it (the change itself runs through
// `lite-sandbox config`, which the built-in entries deny).
func commandDeniedError(name, entry string) error {
	fix := fmt.Sprintf("lite-sandbox config commands remove %q", entry)
	if config.IsDefaultDeniedCommand(entry) {
		fix = fmt.Sprintf("lite-sandbox config commands allow %q", entry)
	}
	return tagRuleFix(ruleCommandDenylist, name, fix,
		fmt.Errorf("command %q is denied by the command deny list entry %q; the user can lift it with `%s`", name, entry, fix))
}

// directExecutionNotAllowed builds the tagged error for running a path
// (./script, /path/bin) while local_binary_execution is off.
func directExecutionNotAllowed(name string) error {
	const fix = "lite-sandbox config local-binary-execution enable"
	return tagRuleFix(ruleLocalBinary, name, fix, fmt.Errorf("direct execution of %q is not allowed; the user can enable it with `%s`", name, fix))
}

// commandNotAllowedErr builds the whitelist-gate error for a command that no
// allow rule admits: for a path (./script, /path/bin), nil when
// local_binary_execution is on and directExecutionNotAllowed otherwise; for a
// name, commandNotAllowed.
func (s *Sandbox) commandNotAllowedErr(cmdName string) error {
	if isScriptPath(cmdName) {
		if !s.getConfig().LocalBinaryExecution.IsEnabled() {
			return directExecutionNotAllowed(cmdName)
		}
		return nil
	}
	return commandNotAllowed(cmdName)
}

// commandGate is the command gate every pass that names a command runs on
// it — the static walk on a literal invocation, and at runtime the
// ExecHandler (execArgv) and the CallHandler's builtin check (checkBuiltin) —
// in order: the deny list, ask entries, then the whitelist and local-binary
// gates (commandNotAllowedErr). args are the invocation's arguments (argv[1:];
// statically the words' literal values, "" for a word only known after
// expansion). Each finding goes through report at layer, so the mode decides
// whether it is enforced; the first enforced one is returned.
//
// allowed is the pass's own way past the whitelist besides the built-in one:
// the config's allows as that pass matches them, plus any exemption only that
// pass grants (declared functions and job-control builtins in the static
// walk, pkill and killall in the ExecHandler). It is consulted only for a
// command that is neither whitelisted nor ask-approved. The deny list and ask
// entries apply whatever it says: an allow never lifts them.
func (s *Sandbox) commandGate(ctx context.Context, layer, name string, args []string, allowed func() bool) error {
	if entry, denied := s.deniedCommand(name, args); denied {
		if err := s.report(ctx, layer, ruleCommandDenylist, commandDeniedError(name, entry)); err != nil {
			return err
		}
	}
	// A prompted invocation runs only in an approved call, and once approved
	// counts as whitelisted.
	askApproved, askErr := s.checkAsk(ctx, name, args)
	if err := s.report(ctx, layer, ruleCommandAsk, askErr); err != nil {
		return err
	}
	if !askApproved && !s.commandWhitelisted(name) && !allowed() {
		// Whitelist and local-binary gates are allowlist-only rules: in
		// denylist/open mode the finding is audited and the caller carries on.
		return s.report(ctx, layer, ruleCommandWhitelist, s.commandNotAllowedErr(name))
	}
	return nil
}
