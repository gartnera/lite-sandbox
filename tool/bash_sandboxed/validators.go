package bash_sandboxed

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// findSubcommand locates the subcommand of a multi-command tool: the first
// argument after the command name that does not start with "-", skipping any
// global flag listed in valueFlags together with the token that follows it
// (the space form `--flag value`; the `--flag=value` form carries its own value
// and is skipped by the plain flag test, never consuming the next token).
// valueFlags is matched by exact equality and may be nil for tools whose global
// flags never take a separate value (deno).
//
// It returns the subcommand and its index in args, or ("", 0, nil) when the
// invocation has no subcommand at all (bare command, or only flags — typically
// prints help, which every caller allows). A word that is not a plain literal
// cannot be resolved statically, so it is rejected with a per-tool message;
// tool names the tool as it appears in that message.
//
// Note the skipNext test runs before the literal test, so a non-literal word in
// a value position (e.g. `go -C $DIR build`) is consumed as the flag's value
// rather than rejected — the behavior every copy of this loop had.
func findSubcommand(tool string, args []*syntax.Word, valueFlags map[string]bool) (string, int, error) {
	if len(args) < 2 {
		// bare command with no subcommand
		return "", 0, nil
	}
	skipNext := false
	for i, arg := range args[1:] {
		if skipNext {
			skipNext = false
			continue
		}
		lit := arg.Lit()
		if lit == "" {
			return "", 0, fmt.Errorf("%s arguments must be literal strings", tool)
		}
		// Skip global flags that take a separate value argument.
		if valueFlags[lit] {
			skipNext = true
			continue
		}
		// Skip flags (start with -)
		if strings.HasPrefix(lit, "-") {
			continue
		}
		return lit, i + 1, nil
	}
	return "", 0, nil
}

// argsAfterToken returns the arguments that follow the first argument (after
// the command name) whose literal text equals token, or nil when the token does
// not appear. Words that are not plain literals are skipped while searching.
//
// This is deliberately a plain scan for the token rather than a slice at the
// index findSubcommand reported: the two can differ when the token also appears
// earlier as a global flag's value (e.g. `go -C run run main.go`), and the scan
// is what every per-subcommand validator here has always done — it inspects a
// superset of the arguments the tool itself would treat as subcommand flags, so
// it can only be stricter.
func argsAfterToken(args []*syntax.Word, token string) []*syntax.Word {
	for i, arg := range args[1:] {
		lit := arg.Lit()
		if lit == "" {
			continue
		}
		if lit == token {
			return args[i+2:]
		}
	}
	return nil
}

// validateRgArgs checks that rg --pre (preprocessor) references only
// whitelisted commands. --pre executes COMMAND for each file searched,
// so the command is validated recursively against the allowlist.
func validateRgArgs(s *Sandbox, args []*syntax.Word) error {
	for i := 1; i < len(args); i++ {
		text := wordText(args[i])
		if text == "" {
			continue
		}
		// --pre COMMAND (separate arg)
		if text == "--pre" {
			i++
			if i >= len(args) {
				return fmt.Errorf("rg --pre requires a command argument")
			}
			if err := validateSubCommand(s, args[i:i+1]); err != nil {
				return fmt.Errorf("rg --pre: %w", err)
			}
			continue
		}
		// --pre=COMMAND (inline)
		if strings.HasPrefix(text, "--pre=") {
			cmdName := text[len("--pre="):]
			if cmdName == "" {
				continue // empty --pre= disables preprocessing
			}
			cmdWord := &syntax.Word{Parts: []syntax.WordPart{&syntax.Lit{Value: cmdName}}}
			if err := validateSubCommand(s, []*syntax.Word{cmdWord}); err != nil {
				return fmt.Errorf("rg --pre: %w", err)
			}
			continue
		}
	}
	return nil
}

// blockedFindFlags lists find flags that modify the filesystem or write to files.
var blockedFindFlags = map[string]string{
	"-delete":  "deletes files",
	"-fls":     "writes to a file",
	"-fprint":  "writes to a file",
	"-fprint0": "writes to a file",
	"-fprintf": "writes to a file",
}

// findExecFlags is the set of find flags that execute a subcommand.
// These are allowed but the embedded subcommand is validated recursively.
var findExecFlags = map[string]bool{
	"-exec":    true,
	"-execdir": true,
	"-ok":      true,
	"-okdir":   true,
}

// isFindExecTerminator reports whether the word at vals[j] ends a find
// -exec command that starts at vals[start]: ";" (which the shell hands find
// from \; or ';'), or "+" right after a "{}" in the command. find (GNU and
// BSD) reads any other "+" as an argument and runs the command on to the
// next ";", so `-exec env -u + bash -c id \;` runs bash, not `env -u`.
func isFindExecTerminator(vals []string, start, j int) bool {
	return vals[j] == ";" || (vals[j] == "+" && j > start && vals[j-1] == "{}")
}

// findAction is one action of a find expression that the validators look
// at: a -exec, -execdir, -ok, or -okdir, with the command it runs at
// [start, end) of find's argv, or a blockedFindFlags entry.
type findAction struct {
	flag       string
	start, end int
}

// findActions walks a find invocation by its words' values (vals[0] is
// "find"; see wordValues) and returns its actions in order, skipping the
// words of the commands -exec and friends run. A command with no terminator
// runs to the end.
func findActions(vals []string) []findAction {
	var out []findAction
	for i := 1; i < len(vals); i++ {
		lit := vals[i]
		if findExecFlags[lit] {
			j := i + 1
			for j < len(vals) && !isFindExecTerminator(vals, i+1, j) {
				j++
			}
			out = append(out, findAction{flag: lit, start: i + 1, end: j})
			i = j
			continue
		}
		if _, blocked := blockedFindFlags[lit]; blocked {
			out = append(out, findAction{flag: lit})
		}
	}
	return out
}

// validateFindArgs checks that find is not called with dangerous flags.
// For -exec/-execdir/-ok/-okdir, the embedded subcommand is extracted and
// validated recursively against the command whitelist.
func validateFindArgs(s *Sandbox, args []*syntax.Word) error {
	for _, a := range findActions(wordValues(args)) {
		if reason, blocked := blockedFindFlags[a.flag]; blocked {
			return fmt.Errorf("find flag %q is not allowed: %s", a.flag, reason)
		}
		subArgs := args[a.start:a.end]
		if len(subArgs) == 0 {
			return fmt.Errorf("find %s has no command to execute", a.flag)
		}
		if err := validateSubCommand(s, subArgs); err != nil {
			return fmt.Errorf("find %s: %w", a.flag, err)
		}
		// find puts the file names where {} is (with +, several of
		// them).
		if err := validateWrappedReplaceStrings(s, "find "+a.flag, []string{"{}"}, subArgs); err != nil {
			return err
		}
		if err := validateSSHWrappedInput(s, "find "+a.flag, []string{"{}"}, subArgs); err != nil {
			return err
		}
		if a.flag == "-execdir" || a.flag == "-okdir" {
			if err := findExecdirRelativePaths(a.flag, wordValues(subArgs)); err != nil {
				return err
			}
		}
	}
	return nil
}

// checkFindPaths checks the paths of the commands find's -exec, -execdir,
// -ok, and -okdir run as if each were invoked directly (validateCommandPaths),
// so a writer's destination is held to the write set and agent configuration
// stays read-only: `find . -exec cp {} .claude/settings.json \;` is refused
// as `cp a .claude/settings.json` is. The generic pass still checks every
// word of find against the read set. The file names find puts where {} is
// are not checked, as under fd -x and xargs.
//
// -execdir and -okdir run their command from the directory of each result,
// so a relative path in it is not the one checked here; validateFindArgs
// refuses those (findExecdirRelativePaths). For a start path itself, that
// directory is the start path's parent (/ for find /work), which the
// generic pass does not see, so with -execdir or -okdir the parent of every
// start path is read-checked: `find /work -maxdepth 0 -execdir cat .secret
// \;` reads /.secret.
func checkFindPaths(args []string, workDir string, sets resolvedPathSets) error {
	execdir := false
	for _, a := range findActions(args) {
		if a.end <= a.start || args[a.start] == "" {
			continue // a blocked flag, an empty command, or a dynamic name
		}
		execdir = execdir || a.flag == "-execdir" || a.flag == "-okdir"
		sub := args[a.start:a.end]
		if err := validateCommandPaths(sub[0], sub, workDir, sets); err != nil {
			return fmt.Errorf("find %s: %w", a.flag, err)
		}
	}
	if !execdir {
		return nil
	}
	for _, p := range findStartPaths(args) {
		dir := filepath.Dir(filepath.Clean(p))
		if err := checkBoundary(p, dir, workDir, false, sets.read); err != nil {
			return fmt.Errorf("find -execdir runs its command for start path %q in its parent directory: %w", p, err)
		}
	}
	return nil
}

// findStartPaths returns find's start paths: the words after its options
// (-H, -L, -P, -D LIST, -O LEVEL) up to the first that starts the
// expression ("-", "(", or "!"). Non-literal words ("" in the static pass)
// are left out; they are checked again once expanded.
func findStartPaths(args []string) []string {
	i := 1
	for ; i < len(args); i++ {
		a := args[i]
		if a == "-D" {
			i++
			continue
		}
		if a != "-H" && a != "-L" && a != "-P" && !strings.HasPrefix(a, "-O") && !strings.HasPrefix(a, "-D") {
			break
		}
	}
	var out []string
	for ; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") || a == "(" || a == "!" {
			break
		}
		if a != "" {
			out = append(out, a)
		}
	}
	return out
}

// findExecdirRelativePaths refuses a relative path in a command find
// -execdir or -okdir runs, and in the commands the wrappers in it run: its
// name (./build.sh, which the whitelist and allow entries resolved from the
// working directory), or a word that looks like a path or that the command writes (writeTargets, so
// the y of `mv {} y` too). argv holds the words' values, "" for a
// non-literal word, which is checked again once expanded. Such a path names a file in each result's
// directory, which no check here sees. A word starting with {} (find puts
// ./NAME there) names the result itself, which is left unchecked as under
// -exec, unless a ".." element climbs out of its directory. Absolute paths
// are checked as under -exec (checkFindPaths). The directory of a result is
// any directory under a start path, or the start path's parent for the
// start path itself.
func findExecdirRelativePaths(flag string, argv []string) error {
	for guard := 0; guard <= maxBashDepth && len(argv) > 0 && argv[0] != ""; guard++ {
		name := argv[0]
		spec := lookupCommand(name)
		skip := nonPathArgIndices(name, argv)
		targets := map[string]bool{}
		for _, t := range writeTargets(name, argv, skip) {
			targets[t] = true
		}
		for i := 0; i < len(argv); i++ {
			arg := argv[i]
			if arg == "" || (i > 0 && skip[i]) {
				continue
			}
			p := arg
			if strings.HasPrefix(arg, "-") && !targets[arg] {
				if spec.noFlagPaths {
					continue
				}
				p = extractPathFromFlag(arg)
			}
			if p == "" || filepath.IsAbs(p) || p == "-" || isStdStreamArg(name, p) {
				continue
			}
			if !looksLikePath(p) && !targets[arg] {
				continue
			}
			if strings.HasPrefix(p, "{}") && !slices.Contains(strings.Split(p, "/"), "..") {
				continue
			}
			return tagRule(rulePathBoundary, p, fmt.Errorf("find %s: relative path %q is resolved from the directory of each file find finds, which the path checks cannot see; use -exec with a path from the working directory", flag, arg))
		}
		if spec.unwrap == nil {
			return nil
		}
		argv = spec.unwrap(argv)
	}
	return nil
}

// validateSubCommand validates a command name and its arguments against the
// whitelist, including any per-command argument validators. args[0] must be
// the command name. Used for recursive validation of commands embedded in
// find -exec, xargs, env, and timeout.
func validateSubCommand(s *Sandbox, args []*syntax.Word) error {
	if len(args) == 0 {
		return fmt.Errorf("empty command")
	}
	if s.remote != nil {
		return s.remote.command(s, args)
	}
	cmdName := args[0].Lit()
	if cmdName == "" {
		return tagRule(ruleStructural, "", fmt.Errorf("dynamic command names are not allowed"))
	}
	// The command deny list applies to a wrapped command exactly as it does to
	// a top-level one — a wrapper spawns its child itself, so this is the only
	// layer that sees it.
	if entry, denied := s.deniedCommandWords(cmdName, args[1:]); denied {
		return commandDeniedError(cmdName, entry)
	}
	// Nor can a wrapped command be approved: the validators here do not see
	// the call's approval, so a prompted command must run on its own.
	if entry, ok := matchCommandEntries(s.getAskCommands(), cmdName, wordLits(args[1:])); ok {
		return askWrappedError(cmdName, entry)
	}
	// A command whose safety relies on the sandbox interpreter being its
	// direct caller (commandSpec.notWrappable: bash, sh, awk, time, python)
	// would run here as a native child, with the -c script, awk program, or
	// wrapped command unvalidated. A user's bare allow of python is the
	// exception (pythonOptedOutToHost).
	if lookupCommand(cmdName).notWrappable && !pythonOptedOutToHost(s, cmdName) {
		return tagRule(ruleStructural, cmdName, fmt.Errorf("command %q is not allowed as a wrapped subcommand (find -exec, fd -x, xargs, env, timeout, nice, nohup, setsid, stdbuf, xcrun)", cmdName))
	}
	extra := s.getExtraCommands()
	// The whitelist is an allowlist-only rule. A wrapped
	// command that fails them is returned tagged so the reporting site can
	// treat it as advisory in denylist/open mode; its own validator is then
	// skipped, but the wrapper's path arguments are still boundary-checked by
	// the generic path pass.
	if !s.commandWhitelisted(cmdName) && !extra[cmdName] {
		if s.enforcesAllowlist() {
			return commandNotAllowed(cmdName)
		}
		return nil
	}
	if validator, ok := s.validator(cmdName); ok {
		if err := validator(s, args); err != nil {
			return err
		}
	}
	return nil
}

// blockedArOps lists ar operation flags that are not read-only.
var blockedArOps = map[byte]string{
	'r': "replaces/inserts members",
	'd': "deletes members",
	'q': "quick appends to archive",
	'x': "extracts members",
	'm': "moves members",
	's': "creates archive index",
}

// validateArArgs ensures ar is invoked in read-only mode only.
// Only permits t (list) and p (print to stdout) operations.
func validateArArgs(_ *Sandbox, args []*syntax.Word) error {
	if len(args) < 2 {
		return fmt.Errorf("ar requires an operation argument")
	}
	// ar operation is typically the first argument (e.g., "ar t archive.a")
	// It can be with or without a leading dash.
	opArg := args[1].Lit()
	if opArg == "" {
		return fmt.Errorf("ar operation must be a literal argument")
	}
	// Strip leading dash if present
	ops := opArg
	if ops[0] == '-' {
		ops = ops[1:]
	}
	hasAllowedOp := false
	for i := 0; i < len(ops); i++ {
		if reason, blocked := blockedArOps[ops[i]]; blocked {
			return fmt.Errorf("ar operation '%c' is not allowed: %s", ops[i], reason)
		}
		if ops[i] == 't' || ops[i] == 'p' {
			hasAllowedOp = true
		}
	}
	if !hasAllowedOp {
		return fmt.Errorf("ar is only allowed with t (list) or p (print) operations")
	}
	return nil
}
