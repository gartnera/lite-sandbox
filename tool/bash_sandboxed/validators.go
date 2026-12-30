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
	// The start paths it reads from the file are never path-checked.
	"-files0-from": "reads its start paths from a file, which the path checks cannot see",
}

// findExecFlags is the set of find flags that execute a subcommand.
// These are allowed but the embedded subcommand is validated recursively.
var findExecFlags = map[string]bool{
	"-exec":    true,
	"-execdir": true,
	"-ok":      true,
	"-okdir":   true,
}

// isFindExecTerminator reports whether the word at vals[j] ends the command
// of a find -exec (flag) that starts at vals[start]: ";" (which the shell
// hands find from \; or ';'), or, for -exec and -execdir, "+" right after a
// "{}" in the command. find (GNU and BSD) reads any other "+", and every "+"
// under -ok and -okdir, as an argument and runs the command on to the next
// ";", so `-exec env -u + bash -c id \;` runs bash, not `env -u`.
func isFindExecTerminator(flag string, vals []string, start, j int) bool {
	if vals[j] == ";" {
		return true
	}
	return vals[j] == "+" && (flag == "-exec" || flag == "-execdir") && j > start && vals[j-1] == "{}"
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
			for j < len(vals) && !isFindExecTerminator(lit, vals, i+1, j) {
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
		if err := findCheckPlaceholderWords("find "+a.flag, wordValues(subArgs)); err != nil {
			return err
		}
		if err := findCheckCommandNames("find "+a.flag, wordValues(subArgs)); err != nil {
			return err
		}
	}
	return nil
}

// findCheckPlaceholderWords refuses a {} that can make a word name a path
// the path checks do not see, which read {} as a name below the working
// directory. find puts the start path itself there ("." for find ., "./."
// under -execdir) or START/.../NAME for a result, anywhere in a word, so:
//
//   - a word that has a ".." element once {} is "." or "./." is refused:
//     .{}, {}., {}{} (".."), and {}/../x ("../x") climb above the start
//     path;
//   - a {} after an absolute path in its word (/{}, --file=/etc/{}, of=/x{})
//     is refused: find makes /./etc/passwd of /{}, while the check reads a
//     path that does not exist, which reads are allowed.
func findCheckPlaceholderWords(flag string, argv []string) error {
	for _, w := range argv {
		at := strings.Index(w, "{}")
		if at < 0 {
			continue
		}
		for _, start := range []string{".", "./."} {
			if slices.Contains(strings.Split(strings.ReplaceAll(w, "{}", start), "/"), "..") {
				return fmt.Errorf("%s: word %q has a .. once find puts the start path \".\" at {}, so it can name a path above the one the path checks see", flag, w)
			}
		}
		prefix := w[:at]
		if _, v, ok := strings.Cut(prefix, "="); ok {
			prefix = v
		} else if strings.HasPrefix(prefix, "-") {
			prefix = extractPathFromFlag(prefix)
		}
		if strings.HasPrefix(prefix, "/") {
			return fmt.Errorf("%s: word %q has a {} after an absolute path, which find makes an absolute path the path checks do not see", flag, w)
		}
	}
	return nil
}

// findCheckCommandNames refuses a {} in the name of the command find runs,
// or of one a wrapper in it runs (env {}): find puts a file it finds there,
// so the program would be built from a file name no check sees, and in
// denylist mode the deny list would match "{}" instead (find /usr/bin -name
// perl -exec {} ...). In allowlist mode such a name is not whitelisted
// anyway.
func findCheckCommandNames(flag string, lits []string) error {
	for name := range wrappedCommandNames(lits) {
		if strings.Contains(name, "{}") {
			return fmt.Errorf("%s: command name %q is built from the files find finds, so the program it runs cannot be checked", flag, name)
		}
	}
	return nil
}

// findExecdirCommandNames checks the name of the command -execdir or
// -okdir (flag) runs, argv with its words that start with {} masked to "",
// and of each command a wrapper in it runs: they run from the directory of
// each file found, so a relative command path names another program than
// the one checked, and a command whose writes are checked from the
// directory it runs in (git, mktemp) is checked from the wrong one.
func findExecdirCommandNames(flag string, argv []string) error {
	for name := range wrappedCommandNames(argv) {
		if name == "" {
			return nil // a masked result or a dynamic name
		}
		if strings.Contains(name, "/") && !filepath.IsAbs(name) {
			return fmt.Errorf("find %s: relative command %q is run from the directory of each file found, not the one checked; use -exec", flag, name)
		}
		if lookupCommand(name).targetsConfinedElsewhere {
			return fmt.Errorf("find %s: %s is not allowed here: its writes are checked from the directory it runs in, which is each file's, not one the checks see; use -exec", flag, name)
		}
	}
	return nil
}

// findExecdirDir stands for the directory -execdir and -okdir run their
// command from, which is each result's: a path checked from it is outside
// every allowed path, so any relative path the command names, reads, or
// writes (cp {} y, dd of=y, sort -oy, tar x) is refused, as is a relative
// command name (./build.sh, which the whitelist and allow entries resolved
// from the working directory).
const findExecdirDir = "/find -execdir runs from the directory of each file found"

// checkFindPaths checks the paths of the commands find's -exec, -execdir,
// -ok, and -okdir run as if each were invoked directly (validateCommandPaths),
// so a writer's destination is held to the write set and agent configuration
// stays read-only: `find . -exec cp {} .claude/settings.json \;` is refused
// as `cp a .claude/settings.json` is. The generic pass still checks every
// word of find against the read set. The file names find puts where {} is
// are not checked, as under fd -x and xargs.
//
// -execdir and -okdir run their command from the directory of each result,
// so it is checked from findExecdirDir, with the words that start with {}
// (find's ./NAME, the result itself) left unchecked as under -exec. Since a
// bare name it reads (cat secret) is not path-checked, the directories it
// runs in must be readable: with -execdir or -okdir, -H, -L, and -follow
// (which make them other directories than the ones found by name) are
// refused, and every start path and the directory the command runs in for
// the start path itself (its parent, / for find /work) are read-checked:
// `find /work -maxdepth 0 -execdir cat .secret \;` reads /.secret.
func checkFindPaths(args []string, workDir string, sets resolvedPathSets) error {
	if err := findCheckDashStartPaths(args); err != nil {
		return err
	}
	execdir := ""
	for _, a := range findActions(args) {
		if a.end <= a.start || args[a.start] == "" {
			continue // a blocked flag, an empty command, or a dynamic name
		}
		sub := args[a.start:a.end]
		if a.flag != "-execdir" && a.flag != "-okdir" {
			if err := validateCommandPaths(sub[0], sub, workDir, sets.asWrapped()); err != nil {
				return fmt.Errorf("find %s: %w", a.flag, err)
			}
			continue
		}
		execdir = a.flag
		masked := slices.Clone(sub)
		for i := 1; i < len(masked); i++ {
			if strings.HasPrefix(masked[i], "{}") {
				masked[i] = "" // the result, unchecked as under -exec
			}
		}
		if err := findExecdirCommandNames(a.flag, masked); err != nil {
			return err
		}
		for _, w := range masked[1:] {
			if slices.Contains(strings.FieldsFunc(w, func(r rune) bool { return r == '/' || r == '=' }), "..") {
				return fmt.Errorf("find %s: word %q has a .. element, which climbs from the directory of each file found, not one the checks see; use -exec", a.flag, w)
			}
		}
		if err := validateCommandPaths(masked[0], masked, findExecdirDir, sets.asWrapped()); err != nil {
			return fmt.Errorf("find %s runs its command from the directory of each file found, where a relative path cannot be checked (use -exec): %w", a.flag, err)
		}
	}
	if execdir == "" {
		return nil
	}
	opts, starts := findStartPaths(args)
	for _, o := range opts {
		if strings.ContainsAny(o, "HL") {
			return fmt.Errorf("find %s with %s is not allowed: the directories it runs the command from may be outside the paths checked", execdir, o)
		}
	}
	if slices.Contains(args, "-follow") {
		return fmt.Errorf("find %s with -follow is not allowed: the directories it runs the command from may be outside the paths checked", execdir)
	}
	for _, p := range starts {
		for _, dir := range []string{p, findParentDir(p)} {
			if err := checkBoundary(p, dir, workDir, false, sets.read); err != nil {
				return fmt.Errorf("find %s runs its command for start path %q in %q: %w", execdir, p, dir, err)
			}
		}
	}
	return nil
}

// findCheckDashStartPaths refuses a start path starting with "-" ("-",
// which GNU find reads as a file, or BSD's -f -x) when a command find runs
// holds {}: find puts the start path there, so {}-to-command=sh would be
// tar's --to-command=sh, an option its argument validator never saw.
func findCheckDashStartPaths(args []string) error {
	_, starts := findStartPaths(args)
	for _, p := range starts {
		if !strings.HasPrefix(p, "-") {
			continue
		}
		for _, a := range findActions(args) {
			for _, w := range args[a.start:a.end] {
				if strings.Contains(w, "{}") {
					return fmt.Errorf("find start path %q with %s {} is not allowed: find puts it at {}, where it can become an option of the command; use ./%s", p, a.flag, p)
				}
			}
		}
	}
	return nil
}

// findParentDir is the directory find -execdir runs its command from for a
// start path itself: the start path up to its last "/" (trailing slashes
// dropped), read as find does, without cleaning: lnk/.. is run in lnk.
func findParentDir(p string) string {
	t := strings.TrimRight(p, "/")
	if t == "" {
		return "/"
	}
	i := strings.LastIndex(t, "/")
	switch {
	case i < 0:
		return "."
	case i == 0:
		return "/"
	}
	return t[:i]
}

// findStartPaths returns find's leading options and its start paths. The
// options are GNU's -H, -L, -P, -D LIST, and -O LEVEL and BSD's -E, -X, -d,
// -s, -x (clustered or not) and -f PATH, whose PATH is a start path, up to a
// "--". The start paths run up to the first word that starts the expression
// (one starting with "-", other than "-" itself, or "(", "!", ")", ",").
// Non-literal words ("" in the static pass) are left out; they are checked
// again once expanded.
func findStartPaths(args []string) (opts, starts []string) {
	i := 1
	for ; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			i++
			break
		}
		if a == "-D" || a == "-f" {
			opts = append(opts, a)
			if a == "-f" && i+1 < len(args) && args[i+1] != "" {
				starts = append(starts, args[i+1])
			}
			i++
			continue
		}
		if strings.HasPrefix(a, "-O") && len(a) > 2 {
			opts = append(opts, a)
			continue
		}
		if len(a) < 2 || a[0] != '-' || strings.Trim(a[1:], "HLPEXdsx") != "" {
			break
		}
		opts = append(opts, a)
	}
	for ; i < len(args); i++ {
		a := args[i]
		if (len(a) > 1 && a[0] == '-') || a == "(" || a == "!" || a == ")" || a == "," {
			break
		}
		if a != "" {
			starts = append(starts, a)
		}
	}
	return opts, starts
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
