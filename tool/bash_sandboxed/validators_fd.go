package bash_sandboxed

import (
	"fmt"
	"path/filepath"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// fd (fd-find, installed as fdfind by Debian and Ubuntu) is a reader whose
// -x/--exec and -X/--exec-batch run a command for its results, as find
// -exec does, and whose -C/--base-directory moves it (and the commands it
// runs) to another directory before it reads anything.
//
// fd parses its command line with clap, not getopt. Its option table below
// is read by the shared getopt scan, which reads every fd invocation that
// clap accepts the way clap does, with three exceptions handled here:
//
//   - -x/--exec and -X/--exec-batch given their command as separate words
//     take every word up to a ";" (or the end), "--" and words that look
//     like options included, and fd's own options resume after the ";".
//     Given attached (-xCMD, --exec=CMD) the command is that one word and
//     the words after it are fd's again.
//   - A short option's attached value drops one leading "=" (-d=3 is
//     -d 3); getopt keeps it.
//   - A command that holds none of fd's placeholders gets "{}" appended
//     (fd -x rm runs rm FILE).
//
// clap refuses the abbreviated long options getopt expands, and a value
// starting with "-" for the options not marked allow_hyphen_values (only
// --and, --format, and -S/--size take one), so those readings never run.
var fdOpts = optSpec{
	short: "dEteSocjCxX",
	long: []string{
		"max-depth", "maxdepth", "min-depth", "mindepth", "exact-depth", "exclude", "type",
		"extension", "size", "changed-within", "change-newer-than", "newer", "changed-after",
		"changed-before", "change-older-than", "older", "owner", "format", "batch-size",
		"ignore-file", "color", "ignore-contain", "threads", "max-buffer-time", "max-results",
		"base-directory", "path-separator", "search-path", "and", "exec", "exec-batch",
	},
	flags: []string{
		"hidden", "no-hidden", "no-ignore", "ignore", "no-ignore-vcs", "ignore-vcs",
		"no-require-git", "require-git", "no-ignore-parent", "ignore-parent",
		"no-global-ignore-file", "unrestricted", "case-sensitive", "ignore-case", "glob",
		"regex", "fixed-strings", "literal", "exact", "absolute-path", "relative-path",
		"list-details", "follow", "dereference", "no-follow", "full-path", "print0", "prune",
		"hyperlink", "hyper", "quiet", "has-results", "show-errors", "strip-cwd-prefix",
		"one-file-system", "mount", "xdev", "gen-completions", "help", "version",
	},
	alias: map[string]string{
		"max-depth": "d", "maxdepth": "d", "mindepth": "min-depth", "exclude": "E", "type": "t",
		"extension": "e", "size": "S", "change-newer-than": "changed-within",
		"newer": "changed-within", "changed-after": "changed-within",
		"change-older-than": "changed-before", "older": "changed-before", "owner": "o",
		"color": "c", "threads": "j", "base-directory": "C", "exec": "x", "exec-batch": "X",
	},
}.compiled()

// fdReadOptions are fd's options whose value names a file or directory it
// reads (or, for C, moves to).
var fdReadOptions = map[string]bool{"C": true, "ignore-file": true, "search-path": true}

// fdPlaceholders are the strings fd replaces with each result in the
// command it runs.
var fdPlaceholders = []string{"{}", "{/}", "{//}", "{.}", "{/.}"}

// fdExec is one -x/--exec or -X/--exec-batch: its option, and the words of
// the command it runs, args[start:end], or, when attached, the option's
// value (start < 0).
type fdExec struct {
	opt        parsedOpt
	start, end int
}

// fdParsed is an fd command line as fd reads it.
type fdParsed struct {
	args     []string
	opts     []parsedOpt // fd's own options, -x and -X included
	operands []int       // the pattern, then the search paths
	execs    []fdExec
	terms    []int // the ";" words that end a command
}

// parseFd reads args (args[0] is fd) the way fd does: getopt's reading of
// fd's own words, cut at each -x or -X, whose command runs to the next ";".
func parseFd(args []string) fdParsed {
	out := fdParsed{args: args}
	for start := 1; start < len(args); {
		p := parsedArgs{args: args}
		fdOpts.scanFrom(&p, start)
		cut := -1
		for k, o := range p.opts {
			if o.name == "x" || o.name == "X" {
				cut = k
				break
			}
		}
		if cut < 0 {
			out.opts = append(out.opts, p.opts...)
			out.operands = append(out.operands, p.operands...)
			break
		}
		e := p.opts[cut]
		out.opts = append(out.opts, p.opts[:cut+1]...)
		for _, i := range p.operands {
			if i < e.index {
				out.operands = append(out.operands, i)
			}
		}
		switch {
		case e.valueIndex >= 0:
			j := e.valueIndex
			for j < len(args) && args[j] != ";" {
				j++
			}
			out.execs = append(out.execs, fdExec{opt: e, start: e.valueIndex, end: j})
			if j < len(args) {
				out.terms = append(out.terms, j)
			}
			start = j + 1
		case e.hasValue:
			out.execs = append(out.execs, fdExec{opt: e, start: -1})
			start = e.index + 1
		default:
			// -x as the last word: fd refuses it for want of a command.
			out.execs = append(out.execs, fdExec{opt: e, start: len(args), end: len(args)})
			start = len(args)
		}
	}
	return out
}

// fdOptValues returns what o's value may be to fd: a short option's attached
// value both as written and without the one leading "=" clap drops.
func fdOptValues(args []string, o parsedOpt) []string {
	if !o.hasValue {
		return nil
	}
	if o.valueIndex < 0 && !strings.HasPrefix(args[o.index], "--") && strings.HasPrefix(o.value, "=") {
		return []string{o.value, o.value[1:]}
	}
	return []string{o.value}
}

// fdAttachedCommand is the command an attached -xCMD or --exec=CMD runs,
// as clap reads it.
func fdAttachedCommand(args []string, o parsedOpt) string {
	v := fdOptValues(args, o)
	return v[len(v)-1]
}

// fdHasPlaceholder reports whether fd finds a placeholder in arg, by fd's
// own template parse (src/fmt): "{{" and "}}" are escaped braces, and a
// placeholder followed by "}" has that brace escaped instead. The patterns
// are matched at their earliest end, as fd's Aho-Corasick search does
// (no two of them can end at the same place).
func fdHasPlaceholder(arg string) bool {
	patterns := []string{"{{", "}}", "{}", "{/}", "{//}", "{.}", "{/.}"}
	rem := arg
	for {
		end, id := -1, -1
		for e := 1; e <= len(rem) && end < 0; e++ {
			for k, pat := range patterns {
				if strings.HasSuffix(rem[:e], pat) {
					end, id = e, k
					break
				}
			}
		}
		switch {
		case end < 0:
			return false
		case id <= 1: // an escaped brace
			rem = rem[end:]
		case !strings.HasPrefix(rem[end:], "}"):
			return true
		default:
			rem = rem[end+1:]
		}
	}
}

// fdCommandNeedsPlaceholder reports whether fd appends "{}" to a command
// with these words: when none holds a placeholder.
func fdCommandNeedsPlaceholder(words []string) bool {
	for _, w := range words {
		if fdHasPlaceholder(w) {
			return false
		}
	}
	return true
}

// fdFlag names an exec option for messages, as given.
func fdFlag(o parsedOpt) string {
	if o.long != "" {
		return "--" + o.long
	}
	return "-" + o.name
}

// validateFdArgs validates the commands fd -x and -X run as wrapped
// commands, with fd's placeholders as their replace strings: against the
// whitelist and their own validators, with no placeholder in a wrapper's
// words before its command or in the name of any command it runs, and with
// ssh, scp, and rsync held as under find -exec. A command without a
// placeholder is checked with the "{}" fd appends to it, so `fd -x env` is
// `env {}`, which runs each result.
//
// fd puts its results in the words after validation, so a result that
// starts with "-" becomes an option the command's argument validator never
// saw (a file named --to-command=id under `tar -xf a.tar {/}`). A result
// starts with the search path it was found under, or "./" (fd prefixes
// relative results when it runs a command), so {}, {.}, and {//} only start
// with "-" when that prefix is dropped (--strip-cwd-prefix), rewritten
// (--path-separator), or is itself a "-" (a search path such as -dir): then,
// and for the basenames {/} and {/.} always, a placeholder may not be in a
// word of a command with an argument validator (checkReplacedOptions), as
// for xargs's replace strings.
//
// -C/--base-directory with -x or -X is refused: fd runs the command from
// that directory, so a relative command (./build.sh) would be another file
// than the one the whitelist and allow entries resolved, as for env -C.
func validateFdArgs(s *Sandbox, args []*syntax.Word) error {
	vals := wordValues(args)
	p := parseFd(vals)
	if len(p.execs) == 0 {
		return nil
	}
	if p.has("C") {
		return fmt.Errorf("fd -C/--base-directory with %s is not allowed: fd runs the command from that directory, so it could be another file than the one checked; cd there first", fdFlag(p.execs[0].opt))
	}
	optReplace := []string{"{/}", "{/.}"}
	if !fdResultsKeepPrefix(p) {
		optReplace = fdPlaceholders
	}
	for _, e := range p.execs {
		flag := "fd " + fdFlag(e.opt)
		var sub []*syntax.Word
		if e.start < 0 {
			if cmd := fdAttachedCommand(vals, e.opt); cmd != "" {
				sub = []*syntax.Word{litWord(cmd)}
			}
		} else {
			sub = args[e.start:e.end]
		}
		if len(sub) == 0 {
			return fmt.Errorf("%s has no command to execute", flag)
		}
		if fdCommandNeedsPlaceholder(wordValues(sub)) {
			sub = append(sub[:len(sub):len(sub)], litWord("{}"))
		}
		if err := fdCheckCommandNames(flag, wordValues(sub)); err != nil {
			return err
		}
		if err := validateSubCommand(s, sub); err != nil {
			return fmt.Errorf("%s: %w", flag, err)
		}
		if err := walkReplaceStrings(s, flag, fdPlaceholders, optReplace, sub, 0); err != nil {
			return err
		}
		if err := validateSSHWrappedInput(s, flag, fdPlaceholders, sub); err != nil {
			return err
		}
	}
	return nil
}

// has reports whether one of fd's own options names was given.
func (p fdParsed) has(names ...string) bool {
	return parsedArgs{opts: p.opts}.has(names...)
}

// fdResultsKeepPrefix reports whether every result fd puts in a command
// starts with "./", "/", or a search path that does not start with "-":
// no option drops or rewrites that prefix, and every search path is
// literal and does not start with "-".
func fdResultsKeepPrefix(p fdParsed) bool {
	if p.has("strip-cwd-prefix", "path-separator") {
		return false
	}
	var roots []string
	for _, i := range p.operands[min(1, len(p.operands)):] {
		roots = append(roots, p.args[i])
	}
	for _, o := range p.opts {
		if o.name == "search-path" {
			roots = append(roots, fdOptValues(p.args, o)...)
		}
	}
	for _, r := range roots {
		if r == "" || strings.HasPrefix(r, "-") {
			return false
		}
	}
	return true
}

// fdCheckCommandNames refuses a placeholder in the name of the command fd
// runs, or of one a wrapper in it runs (env {/}): the program would be
// built from a file name fd finds, which no check sees, whatever the
// command mode (a planted ./perl past a deny list on perl).
func fdCheckCommandNames(flag string, lits []string) error {
	for len(lits) > 0 {
		if replaceIndex(lits[0], fdPlaceholders) >= 0 {
			return fmt.Errorf("%s: command name %q is built from the files fd finds, so the program it runs cannot be checked", flag, lits[0])
		}
		unwrap := lookupCommand(lits[0]).unwrap
		if unwrap == nil {
			return nil
		}
		lits = unwrap(lits)
	}
	return nil
}

// litWord is a word holding the literal text v.
func litWord(v string) *syntax.Word {
	return &syntax.Word{Parts: []syntax.WordPart{&syntax.Lit{Value: v}}}
}

// fdNonPathArgs leaves to the generic path check only the words that may
// be paths fd reads: the search paths (every operand after the pattern) and
// the values of -C, --ignore-file, and --search-path. The pattern, the
// other options' values, and the commands -x and -X run are not; the
// commands are checked by checkFdPaths instead, as invoked directly.
func fdNonPathArgs(args []string) map[int]bool {
	p := parseFd(args)
	skip := map[int]bool{}
	readWords := map[int]bool{}
	for _, o := range p.opts {
		if fdReadOptions[o.name] {
			readWords[o.index] = true
		}
	}
	for _, o := range p.opts {
		switch {
		case fdReadOptions[o.name] || !o.hasValue:
		case o.valueIndex >= 0:
			skip[o.valueIndex] = true
		case !readWords[o.index]:
			skip[o.index] = true // -E/foo, --format={//}, -xCMD
		}
	}
	for _, e := range p.execs {
		skip[e.opt.index] = true // -x, --exec=CMD
		for i := max(e.start, 0); i < e.end; i++ {
			skip[i] = true
		}
	}
	for _, i := range p.terms {
		skip[i] = true
	}
	if len(p.operands) > 0 {
		skip[p.operands[0]] = true
	}
	return skip
}

// checkFdPaths checks what fd reads that the generic pass does not see as
// fd sees it, and the commands -x and -X run. -C makes fd chdir before it
// reads anything, so the search paths, --ignore-file, and --search-path are
// resolved from it as well as from the working directory (every -C given,
// though fd keeps only the last). -C's own value, and --ignore-file's and
// --search-path's, are checked even when they do not look like paths. Each
// command is checked as if invoked directly, with the "{}" fd appends, so
// the paths in its words are held to the write set when it writes (cp {}
// DEST); the results fd puts in it are not, as under find -exec. -C with a
// command is refused by validateFdArgs; its paths are checked from every -C
// here all the same.
func checkFdPaths(args []string, workDir string, sets resolvedPathSets) error {
	p := parseFd(args)
	dirs := []string{workDir}
	for _, o := range p.opts {
		if o.name != "C" {
			continue
		}
		for _, v := range fdOptValues(args, o) {
			if v == "" {
				continue
			}
			if err := checkBoundary(v, v, workDir, false, sets.read); err != nil {
				return err
			}
			if !filepath.IsAbs(v) {
				v = filepath.Join(workDir, v)
			}
			dirs = append(dirs, v)
		}
	}
	for _, o := range p.opts {
		if o.name != "ignore-file" && o.name != "search-path" {
			continue
		}
		for _, v := range fdOptValues(args, o) {
			if v == "" {
				continue
			}
			for _, dir := range dirs {
				if err := checkBoundary(v, v, dir, false, sets.read); err != nil {
					return err
				}
			}
		}
	}
	if len(p.operands) > 1 {
		for _, i := range p.operands[1:] {
			if args[i] == "" {
				continue
			}
			for _, dir := range dirs[1:] {
				if err := checkBoundary(args[i], args[i], dir, false, sets.read); err != nil {
					return err
				}
			}
		}
	}
	for _, e := range p.execs {
		var sub []string
		if e.start < 0 {
			sub = []string{fdAttachedCommand(args, e.opt)}
		} else {
			sub = append([]string(nil), args[e.start:e.end]...)
		}
		if len(sub) == 0 || sub[0] == "" {
			continue // refused by validateFdArgs, or not literal yet
		}
		if fdCommandNeedsPlaceholder(sub) {
			sub = append(sub, "{}")
		}
		for _, dir := range dirs {
			if err := validateCommandPaths(sub[0], sub, dir, sets); err != nil {
				return err
			}
		}
	}
	return nil
}
