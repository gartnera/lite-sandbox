package bash_sandboxed

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	goawkinterp "github.com/benhoyt/goawk/interp"
	"github.com/benhoyt/goawk/parser"
	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/interp"
	"mvdan.cc/sh/v3/syntax"
)

// validateAwkArgs validates awk command arguments at the AST level.
// The most significant restrictions are enforced at execution time via goawk:
//   - system() calls and pipe-based getline/print are blocked (NoExec)
//   - file writes via print > file are blocked (NoFileWrites)
//   - getline < FILE only reads a literal path inside the read set, and the
//     program can't rewrite ARGV (checkAwkProgram)
//
// The -f script file and input file arguments are path-checked by the
// standard validatePaths and CallHandler mechanisms, and again by
// executeAwk, which holds them to the read set more strictly since awk opens
// them in process (checkAwkReadPath).
func validateAwkArgs(s *Sandbox, args []*syntax.Word) error {
	i := 1 // skip command name
	for i < len(args) {
		lit := args[i].Lit()
		switch {
		case lit == "-f", lit == "-v", lit == "-F":
			i += 2 // flag + value
		case lit == "--":
			return nil
		case lit == "-":
			i++ // stdin as an input file
		case strings.HasPrefix(lit, "-f"), strings.HasPrefix(lit, "-v"), strings.HasPrefix(lit, "-F"):
			i++
		case strings.HasPrefix(lit, "-"):
			return fmt.Errorf("awk flag %q is not supported in the sandbox", lit)
		default:
			// Inline program or file argument — allowed.
			i++
		}
	}
	return nil
}

// executeAwk runs an awk command via goawk with unsafe features disabled.
// It is awk's commandSpec.run, called from the ExecHandler (execArgv).
//
// Disabled features (enforced by goawk):
//   - system() function and command pipes (NoExec)
//   - Writing to files via print > / print >> (NoFileWrites)
//
// goawk opens the files getline reads and the files named in ARGV itself,
// with no hook to check them, so checkAwkProgram refuses a program that
// could make it open a file outside the read set (see there).
//
// Input file arguments and the -f program file are path-checked by the
// CallHandler before this function is called, and again here, more strictly,
// since they are opened in this process (checkAwkReadPath).
func executeAwk(ctx context.Context, s *Sandbox, args []string, readAllowed []resolvedAllowedPath) error {
	hc := interp.HandlerCtx(ctx)

	var progSrc []byte
	var awkArgs []string // input files / var=value items for ARGV[1..]
	var vars []string    // -v name=value global assignments
	var progFile string  // -f file (its contents are read once checked)

	i := 1
	for i < len(args) {
		arg := args[i]
		switch {
		case arg == "-f":
			i++
			if i >= len(args) {
				return fmt.Errorf("awk: -f requires a filename argument")
			}
			progFile = args[i]
			progSrc = []byte{}

		case strings.HasPrefix(arg, "-f"):
			progFile = arg[2:]
			progSrc = []byte{}

		case arg == "-v":
			i++
			if i >= len(args) {
				return fmt.Errorf("awk: -v requires a var=value argument")
			}
			vars = appendVar(vars, args[i])

		case strings.HasPrefix(arg, "-v"):
			vars = appendVar(vars, arg[2:])

		case arg == "-F":
			i++
			if i >= len(args) {
				return fmt.Errorf("awk: -F requires a field separator argument")
			}
			vars = appendVar(vars, "FS="+args[i])

		case strings.HasPrefix(arg, "-F"):
			vars = appendVar(vars, "FS="+arg[2:])

		case arg == "--":
			// Everything after -- is a file arg (or inline program if not yet seen).
			i++
			if progSrc == nil && i < len(args) {
				progSrc = []byte(args[i])
				i++
			}
			for ; i < len(args); i++ {
				awkArgs = append(awkArgs, awkOperand(args[i], hc.Dir))
			}
			i = len(args) // exit loop

		default:
			if progSrc == nil {
				progSrc = []byte(arg)
			} else {
				awkArgs = append(awkArgs, awkOperand(arg, hc.Dir))
			}
		}
		i++
	}

	if progSrc == nil {
		return fmt.Errorf("awk: no program specified")
	}

	// goawk opens the operands, and we read the -f file, from this process,
	// so the OS sandbox doesn't confine them: hold them to the read set
	// here, more strictly than the argument check (see checkAwkReadPath).
	var toCheck []string
	if progFile != "" {
		toCheck = append(toCheck, progFile)
	}
	for _, a := range awkArgs {
		if a != "" && a != "-" && !awkVarOperand.MatchString(a) {
			toCheck = append(toCheck, a)
		}
	}
	for _, f := range toCheck {
		if err := s.report(ctx, layerRuntime, rulePathBoundary, checkAwkReadPath(f, absPath(f, hc.Dir), hc.Dir, readAllowed)); err != nil {
			return fmt.Errorf("awk: %w", err)
		}
	}
	if progFile != "" {
		data, err := readAwkFile(progFile, hc.Dir)
		if err != nil {
			return fmt.Errorf("awk: %w", err)
		}
		progSrc = data
	}

	prog, err := parser.ParseProgram(progSrc, nil)
	if err != nil {
		return fmt.Errorf("awk: %w", err)
	}
	if err := s.report(ctx, layerRuntime, rulePathBoundary, checkAwkProgram(prog, hc.Dir, readAllowed)); err != nil {
		return fmt.Errorf("awk: %w", err)
	}

	// goawk reads os.Stdin when Stdin is nil, which here is the server's
	// own (the MCP transport for a stdio server), and closes its input when
	// done, which would close a stdin the command shares with the rest of
	// its pipeline or group. Give it the command's stdin, or nothing, behind
	// a reader it can't close.
	var stdin io.Reader = strings.NewReader("")
	if hc.Stdin != nil {
		stdin = struct{ io.Reader }{hc.Stdin}
	}
	status, err := goawkinterp.ExecProgram(prog, &goawkinterp.Config{
		Stdin: stdin,
		// ENVIRON holds what an external command would inherit: the shell's
		// exported variables, not the server's unfiltered environment
		// (goawk's default).
		Environ: awkEnviron(hc.Env),
		Output:  hc.Stdout,
		Error:   hc.Stderr,
		Argv0:   "awk",
		Args:    awkArgs,
		Vars:    vars,
		// Block system() and all command pipes (cmd | getline, print | cmd).
		NoExec: true,
		// Block awk-level file writes (print > file, print >> file).
		// Users can use shell output redirections instead.
		NoFileWrites: true,
	})
	if err != nil {
		return fmt.Errorf("awk: %w", err)
	}
	if status != 0 {
		return interp.ExitStatus(status)
	}
	return nil
}

// readAwkFile reads an awk program from a file, resolving relative paths
// against dir.
func readAwkFile(path, dir string) ([]byte, error) {
	path = absPath(path, dir)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot open %s: %w", path, err)
	}
	return data, nil
}

// awkEnviron returns env's exported variables in goawk's interleaved
// ["name", "value", ...] form.
func awkEnviron(env expand.Environ) []string {
	environ := []string{}
	env.Each(func(name string, vr expand.Variable) bool {
		if vr.Exported && vr.IsSet() {
			environ = append(environ, name, vr.String())
		}
		return true
	})
	return environ
}

// awkVarOperand matches an operand awk reads as a var=value assignment
// rather than a file name (goawk's varRegex).
var awkVarOperand = regexp.MustCompile(`^[_a-zA-Z][_a-zA-Z0-9]*=`)

// awkOperand makes a file operand absolute, since goawk opens it relative to
// the lite-sandbox process's directory rather than the shell's. "-" (stdin)
// and var=value assignments are not files and are passed unchanged.
func awkOperand(arg, dir string) string {
	if arg == "-" || arg == "" || awkVarOperand.MatchString(arg) {
		return arg
	}
	return absPath(arg, dir)
}

// absPath returns path unchanged if it is already absolute, otherwise
// joins it with dir to produce an absolute path.
func absPath(path, dir string) string {
	if filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(dir, path)
}

// appendVar appends a "name=value" string to vars in goawk's interleaved
// format: ["name", "value", ...].
func appendVar(vars []string, assignment string) []string {
	name, value, ok := strings.Cut(assignment, "=")
	if !ok {
		// Not a valid assignment; pass as-is and let goawk report the error.
		return append(vars, assignment, "")
	}
	return append(vars, name, value)
}
