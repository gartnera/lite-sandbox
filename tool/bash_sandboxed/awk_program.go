package bash_sandboxed

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"

	"github.com/benhoyt/goawk/lexer"
	"github.com/benhoyt/goawk/parser"
)

// checkAwkProgram refuses an awk program that could make goawk open a file
// outside the read set. goawk opens two kinds of files itself, by name and
// relative to the lite-sandbox process's directory, with no hook to check
// them (its NoFileReads would refuse operands too):
//
//   - getline < FILE (and getline VAR < FILE): FILE must be a string literal,
//     "-" (the command's stdin) or an absolute path in the read set. A name
//     computed at runtime (a variable, ARGV[1], a concatenation) can't be
//     checked here and is refused; pass such a file as an operand instead.
//     A relative literal is refused too, since goawk would resolve it from
//     the process's directory, not the shell's.
//   - the input files named in ARGV: the operands are path-checked before
//     awk runs, so the program may read ARGV but not write it (assignment,
//     ++/--, getline into it, sub/gsub on it, split into it, or passing it to
//     a function, which could write it through its array parameter).
//     Deleting entries or changing ARGC only drops or skips checked names.
//
// goawk's AST lives in an internal package, so it is walked by reflection,
// matching node types by name.
func checkAwkProgram(prog *parser.Program, dir string, readAllowed []resolvedAllowedPath) error {
	c := awkProgramChecker{dir: dir, readAllowed: readAllowed}
	for _, v := range []any{prog.Begin, prog.Actions, prog.End, prog.Functions} {
		c.walk(reflect.ValueOf(v))
		if c.err != nil {
			return c.err
		}
	}
	return nil
}

type awkProgramChecker struct {
	dir         string
	readAllowed []resolvedAllowedPath
	err         error
}

func (c *awkProgramChecker) walk(v reflect.Value) {
	if c.err != nil {
		return
	}
	switch v.Kind() {
	case reflect.Interface, reflect.Pointer:
		if !v.IsNil() {
			c.walk(v.Elem())
		}
	case reflect.Slice:
		for i := 0; i < v.Len(); i++ {
			c.walk(v.Index(i))
		}
	case reflect.Struct:
		if c.err = c.checkNode(v); c.err != nil {
			return
		}
		for i := 0; i < v.NumField(); i++ {
			c.walk(v.Field(i))
		}
	}
}

// checkNode checks one AST node (a struct value).
func (c *awkProgramChecker) checkNode(v reflect.Value) error {
	if v.Type().PkgPath() != awkASTPkg {
		return nil
	}
	switch v.Type().Name() {
	case "GetlineExpr":
		if isAwkARGVElem(v.FieldByName("Target")) {
			return errAwkARGVWrite
		}
		if file := v.FieldByName("File"); !file.IsNil() {
			return c.checkGetlineFile(file)
		}
	case "AssignExpr", "AugAssignExpr":
		if isAwkARGVElem(v.FieldByName("Left")) {
			return errAwkARGVWrite
		}
	case "IncrExpr":
		if isAwkARGVElem(v.FieldByName("Expr")) {
			return errAwkARGVWrite
		}
	case "CallExpr":
		args := v.FieldByName("Args")
		switch lexer.Token(v.FieldByName("Func").Int()) {
		case lexer.F_SUB, lexer.F_GSUB:
			if args.Len() == 3 && isAwkARGVElem(args.Index(2)) {
				return errAwkARGVWrite
			}
		case lexer.F_SPLIT:
			if args.Len() >= 2 && isAwkARGVArray(args.Index(1)) {
				return errAwkARGVWrite
			}
		}
	case "UserCallExpr":
		args := v.FieldByName("Args")
		for i := 0; i < args.Len(); i++ {
			if isAwkARGVArray(args.Index(i)) {
				return errAwkARGVWrite
			}
		}
	}
	return nil
}

// awkASTPkg is the package of goawk's AST node types.
const awkASTPkg = "github.com/benhoyt/goawk/internal/ast"

var errAwkARGVWrite = fmt.Errorf("a program that writes ARGV is not supported in the sandbox, since awk opens the files ARGV names; pass the files as operands instead")

// checkGetlineFile checks the FILE of getline < FILE.
func (c *awkProgramChecker) checkGetlineFile(file reflect.Value) error {
	e := unwrapAwkGrouping(file)
	if !e.IsValid() || e.Type().Name() != "StrExpr" || e.FieldByName("Regex").Bool() {
		return fmt.Errorf("getline < FILE needs FILE to be a string literal in the sandbox, since a name computed at runtime can't be path-checked; pass the file as an operand instead")
	}
	path := e.FieldByName("Value").String()
	if path == "-" {
		return nil // the command's stdin
	}
	if !filepath.IsAbs(path) {
		return fmt.Errorf("getline < %q: use an absolute path (e.g. \"$PWD/%s\") or pass the file as an operand, since awk would resolve a relative one from the sandbox server's directory", path, path)
	}
	return checkAwkReadPath(path, path, c.dir, c.readAllowed)
}

// checkAwkReadPath checks a file awk opens in the lite-sandbox process (a
// getline file, an operand, the -f program; path is absolute, orig as
// written): it must resolve into the read set. It is stricter than the
// argument check (checkBoundary), which in-process awk would otherwise rely
// on: a bare name (a symlink out of the project) is resolved too; a path that
// doesn't exist is refused outside the read set, since goawk opens it later,
// by which time it could, and /proc/self/fd/0 of a pipe resolves to one; and
// a standard-stream name is refused, since it would be the server's own
// stream (the MCP transport for a stdio server), not the command's.
func checkAwkReadPath(orig, path, dir string, readAllowed []resolvedAllowedPath) error {
	if _, ok := stdStreamFDs[filepath.Clean(path)]; ok {
		return fmt.Errorf("%q is not supported by awk in the sandbox; use \"-\" for stdin", orig)
	}
	// goawk opens the path as written, so the kernel applies a ".." after a
	// symlink to the link's target: check that reading as well as the
	// cleaned one (ResolvedForms).
	for _, resolved := range ResolvedForms(path, dir) {
		if resolved == os.DevNull {
			continue
		}
		if !isUnderResolvedAllowedPaths(resolved, readAllowed) {
			return tagRule(rulePathBoundary, resolved, newBoundaryError("path", orig, path, dir, resolved, false))
		}
		if isGitInternalPath(resolved) {
			return tagRule(rulePathBoundary, resolved, fmt.Errorf("path %q accesses .git directory which is not allowed", orig))
		}
	}
	return nil
}

// unwrapAwkGrouping returns the struct an Expr interface or pointer holds,
// looking through parentheses (GroupingExpr), or an invalid Value for nil.
func unwrapAwkGrouping(v reflect.Value) reflect.Value {
	for v.IsValid() && (v.Kind() == reflect.Interface || v.Kind() == reflect.Pointer) {
		if v.IsNil() {
			return reflect.Value{}
		}
		v = v.Elem()
		if v.Kind() == reflect.Struct && v.Type().Name() == "GroupingExpr" {
			v = v.FieldByName("Expr")
		}
	}
	return v
}

// isAwkARGVElem reports whether expr is ARGV[...].
func isAwkARGVElem(expr reflect.Value) bool {
	e := unwrapAwkGrouping(expr)
	return e.IsValid() && e.Type().Name() == "IndexExpr" && e.FieldByName("Array").String() == "ARGV"
}

// isAwkARGVArray reports whether expr is the bare array name ARGV (an array
// argument to split or a user function).
func isAwkARGVArray(expr reflect.Value) bool {
	e := unwrapAwkGrouping(expr)
	return e.IsValid() && e.Type().Name() == "VarExpr" && e.FieldByName("Name").String() == "ARGV"
}
