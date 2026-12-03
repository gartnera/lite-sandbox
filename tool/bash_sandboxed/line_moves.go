package bash_sandboxed

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"

	"mvdan.cc/sh/v3/syntax"
)

// lineMove is what a command line may change before one of its scripts runs,
// so that the static check, which resolves a script path against the working
// directory and $HOME the line starts with, would read another file than the
// shell runs (#221).
type lineMove uint8

const (
	// movesDir: the working directory (cd, pushd, popd), or $PWD, which ~+
	// expands to.
	movesDir lineMove = 1 << iota
	// movesHome: $HOME, which ~ expands to.
	movesHome
)

type lineMoveKey struct{}

// withLineMoves marks ctx as validating a script that runs after its caller
// may have made the changes m, which it inherits (a script's own process
// starts in its caller's directory, with its caller's environment).
func withLineMoves(ctx context.Context, m lineMove) context.Context {
	if m == 0 {
		return ctx
	}
	return context.WithValue(ctx, lineMoveKey{}, lineMovesFrom(ctx)|m)
}

// lineMovesFrom returns the changes ctx is marked with (withLineMoves).
func lineMovesFrom(ctx context.Context) lineMove {
	m, _ := ctx.Value(lineMoveKey{}).(lineMove)
	return m
}

// homeOrPWDName matches text that may name HOME or PWD as a variable being
// set: HOME=x, HOME+=x, HOME[0]=x, and a bare name as read, unset, printf
// -v, for, or declare -n r=HOME take it. It errs toward matching (echo
// PWD=x, --grep=HOME), which only costs refusing a relative or ~ script path on the same line.
var homeOrPWDName = regexp.MustCompile(`(^|[^A-Za-z0-9_]|-v)(HOME|PWD)(\+?=|\[|$)`)

// nameMoves returns the change setting a variable whose name text matches
// homeOrPWDName makes.
func nameMoves(text string) lineMove {
	var m lineMove
	for _, sub := range homeOrPWDName.FindAllStringSubmatch(text, -1) {
		if sub[2] == "HOME" {
			m |= movesHome
		} else {
			m |= movesDir
		}
	}
	return m
}

// lineMovesIn reports which of the working directory and $HOME the shell
// running n may change, anywhere in it: since a loop or a function declared
// earlier can run a command again after a later cd, where in n the change is
// does not matter. It sees a cd, pushd, or popd (also as builtin cd, or in a
// literal eval script or a sourced file, which run in the same shell), and
// text naming HOME or PWD as set (HOME=x, export HOME=x, read HOME,
// ${HOME:=x}, ((PWD=1))). A cd whose one argument is an absolute path that
// is workDir itself (also after --) changes nothing. A sourced file it cannot read is taken
// to change both, and one that does not exist yet nothing. A command or variable name known only at runtime ($c sub)
// is not seen, a limitation the static check documents.
func (s *Sandbox) lineMovesIn(n syntax.Node, workDir string, depth int) lineMove {
	const all = movesDir | movesHome
	if depth >= maxBashDepth {
		return all
	}
	var m lineMove
	params := map[*syntax.Lit]bool{}
	syntax.Walk(n, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.ParamExp:
			// $HOME reads HOME; ${HOME:=x} sets it.
			if n.Param != nil {
				params[n.Param] = true
				if n.Exp != nil && (n.Exp.Op == syntax.AssignUnset || n.Exp.Op == syntax.AssignUnsetOrNull) {
					m |= nameMoves(n.Param.Value)
				}
			}
		case *syntax.Lit:
			if !params[n] {
				m |= nameMoves(n.Value)
			}
		case *syntax.SglQuoted:
			m |= nameMoves(n.Value)
		case *syntax.Word:
			if v, ok := staticWordValue(n); ok {
				m |= nameMoves(v)
			}
		case *syntax.CallExpr:
			m |= s.callMoves(n, workDir, depth)
		}
		return m != all
	})
	return m
}

// callMoves is lineMovesIn for the command ce runs.
func (s *Sandbox) callMoves(ce *syntax.CallExpr, workDir string, depth int) lineMove {
	args := staticInvokedBuiltin(ce.Args)
	if len(args) == 0 {
		return 0
	}
	name, ok := staticWordValue(args[0])
	if !ok {
		return 0
	}
	switch {
	case name == "cd":
		if len(args) == 3 && args[1].Lit() == "--" {
			args = []*syntax.Word{args[0], args[2]}
		}
		if len(args) == 2 && workDir != "" {
			if dir, ok := staticWordValue(args[1]); ok && filepath.IsAbs(dir) && filepath.Clean(dir) == filepath.Clean(workDir) {
				return 0
			}
		}
		return movesDir
	case name == "pushd" || name == "popd":
		return movesDir
	case lookupCommand(name).evalsArgs:
		script, ok, _ := evalScript(context.Background(), args)
		if !ok {
			return 0
		}
		f, err := ParseBash(script)
		if err != nil {
			return 0 // the static check refuses it
		}
		return s.lineMovesIn(f, workDir, depth+1)
	case lookupCommand(name).sourcesScript:
		path, inline, err := scriptOperand(args)
		if err != nil || inline || path == "" {
			return 0 // refused, or known only at runtime
		}
		data, err := os.ReadFile(absPath(path, workDir))
		if errors.Is(err, fs.ErrNotExist) {
			// Like a missing script, which the check also fails open on:
			// one written earlier on the line is not seen.
			return 0
		}
		if err != nil {
			return movesDir | movesHome
		}
		f, err := ParseBash(stripShebang(string(data)))
		if err != nil {
			return movesDir | movesHome
		}
		return s.lineMovesIn(f, workDir, depth+1)
	}
	return 0
}

// movedScriptPath reports whether the file script names, from its word w,
// depends on what ctx says its line may have changed before it runs (see
// withLineMoves): a relative or ~+ path on the working directory, a ~ path on
// $HOME. An absolute path written out never does.
func movedScriptPath(ctx context.Context, w *syntax.Word, script string) error {
	moves := lineMovesFrom(ctx)
	if moves == 0 {
		return nil
	}
	var need lineMove
	what := "the working directory"
	switch prefix, tilde, _ := tildePrefix(w); {
	case tilde && prefix == "~":
		need, what = movesHome, "$HOME"
	case !filepath.IsAbs(script):
		need = movesDir
	}
	if moves&need == 0 {
		return nil
	}
	return fmt.Errorf("script %q: the command line changes %s before it runs (cd, HOME=, ...), so the static check cannot tell which file it is; write its absolute path out", wordText(w), what)
}
