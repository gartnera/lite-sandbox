package bash_sandboxed

import (
	"fmt"
	"os"
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// shellWord is a word's value once the shell removes its quotes, and whether
// the shell expands it further (an unquoted glob or brace expansion), so its
// value is only known when the command runs.
type shellWord struct {
	val  string
	glob bool
}

// shellWordVals returns the values of ws.
func shellWordVals(ws []shellWord) []string {
	out := make([]string, len(ws))
	for i, w := range ws {
		out[i] = w.val
	}
	return out
}

// wordValues returns each word's value once quotes are removed (see
// literalWord), or "" for a word that is not literal text, whose value is
// only known after expansion; the runtime layer re-runs the validators on
// the expanded argv.
func wordValues(words []*syntax.Word) []string {
	out := make([]string, len(words))
	for i, w := range words {
		if v, bad := literalWord(w); bad == nil {
			out[i] = v.val
		}
	}
	return out
}

// wordLiteral returns the value of a word made only of literal text, quoted
// or not (see literalWord), and false for a word with an expansion in it.
func wordLiteral(w *syntax.Word) (string, bool) {
	v, bad := literalWord(w)
	return v.val, bad == nil
}

// literalWord returns w's value as the shell sees it once quotes are removed,
// for a word made only of literal text, quoted or not. Otherwise it returns
// the first part that is not: an expansion, or $'...' or $"..." quoting,
// which shells disagree on.
//
// A word with no position is an argument the runtime layer has already
// expanded (literalWords): its text is its value.
func literalWord(w *syntax.Word) (shellWord, syntax.WordPart) {
	var out shellWord
	if !w.Pos().IsValid() {
		out.val = w.Lit()
		return out, nil
	}
	var sb strings.Builder
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			v, glob := unescapeUnquoted(p.Value)
			sb.WriteString(v)
			out.glob = out.glob || glob
		case *syntax.SglQuoted:
			if p.Dollar {
				return out, p
			}
			sb.WriteString(p.Value)
		case *syntax.DblQuoted:
			if p.Dollar {
				return out, p
			}
			for _, dp := range p.Parts {
				lit, ok := dp.(*syntax.Lit)
				if !ok {
					return out, dp
				}
				sb.WriteString(unescapeDoubleQuoted(lit.Value))
			}
		default:
			return out, part
		}
	}
	out.val = sb.String()
	return out, nil
}

// unescapeUnquoted removes the backslashes of an unquoted word part and
// reports whether it has an unescaped glob character or brace expansion
// (a { other than find's {} placeholder).
func unescapeUnquoted(s string) (string, bool) {
	var sb strings.Builder
	glob := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' && i+1 < len(s) {
			i++
			if s[i] != '\n' {
				sb.WriteByte(s[i])
			}
			continue
		}
		switch c {
		case '*', '?', '[':
			glob = true
		case '{':
			if !strings.HasPrefix(s[i:], "{}") {
				glob = true
			}
		}
		sb.WriteByte(c)
	}
	return sb.String(), glob
}

// unescapeDoubleQuoted removes the backslashes that escape a character
// inside double quotes ($, `, ", \, and a newline).
func unescapeDoubleQuoted(s string) string {
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && strings.IndexByte("$`\"\\\n", s[i+1]) >= 0 {
			i++
			if s[i] != '\n' {
				sb.WriteByte(s[i])
			}
			continue
		}
		sb.WriteByte(s[i])
	}
	return sb.String()
}

// isExtGlob reports whether part, one literalWord returned as not literal
// text, is an extended glob (@(...), +(...), ...), which bash expands when
// extglob is on.
func isExtGlob(part syntax.WordPart) bool {
	_, ok := part.(*syntax.ExtGlob)
	return ok
}

// isDollarQuoted reports whether part, one literalWord returned as not
// literal text, is $'...' (ANSI-C) or $"..." (locale) quoting.
func isDollarQuoted(part syntax.WordPart) bool {
	switch p := part.(type) {
	case *syntax.SglQuoted:
		return p.Dollar
	case *syntax.DblQuoted:
		return p.Dollar
	}
	return false
}

// assignmentLike matches the start of a word bash reads as an assignment
// (a=, a+=, a[i]=), in which it also expands a ~ after the = or a : when the
// word is an argument (outside POSIX mode): `bash a=~/x` runs the file
// a=$HOME/x, and `bash a+=~+/x` the file a+=$PWD/x.
var assignmentLike = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\[[^]]*\])?\+?=`)

// tildePrefix returns the tilde prefix bash expands at the start of w (~,
// ~+, ~user, ...), up to its first unquoted /, and whether there is one:
// bash expands it only when none of it is quoted. It also reports an
// assignment-like word (a=~/x) with an unquoted ~, which bash expands after
// the = or a : when the word is an argument (outside POSIX mode), as
// assign. A word the runtime has already expanded (no position, see
// literalWords) has none.
func tildePrefix(w *syntax.Word) (prefix string, ok, assign bool) {
	if !w.Pos().IsValid() || len(w.Parts) == 0 {
		return "", false, false
	}
	first, _ := w.Parts[0].(*syntax.Lit)
	if first == nil {
		return "", false, false
	}
	if strings.HasPrefix(first.Value, "~") {
		prefix, _, slash := strings.Cut(first.Value, "/")
		if (slash || len(w.Parts) == 1) && !strings.Contains(prefix, `\`) {
			return prefix, true, false
		}
	}
	if assignmentLike.MatchString(first.Value) {
		for _, part := range w.Parts {
			if lit, ok := part.(*syntax.Lit); ok && strings.Contains(lit.Value, "~") {
				return "", false, true
			}
		}
	}
	return "", false, false
}

// hasTildeExpansion reports whether bash expands a ~ in w (see tildePrefix).
func hasTildeExpansion(w *syntax.Word) bool {
	_, ok, assign := tildePrefix(w)
	return ok || assign
}

// scriptFilePath returns the file a script file's word w names, given its
// value val (see literalWord): val with the tilde prefix the shell expands
// replaced. ~ and ~/... are $HOME's; ~+ and ~+/... are $PWD's, returned
// relative (./...) for the caller to resolve against the working directory.
// It refuses a tilde whose value the static check doesn't know (~-, ~user,
// ~N, one in an assignment-like word), which would otherwise be read as a
// relative path, not found, and let the script run unchecked. Like a
// relative path, it is resolved from the environment the command line
// starts in, before any HOME= or cd on it.
func scriptFilePath(w *syntax.Word, val string) (string, error) {
	prefix, ok, assign := tildePrefix(w)
	if !ok && !assign {
		return val, nil
	}
	if dir, known := tildeDir(prefix); ok && known {
		return dir + val[len(prefix):], nil
	}
	return "", fmt.Errorf("script %q: the shell expands its ~ to a path the static check does not know; write the path out", wordText(w))
}

// tildeDir returns the directory the static check reads a tilde prefix as:
// $HOME for ~, and "." (the working directory, for the caller to resolve)
// for ~+. Any other prefix (~-, ~user, ~N), or ~ with no $HOME, is unknown.
func tildeDir(prefix string) (string, bool) {
	switch prefix {
	case "~":
		home, err := os.UserHomeDir()
		return home, err == nil && home != ""
	case "~+":
		return ".", true
	}
	return "", false
}

// staticPathValue returns w's value as the static path checks read it: its
// value once quotes are removed (literalWord), so `cat "/etc/passwd"` is
// checked like `cat /etc/passwd`, with the tilde prefix bash expands at its
// start read as tildeDir does, so `cat ~/x` is checked as $HOME/x. For an
// argument (arg), it also expands the tildes bash expands after the = or a
// : of an assignment-like word (`dd if=~/x`). A redirection's target is left
// as written there: bash expands those too, but the result still starts
// with the name= and so stays a relative path. A word that is not literal text returns "", known,
// for the runtime check to see expanded. known is false for a tilde whose
// directory the static check does not know (~-, ~user, or one in an
// assignment-like word with quoting or escapes): its value is only known
// when the shell runs it.
func staticPathValue(w *syntax.Word, arg bool) (val string, known bool) {
	v, bad := literalWord(w)
	if bad != nil {
		return "", true
	}
	prefix, ok, assign := tildePrefix(w)
	switch {
	case ok:
		dir, known := tildeDir(prefix)
		if !known {
			return "", false
		}
		return dir + v.val[len(prefix):], true
	case assign && arg:
		// Only a single unquoted, unescaped part is read here: a quote or
		// backslash in the word decides which of its tildes bash expands.
		if len(w.Parts) != 1 || strings.Contains(w.Lit(), `\`) {
			return "", false
		}
		end := assignmentLike.FindStringIndex(v.val)[1]
		segs := strings.Split(v.val[end:], ":")
		for i, seg := range segs {
			if !strings.HasPrefix(seg, "~") {
				continue
			}
			prefix, _, _ := strings.Cut(seg, "/")
			dir, known := tildeDir(prefix)
			if !known {
				return "", false
			}
			segs[i] = dir + seg[len(prefix):]
		}
		return v.val[:end] + strings.Join(segs, ":"), true
	}
	return v.val, true
}
