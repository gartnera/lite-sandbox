// Package shellword parses simple shell commands and decodes words without
// executing substitutions or expanding variables, globs, or tildes.
package shellword

import (
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Mode selects the syntax a caller can safely interpret.
type Mode int

const (
	// Config accepts only literal arguments for approval. Even an unquoted
	// {} or a backslash inside double quotes is rejected.
	Config Mode = iota
	// Hook recognizes installed POSIX command paths, including double-quoted
	// escapes emitted by syntax.Quote.
	Hook
	// Bash decodes escapes and flags patterns for runtime validation.
	Bash
)

// ParseConfig requires a complete simple command with literal arguments.
func ParseConfig(command string) ([]string, bool) {
	return parse(command, Config)
}

// HookPrefix reads only the executable and subcommand of a POSIX hook.
// It identifies existing settings entries and must not authorize execution.
func HookPrefix(command string) (string, string, bool) {
	words, ok := parse(command, Hook)
	if !ok {
		return "", "", false
	}
	return words[0], words[1], true
}

func parse(command string, mode Mode) ([]string, bool) {
	lang := syntax.LangBash
	if mode == Hook {
		lang = syntax.LangPOSIX
	}
	f, err := syntax.NewParser(syntax.Variant(lang)).Parse(strings.NewReader(command), "")
	if err != nil || len(f.Stmts) != 1 {
		return nil, false
	}
	st := f.Stmts[0]
	if mode == Config && (st.Negated || st.Background || st.Coprocess || len(st.Redirs) > 0) {
		return nil, false
	}
	call, ok := st.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Assigns) > 0 || len(call.Args) < 2 {
		return nil, false
	}
	args := call.Args
	if mode == Hook {
		args = args[:2]
	}
	words := make([]string, len(args))
	for i, w := range args {
		value, _, bad := Decode(w, mode)
		if bad != nil {
			return nil, false
		}
		words[i] = value
	}
	return words, true
}

// Decode removes quotes and returns the first unsupported part, if any.
// In Bash mode glob marks an unescaped pattern or brace expansion.
func Decode(w *syntax.Word, mode Mode) (value string, glob bool, bad syntax.WordPart) {
	var sb strings.Builder
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			if mode != Bash && strings.Contains(p.Value, "\\") {
				return "", glob, p
			}
			if mode == Config && strings.ContainsAny(p.Value, "*?[{") {
				return "", glob, p
			}
			v, pattern := unescapeUnquoted(p.Value)
			sb.WriteString(v)
			glob = glob || pattern
		case *syntax.SglQuoted:
			if p.Dollar {
				return "", glob, p
			}
			sb.WriteString(p.Value)
		case *syntax.DblQuoted:
			if mode == Bash && p.Dollar {
				return "", glob, p
			}
			for _, q := range p.Parts {
				lit, ok := q.(*syntax.Lit)
				if !ok || (mode == Config && strings.Contains(lit.Value, "\\")) {
					return "", glob, q
				}
				sb.WriteString(unescapeDoubleQuoted(lit.Value))
			}
		default:
			return "", glob, part
		}
	}
	return sb.String(), glob, nil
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
