package hook

import (
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"unicode"
)

// ClaudeModelPath mirrors how Claude Code cleans a file tool's path before
// resolving it against the working directory (its expandPath): the path is
// trimmed with JavaScript's String.prototype.trim, and a leading ~ or ~/
// expands to the home directory. Without this, "~/.aws/credentials" or
// " /etc/shadow" would be judged relative to the working directory and pass,
// while Claude Code opens the real file. A path that trims to nothing is
// returned as "": Claude Code resolves it to the working directory.
func ClaudeModelPath(p string) string {
	out := strings.TrimFunc(p, IsTrimmedByJS)
	if out == "~" {
		return claudeHomeDir()
	}
	if rest, ok := strings.CutPrefix(out, "~/"); ok {
		// Claude Code's expandPath normalizes the joined path, so its ".."
		// has one reading here.
		return filepath.Join(claudeHomeDir(), rest)
	}
	return out
}

// homePath is filepath.Join(home, rest) for the expansion of a ~ path (rest is
// what follows the ~), except that it keeps rest as written: Join would clean
// away a ".." in it, which after a symlink names the parent of the link's
// target, so the boundary checks (bash_sandboxed.ResolvedForms) would see
// only one of its readings. With no home, it is Join's result.
func homePath(home, rest string) string {
	if home == "" {
		return filepath.Join(home, rest)
	}
	if rest = strings.TrimPrefix(rest, string(filepath.Separator)); rest == "" {
		return home
	}
	return strings.TrimSuffix(home, string(filepath.Separator)) + string(filepath.Separator) + rest
}

// claudeHomeDir is the directory Claude Code expands ~ to: os.homedir() of
// the Bun runtime it is built on, which is $HOME when it is set and not
// empty, otherwise the user's passwd entry. (Node keeps an empty $HOME; Bun
// doesn't.) If neither is known, "~/x" is judged as the relative "x".
func claudeHomeDir() string {
	if home := os.Getenv("HOME"); home != "" {
		return home
	}
	if u, err := user.Current(); err == nil {
		return u.HomeDir
	}
	return ""
}

// IsTrimmedByJS reports whether JavaScript's String.prototype.trim strips r:
// white space (Unicode Zs, tab, vertical tab, form feed, and the byte order
// mark) and line terminators (LF, CR, U+2028, U+2029). That is Go's
// unicode.IsSpace plus U+FEFF, minus U+0085 (NEL), which JavaScript keeps.
func IsTrimmedByJS(r rune) bool {
	return r == '\uFEFF' || (unicode.IsSpace(r) && r != '\u0085')
}
