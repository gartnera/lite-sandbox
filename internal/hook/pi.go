package hook

import (
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

// pi (the `pi` coding agent, @earendil-works/pi-coding-agent) has no hook
// protocol of its own. Its extensions see every tool call in a `tool_call`
// event and may block it, so lite-sandbox's pi extension forwards each call it
// governs to `lite-sandbox hook` as a PreToolUse event in Claude Code's shape,
// marked with pi_event, and acts on the decision: deny blocks the call, ask
// puts it to the user with a confirmation dialog. tool_input is pi's own
// arguments, already validated against the tool's schema by pi.
//
// pi's tool names are lowercase, like some of Grok Build's, so its events
// carry the marker and are decoded with pi's own vocabulary below.
const (
	// Shell tools. powershell is off by default; it runs PowerShell, not bash,
	// so it is always redirected rather than AST-checked.
	PiToolBash       = "bash"
	PiToolPowerShell = "powershell"

	// Read-family tools: each takes an optional `path` (read requires it).
	PiToolRead = "read"
	PiToolGrep = "grep"
	PiToolFind = "find"
	PiToolLs   = "ls"

	// Write-family tools: each takes a required `path`.
	PiToolWrite = "write"
	PiToolEdit  = "edit"
)

// PiEventToolCall is the pi_event value the extension sends with a tool call.
const PiEventToolCall = "tool_call"

var (
	piShellTools = []string{PiToolBash, PiToolPowerShell}
	piReadTools  = []string{PiToolRead, PiToolGrep, PiToolFind, PiToolLs}
	piWriteTools = []string{PiToolWrite, PiToolEdit}
)

// PiHookTools lists the built-in pi tools the extension forwards to the hook.
var PiHookTools = slices.Concat(piShellTools, piReadTools, piWriteTools)

var piToolInputFactories = map[string]func() ToolInput{}

func init() {
	for _, name := range piShellTools {
		piToolInputFactories[name] = func() ToolInput { return &PiShellInput{tool: name} }
	}
	for _, name := range piReadTools {
		piToolInputFactories[name] = func() ToolInput { return &PiPathInput{tool: name} }
	}
	for _, name := range piWriteTools {
		piToolInputFactories[name] = func() ToolInput { return &PiPathInput{tool: name, write: true} }
	}
}

// FromPi reports whether the event was sent by lite-sandbox's pi extension.
func (e *Event) FromPi() bool { return e.PiEvent != "" }

// IsShellTool reports whether the event's tool is a built-in shell tool of the
// agent that sent it (see the package-level IsShellTool for the other agents).
func (e *Event) IsShellTool() bool {
	switch {
	case e.FromPi():
		return slices.Contains(piShellTools, e.ToolName)
	case e.FromOpencode():
		return e.ToolName == OpencodeToolShell
	case e.FromAntigravity():
		return e.ToolName == AntigravityToolRunCommand
	}
	return IsShellTool(e.ToolName)
}

// PiShellInput is the argument shape of pi's bash and powershell tools:
// {command, timeout?}.
type PiShellInput struct {
	tool    string
	Command string
}

func (p *PiShellInput) Tool() string         { return p.tool }
func (p *PiShellInput) ShellCommand() string { return p.Command }
func (p *PiShellInput) Describe() string {
	return fmt.Sprintf("run shell command: %s", truncate(p.Command, 200))
}

func (p *PiShellInput) UnmarshalJSON(b []byte) error {
	f, err := exactFields(b)
	if err != nil {
		return err
	}
	return f.str("command", &p.Command)
}

// PiPathInput is the argument shape of pi's file tools, which all name their
// target `path`. Only the path is modeled. Keys are matched exactly, as
// JavaScript reads them.
type PiPathInput struct {
	tool  string
	write bool

	// Path is the target as the model wrote it; "" when the tool was called
	// without one (grep, find and ls then use the working directory).
	Path string
}

func (p *PiPathInput) Tool() string { return p.tool }

// Write reports whether the tool modifies the file.
func (p *PiPathInput) Write() bool { return p.write }

func (p *PiPathInput) UnmarshalJSON(b []byte) error {
	f, err := exactFields(b)
	if err != nil {
		return err
	}
	return f.str("path", &p.Path)
}

// Paths returns the paths to check against the sandbox boundary for a call
// made in cwd: the target as written and every other path pi may open for it
// (see PiModelPaths). A call without a path returns none.
func (p *PiPathInput) Paths(cwd string) []string {
	if p.Path == "" {
		return nil
	}
	out := []string{p.Path}
	for _, m := range PiModelPaths(p.Path, cwd, p.tool != PiToolWrite) {
		if m != p.Path {
			out = append(out, m)
		}
	}
	return out
}

// SpellingUnknown reports whether pi may open a file for the target that the
// hook can't name (see PiSpellingUnknown). write takes the path as written.
func (p *PiPathInput) SpellingUnknown() bool {
	return p.tool != PiToolWrite && PiSpellingUnknown(p.Path)
}

func (p *PiPathInput) Describe() string {
	verb := "read"
	if p.write {
		verb = "write"
	}
	return fmt.Sprintf("%s (%s): %s", p.tool, verb, p.Path)
}

// piUnicodeSpaces matches the space variants pi's file tools read as a plain
// space (UNICODE_SPACES in pi's core/tools/path-utils.ts).
var piUnicodeSpaces = regexp.MustCompile("[\u00A0\u2000-\u200A\u202F\u205F\u3000]")

// piDriveLetter matches a Windows drive letter in a file:// URL.
var piDriveLetter = regexp.MustCompile(`^[A-Za-z][:|]$`)

// piAMPM matches the space before AM or PM in a macOS screenshot's name.
var piAMPM = regexp.MustCompile(`(?i) (AM|PM)\.`)

// PiModelPaths returns the paths pi's file tools may open for a
// model-supplied one, relative ones to be resolved against cwd. It mirrors
// core/tools/path-utils.ts and utils/paths.ts in pi, whose version the hook
// doesn't know, so it covers both behaviors:
//
//   - pi 1.11 takes the path as written; before that, pi turned Unicode spaces
//     into plain ones and dropped one leading @ first. In both, a leading ~
//     then expands to the home directory, and a file:// URL becomes its path.
//     Without this, "~/.ssh/id_rsa" would be judged relative to the working
//     directory and pass, while pi opens the real file.
//   - A tool that needs an existing file (existing; every one but write) tries
//     other spellings when there is none by that name: those macOS gives file
//     names (see piSpellings) and, from 1.11, plain spaces for Unicode ones.
//     pi 1.11 varies the path as given, earlier versions the resolved one.
//     Only spellings that exist are returned: pi opens no other, and a
//     working directory whose own name has another spelling ("/home/o'brien")
//     would otherwise put every absolute path in it outside the boundary. For
//     the same reason one that is the same file as the path as written is
//     left out: APFS takes NFC and NFD names as one. The rest are returned
//     even when the path as written exists now, as it may not when pi looks.
//
// PiSpellingUnknown reports the paths whose spellings can't be computed here.
func PiModelPaths(p, cwd string, existing bool) []string {
	var out []string
	add := func(q string) {
		if !slices.Contains(out, q) {
			out = append(out, q)
		}
	}
	forms := []string{p, strings.TrimPrefix(piPlainSpaces(p), "@")}
	for _, form := range forms {
		add(piPlace(form))
	}
	if !existing {
		return out
	}

	resolve := func(q string) string {
		if filepath.IsAbs(q) {
			return filepath.Clean(q)
		}
		return filepath.Join(cwd, q)
	}
	var spellings []string
	for _, form := range forms {
		// The path as given; a URL's path is varied once decoded.
		given, place := form, piPlace
		if strings.HasPrefix(form, "file://") {
			given, place = piFileURLPath(form), func(q string) string { return q }
		}
		for _, q := range append(piSpellings(given), piSpellings(piPlainSpaces(given))...) {
			spellings = append(spellings, resolve(place(q)))
		}
		spellings = append(spellings, piSpellings(resolve(piPlace(form)))...)
	}
	var written []os.FileInfo
	for _, q := range out {
		if fi, err := os.Lstat(resolve(q)); err == nil {
			written = append(written, fi)
		}
	}
	for _, q := range spellings {
		fi, err := os.Lstat(q)
		if err == nil && !slices.ContainsFunc(written, func(w os.FileInfo) bool { return os.SameFile(w, fi) }) {
			add(q)
		}
	}
	return out
}

// PiSpellingUnknown reports whether p's NFD spelling may differ between Go and
// the JavaScript runtime pi runs in, so that the file pi opens can't be told:
// Go breaks up runs of more than 30 combining marks with U+034F, and the two
// may know different versions of Unicode, whose newer characters Go doesn't
// decompose. Real file names have neither.
func PiSpellingUnknown(p string) bool {
	const joiner = "\u034F"
	p = piPlace(p)
	if strings.Count(norm.NFD.String(p), joiner) != strings.Count(p, joiner) {
		return true
	}
	return strings.ContainsFunc(p, func(r rune) bool {
		return !unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S, unicode.Z,
			unicode.Cc, unicode.Cf, unicode.Co)
	})
}

// piPlainSpaces turns p's Unicode spaces into plain ones.
func piPlainSpaces(p string) string { return piUnicodeSpaces.ReplaceAllString(p, " ") }

// piPlace returns the path a spelling names: a leading ~ is expanded ("~user"
// is left alone), and a file:// URL becomes its path.
func piPlace(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return homePath(home, p[1:])
		}
	}
	if strings.HasPrefix(p, "file://") {
		return piFileURLPath(p)
	}
	return p
}

// piSpellings returns p and the spellings macOS gives file names a model types
// otherwise, which pi tries in turn (variants in pi's path-utils.ts): a narrow
// no-break space before AM/PM, decomposed (NFD) accents, and a curly
// apostrophe.
func piSpellings(p string) []string {
	curly := strings.NewReplacer("'", "\u2019")
	nfd := norm.NFD.String(p)
	return []string{p, piAMPM.ReplaceAllString(p, "\u202F$1."), nfd, curly.Replace(p), curly.Replace(nfd)}
}

// piFileURLPath returns the path pi opens for a file:// URL. pi parses it with
// Node's WHATWG URL parser, which net/url is stricter than and reads
// differently: tabs and newlines are dropped, trailing spaces and control
// characters trimmed, and a backslash separates like a slash. So
// "file:///project/\..\..\etc\passwd" is /etc/passwd. A malformed % escape is
// an error in Node, but Bun, which pi's release binaries run on, keeps it as
// written and decodes the others.
func piFileURLPath(u string) string {
	u = strings.TrimRightFunc(u, func(r rune) bool { return r <= ' ' })
	u = strings.NewReplacer("\t", "", "\n", "", "\r", "").Replace(u)
	u = strings.TrimPrefix(u, "file://")
	if i := strings.IndexAny(u, "?#"); i >= 0 {
		u = u[:i]
	}
	u = strings.ReplaceAll(u, `\`, "/")
	// Drop the host: Node accepts only an empty one or localhost. A drive
	// letter there starts the path instead, on every platform.
	if host, rest, _ := strings.Cut(u, "/"); !piDriveLetter.MatchString(host) {
		u = rest
	}

	// Dot segments are resolved before the path is decoded. An empty segment
	// counts as one a ".." removes, where filepath.Clean would merge it first,
	// and a leading drive letter is never removed.
	var segments []string
	for _, seg := range strings.Split(u, "/") {
		switch strings.ReplaceAll(strings.ToLower(seg), "%2e", ".") {
		case ".":
		case "..":
			if n := len(segments); n > 1 || n == 1 && !piDriveLetter.MatchString(segments[0]) {
				segments = segments[:len(segments)-1]
			}
		default:
			if len(segments) == 0 && piDriveLetter.MatchString(seg) {
				seg = seg[:1] + ":"
			}
			segments = append(segments, seg)
		}
	}
	return piPercentDecode("/" + strings.Join(segments, "/"))
}

// piPercentDecode decodes s's % escapes, keeping malformed ones as written.
func piPercentDecode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if c, err := hex.DecodeString(s[i+1 : i+3]); err == nil {
				b.WriteByte(c[0])
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
