package hook

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"unicode"
)

// Grok Build (xAI's `grok` CLI) speaks a Claude-compatible PreToolUse protocol:
// its stdin envelope carries snake_case aliases (tool_name, tool_input, cwd,
// hook_event_name = "PreToolUse") next to its own camelCase keys, and it reads
// the same hookSpecificOutput.permissionDecision document back. What differs is
// the tool vocabulary: tool_input is the model's raw arguments for Grok's own
// tools, whose names and argument keys depend on the toolset the model runs
// with (the default grok_build set, the hashline variant, and the codex- and
// opencode-shaped sets Grok also ships). The names below cover all of them.
const (
	// Shell tools. monitor runs a command and streams its output as events, so
	// it executes arbitrary shell just like run_terminal_command.
	GrokToolRunTerminalCommand = "run_terminal_command"
	GrokToolRunTerminalCmd     = "run_terminal_cmd"
	GrokToolBash               = "bash" // opencode toolset
	GrokToolMonitor            = "monitor"
	GrokToolShell              = "Shell" // daemon route, Cursor preset

	// Read-family tools.
	GrokToolReadFile     = "read_file"
	GrokToolHashlineRead = "hashline_read"
	GrokToolRead         = "read" // opencode toolset
	GrokToolGrep         = "grep"
	GrokToolHashlineGrep = "hashline_grep"
	GrokToolGrepFiles    = "grep_files" // codex toolset
	GrokToolListDir      = "list_dir"
	GrokToolGlob         = "glob" // opencode toolset

	// Write-family tools. apply_patch (codex toolset) is shared with Codex CLI
	// and modeled by ApplyPatchInput.
	GrokToolSearchReplace = "search_replace"
	GrokToolHashlineEdit  = "hashline_edit"
	GrokToolEdit          = "edit"  // opencode toolset
	GrokToolWrite         = "write" // opencode toolset

	// Daemon-route (--leader, features.shared_daemon) and Cursor-preset
	// (agent_type = "cursor") names. Delete has no internal name: its hook
	// events carry "Delete" on every route. StrReplace and EditNotebook name
	// the edit tool, whose daemon events usually say search_replace, but a
	// hook may still see these names.
	GrokToolDelete       = "Delete"
	GrokToolStrReplace   = "StrReplace"
	GrokToolEditNotebook = "EditNotebook"

	// Media tools. Their image references may be local file paths, which Grok
	// reads and uploads to xAI's image and video APIs — a read like any other.
	GrokToolImageEdit        = "image_edit"
	GrokToolImageToVideo     = "image_to_video"
	GrokToolReferenceToVideo = "reference_to_video"
)

// grokShellTools, grokReadTools and grokWriteTools classify the Grok tool
// names above. None collides with a Claude Code tool name (Claude's are
// capitalized), so they can share the one factory table.
var (
	grokShellTools = []string{GrokToolRunTerminalCommand, GrokToolRunTerminalCmd, GrokToolBash, GrokToolMonitor, GrokToolShell}
	grokReadTools  = []string{
		GrokToolReadFile, GrokToolHashlineRead, GrokToolRead,
		GrokToolGrep, GrokToolHashlineGrep, GrokToolGrepFiles,
		GrokToolListDir, GrokToolGlob,
	}
	grokWriteTools = []string{
		GrokToolSearchReplace, GrokToolHashlineEdit, GrokToolEdit, GrokToolWrite,
		GrokToolDelete, GrokToolStrReplace, GrokToolEditNotebook,
	}
	grokMediaTools = []string{GrokToolImageEdit, GrokToolImageToVideo, GrokToolReferenceToVideo}
)

// GrokHookMatcher is the PreToolUse matcher lite-sandbox registers with Grok
// Build: every shell and filesystem tool above. A plain `|`-list is an exact
// match in Grok (not a regex), so e.g. "read" does not also fire on read_file.
var GrokHookMatcher = strings.Join(
	slices.Concat(grokShellTools, grokReadTools, grokWriteTools, grokMediaTools, []string{ToolApplyPatch},
		[]string{ToolRead, ToolWrite}),
	"|",
)

// grokToolInputFactories decode the tools whose Grok name is also a Claude
// Code tool name. Under Grok's Cursor preset, Read and Write reach hooks with
// the file in "path" (Write's text in "contents"), which Claude's ReadInput
// and WriteInput would decode as no path at all. A Grok event never carries
// Claude's argument shapes, and PathToolInput reads Claude's file_path too.
var grokToolInputFactories = map[string]func() ToolInput{
	ToolRead:  func() ToolInput { return &PathToolInput{tool: ToolRead} },
	ToolWrite: func() ToolInput { return &PathToolInput{tool: ToolWrite, write: true} },
}

func init() {
	for _, name := range grokShellTools {
		toolInputFactories[name] = func() ToolInput { return &GrokShellInput{tool: name} }
	}
	for _, name := range grokReadTools {
		toolInputFactories[name] = func() ToolInput { return &PathToolInput{tool: name} }
	}
	for _, name := range grokWriteTools {
		toolInputFactories[name] = func() ToolInput { return &PathToolInput{tool: name, write: true} }
	}
	for _, name := range grokMediaTools {
		toolInputFactories[name] = func() ToolInput { return &MediaInput{tool: name} }
	}
}

// IsGrokTool reports whether name is one of the Grok Build tools the hook
// governs (a shell, file, or media tool, or apply_patch).
func IsGrokTool(name string) bool {
	return slices.Contains(grokShellTools, name) || slices.Contains(grokReadTools, name) ||
		slices.Contains(grokWriteTools, name) || slices.Contains(grokMediaTools, name) ||
		name == ToolApplyPatch || grokToolInputFactories[name] != nil
}

// ShellInput is implemented by every shell tool's input — Claude Code's Bash
// and Monitor and Grok's run_terminal_command family — so callers can reach the command
// without knowing which agent sent it.
type ShellInput interface {
	ToolInput
	ShellCommand() string
}

func (b *BashInput) ShellCommand() string { return b.Command }

// IsShellTool reports whether name is a built-in shell tool of a supported
// agent: Claude Code's (and Codex's) Bash, Claude Code's Monitor, or one of
// Grok's.
func IsShellTool(name string) bool {
	return name == ToolBash || name == ToolMonitor || slices.Contains(grokShellTools, name)
}

// GrokShellInput is the argument shape of Grok's shell tools. Only the command
// is modeled: the other arguments (timeout, timeout_ms, persistent, ...) are
// lenient on Grok's side — a model may send a number as a string — so decoding
// them here could fail and blind the hook to the command.
type GrokShellInput struct {
	tool    string
	Command string
	// WorkingDirectory is the daemon route Shell tool's working_directory:
	// the command runs there, not in the event's cwd.
	WorkingDirectory string
}

func (g *GrokShellInput) Tool() string         { return g.tool }
func (g *GrokShellInput) ShellCommand() string { return g.Command }
func (g *GrokShellInput) Describe() string {
	return fmt.Sprintf("run shell command: %s", truncate(g.Command, 200))
}

func (g *GrokShellInput) UnmarshalJSON(b []byte) error {
	fields, err := exactFields(b)
	if err != nil {
		return err
	}
	if err := fields.str("command", &g.Command); err != nil {
		return err
	}
	return fields.str("working_directory", &g.WorkingDirectory)
}

// grokPathKeys are the spellings Grok's toolsets use for a file tool's
// target: target_file (read_file), file_path (search_replace, write, codex
// read_file), filePath (opencode read/edit), path (grep, glob, and the
// Cursor preset's Read, Write, StrReplace and Delete), target_directory /
// dir_path (list_dir, codex list_dir), and target_notebook (EditNotebook).
var grokPathKeys = []string{"target_file", "file_path", "filePath", "path", "target_directory", "dir_path", "target_notebook"}

// PathToolInput is the argument shape of a Grok filesystem tool. Every
// spelling in grokPathKeys is decoded and checked: which one the tool
// actually reads depends on the toolset, so a call that sets several must
// have all of them in bounds. Only the paths are modeled, for the same reason
// as GrokShellInput.
type PathToolInput struct {
	tool  string
	write bool

	// Targets holds the non-empty path arguments, in grokPathKeys order.
	Targets []string
}

func (p *PathToolInput) Tool() string { return p.tool }

// Write reports whether the tool modifies the file (as opposed to reading or
// searching it).
func (p *PathToolInput) Write() bool { return p.write }

// NeedsPath reports whether the tool always acts on a named file: every write
// and the single-file reads. The searches (grep, glob, list_dir) default to
// the workspace when given no path.
func (p *PathToolInput) NeedsPath() bool {
	return p.write || slices.Contains([]string{GrokToolReadFile, GrokToolHashlineRead, GrokToolRead, ToolRead}, p.tool)
}

func (p *PathToolInput) UnmarshalJSON(b []byte) error {
	fields, err := exactFields(b)
	if err != nil {
		return err
	}
	p.Targets = nil
	for _, k := range grokPathKeys {
		var v string
		if err := fields.str(k, &v); err != nil {
			return err
		}
		if v != "" {
			p.Targets = append(p.Targets, v)
		}
	}
	return nil
}

// Target returns the first path argument as the model wrote it, or "" when
// the tool was called without one (grep and glob default to the workspace).
func (p *PathToolInput) Target() string {
	if len(p.Targets) == 0 {
		return ""
	}
	return p.Targets[0]
}

// Paths returns the paths to check against the sandbox boundary: every target
// as written and, where it differs, the path Grok actually opens after its own
// clean-up (see GrokModelPath). Checking both keeps the hook from approving a
// spelling that only looks in bounds before Grok normalizes it.
func (p *PathToolInput) Paths() []string {
	return withModelPaths(p.Targets)
}

// PathsWith returns Paths plus resolved, the absolute path Grok's daemon
// route reports the tool opens (Event.ResolvedPath), when set. It covers an
// argument key PathToolInput doesn't model.
func (p *PathToolInput) PathsWith(resolved string) []string {
	paths := p.Paths()
	if resolved != "" && !slices.Contains(paths, resolved) {
		paths = append(paths, resolved)
	}
	return paths
}

func (p *PathToolInput) Describe() string {
	verb := "read"
	if p.write {
		verb = "write"
	}
	return fmt.Sprintf("%s (%s): %s", p.tool, verb, strings.Join(p.Targets, ", "))
}

// withModelPaths returns paths followed by the GrokModelPath form of each
// that differs, without duplicates.
func withModelPaths(paths []string) []string {
	var out []string
	add := func(p string) {
		if p != "" && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	for _, p := range paths {
		add(p)
	}
	for _, p := range paths {
		add(GrokModelPath(p))
	}
	return out
}

// fields is a JSON object's members under their exact keys.
type fields map[string]json.RawMessage

// exactFields decodes a JSON object without Go's case-insensitive key
// matching. Grok decodes tool arguments with serde, which matches keys
// exactly and ignores unknown ones, so the hook must too: otherwise
// {"file_path": "/etc/x", "FILE_PATH": "a.go"} would be checked as a.go and
// edited as /etc/x.
func exactFields(b []byte) (fields, error) {
	var f fields
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	return f, nil
}

// str decodes the string member key into dst; a missing or null member leaves
// dst unchanged, and any other type is an error.
func (f fields) str(key string, dst *string) error {
	raw, ok := f[key]
	if !ok || string(raw) == "null" {
		return nil
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("%s: %w", key, err)
	}
	return nil
}

// strs decodes the member key, a string or an array of strings, appending to
// dst; a missing or null member is skipped, and any other type is an error.
func (f fields) strs(key string, dst *[]string) error {
	raw, ok := f[key]
	if !ok || string(raw) == "null" {
		return nil
	}
	var one string
	if json.Unmarshal(raw, &one) == nil {
		*dst = append(*dst, one)
		return nil
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err != nil {
		return fmt.Errorf("%s: %w", key, err)
	}
	*dst = append(*dst, many...)
	return nil
}

// GrokModelPath mirrors how Grok's tools clean a model-supplied path before
// opening it (resolve_model_path in xai-grok-tools): surrounding whitespace and
// quotes are stripped — along with literal \n, \r, \t escapes left at the end
// of a quoted value — and a leading ~ expands to the home directory. Without
// this, a path like "~/.ssh/id_rsa" would be judged relative to the working
// directory and pass, while Grok reads the real key.
func GrokModelPath(p string) string {
	trimmed := strings.TrimSpace(p)
	quoted := len(trimmed) >= 2 && strings.ContainsAny(trimmed[:1], `"'`) && strings.ContainsAny(trimmed[len(trimmed)-1:], `"'`)
	out := strings.TrimSpace(strings.Trim(trimmed, `"'`))
	if quoted {
		for {
			stripped, ok := cutAnySuffix(out, `\n`, `\r`, `\t`)
			if !ok {
				break
			}
			out = strings.TrimRightFunc(stripped, unicode.IsSpace)
		}
	}
	if out == "~" || strings.HasPrefix(out, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			out = homePath(home, out[1:])
		}
	}
	return out
}

func cutAnySuffix(s string, suffixes ...string) (string, bool) {
	for _, suf := range suffixes {
		if strings.HasSuffix(s, suf) {
			return strings.TrimSuffix(s, suf), true
		}
	}
	return s, false
}

// MediaInput is the argument shape of Grok's image and video tools: image
// (one reference, or a list for image_edit), images, first_frame, last_frame
// and keyframes[].image. A reference is a file path, a data: or https URL, or
// an attachment token like "[Image #1]"; only the paths touch the filesystem.
type MediaInput struct {
	tool string

	// Refs holds every image reference, in argument order.
	Refs []string
}

func (m *MediaInput) Tool() string { return m.tool }

func (m *MediaInput) UnmarshalJSON(b []byte) error {
	f, err := exactFields(b)
	if err != nil {
		return err
	}
	m.Refs = nil
	for _, k := range []string{"image", "images", "first_frame", "last_frame"} {
		if err := f.strs(k, &m.Refs); err != nil {
			return err
		}
	}
	if raw, ok := f["keyframes"]; ok && string(raw) != "null" {
		var frames []json.RawMessage
		if err := json.Unmarshal(raw, &frames); err != nil {
			return fmt.Errorf("keyframes: %w", err)
		}
		for _, frame := range frames {
			kf, err := exactFields(frame)
			if err != nil {
				return fmt.Errorf("keyframes: %w", err)
			}
			if err := kf.strs("image", &m.Refs); err != nil {
				return fmt.Errorf("keyframes: %w", err)
			}
		}
	}
	return nil
}

// Paths returns the references that name local files, the way Grok resolves
// them (trimmed, with a file:// prefix stripped), plus their GrokModelPath
// form in case the loader also expands ~.
func (m *MediaInput) Paths() []string {
	var paths []string
	for _, r := range m.Refs {
		r = strings.TrimPrefix(strings.TrimSpace(r), "file://")
		switch {
		case r == "",
			strings.HasPrefix(r, "data:"),
			strings.HasPrefix(r, "https://"), strings.HasPrefix(r, "http://"),
			strings.HasPrefix(r, "[") && strings.HasSuffix(r, "]"): // attachment token
			continue
		}
		paths = append(paths, r)
	}
	return withModelPaths(paths)
}

func (m *MediaInput) Describe() string {
	return fmt.Sprintf("%s: %s", m.tool, strings.Join(m.Paths(), ", "))
}
