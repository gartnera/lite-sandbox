package hook

import (
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
)

// Antigravity CLI (Google's `agy`) has a PreToolUse hook protocol of its own
// (https://antigravity.google/docs/hooks). Its stdin document is camelCase:
//
//	{"hookEventName": "PreToolUse", "cwd": "/project",
//	 "toolCall": {"name": "run_command", "args": {"CommandLine": "ls", ...}, "id": "..."},
//	 "conversationId": "...", "workspacePaths": ["/project"], ...}
//
// (hookEventName, cwd and toolCall.id were added in CLI 1.5.4; older versions
// send toolCall and the common fields alone.) Its answer is a flat
// {"decision": "...", "reason": "..."} document rather than Claude Code's
// hookSpecificOutput. ParseEvent recognizes the shape by its toolCall object
// and translates it into an Event, so the rest of the hook evaluates it like
// any other agent's; WriteFor answers in Antigravity's shape.
//
// Antigravity's tool arguments are PascalCase (CommandLine, AbsolutePath,
// TargetFile, ...). The CLI is written in Go, whose encoding/json matches
// keys case-insensitively, so the hook reads every member whose key equals
// the argument's name ignoring case (see foldStrs): a call that spells a path
// twice ({"AbsolutePath": "a.go", "absolutepath": "/etc/x"}) must have both
// spellings in bounds.
const (
	// AntigravityToolRunCommand runs a shell command line ({CommandLine,
	// WaitMsBeforeAsync, toolSummary, ...}; the hooks docs also list Cwd).
	AntigravityToolRunCommand = "run_command"

	// The file tools CLI 1.5.20 offers the model, each naming its target in
	// Path: read_file ({Path, StartLine?, EndLine?, ByteOffset?}), write_file
	// ({Path, Content, Overwrite?, Append?}) and edit_file ({Path, Target,
	// Replacement}). It has no separate search or listing tools.
	AntigravityToolReadFile  = "read_file"
	AntigravityToolWriteFile = "write_file"
	AntigravityToolEditFile  = "edit_file"

	// The file tools Antigravity's hooks docs list (and its App and IDE may
	// offer), each with its own argument for the target.

	// Read-family tools.
	AntigravityToolViewFile   = "view_file"    // AbsolutePath
	AntigravityToolListDir    = "list_dir"     // DirectoryPath
	AntigravityToolFindByName = "find_by_name" // SearchDirectory
	AntigravityToolGrepSearch = "grep_search"  // SearchPath

	// Write-family tools, each with a TargetFile.
	AntigravityToolWriteToFile             = "write_to_file"
	AntigravityToolReplaceFileContent      = "replace_file_content"
	AntigravityToolMultiReplaceFileContent = "multi_replace_file_content"

	// AntigravityToolGenerateImage reads the local images in ImagePaths.
	AntigravityToolGenerateImage = "generate_image"

	// AntigravityToolCallMCPTool calls a lazily loaded MCP tool ({ServerName,
	// ToolName, Arguments}).
	AntigravityToolCallMCPTool = "call_mcp_tool"
)

// Antigravity's PreToolUse decisions.
const (
	antigravityDecisionAutoApprove = "auto_approve"
	antigravityDecisionAllow       = "allow"
	antigravityDecisionDeny        = "deny"
	antigravityDecisionForceAsk    = "force_ask"
)

// The names lite-sandbox's MCP server goes by in Antigravity.
// AntigravityMCPServerName is its mcp_config.json key, which the
// settings-file install (--plugin=false) registers it under.
// AntigravityPluginMCPServerName is its name when lite-sandbox's Antigravity
// plugin declares it: Antigravity names a plugin's server
// <plugin>_<server key>, and the plugin is lite-sandbox with the server key
// sandbox (so its bash tool is mcp_lite-sandbox_sandbox_bash, as the e2e
// suite observes).
const (
	AntigravityMCPServerName       = "lite-sandbox"
	AntigravityPluginMCPServerName = "lite-sandbox_sandbox"
)

// SandboxMCPTools are the tools lite-sandbox's MCP server serves
// (newMCPServer; TestListTools checks the two agree). The installers
// pre-approve them under each agent's naming, and the hooks recognize them by
// these exact names.
var SandboxMCPTools = []string{"bash", "kill_shell", "list_shells"}

// AntigravityEagerMCPToolName is the name Antigravity gives a sandbox tool
// it loads eagerly from the server named server.
func AntigravityEagerMCPToolName(server, tool string) string {
	return "mcp_" + server + "_" + tool
}

// antigravityPathKeys maps each file tool to the argument naming its target.
var antigravityPathKeys = map[string]string{
	AntigravityToolReadFile:                "Path",
	AntigravityToolWriteFile:               "Path",
	AntigravityToolEditFile:                "Path",
	AntigravityToolViewFile:                "AbsolutePath",
	AntigravityToolListDir:                 "DirectoryPath",
	AntigravityToolFindByName:              "SearchDirectory",
	AntigravityToolGrepSearch:              "SearchPath",
	AntigravityToolWriteToFile:             "TargetFile",
	AntigravityToolReplaceFileContent:      "TargetFile",
	AntigravityToolMultiReplaceFileContent: "TargetFile",
}

var antigravityWriteTools = []string{
	AntigravityToolWriteFile, AntigravityToolEditFile,
	AntigravityToolWriteToFile, AntigravityToolReplaceFileContent, AntigravityToolMultiReplaceFileContent,
}

// AntigravityHookMatcher is the PreToolUse matcher lite-sandbox registers with
// Antigravity when its MCP server is named server: the shell and file tools
// above, call_mcp_tool (through which the model reaches lazily loaded MCP
// tools), and the sandbox's own eagerly loaded MCP tools. Antigravity's
// matcher is a regular expression; it is anchored so it means the same
// whether Antigravity matches the whole name or searches it.
func AntigravityHookMatcher(server string) string {
	names := slices.Clone(AntigravityHookTools)
	for _, t := range SandboxMCPTools {
		names = append(names, regexp.QuoteMeta(AntigravityEagerMCPToolName(server, t)))
	}
	return "^(" + strings.Join(names, "|") + ")$"
}

// AntigravityHookTools lists the built-in Antigravity tools the hook governs.
var AntigravityHookTools = []string{
	AntigravityToolRunCommand,
	AntigravityToolReadFile, AntigravityToolWriteFile, AntigravityToolEditFile,
	AntigravityToolViewFile, AntigravityToolListDir, AntigravityToolFindByName, AntigravityToolGrepSearch,
	AntigravityToolWriteToFile, AntigravityToolReplaceFileContent, AntigravityToolMultiReplaceFileContent,
	AntigravityToolGenerateImage, AntigravityToolCallMCPTool,
}

var antigravityToolInputFactories = map[string]func() ToolInput{
	AntigravityToolRunCommand:    func() ToolInput { return &AntigravityShellInput{} },
	AntigravityToolGenerateImage: func() ToolInput { return &AntigravityImageInput{} },
	AntigravityToolCallMCPTool:   func() ToolInput { return &AntigravityMCPCallInput{} },
}

func init() {
	for name, key := range antigravityPathKeys {
		antigravityToolInputFactories[name] = func() ToolInput {
			return &AntigravityPathInput{tool: name, key: key, write: slices.Contains(antigravityWriteTools, name)}
		}
	}
}

// antigravityEnvelope is the part of Antigravity's hook input the hook reads.
type antigravityEnvelope struct {
	HookEventName  string   `json:"hookEventName"`
	CWD            string   `json:"cwd"`
	ConversationID string   `json:"conversationId"`
	TranscriptPath string   `json:"transcriptPath"`
	WorkspacePaths []string `json:"workspacePaths"`
	ToolCall       *struct {
		Name string          `json:"name"`
		Args json.RawMessage `json:"args"`
	} `json:"toolCall"`
}

// parseAntigravityEvent translates an Antigravity hook document into an
// Event, or returns nil when data is not one (it has no toolCall object).
func parseAntigravityEvent(data []byte) *Event {
	// Only the exact camelCase key marks the shape: Claude Code's documents
	// never carry it, and Go's case-insensitive decoding must not find one
	// in a member that merely folds to it.
	var keys map[string]json.RawMessage
	if json.Unmarshal(data, &keys) != nil {
		return nil
	}
	raw, ok := keys["toolCall"]
	if !ok || len(raw) == 0 || raw[0] != '{' {
		return nil
	}
	var env antigravityEnvelope
	if json.Unmarshal(data, &env) != nil || env.ToolCall == nil {
		return nil
	}
	event := EventName(env.HookEventName)
	if env.HookEventName == "" {
		// Before 1.5.4 the event was not named; lite-sandbox registers the
		// hook only for PreToolUse (PostToolUse also carries a toolCall, but
		// is never registered).
		event = EventPreToolUse
	}
	cwd := env.CWD
	if cwd == "" && len(env.WorkspacePaths) > 0 {
		cwd = env.WorkspacePaths[0]
	}
	args := env.ToolCall.Args
	if len(args) == 0 {
		args = json.RawMessage("{}")
	}
	return &Event{
		SessionID:        env.ConversationID,
		TranscriptPath:   env.TranscriptPath,
		CWD:              cwd,
		HookEventName:    event,
		ToolName:         env.ToolCall.Name,
		AntigravityEvent: string(event),
		RawToolInput:     args,
	}
}

// FromAntigravity reports whether the event was sent by Antigravity CLI.
func (e *Event) FromAntigravity() bool { return e.AntigravityEvent != "" }

// IsAntigravityTool reports whether name is one of the built-in Antigravity
// tools whose arguments the hook models.
func IsAntigravityTool(name string) bool {
	_, ok := antigravityToolInputFactories[name]
	return ok
}

// IsAntigravitySandboxMCPTool reports whether an Antigravity tool call runs
// one of lite-sandbox's MCP tools, served under the name server, and which:
// an eagerly loaded tool under its exact name (AntigravityEagerMCPToolName),
// or call_mcp_tool naming that server and one of its tools. Antigravity
// declares an eagerly loaded MCP tool to the model as mcp_<server>_<tool>
// (mcp_lite-sandbox_bash, as the e2e suite observes), so only these exact
// names are the sandbox's: a prefix match would also take another server's
// tools (a server named lite-sandbox_x serves mcp_lite-sandbox_x_<tool>,
// which is also why the plugin's server, lite-sandbox_sandbox, is told apart
// by its exact name).
func (e *Event) IsAntigravitySandboxMCPTool(server string) (tool string, ok bool) {
	for _, t := range SandboxMCPTools {
		if e.ToolName == AntigravityEagerMCPToolName(server, t) {
			return t, true
		}
	}
	if in, isCall := e.ToolInput.(*AntigravityMCPCallInput); isCall && in.ServerName == server &&
		slices.Contains(SandboxMCPTools, in.ToolName) {
		return in.ToolName, true
	}
	return "", false
}

// AntigravityShellInput is the argument shape of run_command. Only the
// command line and its directory are modeled.
type AntigravityShellInput struct {
	Command string
	Cwd     string
}

func (a *AntigravityShellInput) Tool() string         { return AntigravityToolRunCommand }
func (a *AntigravityShellInput) ShellCommand() string { return a.Command }
func (a *AntigravityShellInput) Describe() string {
	return fmt.Sprintf("run shell command: %s", truncate(a.Command, 200))
}

func (a *AntigravityShellInput) UnmarshalJSON(b []byte) error {
	f, err := exactFields(b)
	if err != nil {
		return err
	}
	cmds, err := f.foldStrs("CommandLine")
	if err != nil {
		return err
	}
	a.Command = strings.Join(cmds, "\n")
	dirs, err := f.foldStrs("Cwd")
	if err != nil {
		return err
	}
	if len(dirs) > 0 {
		a.Cwd = dirs[len(dirs)-1]
	}
	return nil
}

// AntigravityPathInput is the argument shape of Antigravity's file tools,
// each of which names one target (see antigravityPathKeys).
type AntigravityPathInput struct {
	tool  string
	key   string
	write bool

	// Targets holds every non-empty spelling of the target argument.
	Targets []string
}

func (a *AntigravityPathInput) Tool() string { return a.tool }

// Write reports whether the tool modifies the file.
func (a *AntigravityPathInput) Write() bool { return a.write }

func (a *AntigravityPathInput) UnmarshalJSON(b []byte) error {
	f, err := exactFields(b)
	if err != nil {
		return err
	}
	vals, err := f.foldStrs(a.key)
	if err != nil {
		return err
	}
	a.Targets = nil
	for _, v := range vals {
		if v != "" {
			a.Targets = append(a.Targets, v)
		}
	}
	return nil
}

// Paths returns the paths to check against the sandbox boundary: every
// target as written and, where it differs, trimmed and with a leading ~
// expanded, in case Antigravity cleans a path up before opening it.
func (a *AntigravityPathInput) Paths() []string { return withModelPaths(a.Targets) }

func (a *AntigravityPathInput) Describe() string {
	verb := "read"
	if a.write {
		verb = "write"
	}
	return fmt.Sprintf("%s (%s): %s", a.tool, verb, strings.Join(a.Targets, ", "))
}

// AntigravityImageInput is the argument shape of generate_image: the local
// images in ImagePaths are read and sent to the image model. Its output
// lands in the conversation's artifact directory, which the model does not
// choose.
type AntigravityImageInput struct {
	Refs []string
}

func (a *AntigravityImageInput) Tool() string { return AntigravityToolGenerateImage }

func (a *AntigravityImageInput) UnmarshalJSON(b []byte) error {
	f, err := exactFields(b)
	if err != nil {
		return err
	}
	a.Refs = nil
	for k := range f {
		if strings.EqualFold(k, "ImagePaths") {
			if err := f.strs(k, &a.Refs); err != nil {
				return err
			}
		}
	}
	return nil
}

// Paths returns the local image paths (data: and http(s) URLs excluded).
func (a *AntigravityImageInput) Paths() []string {
	var paths []string
	for _, r := range a.Refs {
		r = strings.TrimPrefix(strings.TrimSpace(r), "file://")
		if r == "" || strings.HasPrefix(r, "data:") || strings.HasPrefix(r, "https://") || strings.HasPrefix(r, "http://") {
			continue
		}
		paths = append(paths, r)
	}
	return withModelPaths(paths)
}

func (a *AntigravityImageInput) Describe() string {
	return fmt.Sprintf("generate_image: %s", strings.Join(a.Paths(), ", "))
}

// AntigravityMCPCallInput is the argument shape of call_mcp_tool, the
// built-in through which the model calls a lazily loaded MCP tool.
type AntigravityMCPCallInput struct {
	ServerName string
	ToolName   string
}

func (a *AntigravityMCPCallInput) Tool() string { return AntigravityToolCallMCPTool }

func (a *AntigravityMCPCallInput) UnmarshalJSON(b []byte) error {
	f, err := exactFields(b)
	if err != nil {
		return err
	}
	// A call that names the server or tool twice is not the sandbox's: it is
	// left to Antigravity's own permission flow.
	servers, err := f.foldStrs("ServerName")
	if err != nil {
		return err
	}
	tools, err := f.foldStrs("ToolName")
	if err != nil {
		return err
	}
	if len(servers) == 1 && len(tools) == 1 {
		a.ServerName, a.ToolName = servers[0], tools[0]
	}
	return nil
}

func (a *AntigravityMCPCallInput) Describe() string {
	return fmt.Sprintf("call MCP tool %s/%s", a.ServerName, a.ToolName)
}

// foldStrs returns the string value of every member whose key equals key
// ignoring case, in no particular order. A null member is skipped, and any
// other non-string value is an error.
func (f fields) foldStrs(key string) ([]string, error) {
	var out []string
	for k := range f {
		if !strings.EqualFold(k, key) {
			continue
		}
		var v string
		if err := f.str(k, &v); err != nil {
			return nil, err
		}
		if string(f[k]) != "null" {
			out = append(out, v)
		}
	}
	slices.Sort(out)
	return out, nil
}

// antigravityDecision is the document an Antigravity PreToolUse hook writes
// to stdout.
type antigravityDecision struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason,omitempty"`
}

// AntigravityDefer is the answer for a call the hook has nothing to enforce
// on: "allow" hands it to the next hook or Antigravity's own permission
// policy. Antigravity requires a decision, so a deferral is never silent.
const AntigravityDefer = antigravityDecisionAllow

// WriteAntigravity emits d in Antigravity's shape. Allow becomes
// "auto_approve", which skips the prompt Antigravity's default policy would
// show (its explicit deny and ask rules, and administrator policy, still
// apply); ask becomes "force_ask", so a cached "always allow" cannot answer
// it. A nil d defers (AntigravityDefer).
func (d *Decision) WriteAntigravity(w io.Writer) error {
	out := antigravityDecision{Decision: AntigravityDefer}
	if d != nil {
		out.Reason = d.HookSpecificOutput.PermissionDecisionReason
		switch d.HookSpecificOutput.PermissionDecision {
		case DecisionAllow:
			out.Decision = antigravityDecisionAutoApprove
		case DecisionDeny:
			out.Decision = antigravityDecisionDeny
		case DecisionAsk:
			out.Decision = antigravityDecisionForceAsk
		}
	}
	return writeJSON(w, out)
}
