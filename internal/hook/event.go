// Package hook models the Claude Code PreToolUse hook protocol: the JSON
// event delivered on stdin and the decision document written to stdout.
//
// The event is fully parsed into typed structs so callers can reason about
// exactly what a tool is being asked to do without poking at untyped maps.
package hook

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
)

// EventName identifies which lifecycle hook fired. We handle PreToolUse and
// Claude Code's PermissionRequest; the field is modeled so unexpected events
// are reported clearly.
type EventName string

const (
	EventPreToolUse EventName = "PreToolUse"
	// EventPermissionRequest fires when Claude Code is about to prompt the user
	// for a tool call. Its payload carries the same tool_name, tool_input,
	// cwd and permission_mode as PreToolUse.
	EventPermissionRequest EventName = "PermissionRequest"
	// EventSessionStart fires when a Claude Code session starts, resumes, is
	// cleared, or is compacted; EventSubagentStart when a subagent is spawned.
	// lite-sandbox's Claude Code plugin answers both with the usage directive
	// as additional context, in place of the CLAUDE.md lines `install` writes.
	EventSessionStart  EventName = "SessionStart"
	EventSubagentStart EventName = "SubagentStart"
)

// PermissionMode is the session's current permission posture.
type PermissionMode string

const (
	PermissionModeDefault           PermissionMode = "default"
	PermissionModePlan              PermissionMode = "plan"
	PermissionModeAcceptEdits       PermissionMode = "acceptEdits"
	PermissionModeBypassPermissions PermissionMode = "bypassPermissions"
)

// Event is the fully parsed PreToolUse payload Claude Code sends on stdin.
//
// RawToolInput holds the original JSON for the tool arguments; ToolInput is the
// decoded, tool-specific view. RawToolInput is always populated; ToolInput is
// populated when the tool is one we model.
type Event struct {
	SessionID      string         `json:"session_id"`
	TranscriptPath string         `json:"transcript_path"`
	CWD            string         `json:"cwd"`
	PermissionMode PermissionMode `json:"permission_mode"`
	HookEventName  EventName      `json:"hook_event_name"`
	ToolName       string         `json:"tool_name"`

	// AgentID and AgentType are set when the call originates from a subagent.
	AgentID   string `json:"agent_id,omitempty"`
	AgentType string `json:"agent_type,omitempty"`

	// GrokEventName is Grok Build's own camelCase event key ("pre_tool_use"),
	// sent alongside the Claude-compatible hook_event_name. Claude Code and
	// Codex never send it, so it identifies an event from Grok (see FromGrok).
	GrokEventName string `json:"hookEventName,omitempty"`

	// TurnID is a Codex-specific extension of the protocol: every Codex
	// release with PreToolUse hooks (0.117.0 on) requires it on PreToolUse
	// and PermissionRequest events, and Claude Code never sends it. It
	// identifies an event from Codex (see FromCodex).
	TurnID string `json:"turn_id,omitempty"`
	// Model is the session's model. Codex sends it on every event, and
	// Claude Code on tool and permission events since 2.1.345, so it does
	// not tell the two apart.
	Model string `json:"model,omitempty"`

	// PiEvent marks an event lite-sandbox's pi extension forwarded from one of
	// pi's tool_call events ("tool_call"; see FromPi). pi's tool names are
	// lowercase and overlap Grok Build's, so its tool_input is decoded with
	// pi's own vocabulary.
	PiEvent string `json:"pi_event,omitempty"`

	// OpencodeEvent marks an event lite-sandbox's opencode plugin forwarded
	// from opencode v2's tool execute.before hook ("tool.execute.before"; see
	// FromOpencode). Its tool_input is decoded with opencode's own vocabulary.
	OpencodeEvent string `json:"opencode_event,omitempty"`

	// AntigravityEvent marks an event translated from Antigravity CLI's own
	// hook document (see parseAntigravityEvent); it holds the event name.
	// Antigravity's tool names and argument keys are its own, so its
	// tool_input is decoded with its vocabulary.
	AntigravityEvent string `json:"-"`

	// ToolInputTruncated is Grok's flag for a tool input over its 128 KiB hook
	// payload limit. Grok then sends a clipped JSON string in place of the
	// input object, so the arguments cannot be decoded.
	ToolInputTruncated bool `json:"toolInputTruncated,omitempty"`

	// ResolvedPath is the absolute path a Grok Build file tool opens, sent
	// on the daemon route (--leader, features.shared_daemon) only.
	ResolvedPath string `json:"resolvedPath,omitempty"`

	// RawToolInput is the verbatim tool_input object, retained so callers can
	// inspect fields we do not explicitly model.
	RawToolInput json.RawMessage `json:"tool_input"`

	// ToolInput is the typed decoding of RawToolInput. Its concrete type is
	// determined by ToolName (see parseToolInput). nil for unmodeled tools.
	ToolInput ToolInput `json:"-"`
}

// FromGrok reports whether the event was sent by Grok Build, whose tool names
// (and MCP tool naming) differ from Claude Code's.
// Antigravity also names its event in hookEventName, so its events are told
// apart first.
func (e *Event) FromGrok() bool { return e.GrokEventName != "" && !e.FromAntigravity() }

// FromCodex reports whether the event was sent by Codex, by the turn_id only
// Codex adds to the shared protocol. model is no evidence: Claude Code sends
// it too since 2.1.345.
func (e *Event) FromCodex() bool { return e.TurnID != "" }

// CanAsk reports whether the agent that sent the event puts an "ask"
// decision to the user. Claude Code does. Codex parses "ask" but does not
// support it: it reports the hook as failed, which before 0.173.0 (or
// without onFailure = "block") runs the tool call, so an "ask" there could
// let the call through unchecked, and with it refuses the call without
// asking anyone. Either way a denial with a reason is better. Grok Build does not
// support it either. lite-sandbox's pi extension does: it puts the ask to the
// user in a confirmation dialog, and blocks the call when pi has no UI to
// show one. So does its opencode plugin, through opencode's own permission
// prompt, which rejects the call when nobody is there to answer. Misreading a Claude Code event as Codex's only turns an ask into
// a denial, the safe direction. Antigravity does prompt on "force_ask", but
// its docs don't say what a headless (-p) or --dangerously-skip-permissions
// run does with one, so it is treated as unable to ask: its asks become
// denials.
func (e *Event) CanAsk() bool { return !e.FromGrok() && !e.FromCodex() && !e.FromAntigravity() }

// ToolInput is implemented by every typed tool argument struct. Tool reports
// the canonical tool name and Describe returns a short human/AI readable
// summary of the requested action (used in deny messages and logs).
type ToolInput interface {
	Tool() string
	Describe() string
}

// ParseEvent reads and decodes a PreToolUse event from r, including the
// tool-specific input. A decode error on the outer envelope is fatal; a decode
// error on the tool input is returned but the Event is still usable via
// RawToolInput.
func ParseEvent(r io.Reader) (*Event, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("read hook event: %w", err)
	}
	if ae := parseAntigravityEvent(data); ae != nil {
		if err := ae.parseToolInput(); err != nil {
			return ae, fmt.Errorf("decode toolCall.args for %q: %w", ae.ToolName, err)
		}
		return ae, nil
	}
	var e Event
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&e); err != nil {
		return nil, fmt.Errorf("decode hook event: %w", err)
	}
	if err := e.parseToolInput(); err != nil {
		// Non-fatal: callers can still match on tool name / raw input.
		return &e, fmt.Errorf("decode tool_input for %q: %w", e.ToolName, err)
	}
	return &e, nil
}

// parseToolInput decodes RawToolInput into the concrete type for ToolName.
func (e *Event) parseToolInput() error {
	factories := toolInputFactories
	switch {
	case e.FromPi():
		factories = piToolInputFactories
	case e.FromOpencode():
		factories = opencodeToolInputFactories
	case e.FromAntigravity():
		factories = antigravityToolInputFactories
	}
	factory, ok := factories[e.ToolName]
	if f := grokToolInputFactories[e.ToolName]; f != nil && e.FromGrok() {
		factory, ok = f, true
	}
	if !ok {
		// Unmodeled tool (e.g. an MCP tool). Leave ToolInput nil; callers fall
		// back to RawToolInput.
		return nil
	}
	in := factory()
	if len(e.RawToolInput) > 0 {
		if err := json.Unmarshal(e.RawToolInput, in); err != nil {
			return err
		}
	}
	e.ToolInput = in
	return nil
}
