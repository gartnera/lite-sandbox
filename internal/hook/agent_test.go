package hook

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

// TestAgentClassification pins the classification of every marker
// combination: Antigravity first, then pi, opencode, Codex, Grok Build, and
// Claude Code when there is none, with every marker present listed by Agents.
func TestAgentClassification(t *testing.T) {
	for _, tc := range []struct {
		name  string
		event Event
		want  Agent
		all   []Agent
	}{
		{"none", Event{}, AgentClaude, []Agent{AgentClaude}},
		{"codex", Event{TurnID: "t"}, AgentCodex, []Agent{AgentCodex}},
		{"grok", Event{GrokEventName: "pre_tool_use"}, AgentGrok, []Agent{AgentGrok}},
		{"pi", Event{PiEvent: PiEventToolCall}, AgentPi, []Agent{AgentPi}},
		{"opencode", Event{OpencodeEvent: OpencodeEventToolExecuteBefore}, AgentOpencode, []Agent{AgentOpencode}},
		{"antigravity", Event{AntigravityEvent: "PreToolUse"}, AgentAntigravity, []Agent{AgentAntigravity}},
		{"antigravity ignores grok's key", Event{AntigravityEvent: "PreToolUse", GrokEventName: "PreToolUse"},
			AgentAntigravity, []Agent{AgentAntigravity}},
		{"antigravity ignores the rest", Event{AntigravityEvent: "PreToolUse", PiEvent: "x", OpencodeEvent: "x", TurnID: "t"},
			AgentAntigravity, []Agent{AgentAntigravity}},
		{"pi over opencode", Event{PiEvent: "x", OpencodeEvent: "x"}, AgentPi, []Agent{AgentPi, AgentOpencode}},
		{"pi over codex", Event{PiEvent: "x", TurnID: "t"}, AgentPi, []Agent{AgentCodex, AgentPi}},
		{"pi over grok", Event{PiEvent: "x", GrokEventName: "g"}, AgentPi, []Agent{AgentGrok, AgentPi}},
		{"opencode over codex", Event{OpencodeEvent: "x", TurnID: "t"}, AgentOpencode, []Agent{AgentCodex, AgentOpencode}},
		{"opencode over grok", Event{OpencodeEvent: "x", GrokEventName: "g"}, AgentOpencode, []Agent{AgentGrok, AgentOpencode}},
		{"codex over grok", Event{TurnID: "t", GrokEventName: "g"}, AgentCodex, []Agent{AgentCodex, AgentGrok}},
		{"all four", Event{PiEvent: "x", OpencodeEvent: "x", TurnID: "t", GrokEventName: "g"},
			AgentPi, []Agent{AgentCodex, AgentGrok, AgentPi, AgentOpencode}},
	} {
		if got := tc.event.Agent(); got != tc.want {
			t.Errorf("%s: Agent() = %v, want %v", tc.name, got, tc.want)
		}
		if got := tc.event.Agents().List(); !reflect.DeepEqual(got, tc.all) {
			t.Errorf("%s: Agents() = %v, want %v", tc.name, got, tc.all)
		}
	}
}

// TestAgentListsComplete checks every Agent constant after AgentUnknown is in
// Agents (which Agents().List, the combination of markers, and the row tests
// iterate) and in agentPrecedence.
func TestAgentListsComplete(t *testing.T) {
	for a := AgentUnknown + 1; a < numAgents; a++ {
		if !slices.Contains(Agents, a) || !slices.Contains(agentPrecedence, a) {
			t.Errorf("%v missing from Agents or agentPrecedence", a)
		}
		if a.String() == AgentUnknown.String() {
			t.Errorf("Agent %d has no name", a)
		}
	}
	if len(Agents) != int(numAgents)-1 || len(agentPrecedence) != int(numAgents)-1 {
		t.Errorf("Agents or agentPrecedence lists an agent twice")
	}
}

// TestAgentVocabularyRows checks every agent classification can produce has
// a vocabulary, and that one without falls back to decoding nothing and
// treating every tool as a shell tool.
func TestAgentVocabularyRows(t *testing.T) {
	for _, a := range Agents {
		if _, ok := agentVocabularies[a]; !ok {
			t.Errorf("no vocabulary for %v", a)
		}
	}
	v := vocabularyOf(AgentUnknown)
	if v.factories != nil || !v.isShellTool("Read") {
		t.Errorf("unknown agent's vocabulary is not the restrictive default")
	}
}

// TestOverlappingMarkersDecode pins how an event carrying several markers is
// decoded: in the classified agent's vocabulary, with Grok Build's Read and
// Write shapes taking over whenever Grok's marker is present.
func TestOverlappingMarkersDecode(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       string // %T of ToolInput, "" for nil
		shell      bool
	}{
		{"claude Read", `{"tool_name": "Read", "tool_input": {"file_path": "/x"}}`, "*hook.ReadInput", false},
		{"grok Read", `{"hookEventName": "g", "tool_name": "Read", "tool_input": {"path": "/x"}}`, "*hook.PathToolInput", false},
		{"codex+grok Read", `{"turn_id": "t", "hookEventName": "g", "tool_name": "Read", "tool_input": {"path": "/x"}}`, "*hook.PathToolInput", false},
		{"pi+grok Read", `{"pi_event": "x", "hookEventName": "g", "tool_name": "Read", "tool_input": {"path": "/x"}}`, "*hook.PathToolInput", false},
		{"pi+grok read", `{"pi_event": "x", "hookEventName": "g", "tool_name": "read", "tool_input": {"path": "/x"}}`, "*hook.PiPathInput", false},
		{"opencode+grok Write", `{"opencode_event": "x", "hookEventName": "g", "tool_name": "Write", "tool_input": {"path": "/x"}}`, "*hook.PathToolInput", false},
		{"pi+opencode read", `{"pi_event": "x", "opencode_event": "x", "tool_name": "read", "tool_input": {"path": "/x"}}`, "*hook.PiPathInput", false},
		{"pi+grok run_terminal_command", `{"pi_event": "x", "hookEventName": "g", "tool_name": "run_terminal_command", "tool_input": {"command": "ls"}}`, "", false},
		{"pi+grok bash", `{"pi_event": "x", "hookEventName": "g", "tool_name": "bash", "tool_input": {"command": "ls"}}`, "*hook.PiShellInput", true},
		{"opencode+codex shell", `{"opencode_event": "x", "turn_id": "t", "tool_name": "shell", "tool_input": {"command": "ls"}}`, "*hook.OpencodeShellInput", true},
	} {
		e, _ := ParseEvent(strings.NewReader(tc.body))
		if e == nil {
			t.Fatalf("%s: no event", tc.name)
		}
		got := ""
		if e.ToolInput != nil {
			got = reflect.TypeOf(e.ToolInput).String()
		}
		if got != tc.want {
			t.Errorf("%s: ToolInput is %s, want %s", tc.name, got, tc.want)
		}
		if e.IsShellTool() != tc.shell {
			t.Errorf("%s: IsShellTool() = %v, want %v", tc.name, e.IsShellTool(), tc.shell)
		}
	}
}
