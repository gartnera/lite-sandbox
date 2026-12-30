package hook

import "slices"

// Agent identifies the coding agent that sent an event. The hook speaks one
// protocol for several agents, each with its own tool vocabulary and its own
// capabilities (whether it can put an "ask" to the user, how it names the
// sandbox's MCP tools, ...). An event is classified once, by Event.Agent, and
// callers read what they need from a per-agent table keyed by Agent instead
// of testing the protocol markers themselves.
type Agent int

const (
	// AgentUnknown is never produced by classification. It is the zero value,
	// so an Agent missing from a traits table, or one added to this list
	// without a row there, gets the table's most restrictive default rather
	// than another agent's.
	AgentUnknown Agent = iota
	AgentClaude
	AgentCodex
	AgentGrok
	AgentPi
	AgentOpencode
	AgentAntigravity

	// numAgents follows the last agent; add new agents above it.
	numAgents
)

// Agents lists every agent classification can produce, in AgentSet's
// iteration order.
var Agents = []Agent{AgentClaude, AgentCodex, AgentGrok, AgentPi, AgentOpencode, AgentAntigravity}

func (a Agent) String() string {
	switch a {
	case AgentClaude:
		return "Claude Code"
	case AgentCodex:
		return "Codex"
	case AgentGrok:
		return "Grok Build"
	case AgentPi:
		return "pi"
	case AgentOpencode:
		return "opencode"
	case AgentAntigravity:
		return "Antigravity"
	}
	return "unknown agent"
}

// AgentSet is a set of agents: the agents whose protocol markers an event
// carries (see Event.Agents).
type AgentSet uint

// Has reports whether a is in the set.
func (s AgentSet) Has(a Agent) bool { return s&(1<<uint(a)) != 0 }

// List returns the set's agents in the order of Agents.
func (s AgentSet) List() []Agent {
	var out []Agent
	for _, a := range Agents {
		if s.Has(a) {
			out = append(out, a)
		}
	}
	return out
}

func (s AgentSet) with(a Agent) AgentSet { return s | 1<<uint(a) }

// Agents returns every agent whose marker the event carries. Each agent marks
// its events its own way:
//
//   - Antigravity: the event was translated from Antigravity CLI's own hook
//     document (AntigravityEvent; see parseAntigravityEvent). Such an event
//     carries no other marker.
//   - pi: pi_event, which lite-sandbox's pi extension adds.
//   - opencode: opencode_event, which lite-sandbox's opencode plugin adds.
//   - Codex: turn_id, a Codex extension of the protocol that every Codex
//     release with PreToolUse hooks (0.117.0 on) sends and Claude Code never
//     does. model is no evidence: Claude Code sends it too since 2.1.345.
//   - Grok Build: hookEventName, Grok's own camelCase event key, sent
//     alongside the Claude-compatible hook_event_name.
//   - Claude Code: none of the above.
//
// No agent sends more than one marker, but nothing in the protocol stops an
// event from carrying several. The set lets callers combine every claimed
// agent's traits (strictest wins) rather than trust one of them.
func (e *Event) Agents() AgentSet {
	if e.AntigravityEvent != "" {
		return AgentSet(0).with(AgentAntigravity)
	}
	var s AgentSet
	if e.PiEvent != "" {
		s = s.with(AgentPi)
	}
	if e.OpencodeEvent != "" {
		s = s.with(AgentOpencode)
	}
	if e.TurnID != "" {
		s = s.with(AgentCodex)
	}
	if e.GrokEventName != "" {
		s = s.with(AgentGrok)
	}
	if s == 0 {
		s = s.with(AgentClaude)
	}
	return s
}

// agentPrecedence orders the agents for Event.Agent when an event carries
// several markers.
var agentPrecedence = []Agent{AgentAntigravity, AgentPi, AgentOpencode, AgentCodex, AgentGrok, AgentClaude}

// Agent classifies the event: the agent that sent it, whose tool vocabulary
// decodes its tool_input and whose naming the sandbox's MCP tools are matched
// and redirected under. When the event carries several markers (see Agents),
// the first in the order Antigravity, pi, opencode, Codex, Grok Build wins.
func (e *Event) Agent() Agent {
	s := e.Agents()
	for _, a := range agentPrecedence {
		if s.Has(a) {
			return a
		}
	}
	return AgentUnknown
}

// agentVocabulary is how an agent names and shapes its built-in tools.
type agentVocabulary struct {
	// factories decode the agent's tool inputs, by tool name.
	factories map[string]func() ToolInput
	// overrides take the place of the classified agent's factories for the
	// tools they name, whenever the event carries this agent's marker.
	overrides map[string]func() ToolInput
	// isShellTool reports whether a tool name is one of the agent's built-in
	// shell tools.
	isShellTool func(name string) bool
}

// agentVocabularies is the vocabulary of each agent. Claude Code, Codex and
// Grok Build share one factory table, which holds Grok's tool names as well
// as Claude Code's and Codex's apply_patch.
var agentVocabularies = map[Agent]agentVocabulary{
	AgentClaude: {factories: toolInputFactories, isShellTool: IsShellTool},
	AgentCodex:  {factories: toolInputFactories, isShellTool: IsShellTool},
	AgentGrok: {
		factories: toolInputFactories, overrides: grokToolInputFactories, isShellTool: IsShellTool,
	},
	AgentPi: {
		factories:   piToolInputFactories,
		isShellTool: func(name string) bool { return slices.Contains(piShellTools, name) },
	},
	AgentOpencode: {
		factories:   opencodeToolInputFactories,
		isShellTool: func(name string) bool { return name == OpencodeToolShell },
	},
	AgentAntigravity: {
		factories:   antigravityToolInputFactories,
		isShellTool: func(name string) bool { return name == AntigravityToolRunCommand },
	},
}

// vocabularyOf returns a's vocabulary. An agent without one decodes no tool
// input and counts every tool as a shell tool, so the hook governs (and
// refuses) its calls rather than letting them through unread.
func vocabularyOf(a Agent) agentVocabulary {
	if v, ok := agentVocabularies[a]; ok {
		return v
	}
	return agentVocabulary{isShellTool: func(string) bool { return true }}
}
