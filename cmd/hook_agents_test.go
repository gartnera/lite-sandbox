package cmd

import (
	"testing"

	"github.com/gartnera/lite-sandbox/internal/hook"
)

// TestAgentTraitRows checks every agent classification can produce has a row.
func TestAgentTraitRows(t *testing.T) {
	for _, a := range hook.Agents {
		r, ok := agentTraitTable[a]
		if !ok {
			t.Errorf("no traits for %v", a)
			continue
		}
		if r.isSandboxMCPTool == nil || r.isSandboxBashTool == nil || r.shellRedirect == nil {
			t.Errorf("%v: naming traits missing", a)
		}
	}
}

// TestUnknownAgentFailsClosed checks an agent without a row gets no
// capability and every restriction, not Claude Code's row.
func TestUnknownAgentFailsClosed(t *testing.T) {
	r := traitsOf(hook.AgentUnknown)
	if r.canAsk || r.configRequests || r.asksOnConfigWrite || r.approvesFileWrites || r.permissionRequests || r.deferAsAllow {
		t.Errorf("unknown agent has a capability: %+v", r)
	}
	if !r.redirectShell("anything") || !r.denyDanglingWrite || !r.allowAsDefer {
		t.Errorf("unknown agent lacks a restriction: %+v", r)
	}
	isolateConfig(t)
	e := &hook.Event{ToolName: hook.ToolRead, CWD: t.TempDir()}
	if r.isSandboxMCPTool(&hook.Event{ToolName: mcpToolPrefix + "bash"}, hookOptions{}) {
		t.Error("unknown agent's call pre-approved as the sandbox's MCP tool")
	}
	if d := r.denyUninspectable(e); decisionOf(d) != hook.DecisionDeny {
		t.Errorf("unknown agent's undecoded call = %+v, want deny", d)
	}
}

// TestEventTraitsCombine checks an event carrying several agents' markers gets
// the strictest combination of their rows, and the classified agent's naming.
func TestEventTraitsCombine(t *testing.T) {
	e := &hook.Event{PiEvent: hook.PiEventToolCall, GrokEventName: "pre_tool_use", TurnID: "t"}
	got := eventTraits(e)
	if got.canAsk || got.asksOnConfigWrite || got.approvesFileWrites || got.configRequests {
		t.Errorf("pi+grok+codex keeps a capability one of them lacks: %+v", got)
	}
	if !got.compactReasons || !got.allowAsDefer || !got.asksWhenAdvisory {
		t.Errorf("pi+grok+codex drops a restriction one of them has: %+v", got)
	}
	if !got.redirectShell(hook.PiToolPowerShell) || got.redirectShell(hook.PiToolBash) {
		t.Error("pi+grok+codex shell redirect differs from pi's")
	}
	if !isSandboxMCPTool(&hook.Event{PiEvent: "x", GrokEventName: "g", ToolName: piMCPToolPrefix + "bash"}, hookOptions{}) {
		t.Error("pi+grok does not recognize pi's MCP tool naming")
	}

	claude := eventTraits(&hook.Event{})
	if !claude.canAsk || !claude.asksOnConfigWrite || !claude.approvesFileWrites || !claude.permissionRequests || claude.compactReasons {
		t.Errorf("Claude Code's traits = %+v", claude)
	}
}
