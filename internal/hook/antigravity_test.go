package hook

import (
	"bytes"
	"strings"
	"testing"
)

func TestParseAntigravityEvent(t *testing.T) {
	e, err := ParseEvent(strings.NewReader(`{
		"hookEventName": "PreToolUse",
		"cwd": "/work",
		"toolCall": {"name": "view_file", "args": {"AbsolutePath": "/work/a.go", "StartLine": 3}, "id": "t1"},
		"conversationId": "c1",
		"workspacePaths": ["/work", "/other"]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if !e.FromAntigravity() || e.FromGrok() || e.FromCodex() || e.CanAsk() {
		t.Errorf("origin misread: antigravity=%v grok=%v codex=%v canAsk=%v", e.FromAntigravity(), e.FromGrok(), e.FromCodex(), e.CanAsk())
	}
	if e.HookEventName != EventPreToolUse || e.ToolName != "view_file" || e.CWD != "/work" || e.SessionID != "c1" {
		t.Errorf("event = %+v", e)
	}
	in, ok := e.ToolInput.(*AntigravityPathInput)
	if !ok || in.Write() || len(in.Targets) != 1 || in.Targets[0] != "/work/a.go" {
		t.Errorf("tool input = %#v", e.ToolInput)
	}
}

func TestParseAntigravityEventCWDFallback(t *testing.T) {
	e, err := ParseEvent(strings.NewReader(`{"toolCall": {"name": "run_command", "args": {"CommandLine": "ls"}}, "workspacePaths": ["/work"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if e.CWD != "/work" || e.HookEventName != EventPreToolUse || !e.IsShellTool() {
		t.Errorf("event = %+v", e)
	}
}

// TestParseAntigravityEventOnlyExactKey checks only Antigravity's exact
// toolCall object marks its shape: Claude Code's and Grok's documents are
// parsed as before.
func TestParseAntigravityEventOnlyExactKey(t *testing.T) {
	for _, doc := range []string{
		`{"hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": {"file_path": "/x"}, "toolcall": {"name": "view_file"}}`,
		`{"hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": {"file_path": "/x"}, "toolCall": "view_file"}`,
		`{"hookEventName": "pre_tool_use", "hook_event_name": "PreToolUse", "tool_name": "read_file", "tool_input": {"target_file": "/x"}}`,
	} {
		e, err := ParseEvent(strings.NewReader(doc))
		if err != nil {
			t.Fatal(err)
		}
		if e.FromAntigravity() {
			t.Errorf("read as Antigravity's: %s", doc)
		}
	}
}

func TestWriteAntigravity(t *testing.T) {
	for _, tc := range []struct {
		d    *Decision
		want string
	}{
		{nil, `"decision": "allow"`},
		{NewDecision(DecisionAllow, "ok"), `"decision": "auto_approve"`},
		{NewDecision(DecisionDeny, "no"), `"decision": "deny"`},
		{NewDecision(DecisionAsk, "?"), `"decision": "force_ask"`},
	} {
		var b bytes.Buffer
		if err := tc.d.WriteAntigravity(&b); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(b.String(), tc.want) {
			t.Errorf("got %s, want %s", b.String(), tc.want)
		}
	}
}
