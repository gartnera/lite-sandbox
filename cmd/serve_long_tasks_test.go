package cmd

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gartnera/lite-sandbox/config"
)

// newLongTasksServer returns a task test server whose sandbox has
// background_long_tasks enabled.
func newLongTasksServer(t *testing.T) *taskTestServer {
	t.Helper()
	s := newTaskTestServer(t)
	on := true
	s.sandbox.UpdateConfig(&config.Config{BackgroundLongTasks: &on}, t.TempDir())
	return s
}

func (s *taskTestServer) bashArgs(args map[string]any, tasks bool) map[string]any {
	s.t.Helper()
	return s.call("tools/call", map[string]any{"name": "bash", "arguments": args}, tasks)
}

// TestLongTasks_ForegroundTimeoutRefused checks that a foreground call from a
// tasks client asking for more than the limit is refused before it runs, with
// the guidance on following a background command.
func TestLongTasks_ForegroundTimeoutRefused(t *testing.T) {
	s := newLongTasksServer(t)
	text, isErr := resultText(t, s.bashArgs(map[string]any{"command": "echo ran", "timeout": 60000.0}, true))
	if !isErr || !strings.Contains(text, "foreground limit") || strings.Contains(text, "ran\n") {
		t.Fatalf("got %q (error %v), want a refusal", text, isErr)
	}
	for _, want := range []string{"run_in_background: true", "Wake up on an interval", "you are told when it finishes", "Wait for a condition", "until grep -q"} {
		if !strings.Contains(text, want) {
			t.Errorf("refusal lacks %q: %s", want, text)
		}
	}
}

// TestLongTasks_PlainClientUnaffected checks that a client that does not run
// MCP tasks, and so would not be woken when a background command exits, keeps
// the usual foreground timeouts and tool description.
func TestLongTasks_PlainClientUnaffected(t *testing.T) {
	prev := longTaskTimeoutMs
	longTaskTimeoutMs = 100
	t.Cleanup(func() { longTaskTimeoutMs = prev })

	s := newLongTasksServer(t)
	if text, isErr := resultText(t, s.bashArgs(map[string]any{"command": "sleep 0.3; echo ok", "timeout": 60000.0}, false)); isErr || text != "ok\n" {
		t.Fatalf("explicit timeout: got %q (error %v), want ok", text, isErr)
	}
	if text, isErr := resultText(t, s.bashArgs(map[string]any{"command": "sleep 0.3; echo ok"}, false)); isErr || text != "ok\n" {
		t.Fatalf("default timeout: got %q (error %v), want ok", text, isErr)
	}
	tools, _ := s.call("tools/list", nil, false)["tools"].([]any)
	for _, tool := range tools {
		if m, _ := tool.(map[string]any); m["name"] == "bash" && strings.Contains(fmt.Sprint(m["description"]), "must run in the background") {
			t.Errorf("plain client got the long-task guidance: %v", m["description"])
		}
	}
}

// TestLongTasks_ShortForegroundRuns checks that calls within the limit, with
// or without a timeout, still run in the foreground.
func TestLongTasks_ShortForegroundRuns(t *testing.T) {
	s := newLongTasksServer(t)
	for _, args := range []map[string]any{
		{"command": "echo ok"},
		{"command": "echo ok", "timeout": float64(config.LongTaskTimeout.Milliseconds())},
	} {
		if text, isErr := resultText(t, s.bashArgs(args, true)); isErr || text != "ok\n" {
			t.Fatalf("%v: got %q (error %v), want ok", args, text, isErr)
		}
	}
}

// TestLongTasks_DefaultTimeoutCapped checks that a foreground call with no
// timeout gets the limit rather than the usual two minutes, and that running
// past it says to rerun in the background.
func TestLongTasks_DefaultTimeoutCapped(t *testing.T) {
	prev := longTaskTimeoutMs
	longTaskTimeoutMs = 200
	t.Cleanup(func() { longTaskTimeoutMs = prev })

	s := newLongTasksServer(t)
	start := time.Now()
	text, isErr := resultText(t, s.bashArgs(map[string]any{"command": "sleep 5"}, true))
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("command ran %v, want it stopped at the limit", elapsed)
	}
	if !isErr || !strings.Contains(text, "ran past the foreground limit") || !strings.Contains(text, "run_in_background: true") {
		t.Fatalf("got %q (error %v), want a timeout with the background guidance", text, isErr)
	}
}

// TestLongTasks_BackgroundUnaffected checks that a background call from a
// tasks client is not held to the limit, whatever timeout it carries: it
// still becomes a task.
func TestLongTasks_BackgroundUnaffected(t *testing.T) {
	s := newLongTasksServer(t)
	result := s.bashArgs(map[string]any{"command": "echo bg", "timeout": 60000.0, "run_in_background": true}, true)
	if result["resultType"] != "task" {
		t.Fatalf("background call did not become a task: %v", result)
	}
}

// TestLongTasks_ShorterTimeoutNoHint checks that a command stopped by a
// shorter timeout the agent chose is not told it ran past the limit.
func TestLongTasks_ShorterTimeoutNoHint(t *testing.T) {
	s := newLongTasksServer(t)
	text, isErr := resultText(t, s.bashArgs(map[string]any{"command": "sleep 5", "timeout": 100.0}, true))
	if !isErr || !strings.Contains(text, "deadline exceeded") {
		t.Fatalf("got %q (error %v), want a timeout", text, isErr)
	}
	if strings.Contains(text, "foreground limit") {
		t.Errorf("agent-chosen timeout got the long-task hint: %s", text)
	}
}

// TestLongTasks_FractionalTimeoutRefusal checks the refusal names a fractional
// timeout as given, not rounded down to the limit.
func TestLongTasks_FractionalTimeoutRefusal(t *testing.T) {
	s := newLongTasksServer(t)
	text, isErr := resultText(t, s.bashArgs(map[string]any{"command": "echo x", "timeout": 10000.5}, true))
	if !isErr || !strings.Contains(text, "timeout 10000.5ms exceeds the 10000ms foreground limit") {
		t.Fatalf("got %q (error %v)", text, isErr)
	}
}

// TestLongTasks_ConditionWatcherRuns checks that the condition watcher the
// guidance suggests passes the sandbox and exits once its condition holds.
func TestLongTasks_ConditionWatcherRuns(t *testing.T) {
	s := newLongTasksServer(t)
	main := s.bashArgs(map[string]any{"command": "sleep 0.3; echo 'listening on :8080'; sleep 30", "run_in_background": true}, false)
	mainText, _ := resultText(t, main)
	out := extractOutputPath(t, mainText)

	watcher := fmt.Sprintf("for i in $(seq 150); do grep -q 'listening on' %s && exit 0; sleep 0.1; done; exit 1", out)
	text, isErr := resultText(t, s.bashArgs(map[string]any{"command": watcher, "run_in_background": true}, false))
	if isErr {
		t.Fatalf("bounded watcher refused: %s", text)
	}
	boundedID := extractShellID(t, text)
	until := fmt.Sprintf("until grep -q 'listening on' %s; do sleep 0.1; done; echo ready", out)
	text, isErr = resultText(t, s.bashArgs(map[string]any{"command": until, "run_in_background": true}, false))
	if isErr {
		t.Fatalf("until watcher refused: %s", text)
	}
	untilID := extractShellID(t, text)

	pending := map[string]bool{boundedID: true, untilID: true}
	deadline := time.Now().Add(10 * time.Second)
	for len(pending) > 0 && time.Now().Before(deadline) {
		for _, p := range s.sandbox.ListBackground() {
			if pending[p.ID] && p.Status != "running" {
				if p.Status != "completed" || p.ExitCode != 0 {
					t.Fatalf("watcher %s ended %s (exit %d)", p.ID, p.Status, p.ExitCode)
				}
				delete(pending, p.ID)
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(pending) == 0 {
		return
	}
	t.Fatal("watcher did not exit once its condition held")
}

// TestLongTasks_ToolDescription checks that tools/list tells the agent about
// the limit only while the option is on.
func TestLongTasks_ToolDescription(t *testing.T) {
	describe := func(s *taskTestServer) (desc, timeout string) {
		tools, _ := s.call("tools/list", nil, true)["tools"].([]any)
		for _, tool := range tools {
			m, _ := tool.(map[string]any)
			if m["name"] != "bash" {
				continue
			}
			props := m["inputSchema"].(map[string]any)["properties"].(map[string]any)
			return fmt.Sprint(m["description"]), fmt.Sprint(props["timeout"].(map[string]any)["description"])
		}
		t.Fatal("no bash tool listed")
		return "", ""
	}

	desc, timeout := describe(newTaskTestServer(t))
	if strings.Contains(desc, "must run in the background") || !strings.Contains(timeout, "120000ms") {
		t.Errorf("option off: description changed: %q / %q", desc, timeout)
	}
	s := newLongTasksServer(t)
	desc, timeout = describe(s)
	if !strings.Contains(desc, "must run in the background") || !strings.Contains(desc, "you are told when it finishes") {
		t.Errorf("option on: description lacks the guidance: %q", desc)
	}
	if !strings.Contains(timeout, "max 10000ms, default 10000ms") {
		t.Errorf("option on: timeout description = %q", timeout)
	}
	// The stored tool is untouched: turning the option off restores it.
	s.sandbox.UpdateConfig(&config.Config{}, t.TempDir())
	if desc, _ = describe(s); strings.Contains(desc, "must run in the background") {
		t.Errorf("option turned off: description still has the guidance: %q", desc)
	}
}
