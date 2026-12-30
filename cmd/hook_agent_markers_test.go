package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// markerCombos are the agent markers an event can carry, alone and in every
// overlap the protocol allows (Antigravity's events are translated from their
// own document and carry no other marker).
var markerCombos = map[string]map[string]any{
	"claude":         {},
	"codex":          {"turn_id": "t"},
	"grok":           {"hookEventName": "pre_tool_use"},
	"pi":             {"pi_event": "tool_call"},
	"opencode":       {"opencode_event": "tool.execute.before"},
	"pi+opencode":    {"pi_event": "tool_call", "opencode_event": "tool.execute.before"},
	"pi+codex":       {"pi_event": "tool_call", "turn_id": "t"},
	"pi+grok":        {"pi_event": "tool_call", "hookEventName": "pre_tool_use"},
	"opencode+codex": {"opencode_event": "tool.execute.before", "turn_id": "t"},
	"opencode+grok":  {"opencode_event": "tool.execute.before", "hookEventName": "pre_tool_use"},
	"codex+grok":     {"turn_id": "t", "hookEventName": "pre_tool_use"},
	"all":            {"pi_event": "tool_call", "opencode_event": "tool.execute.before", "turn_id": "t", "hookEventName": "pre_tool_use"},
}

type markerScenario struct {
	name  string
	event string // hook_event_name
	mode  string // permission_mode
	tool  string
	input any
	opts  hookOptions
}

// markerScenarios exercise every per-agent trait: file-write approval, agent
// config writes, shell redirects with and without --bash-ast-hook-mode, the
// sandbox's MCP tools under each agent's naming, config requests, the
// deferral mapping, compact reasons, uninspectable input, dangling symlinks,
// and PermissionRequest.
func markerScenarios(cwd, outside string) []markerScenario {
	cfgReq := hookOptions{configRequests: true}
	validate := hookOptions{validateBash: true, configRequests: true}
	return []markerScenario{
		{"Write inside", "PreToolUse", "default", "Write", map[string]any{"file_path": filepath.Join(cwd, "a.txt"), "content": "x"}, cfgReq},
		{"Write inside, plan", "PreToolUse", "plan", "Write", map[string]any{"file_path": filepath.Join(cwd, "a.txt"), "content": "x"}, cfgReq},
		{"write inside", "PreToolUse", "default", "write", map[string]any{"path": "a.txt", "content": "x"}, cfgReq},
		{"Write opencode.json", "PreToolUse", "default", "Write", map[string]any{"file_path": filepath.Join(cwd, "opencode.json"), "content": "x"}, cfgReq},
		{"write opencode.json", "PreToolUse", "default", "write", map[string]any{"path": "opencode.json", "content": "x"}, cfgReq},
		{"Write dangling link", "PreToolUse", "default", "Write", map[string]any{"file_path": filepath.Join(cwd, "dangling"), "content": "x"}, cfgReq},
		{"write dangling link", "PreToolUse", "default", "write", map[string]any{"path": "dangling", "content": "x"}, cfgReq},
		{"Read outside", "PreToolUse", "default", "Read", map[string]any{"file_path": filepath.Join(outside, "x")}, cfgReq},
		{"read outside", "PreToolUse", "default", "read", map[string]any{"path": filepath.Join(outside, "x")}, cfgReq},
		{"read_file outside", "PreToolUse", "default", "read_file", map[string]any{"target_file": filepath.Join(outside, "x")}, cfgReq},
		{"read_file unreadable", "PreToolUse", "default", "read_file", "not an object", cfgReq},
		{"read unreadable", "PreToolUse", "default", "read", "not an object", cfgReq},
		{"Bash", "PreToolUse", "default", "Bash", map[string]any{"command": "ls"}, cfgReq},
		{"Bash validated", "PreToolUse", "default", "Bash", map[string]any{"command": "ls"}, validate},
		{"Bash invalid", "PreToolUse", "default", "Bash", map[string]any{"command": "sudo ls"}, validate},
		{"bash validated", "PreToolUse", "default", "bash", map[string]any{"command": "ls"}, validate},
		{"powershell validated", "PreToolUse", "default", "powershell", map[string]any{"command": "ls"}, validate},
		{"shell validated", "PreToolUse", "default", "shell", map[string]any{"command": "ls"}, validate},
		{"run_terminal_command validated", "PreToolUse", "default", "run_terminal_command", map[string]any{"command": "ls"}, validate},
		{"Monitor", "PreToolUse", "default", "Monitor", map[string]any{"command": "ls"}, cfgReq},
		{"mcp__lite-sandbox__bash", "PreToolUse", "default", "mcp__lite-sandbox__bash", map[string]any{"command": "ls"}, cfgReq},
		{"lite-sandbox__bash", "PreToolUse", "default", "lite-sandbox__bash", map[string]any{"command": "ls"}, cfgReq},
		{"mcp__lite_sandbox__bash", "PreToolUse", "default", "mcp__lite_sandbox__bash", map[string]any{"command": "ls"}, cfgReq},
		{"lite-sandbox_bash", "PreToolUse", "default", "lite-sandbox_bash", map[string]any{"command": "ls"}, cfgReq},
		{"config request", "PreToolUse", "default", "mcp__lite-sandbox__bash", map[string]any{"command": "lite-sandbox config paths allow " + outside}, cfgReq},
		{"pi config request", "PreToolUse", "default", "mcp__lite_sandbox__bash", map[string]any{"command": "lite-sandbox config paths allow " + outside}, cfgReq},
		{"opencode config request", "PreToolUse", "default", "lite-sandbox_bash", map[string]any{"command": "lite-sandbox config paths allow " + outside}, cfgReq},
		{"unmodeled tool", "PreToolUse", "default", "WebSearch", map[string]any{"query": "x"}, cfgReq},
		{"PermissionRequest plan", "PermissionRequest", "plan", "mcp__lite-sandbox__bash", map[string]any{"command": "ls"}, cfgReq},
		{"PermissionRequest plan grok name", "PermissionRequest", "plan", "lite-sandbox__bash", map[string]any{"command": "ls"}, cfgReq},
	}
}

// runMarkerHook feeds runHook one scenario carrying the given markers and
// returns what it wrote, with the directories replaced by placeholders.
func runMarkerHook(t *testing.T, sc markerScenario, markers map[string]any, cwd, outside string) string {
	t.Helper()
	doc := map[string]any{
		"hook_event_name": sc.event,
		"permission_mode": sc.mode,
		"session_id":      "s",
		"cwd":             cwd,
		"tool_name":       sc.tool,
		"tool_input":      sc.input,
	}
	for k, v := range markers {
		doc[k] = v
	}
	payload, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	c := &cobra.Command{}
	c.SetIn(bytes.NewReader(payload))
	c.SetOut(&out)
	c.SetErr(&bytes.Buffer{})
	if err := runHook(c, sc.opts); err != nil {
		t.Fatalf("runHook: %v", err)
	}
	s := strings.ReplaceAll(out.String(), cwd, "<cwd>")
	return strings.TrimSpace(strings.ReplaceAll(s, outside, "<outside>"))
}

// hookAnswerKind reduces runHook's output to its decision: allow, ask, deny,
// or defer (no output).
func hookAnswerKind(t *testing.T, out string) string {
	t.Helper()
	if out == "" {
		return "defer"
	}
	var d struct {
		HookSpecificOutput struct {
			PermissionDecision string `json:"permissionDecision"`
			Decision           struct {
				Behavior string `json:"behavior"`
			} `json:"decision"`
		} `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal([]byte(out), &d); err != nil {
		t.Fatalf("answer is not JSON: %v\n%s", err, out)
	}
	if b := d.HookSpecificOutput.Decision.Behavior; b != "" {
		return b
	}
	return d.HookSpecificOutput.PermissionDecision
}

// TestHookAgentMarkerDecisions pins the hook's decision for every agent
// marker combination across scenarios that exercise each per-agent trait.
// An event carrying several agents' markers gets the strictest combination
// of their traits, which is what the per-agent checks did before the agent
// traits table replaced them. HOOK_MARKERS_PRINT=1 prints the table.
func TestHookAgentMarkerDecisions(t *testing.T) {
	isolateConfig(t)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	cwd := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(filepath.Join(cwd, "missing", "x"), filepath.Join(cwd, "dangling")); err != nil {
		t.Fatal(err)
	}

	got := map[string]string{}
	full := map[string]string{}
	for combo, markers := range markerCombos {
		for _, sc := range markerScenarios(cwd, outside) {
			out := runMarkerHook(t, sc, markers, cwd, outside)
			key := combo + " | " + sc.name
			got[key] = hookAnswerKind(t, out)
			full[key] = out
		}
	}
	if os.Getenv("HOOK_MARKERS_PRINT") != "" {
		keys := make([]string, 0, len(got))
		for k := range got {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Printf("\t%q: %q,\n", k, got[k])
		}
		if p := os.Getenv("HOOK_MARKERS_FULL"); p != "" {
			b, _ := json.MarshalIndent(full, "", " ")
			_ = os.WriteFile(p, b, 0o644)
		}
	}
	for k, want := range wantMarkerDecisions {
		if got[k] != want {
			t.Errorf("%s: decision %q, want %q\n%s", k, got[k], want, full[k])
		}
	}
	if len(wantMarkerDecisions) != len(got) {
		t.Errorf("%d expected decisions for %d cases", len(wantMarkerDecisions), len(got))
	}
}

// wantMarkerDecisions is the decision for each "<markers> | <scenario>" case,
// as the hook answered before the agent traits table (regenerate with
// HOOK_MARKERS_PRINT=1 only for an intended behavior change).
var wantMarkerDecisions = map[string]string{
	"all | Bash":                                        "defer",
	"all | Bash invalid":                                "defer",
	"all | Bash validated":                              "defer",
	"all | Monitor":                                     "defer",
	"all | PermissionRequest plan":                      "defer",
	"all | PermissionRequest plan grok name":            "defer",
	"all | Read outside":                                "deny",
	"all | Write dangling link":                         "deny",
	"all | Write inside":                                "defer",
	"all | Write inside, plan":                          "defer",
	"all | Write opencode.json":                         "deny",
	"all | bash validated":                              "deny",
	"all | config request":                              "defer",
	"all | lite-sandbox__bash":                          "defer",
	"all | lite-sandbox_bash":                           "defer",
	"all | mcp__lite-sandbox__bash":                     "defer",
	"all | mcp__lite_sandbox__bash":                     "defer",
	"all | opencode config request":                     "defer",
	"all | pi config request":                           "defer",
	"all | powershell validated":                        "deny",
	"all | read outside":                                "deny",
	"all | read unreadable":                             "deny",
	"all | read_file outside":                           "deny",
	"all | read_file unreadable":                        "deny",
	"all | run_terminal_command validated":              "deny",
	"all | shell validated":                             "deny",
	"all | unmodeled tool":                              "defer",
	"all | write dangling link":                         "deny",
	"all | write inside":                                "defer",
	"all | write opencode.json":                         "deny",
	"claude | Bash":                                     "deny",
	"claude | Bash invalid":                             "deny",
	"claude | Bash validated":                           "allow",
	"claude | Monitor":                                  "deny",
	"claude | PermissionRequest plan":                   "allow",
	"claude | PermissionRequest plan grok name":         "allow",
	"claude | Read outside":                             "deny",
	"claude | Write dangling link":                      "defer",
	"claude | Write inside":                             "allow",
	"claude | Write inside, plan":                       "defer",
	"claude | Write opencode.json":                      "ask",
	"claude | bash validated":                           "allow",
	"claude | config request":                           "ask",
	"claude | lite-sandbox__bash":                       "allow",
	"claude | lite-sandbox_bash":                        "defer",
	"claude | mcp__lite-sandbox__bash":                  "allow",
	"claude | mcp__lite_sandbox__bash":                  "defer",
	"claude | opencode config request":                  "defer",
	"claude | pi config request":                        "defer",
	"claude | powershell validated":                     "defer",
	"claude | read outside":                             "deny",
	"claude | read unreadable":                          "defer",
	"claude | read_file outside":                        "deny",
	"claude | read_file unreadable":                     "defer",
	"claude | run_terminal_command validated":           "allow",
	"claude | shell validated":                          "defer",
	"claude | unmodeled tool":                           "defer",
	"claude | write dangling link":                      "defer",
	"claude | write inside":                             "defer",
	"claude | write opencode.json":                      "ask",
	"codex | Bash":                                      "deny",
	"codex | Bash invalid":                              "deny",
	"codex | Bash validated":                            "defer",
	"codex | Monitor":                                   "deny",
	"codex | PermissionRequest plan":                    "defer",
	"codex | PermissionRequest plan grok name":          "defer",
	"codex | Read outside":                              "deny",
	"codex | Write dangling link":                       "defer",
	"codex | Write inside":                              "defer",
	"codex | Write inside, plan":                        "defer",
	"codex | Write opencode.json":                       "deny",
	"codex | bash validated":                            "defer",
	"codex | config request":                            "ask",
	"codex | lite-sandbox__bash":                        "defer",
	"codex | lite-sandbox_bash":                         "defer",
	"codex | mcp__lite-sandbox__bash":                   "defer",
	"codex | mcp__lite_sandbox__bash":                   "defer",
	"codex | opencode config request":                   "defer",
	"codex | pi config request":                         "defer",
	"codex | powershell validated":                      "defer",
	"codex | read outside":                              "deny",
	"codex | read unreadable":                           "defer",
	"codex | read_file outside":                         "deny",
	"codex | read_file unreadable":                      "defer",
	"codex | run_terminal_command validated":            "defer",
	"codex | shell validated":                           "defer",
	"codex | unmodeled tool":                            "defer",
	"codex | write dangling link":                       "defer",
	"codex | write inside":                              "defer",
	"codex | write opencode.json":                       "deny",
	"codex+grok | Bash":                                 "deny",
	"codex+grok | Bash invalid":                         "deny",
	"codex+grok | Bash validated":                       "defer",
	"codex+grok | Monitor":                              "deny",
	"codex+grok | PermissionRequest plan":               "defer",
	"codex+grok | PermissionRequest plan grok name":     "defer",
	"codex+grok | Read outside":                         "deny",
	"codex+grok | Write dangling link":                  "defer",
	"codex+grok | Write inside":                         "defer",
	"codex+grok | Write inside, plan":                   "defer",
	"codex+grok | Write opencode.json":                  "deny",
	"codex+grok | bash validated":                       "defer",
	"codex+grok | config request":                       "defer",
	"codex+grok | lite-sandbox__bash":                   "defer",
	"codex+grok | lite-sandbox_bash":                    "defer",
	"codex+grok | mcp__lite-sandbox__bash":              "defer",
	"codex+grok | mcp__lite_sandbox__bash":              "defer",
	"codex+grok | opencode config request":              "defer",
	"codex+grok | pi config request":                    "defer",
	"codex+grok | powershell validated":                 "defer",
	"codex+grok | read outside":                         "deny",
	"codex+grok | read unreadable":                      "deny",
	"codex+grok | read_file outside":                    "deny",
	"codex+grok | read_file unreadable":                 "deny",
	"codex+grok | run_terminal_command validated":       "defer",
	"codex+grok | shell validated":                      "defer",
	"codex+grok | unmodeled tool":                       "defer",
	"codex+grok | write dangling link":                  "defer",
	"codex+grok | write inside":                         "defer",
	"codex+grok | write opencode.json":                  "deny",
	"grok | Bash":                                       "deny",
	"grok | Bash invalid":                               "deny",
	"grok | Bash validated":                             "allow",
	"grok | Monitor":                                    "deny",
	"grok | PermissionRequest plan":                     "defer",
	"grok | PermissionRequest plan grok name":           "defer",
	"grok | Read outside":                               "deny",
	"grok | Write dangling link":                        "defer",
	"grok | Write inside":                               "defer",
	"grok | Write inside, plan":                         "defer",
	"grok | Write opencode.json":                        "deny",
	"grok | bash validated":                             "allow",
	"grok | config request":                             "allow",
	"grok | lite-sandbox__bash":                         "allow",
	"grok | lite-sandbox_bash":                          "defer",
	"grok | mcp__lite-sandbox__bash":                    "allow",
	"grok | mcp__lite_sandbox__bash":                    "defer",
	"grok | opencode config request":                    "defer",
	"grok | pi config request":                          "defer",
	"grok | powershell validated":                       "defer",
	"grok | read outside":                               "deny",
	"grok | read unreadable":                            "deny",
	"grok | read_file outside":                          "deny",
	"grok | read_file unreadable":                       "deny",
	"grok | run_terminal_command validated":             "allow",
	"grok | shell validated":                            "defer",
	"grok | unmodeled tool":                             "defer",
	"grok | write dangling link":                        "defer",
	"grok | write inside":                               "defer",
	"grok | write opencode.json":                        "deny",
	"opencode | Bash":                                   "allow",
	"opencode | Bash invalid":                           "allow",
	"opencode | Bash validated":                         "allow",
	"opencode | Monitor":                                "allow",
	"opencode | PermissionRequest plan":                 "defer",
	"opencode | PermissionRequest plan grok name":       "defer",
	"opencode | Read outside":                           "allow",
	"opencode | Write dangling link":                    "allow",
	"opencode | Write inside":                           "allow",
	"opencode | Write inside, plan":                     "allow",
	"opencode | Write opencode.json":                    "allow",
	"opencode | bash validated":                         "allow",
	"opencode | config request":                         "allow",
	"opencode | lite-sandbox__bash":                     "allow",
	"opencode | lite-sandbox_bash":                      "allow",
	"opencode | mcp__lite-sandbox__bash":                "allow",
	"opencode | mcp__lite_sandbox__bash":                "allow",
	"opencode | opencode config request":                "ask",
	"opencode | pi config request":                      "allow",
	"opencode | powershell validated":                   "allow",
	"opencode | read outside":                           "deny",
	"opencode | read unreadable":                        "deny",
	"opencode | read_file outside":                      "allow",
	"opencode | read_file unreadable":                   "allow",
	"opencode | run_terminal_command validated":         "allow",
	"opencode | shell validated":                        "deny",
	"opencode | unmodeled tool":                         "allow",
	"opencode | write dangling link":                    "deny",
	"opencode | write inside":                           "allow",
	"opencode | write opencode.json":                    "deny",
	"opencode+codex | Bash":                             "defer",
	"opencode+codex | Bash invalid":                     "defer",
	"opencode+codex | Bash validated":                   "defer",
	"opencode+codex | Monitor":                          "defer",
	"opencode+codex | PermissionRequest plan":           "defer",
	"opencode+codex | PermissionRequest plan grok name": "defer",
	"opencode+codex | Read outside":                     "defer",
	"opencode+codex | Write dangling link":              "defer",
	"opencode+codex | Write inside":                     "defer",
	"opencode+codex | Write inside, plan":               "defer",
	"opencode+codex | Write opencode.json":              "defer",
	"opencode+codex | bash validated":                   "defer",
	"opencode+codex | config request":                   "defer",
	"opencode+codex | lite-sandbox__bash":               "defer",
	"opencode+codex | lite-sandbox_bash":                "defer",
	"opencode+codex | mcp__lite-sandbox__bash":          "defer",
	"opencode+codex | mcp__lite_sandbox__bash":          "defer",
	"opencode+codex | opencode config request":          "ask",
	"opencode+codex | pi config request":                "defer",
	"opencode+codex | powershell validated":             "defer",
	"opencode+codex | read outside":                     "deny",
	"opencode+codex | read unreadable":                  "deny",
	"opencode+codex | read_file outside":                "defer",
	"opencode+codex | read_file unreadable":             "defer",
	"opencode+codex | run_terminal_command validated":   "defer",
	"opencode+codex | shell validated":                  "deny",
	"opencode+codex | unmodeled tool":                   "defer",
	"opencode+codex | write dangling link":              "deny",
	"opencode+codex | write inside":                     "defer",
	"opencode+codex | write opencode.json":              "deny",
	"opencode+grok | Bash":                              "allow",
	"opencode+grok | Bash invalid":                      "allow",
	"opencode+grok | Bash validated":                    "allow",
	"opencode+grok | Monitor":                           "allow",
	"opencode+grok | PermissionRequest plan":            "defer",
	"opencode+grok | PermissionRequest plan grok name":  "defer",
	"opencode+grok | Read outside":                      "deny",
	"opencode+grok | Write dangling link":               "deny",
	"opencode+grok | Write inside":                      "allow",
	"opencode+grok | Write inside, plan":                "allow",
	"opencode+grok | Write opencode.json":               "deny",
	"opencode+grok | bash validated":                    "deny",
	"opencode+grok | config request":                    "allow",
	"opencode+grok | lite-sandbox__bash":                "allow",
	"opencode+grok | lite-sandbox_bash":                 "allow",
	"opencode+grok | mcp__lite-sandbox__bash":           "allow",
	"opencode+grok | mcp__lite_sandbox__bash":           "allow",
	"opencode+grok | opencode config request":           "allow",
	"opencode+grok | pi config request":                 "allow",
	"opencode+grok | powershell validated":              "allow",
	"opencode+grok | read outside":                      "deny",
	"opencode+grok | read unreadable":                   "deny",
	"opencode+grok | read_file outside":                 "deny",
	"opencode+grok | read_file unreadable":              "deny",
	"opencode+grok | run_terminal_command validated":    "deny",
	"opencode+grok | shell validated":                   "deny",
	"opencode+grok | unmodeled tool":                    "allow",
	"opencode+grok | write dangling link":               "deny",
	"opencode+grok | write inside":                      "allow",
	"opencode+grok | write opencode.json":               "deny",
	"pi | Bash":                                         "defer",
	"pi | Bash invalid":                                 "defer",
	"pi | Bash validated":                               "defer",
	"pi | Monitor":                                      "defer",
	"pi | PermissionRequest plan":                       "defer",
	"pi | PermissionRequest plan grok name":             "defer",
	"pi | Read outside":                                 "defer",
	"pi | Write dangling link":                          "defer",
	"pi | Write inside":                                 "defer",
	"pi | Write inside, plan":                           "defer",
	"pi | Write opencode.json":                          "defer",
	"pi | bash validated":                               "allow",
	"pi | config request":                               "defer",
	"pi | lite-sandbox__bash":                           "defer",
	"pi | lite-sandbox_bash":                            "defer",
	"pi | mcp__lite-sandbox__bash":                      "defer",
	"pi | mcp__lite_sandbox__bash":                      "allow",
	"pi | opencode config request":                      "defer",
	"pi | pi config request":                            "ask",
	"pi | powershell validated":                         "deny",
	"pi | read outside":                                 "deny",
	"pi | read unreadable":                              "defer",
	"pi | read_file outside":                            "defer",
	"pi | read_file unreadable":                         "defer",
	"pi | run_terminal_command validated":               "defer",
	"pi | shell validated":                              "defer",
	"pi | unmodeled tool":                               "defer",
	"pi | write dangling link":                          "defer",
	"pi | write inside":                                 "defer",
	"pi | write opencode.json":                          "deny",
	"pi+codex | Bash":                                   "defer",
	"pi+codex | Bash invalid":                           "defer",
	"pi+codex | Bash validated":                         "defer",
	"pi+codex | Monitor":                                "defer",
	"pi+codex | PermissionRequest plan":                 "defer",
	"pi+codex | PermissionRequest plan grok name":       "defer",
	"pi+codex | Read outside":                           "defer",
	"pi+codex | Write dangling link":                    "defer",
	"pi+codex | Write inside":                           "defer",
	"pi+codex | Write inside, plan":                     "defer",
	"pi+codex | Write opencode.json":                    "defer",
	"pi+codex | bash validated":                         "defer",
	"pi+codex | config request":                         "defer",
	"pi+codex | lite-sandbox__bash":                     "defer",
	"pi+codex | lite-sandbox_bash":                      "defer",
	"pi+codex | mcp__lite-sandbox__bash":                "defer",
	"pi+codex | mcp__lite_sandbox__bash":                "defer",
	"pi+codex | opencode config request":                "defer",
	"pi+codex | pi config request":                      "ask",
	"pi+codex | powershell validated":                   "deny",
	"pi+codex | read outside":                           "deny",
	"pi+codex | read unreadable":                        "defer",
	"pi+codex | read_file outside":                      "defer",
	"pi+codex | read_file unreadable":                   "defer",
	"pi+codex | run_terminal_command validated":         "defer",
	"pi+codex | shell validated":                        "defer",
	"pi+codex | unmodeled tool":                         "defer",
	"pi+codex | write dangling link":                    "defer",
	"pi+codex | write inside":                           "defer",
	"pi+codex | write opencode.json":                    "deny",
	"pi+grok | Bash":                                    "defer",
	"pi+grok | Bash invalid":                            "defer",
	"pi+grok | Bash validated":                          "defer",
	"pi+grok | Monitor":                                 "defer",
	"pi+grok | PermissionRequest plan":                  "defer",
	"pi+grok | PermissionRequest plan grok name":        "defer",
	"pi+grok | Read outside":                            "deny",
	"pi+grok | Write dangling link":                     "defer",
	"pi+grok | Write inside":                            "defer",
	"pi+grok | Write inside, plan":                      "defer",
	"pi+grok | Write opencode.json":                     "deny",
	"pi+grok | bash validated":                          "allow",
	"pi+grok | config request":                          "defer",
	"pi+grok | lite-sandbox__bash":                      "defer",
	"pi+grok | lite-sandbox_bash":                       "defer",
	"pi+grok | mcp__lite-sandbox__bash":                 "defer",
	"pi+grok | mcp__lite_sandbox__bash":                 "allow",
	"pi+grok | opencode config request":                 "defer",
	"pi+grok | pi config request":                       "allow",
	"pi+grok | powershell validated":                    "deny",
	"pi+grok | read outside":                            "deny",
	"pi+grok | read unreadable":                         "deny",
	"pi+grok | read_file outside":                       "deny",
	"pi+grok | read_file unreadable":                    "deny",
	"pi+grok | run_terminal_command validated":          "deny",
	"pi+grok | shell validated":                         "defer",
	"pi+grok | unmodeled tool":                          "defer",
	"pi+grok | write dangling link":                     "defer",
	"pi+grok | write inside":                            "defer",
	"pi+grok | write opencode.json":                     "deny",
	"pi+opencode | Bash":                                "allow",
	"pi+opencode | Bash invalid":                        "allow",
	"pi+opencode | Bash validated":                      "allow",
	"pi+opencode | Monitor":                             "allow",
	"pi+opencode | PermissionRequest plan":              "defer",
	"pi+opencode | PermissionRequest plan grok name":    "defer",
	"pi+opencode | Read outside":                        "allow",
	"pi+opencode | Write dangling link":                 "allow",
	"pi+opencode | Write inside":                        "allow",
	"pi+opencode | Write inside, plan":                  "allow",
	"pi+opencode | Write opencode.json":                 "allow",
	"pi+opencode | bash validated":                      "deny",
	"pi+opencode | config request":                      "allow",
	"pi+opencode | lite-sandbox__bash":                  "allow",
	"pi+opencode | lite-sandbox_bash":                   "allow",
	"pi+opencode | mcp__lite-sandbox__bash":             "allow",
	"pi+opencode | mcp__lite_sandbox__bash":             "allow",
	"pi+opencode | opencode config request":             "allow",
	"pi+opencode | pi config request":                   "ask",
	"pi+opencode | powershell validated":                "deny",
	"pi+opencode | read outside":                        "deny",
	"pi+opencode | read unreadable":                     "deny",
	"pi+opencode | read_file outside":                   "allow",
	"pi+opencode | read_file unreadable":                "allow",
	"pi+opencode | run_terminal_command validated":      "allow",
	"pi+opencode | shell validated":                     "deny",
	"pi+opencode | unmodeled tool":                      "allow",
	"pi+opencode | write dangling link":                 "deny",
	"pi+opencode | write inside":                        "allow",
	"pi+opencode | write opencode.json":                 "deny",
}
