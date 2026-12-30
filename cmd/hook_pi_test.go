package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode"

	"github.com/spf13/cobra"
	"golang.org/x/text/unicode/norm"

	"github.com/gartnera/lite-sandbox/internal/hook"
)

// runPiHook feeds runHook a tool call the way lite-sandbox's pi extension
// forwards it, and returns the decision, or nil when the hook deferred.
func runPiHook(t *testing.T, cwd, tool string, input map[string]any, opts hookOptions) *hook.Decision {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"hook_event_name": "PreToolUse",
		"pi_event":        hook.PiEventToolCall,
		"session_id":      "s-1",
		"cwd":             cwd,
		"tool_name":       tool,
		"tool_input":      input,
	})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	c := &cobra.Command{}
	c.SetIn(bytes.NewReader(payload))
	c.SetOut(&out)
	c.SetErr(&bytes.Buffer{})
	if err := runHook(c, opts); err != nil {
		t.Fatalf("runHook: %v", err)
	}
	if out.Len() == 0 {
		return nil
	}
	var d hook.Decision
	if err := json.Unmarshal(out.Bytes(), &d); err != nil {
		t.Fatalf("decision is not JSON: %v\n%s", err, out.String())
	}
	return &d
}

func TestPiHookFileTools(t *testing.T) {
	isolateConfig(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	cwd := t.TempDir()
	outside := t.TempDir()

	tests := []struct {
		name     string
		tool     string
		input    map[string]any
		wantDeny bool
	}{
		{"read inside", hook.PiToolRead, map[string]any{"path": "src/main.go"}, false},
		{"read outside", hook.PiToolRead, map[string]any{"path": filepath.Join(outside, "secret")}, true},
		{"read home via tilde", hook.PiToolRead, map[string]any{"path": "~/notes.txt"}, true},
		{"read outside via @", hook.PiToolRead, map[string]any{"path": "@" + filepath.Join(outside, "secret")}, true},
		{"read outside via file URL", hook.PiToolRead, map[string]any{"path": "file://" + filepath.Join(outside, "secret")}, true},
		{"read traversal", hook.PiToolRead, map[string]any{"path": "../../etc/passwd"}, true},
		{"read project .pi", hook.PiToolRead, map[string]any{"path": ".pi/settings.json"}, false},
		{"grep workspace default", hook.PiToolGrep, map[string]any{"pattern": "TODO"}, false},
		{"grep outside", hook.PiToolGrep, map[string]any{"pattern": "TODO", "path": home}, true},
		{"find outside", hook.PiToolFind, map[string]any{"pattern": "*.go", "path": outside}, true},
		{"ls default", hook.PiToolLs, map[string]any{}, false},
		{"ls outside", hook.PiToolLs, map[string]any{"path": "/etc"}, true},
		{"write inside", hook.PiToolWrite, map[string]any{"path": "a.go", "content": "x"}, false},
		{"write outside", hook.PiToolWrite, map[string]any{"path": filepath.Join(outside, "x"), "content": "x"}, true},
		{"edit inside", hook.PiToolEdit, map[string]any{"path": "a.go", "edits": []any{map[string]any{"oldText": "a", "newText": "b"}}}, false},
		{"edit into .git", hook.PiToolEdit, map[string]any{"path": ".git/hooks/pre-commit", "edits": []any{}}, true},
		{"write project .pi extension", hook.PiToolWrite, map[string]any{"path": ".pi/extensions/x.ts", "content": "x"}, true},
		{"write project .claude settings", hook.PiToolWrite, map[string]any{"path": ".claude/settings.json", "content": "{}"}, true},
		{"edit project .pi settings", hook.PiToolEdit, map[string]any{"path": "./.pi/settings.json", "edits": []any{}}, true},
		{"write project opencode.json", hook.PiToolWrite, map[string]any{"path": "opencode.json", "content": "{}"}, true},
		{"write project .opencode plugin", hook.PiToolWrite, map[string]any{"path": ".opencode/plugin/x.ts", "content": "x"}, true},
		{"write project crushrc", hook.PiToolWrite, map[string]any{"path": "sub/crushrc", "content": "x"}, true},
		{"write project AGENTS.md", hook.PiToolWrite, map[string]any{"path": "AGENTS.md", "content": "x"}, false},
		// The same lowercase names mean other tools to Grok; an exact key
		// match keeps a differently cased duplicate from hiding the path.
		{"case-folded duplicate key", hook.PiToolRead, map[string]any{"path": filepath.Join(outside, "secret"), "PATH": "a.go"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := runPiHook(t, cwd, tt.tool, tt.input, hookOptions{})
			if got := decisionOf(d) == hook.DecisionDeny; got != tt.wantDeny {
				t.Fatalf("deny = %v, want %v (decision %+v)", got, tt.wantDeny, d)
			}
		})
	}
}

func TestPiHookAgentConfigWriteReason(t *testing.T) {
	isolateConfig(t)
	cwd := t.TempDir()
	d := runPiHook(t, cwd, hook.PiToolWrite, map[string]any{"path": ".pi/extensions/x.ts", "content": "x"}, hookOptions{})
	if decisionOf(d) != hook.DecisionDeny {
		t.Fatalf("decision = %+v, want deny", d)
	}
	if reason := d.HookSpecificOutput.PermissionDecisionReason; !strings.Contains(reason, ".pi directory") {
		t.Errorf("reason %q does not name the .pi directory", reason)
	}
}

func TestPiHookShellRedirect(t *testing.T) {
	isolateConfig(t)
	cwd := t.TempDir()
	for _, tool := range []string{hook.PiToolBash, hook.PiToolPowerShell} {
		d := runPiHook(t, cwd, tool, map[string]any{"command": "ls"}, hookOptions{})
		if decisionOf(d) != hook.DecisionDeny {
			t.Fatalf("%s: decision = %+v, want deny", tool, d)
		}
		if reason := d.HookSpecificOutput.PermissionDecisionReason; !strings.Contains(reason, "mcp__lite_sandbox__bash") {
			t.Errorf("%s: reason %q does not name pi's sandbox tool", tool, reason)
		}
	}
}

func TestPiHookValidateBash(t *testing.T) {
	isolateConfig(t)
	cwd := t.TempDir()
	opts := hookOptions{validateBash: true}
	if d := runPiHook(t, cwd, hook.PiToolBash, map[string]any{"command": "ls"}, opts); decisionOf(d) != hook.DecisionAllow {
		t.Errorf("ls: decision = %+v, want allow", d)
	}
	if d := runPiHook(t, cwd, hook.PiToolBash, map[string]any{"command": "cat /etc/hosts"}, opts); decisionOf(d) != hook.DecisionDeny {
		t.Errorf("cat /etc/hosts: decision = %+v, want deny", d)
	}
	// PowerShell is not bash: it is redirected even when bash is validated.
	if d := runPiHook(t, cwd, hook.PiToolPowerShell, map[string]any{"command": "ls"}, opts); decisionOf(d) != hook.DecisionDeny {
		t.Errorf("powershell: decision = %+v, want deny", d)
	}
}

func TestPiHookMCPTools(t *testing.T) {
	isolateConfig(t)
	cwd := t.TempDir()
	for _, tool := range []string{piMCPToolPrefix + "bash", piMCPToolPrefix + "list_shells", piMCPToolPrefix + "kill_shell"} {
		if d := runPiHook(t, cwd, tool, map[string]any{"command": "ls"}, hookOptions{configRequests: true}); decisionOf(d) != hook.DecisionAllow {
			t.Errorf("%s: decision = %+v, want allow", tool, d)
		}
	}
	// Claude Code's spelling is not pi's: from pi it is some other tool.
	if d := runPiHook(t, cwd, mcpToolPrefix+"bash", map[string]any{"command": "ls"}, hookOptions{}); d != nil {
		t.Errorf("%s from pi: decision = %+v, want defer", mcpToolPrefix+"bash", d)
	}
}

// TestPiHookAskCommand checks that a pi call to the sandbox's bash tool that
// runs an ask: true command is answered "ask" (the extension then confirms
// with the user) and records the approval the server consumes.
func TestPiHookAskCommand(t *testing.T) {
	dir, c := setupAskProject(t, askConfig, serveOptions{configRequests: true})
	f := filepath.Join(dir, "f")
	if err := os.WriteFile(f, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	const command = "rm f"
	d := runPiHook(t, dir, piMCPToolPrefix+"bash", map[string]any{"command": command}, hookOptions{configRequests: true})
	if decisionOf(d) != hook.DecisionAsk {
		t.Fatalf("hook decision = %+v, want ask", d)
	}
	if text, isErr := runBash(t, c, command); isErr {
		t.Fatalf("approved call failed: %s", text)
	}
	if _, err := os.Stat(f); !os.IsNotExist(err) {
		t.Fatal("approved rm did not run")
	}
}

// TestPiHookConfigRequest checks that a config request from pi is put to the
// user, as from Claude Code.
func TestPiHookConfigRequest(t *testing.T) {
	isolateConfig(t)
	isolateConfigRequests(t)
	cwd, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	d := runPiHook(t, cwd, piMCPToolPrefix+"bash", map[string]any{"command": "lite-sandbox config commands allow make"}, hookOptions{configRequests: true})
	if decisionOf(d) != hook.DecisionAsk {
		t.Fatalf("decision = %+v, want ask", d)
	}
}

func TestPiModelPaths(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, tt := range []struct {
		in   string
		want []string // each must be among the paths returned
	}{
		{"a.go", []string{"a.go"}},
		// pi before 1.11 dropped one leading @; 1.11 keeps it.
		{"@a.go", []string{"a.go", "@a.go"}},
		{"@@a.go", []string{"@a.go", "@@a.go"}},
		{"~", []string{home}},
		{"~/x", []string{filepath.Join(home, "x")}},
		{"@~/x", []string{filepath.Join(home, "x"), "@~/x"}},
		{"~user/x", []string{"~user/x"}},
		// pi before 1.11 turned Unicode spaces into plain ones; 1.11 tries the
		// path as written first.
		{"a\u3000b.go", []string{"a b.go", "a\u3000b.go"}},
		{"~/a\u3000b", []string{filepath.Join(home, "a b"), filepath.Join(home, "a\u3000b")}},
		{"file:///a%E3%80%80b", []string{"/a\u3000b"}},
		// file:// URLs, with the paths Node's fileURLToPath gives.
		{"file:///etc/passwd", []string{"/etc/passwd"}},
		{"file://localhost/etc/x?q#z", []string{"/etc/x"}},
		{"file:///proj/\\..\\..\\etc\\passwd", []string{"/etc/passwd"}},
		{"file:///etc/pas\tswd ", []string{"/etc/passwd"}},
		{"file:///a//../b", []string{"/a/b"}},
		{"file:///a/%2E%2e/etc/x", []string{"/etc/x"}},
		{"file:///a%5C..%5Cb", []string{`/a\..\b`}},
		// Bun, unlike Node, keeps a malformed escape and decodes the rest.
		{"file:///p/.%70i/x%.ts", []string{"/p/.pi/x%.ts"}},
		{"file:///p/%zz%6E%4", []string{"/p/%zzn%4"}},
		{"file://C:/home/x", []string{"/C:/home/x"}},
		{"file:///C|/../home/x", []string{"/C:/home/x"}},
	} {
		got := hook.PiModelPaths(tt.in, "/", false)
		for _, want := range tt.want {
			if !slices.Contains(got, want) {
				t.Errorf("PiModelPaths(%q) = %q, want it to contain %q", tt.in, got, want)
			}
		}
	}
	if got := hook.PiModelPaths("a.go", "/", false); len(got) != 1 {
		t.Errorf("PiModelPaths(a.go) = %q, want only the path as written", got)
	}
}

// TestPiHookOtherSpellings checks that a path is refused when any of the files
// pi may open for it is outside the boundary, including through a link whose
// name differs from the path only in spelling.
func TestPiHookOtherSpellings(t *testing.T) {
	isolateConfig(t)
	outside := t.TempDir()
	cwd := t.TempDir()
	t.Setenv("HOME", filepath.Dir(cwd))
	inHome := "~/" + filepath.Base(cwd)
	for _, name := range []string{"it\u2019s", "a\u3000b", "@link", "Shot 1\u202FPM.d", "cafe\u0301", "plain space"} {
		if err := os.Symlink(outside, filepath.Join(cwd, name)); err != nil {
			t.Fatal(err)
		}
	}
	for _, tt := range []struct {
		path     string
		wantDeny bool
	}{
		{"it's", true},
		{"file://" + cwd + "/it's", true},
		{"Shot 1 PM.d", true},
		{"caf\u00e9", true},
		{"plain\u3000space", true},
		{"@link/secret", true},
		{inHome + "/a\u3000b/secret", true},
		{"file://" + cwd + `/x\..\..\..\..\..\..\..\etc\passwd`, true},
		{"file:///e\ttc/passwd", true},
		{inHome + "/a b", false},
		{"it is\u3000fine.md", false},
		{"file://" + cwd + "/ok.md", false},
	} {
		d := runPiHook(t, cwd, hook.PiToolRead, map[string]any{"path": tt.path}, hookOptions{})
		if got := decisionOf(d) == hook.DecisionDeny; got != tt.wantDeny {
			t.Errorf("%q: deny = %v, want %v (decision %+v)", tt.path, got, tt.wantDeny, d)
		}
	}
}

// TestPiHookProjectWithOtherSpellings checks that absolute paths work in a
// project whose own directory name has another spelling, and that a sibling
// directory with that spelling stays out of bounds.
func TestPiHookProjectWithOtherSpellings(t *testing.T) {
	isolateConfig(t)
	for _, names := range [][2]string{{"o'brien", "o\u2019brien"}, {"jos\u00e9", "jose\u0301"}} {
		root := t.TempDir()
		cwd := filepath.Join(root, names[0])
		if err := os.Mkdir(cwd, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cwd, "a.go"), nil, 0o644); err != nil {
			t.Fatal(err)
		}
		for _, tool := range []string{hook.PiToolRead, hook.PiToolWrite, hook.PiToolEdit, hook.PiToolGrep} {
			for _, path := range []string{"a.go", filepath.Join(cwd, "a.go"), "file://" + cwd + "/a.go", filepath.Join(cwd, "new.go")} {
				if d := runPiHook(t, cwd, tool, map[string]any{"path": path}, hookOptions{}); decisionOf(d) == hook.DecisionDeny {
					t.Errorf("%s %q in its own project was denied: %+v", tool, path, d)
				}
			}
		}

		if d := runPiHook(t, cwd, hook.PiToolLs, map[string]any{"path": cwd}, hookOptions{}); decisionOf(d) == hook.DecisionDeny {
			t.Errorf("ls of the project itself was denied: %+v", d)
		}

		sibling := filepath.Join(root, names[1])
		if err := os.Mkdir(sibling, 0o755); err != nil {
			continue // the file system treats both spellings as one name
		}
		if err := os.WriteFile(filepath.Join(sibling, "secret"), nil, 0o644); err != nil {
			t.Fatal(err)
		}
		// pi before 1.11 respells the resolved path, working directory included.
		if d := runPiHook(t, cwd, hook.PiToolRead, map[string]any{"path": "secret"}, hookOptions{}); decisionOf(d) != hook.DecisionDeny {
			t.Errorf("read of %q, which exists only in %q, was not denied: %+v", "secret", sibling, d)
		}
	}
}

// TestPiModelPathsSameFile checks that a spelling naming the same file as the
// path as written is left out, as every NFD spelling does on APFS. A hard link
// stands in for that on other file systems.
func TestPiModelPathsSameFile(t *testing.T) {
	cwd := t.TempDir()
	if err := os.WriteFile(filepath.Join(cwd, "it's"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(cwd, "it's"), filepath.Join(cwd, "it\u2019s")); err != nil {
		t.Fatal(err)
	}
	if got := hook.PiModelPaths("it's", cwd, true); len(got) != 1 {
		t.Errorf("PiModelPaths = %q, want only the path as written", got)
	}
}

// TestPiHookSpellingUnknown checks that a name whose NFD spelling Go and pi's
// runtime may not agree on is refused, except for write, which tries none.
func TestPiHookSpellingUnknown(t *testing.T) {
	// The unassigned-character check only covers what norm doesn't know when
	// both use the same Unicode version.
	if norm.Version != unicode.Version {
		t.Errorf("golang.org/x/text has Unicode %s, Go %s: update x/text", norm.Version, unicode.Version)
	}
	isolateConfig(t)
	cwd := t.TempDir()
	marks := strings.Repeat("\u0301", 31)
	for _, tt := range []struct {
		tool, path string
		wantDeny   bool
	}{
		{hook.PiToolRead, "\u00e9" + marks + "/secret", true},
		{hook.PiToolEdit, "\u00f4" + marks + "/settings.json", true},
		{hook.PiToolRead, "file://" + cwd + "/%C3%A9" + marks, true},
		{hook.PiToolRead, "\U000E1000/secret", true}, // unassigned
		{hook.PiToolWrite, "\u00e9" + marks, false},
		{hook.PiToolRead, "\u00e9\u0301/ok \U0001F600 \u65e5\u672c.md", false},
	} {
		d := runPiHook(t, cwd, tt.tool, map[string]any{"path": tt.path}, hookOptions{})
		if got := decisionOf(d) == hook.DecisionDeny; got != tt.wantDeny {
			t.Errorf("%s %q: deny = %v, want %v (decision %+v)", tt.tool, tt.path, got, tt.wantDeny, d)
		}
	}
}

// TestPiHookValidateBashLooserModesAsk checks that outside allowlist mode a
// pi bash command that passes the check is put to the user: deferring, as for
// Claude Code, would run it unasked, since pi has no permission prompt.
func TestPiHookValidateBashLooserModesAsk(t *testing.T) {
	t.Setenv("TMPDIR", "/tmp")
	cwd := t.TempDir()
	for _, mode := range []string{"denylist", "open"} {
		t.Run(mode, func(t *testing.T) {
			cfgPath := filepath.Join(t.TempDir(), "config.yaml")
			t.Setenv("LITE_SANDBOX_CONFIG", cfgPath)
			if err := os.WriteFile(cfgPath, []byte("mode: "+mode+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			d := runPiHook(t, cwd, hook.PiToolBash, map[string]any{"command": "curl http://x -o fetched.sh"}, hookOptions{validateBash: true})
			if decisionOf(d) != hook.DecisionAsk {
				t.Fatalf("decision = %+v, want ask", d)
			}
			if reason := d.HookSpecificOutput.PermissionDecisionReason; !strings.Contains(reason, mode+" mode") {
				t.Errorf("reason %q does not name the mode", reason)
			}
		})
	}
}
