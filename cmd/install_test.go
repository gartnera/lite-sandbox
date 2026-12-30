package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/gartnera/lite-sandbox/internal/skills"
)

func TestConfigureMCPServer(t *testing.T) {
	tmpDir := t.TempDir()
	claudeJsonPath := filepath.Join(tmpDir, ".claude.json")

	// Test with non-existent file
	err := configureMCPServer(claudeJsonPath, "/usr/local/bin/lite-sandbox", true)
	if err != nil {
		t.Fatalf("configureMCPServer failed: %v", err)
	}

	// Read and verify the file
	data, err := os.ReadFile(claudeJsonPath)
	if err != nil {
		t.Fatalf("failed to read .claude.json: %v", err)
	}

	var cfg map[string]json.RawMessage
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatalf("failed to parse .claude.json: %v", err)
	}

	var mcpServers map[string]mcpServerConfig
	if err := json.Unmarshal(cfg["mcpServers"], &mcpServers); err != nil {
		t.Fatalf("failed to parse mcpServers: %v", err)
	}

	if len(mcpServers) != 1 {
		t.Fatalf("expected 1 server, got %d", len(mcpServers))
	}

	server, ok := mcpServers["lite-sandbox"]
	if !ok {
		t.Fatal("lite-sandbox server not found")
	}

	if server.Command != "/usr/local/bin/lite-sandbox" {
		t.Errorf("expected command /usr/local/bin/lite-sandbox, got %s", server.Command)
	}

	if !slices.Equal(server.Args, []string{"serve-mcp", "--config-requests"}) {
		t.Errorf("expected args [serve-mcp --config-requests], got %v", server.Args)
	}

	if !server.AlwaysLoad {
		t.Error("expected alwaysLoad to be true when requested")
	}

	// Test updating existing file
	err = configureMCPServer(claudeJsonPath, "/opt/lite-sandbox", true)
	if err != nil {
		t.Fatalf("configureMCPServer failed on update: %v", err)
	}

	// Verify the update
	data, err = os.ReadFile(claudeJsonPath)
	if err != nil {
		t.Fatalf("failed to read .claude.json: %v", err)
	}

	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatalf("failed to parse .claude.json: %v", err)
	}

	if err := json.Unmarshal(cfg["mcpServers"], &mcpServers); err != nil {
		t.Fatalf("failed to parse mcpServers: %v", err)
	}

	server = mcpServers["lite-sandbox"]
	if server.Command != "/opt/lite-sandbox" {
		t.Errorf("expected updated command /opt/lite-sandbox, got %s", server.Command)
	}

	// Test that existing keys in ~/.claude.json are preserved
	existingContent := `{"someKey": "someValue", "numStartups": 5}`
	if err := os.WriteFile(claudeJsonPath, []byte(existingContent), 0644); err != nil {
		t.Fatalf("failed to write existing .claude.json: %v", err)
	}

	err = configureMCPServer(claudeJsonPath, "/usr/local/bin/lite-sandbox", true)
	if err != nil {
		t.Fatalf("configureMCPServer failed with existing content: %v", err)
	}

	data, err = os.ReadFile(claudeJsonPath)
	if err != nil {
		t.Fatalf("failed to read .claude.json: %v", err)
	}

	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatalf("failed to parse .claude.json: %v", err)
	}

	// Verify existing keys are preserved
	if _, ok := cfg["someKey"]; !ok {
		t.Error("existing key 'someKey' was lost")
	}
	if _, ok := cfg["numStartups"]; !ok {
		t.Error("existing key 'numStartups' was lost")
	}
	// Verify mcpServers was added
	if _, ok := cfg["mcpServers"]; !ok {
		t.Error("mcpServers key was not added")
	}
}

// TestConfigureMCPServerAlwaysLoadFalse verifies that alwaysLoad=false omits the
// key entirely and strips a stale one left by a prior alwaysLoad=true install.
func TestConfigureMCPServerAlwaysLoadFalse(t *testing.T) {
	tmpDir := t.TempDir()
	claudeJsonPath := filepath.Join(tmpDir, ".claude.json")

	// Seed with alwaysLoad enabled, then disable it.
	if err := configureMCPServer(claudeJsonPath, "/usr/local/bin/lite-sandbox", true); err != nil {
		t.Fatalf("configureMCPServer failed: %v", err)
	}
	if err := configureMCPServer(claudeJsonPath, "/usr/local/bin/lite-sandbox", false); err != nil {
		t.Fatalf("configureMCPServer failed on disable: %v", err)
	}

	data, err := os.ReadFile(claudeJsonPath)
	if err != nil {
		t.Fatalf("failed to read .claude.json: %v", err)
	}

	// The raw JSON must not carry the alwaysLoad key when disabled.
	if contains(string(data), "alwaysLoad") {
		t.Errorf("expected alwaysLoad key to be absent when false, got:\n%s", data)
	}

	var cfg map[string]json.RawMessage
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatalf("failed to parse .claude.json: %v", err)
	}
	var mcpServers map[string]mcpServerConfig
	if err := json.Unmarshal(cfg["mcpServers"], &mcpServers); err != nil {
		t.Fatalf("failed to parse mcpServers: %v", err)
	}
	if mcpServers["lite-sandbox"].AlwaysLoad {
		t.Error("expected alwaysLoad to be false after disable")
	}
}

func TestConfigurePermissions(t *testing.T) {
	tmpDir := t.TempDir()

	// Test with non-existent file
	err := configurePermissions(tmpDir, claudeOptions{}.plan("/usr/local/bin/lite-sandbox"))
	if err != nil {
		t.Fatalf("configurePermissions failed: %v", err)
	}

	// Read and verify the file
	settingsPath := filepath.Join(tmpDir, "settings.json")
	data, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatalf("failed to read settings.json: %v", err)
	}

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("failed to parse settings.json: %v", err)
	}

	var perms permissionsConfig
	if err := json.Unmarshal(raw["permissions"], &perms); err != nil {
		t.Fatalf("failed to parse permissions: %v", err)
	}

	expected := "mcp__lite-sandbox__bash"
	for _, want := range mcpToolPermissions {
		if !slices.Contains(perms.Allow, want) {
			t.Errorf("expected permission %s not found in %v", want, perms.Allow)
		}
	}

	if !slices.Contains(perms.Deny, "Bash") {
		t.Errorf("expected built-in Bash to be denied, got deny list %v", perms.Deny)
	}

	// Test that running again doesn't duplicate
	err = configurePermissions(tmpDir, claudeOptions{}.plan("/usr/local/bin/lite-sandbox"))
	if err != nil {
		t.Fatalf("configurePermissions failed on second run: %v", err)
	}

	data, err = os.ReadFile(settingsPath)
	if err != nil {
		t.Fatalf("failed to read settings.json: %v", err)
	}

	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("failed to parse settings.json: %v", err)
	}

	if err := json.Unmarshal(raw["permissions"], &perms); err != nil {
		t.Fatalf("failed to parse permissions: %v", err)
	}

	count := 0
	for _, p := range perms.Allow {
		if p == expected {
			count++
		}
	}
	if count != 1 {
		t.Errorf("expected permission to appear once, got %d times", count)
	}

	denyCount := 0
	for _, p := range perms.Deny {
		if p == "Bash" {
			denyCount++
		}
	}
	if denyCount != 1 {
		t.Errorf("expected Bash deny to appear once, got %d times", denyCount)
	}
}

// TestConfigurePermissionsPreservesPermissionKeys checks that settings inside
// the permissions object that lite-sandbox has no opinion about survive an
// install: only allow and deny are ours to edit.
func TestConfigurePermissionsPreservesPermissionKeys(t *testing.T) {
	tmpDir := t.TempDir()
	settingsPath := filepath.Join(tmpDir, "settings.json")

	existing := `{"permissions":{"defaultMode":"acceptEdits","ask":["WebFetch"],"additionalDirectories":["/srv"],"deny":["WebSearch"]}}`
	if err := os.WriteFile(settingsPath, []byte(existing), 0644); err != nil {
		t.Fatalf("write settings.json: %v", err)
	}

	if err := configurePermissions(tmpDir, claudeOptions{}.plan("/usr/local/bin/lite-sandbox")); err != nil {
		t.Fatalf("configurePermissions failed: %v", err)
	}

	data, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatalf("read settings.json: %v", err)
	}
	var raw struct {
		Permissions map[string]json.RawMessage `json:"permissions"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("parse settings.json: %v", err)
	}
	// Compared semantically: the file is rewritten with indentation, so the
	// preserved values come back re-formatted.
	for key, want := range map[string]any{
		"defaultMode":           "acceptEdits",
		"ask":                   []any{"WebFetch"},
		"additionalDirectories": []any{"/srv"},
	} {
		var got any
		if err := json.Unmarshal(raw.Permissions[key], &got); err != nil {
			t.Fatalf("parse permissions.%s: %v", key, err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("permissions.%s = %v, want %v", key, got, want)
		}
	}
	// Ours were still applied, and the user's own deny entry kept.
	var deny []string
	if err := json.Unmarshal(raw.Permissions["deny"], &deny); err != nil {
		t.Fatalf("parse deny: %v", err)
	}
	if !slices.Contains(deny, "Bash") || !slices.Contains(deny, "WebSearch") {
		t.Errorf("deny = %v, want both Bash and the pre-existing WebSearch", deny)
	}
}

func TestConfigurePermissionsPreservesUnknownKeys(t *testing.T) {
	tmpDir := t.TempDir()
	settingsPath := filepath.Join(tmpDir, "settings.json")

	// Write a settings.json with extra keys (like hooks)
	existingContent := `{"hooks": {"PreToolUse": [{"matcher": "Bash"}]}, "someOther": true}`
	if err := os.WriteFile(settingsPath, []byte(existingContent), 0644); err != nil {
		t.Fatalf("failed to write existing settings.json: %v", err)
	}

	err := configurePermissions(tmpDir, claudeOptions{}.plan("/usr/local/bin/lite-sandbox"))
	if err != nil {
		t.Fatalf("configurePermissions failed: %v", err)
	}

	data, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatalf("failed to read settings.json: %v", err)
	}

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("failed to parse settings.json: %v", err)
	}

	// Verify existing keys are preserved
	if _, ok := raw["hooks"]; !ok {
		t.Error("existing key 'hooks' was lost")
	}
	if _, ok := raw["someOther"]; !ok {
		t.Error("existing key 'someOther' was lost")
	}
	// Verify permissions was added
	if _, ok := raw["permissions"]; !ok {
		t.Error("permissions key was not added")
	}
}

func TestConfigureCLAUDEMD(t *testing.T) {
	tmpDir := t.TempDir()

	// Test with non-existent file
	err := configureCLAUDEMD(tmpDir)
	if err != nil {
		t.Fatalf("configureCLAUDEMD failed: %v", err)
	}

	// Read and verify the file
	claudeMDPath := filepath.Join(tmpDir, "CLAUDE.md")
	data, err := os.ReadFile(claudeMDPath)
	if err != nil {
		t.Fatalf("failed to read CLAUDE.md: %v", err)
	}

	content := string(data)
	expectedDirective := "ALWAYS use the mcp__lite-sandbox__bash tool"
	if !contains(content, expectedDirective) {
		t.Errorf("expected CLAUDE.md to contain %q, got:\n%s", expectedDirective, content)
	}

	// Test that running again doesn't duplicate
	err = configureCLAUDEMD(tmpDir)
	if err != nil {
		t.Fatalf("configureCLAUDEMD failed on second run: %v", err)
	}

	data, err = os.ReadFile(claudeMDPath)
	if err != nil {
		t.Fatalf("failed to read CLAUDE.md: %v", err)
	}

	content = string(data)

	// Count occurrences
	count := 0
	for i := 0; i <= len(content)-len(expectedDirective); i++ {
		if content[i:i+len(expectedDirective)] == expectedDirective {
			count++
		}
	}
	if count != 1 {
		t.Errorf("expected directive to appear once, got %d times", count)
	}

	// Test appending to existing file
	tmpDir2 := t.TempDir()
	claudeMDPath2 := filepath.Join(tmpDir2, "CLAUDE.md")
	existingContent := "# Existing Content\n\nSome existing instructions.\n"
	if err := os.WriteFile(claudeMDPath2, []byte(existingContent), 0644); err != nil {
		t.Fatalf("failed to write existing CLAUDE.md: %v", err)
	}

	err = configureCLAUDEMD(tmpDir2)
	if err != nil {
		t.Fatalf("configureCLAUDEMD failed with existing file: %v", err)
	}

	data, err = os.ReadFile(claudeMDPath2)
	if err != nil {
		t.Fatalf("failed to read CLAUDE.md: %v", err)
	}

	content = string(data)
	if !contains(content, "# Existing Content") {
		t.Error("existing content was lost")
	}
	if !contains(content, expectedDirective) {
		t.Error("directive was not added")
	}
}

// TestClaudeHookPlanQuotesBinPath: Claude Code runs the hook command through
// a shell, so a binary path with a space (or any other shell syntax) is
// quoted, and the command really starts that binary with the right arguments.
func TestClaudeHookPlanQuotesBinPath(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	dir := filepath.Join(t.TempDir(), "Jane Doe's $HOME", "bin")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "lite-sandbox")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho \"$@\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name                                        string
		wantHook, validateBash, governFS, configMCP bool
		wantArgs                                    string
	}{
		{name: "default", configMCP: true, wantArgs: "hook --config-requests"},
		{name: "tool hook", wantHook: true, governFS: true, configMCP: true, wantArgs: "hook --config-requests"},
		{name: "bash-ast", wantHook: true, validateBash: true, wantArgs: "hook --validate-bash"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			command, _ := claudeHookPlan(bin, tt.wantHook, tt.validateBash, tt.governFS, tt.configMCP)
			out, err := exec.Command("sh", "-c", command).CombinedOutput()
			if err != nil {
				t.Fatalf("sh -c %q: %v: %s", command, err, out)
			}
			if got := string(out); got != tt.wantArgs+"\n" {
				t.Errorf("sh -c %q ran with %q, want %q", command, got, tt.wantArgs)
			}
			if !isLiteSandboxHookCommand(command, bin) {
				t.Errorf("isLiteSandboxHookCommand(%q) = false for the command install writes", command)
			}
		})
	}
	// An ordinary path is written as it was before quoting, so existing
	// installs' entries don't change.
	if command, _ := claudeHookPlan("/usr/local/bin/lite-sandbox", true, false, true, true); command != "/usr/local/bin/lite-sandbox hook --config-requests" {
		t.Errorf("command = %q, want the path unquoted", command)
	}
}

func TestShellQuotePath(t *testing.T) {
	for _, path := range []string{"/usr/bin/lite-sandbox", "/a b/lite-sandbox", "/a'b/c d", "/a$b/x", "/a\nb/x", "/a\xffb'c/x"} {
		q := shellQuotePath(path)
		out, err := exec.Command("sh", "-c", `printf %s `+q).Output()
		if err != nil {
			t.Fatalf("sh -c printf %s: %v", q, err)
		}
		if string(out) != path {
			t.Errorf("shellQuotePath(%q) = %s, which the shell reads as %q", path, q, out)
		}
	}
}

// TestClaudeHookPlan covers the hook command/matcher for each install mode. In
// every mode that configures the MCP server, the matcher must include the
// sandbox's own MCP tools so the hook pre-approves them in subagents/skills,
// which don't inherit permissions.allow (anthropics/claude-code#18950).
func TestClaudeHookPlan(t *testing.T) {
	const bin = "/usr/local/bin/lite-sandbox"

	tests := []struct {
		name                             string
		wantHook, validateBash, governFS bool
		configMCP                        bool
		wantCommand, wantMatcher         string
	}{
		{
			name:        "default install allows MCP tools via hook",
			configMCP:   true,
			wantCommand: bin + " hook --config-requests",
			wantMatcher: mcpToolMatcher,
		},
		{
			name:     "with-tool-hook governs built-ins and allows MCP tools",
			wantHook: true, governFS: true, configMCP: true,
			wantCommand: bin + " hook --config-requests",
			wantMatcher: hookToolMatcher + "|" + mcpToolMatcher,
		},
		{
			name:     "bash-ast mode matches only Bash (no MCP server)",
			wantHook: true, validateBash: true,
			wantCommand: bin + " hook --validate-bash",
			wantMatcher: bashValidateMatcher,
		},
		{
			name:     "bash-ast with tool hook matches built-ins only",
			wantHook: true, validateBash: true, governFS: true,
			wantCommand: bin + " hook --validate-bash",
			wantMatcher: hookToolMatcher,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			command, matcher := claudeHookPlan(bin, tt.wantHook, tt.validateBash, tt.governFS, tt.configMCP)
			if command != tt.wantCommand {
				t.Errorf("command = %q, want %q", command, tt.wantCommand)
			}
			if matcher != tt.wantMatcher {
				t.Errorf("matcher = %q, want %q", matcher, tt.wantMatcher)
			}
		})
	}
}

// setupDetectionEnv points every detection input (PATH, HOME, CLAUDE_CONFIG_DIR,
// CODEX_HOME, CRUSH_GLOBAL_CONFIG, XDG_CONFIG_HOME, GROK_HOME, PI_CODING_AGENT_DIR) at empty temp directories so
// no real CLI on the test host leaks into the result. It returns the fake home
// and PATH directories.
func setupDetectionEnv(t *testing.T) (homeDir, pathDir string) {
	t.Helper()
	homeDir = t.TempDir()
	pathDir = t.TempDir()
	t.Setenv("HOME", homeDir)
	t.Setenv("PATH", pathDir)
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("CODEX_HOME", "")
	t.Setenv("CRUSH_GLOBAL_CONFIG", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("GROK_HOME", "")
	t.Setenv("PI_CODING_AGENT_DIR", "")
	return homeDir, pathDir
}

func targetNames(targets []installTarget) []string {
	names := make([]string, len(targets))
	for i, t := range targets {
		names[i] = t.name
	}
	return names
}

func TestResolveInstallTargetsAutodetect(t *testing.T) {
	homeDir, pathDir := setupDetectionEnv(t)

	// Nothing installed: autodetection must fail rather than silently do nothing.
	if _, _, err := resolveInstallTargets(nil); err == nil {
		t.Fatal("expected error when no CLI is detected")
	}

	// Config-directory detection.
	if err := os.MkdirAll(filepath.Join(homeDir, ".claude"), 0755); err != nil {
		t.Fatal(err)
	}
	targets, auto, err := resolveInstallTargets(nil)
	if err != nil {
		t.Fatalf("resolveInstallTargets failed: %v", err)
	}
	if !auto || !slices.Equal(targetNames(targets), []string{"claude"}) {
		t.Errorf("expected autodetected [claude], got %v (auto=%v)", targetNames(targets), auto)
	}

	// PATH detection.
	if err := os.WriteFile(filepath.Join(pathDir, "opencode"), []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}
	// CODEX_HOME detection.
	codexDir := t.TempDir()
	t.Setenv("CODEX_HOME", codexDir)
	// CRUSH_GLOBAL_CONFIG detection.
	t.Setenv("CRUSH_GLOBAL_CONFIG", t.TempDir())
	// GROK_HOME detection.
	t.Setenv("GROK_HOME", t.TempDir())
	// pi's agent directory (~/.pi/agent).
	if err := os.MkdirAll(filepath.Join(homeDir, ".pi", "agent"), 0755); err != nil {
		t.Fatal(err)
	}

	targets, _, err = resolveInstallTargets(nil)
	if err != nil {
		t.Fatalf("resolveInstallTargets failed: %v", err)
	}
	if !slices.Equal(targetNames(targets), []string{"claude", "codex", "opencode", "crush", "grok", "pi"}) {
		t.Errorf("expected [claude codex opencode crush grok pi], got %v", targetNames(targets))
	}
}

func TestResolveInstallTargetsExplicit(t *testing.T) {
	setupDetectionEnv(t) // nothing detected — explicit args must still work

	targets, auto, err := resolveInstallTargets([]string{"opencode", "codex", "opencode"})
	if err != nil {
		t.Fatalf("resolveInstallTargets failed: %v", err)
	}
	if auto {
		t.Error("explicit args must not report autodetection")
	}
	// Order preserved, duplicates dropped.
	if !slices.Equal(targetNames(targets), []string{"opencode", "codex"}) {
		t.Errorf("expected [opencode codex], got %v", targetNames(targets))
	}

	if _, _, err := resolveInstallTargets([]string{"cursor"}); err == nil {
		t.Error("expected error for unknown agent name")
	}
}

// TestResolveInstallTargetsDeprecatedCodexFlag verifies the old --codex flag
// still selects the codex target.
func TestResolveInstallTargetsDeprecatedCodexFlag(t *testing.T) {
	setupDetectionEnv(t)

	installCodex = true
	defer func() { installCodex = false }()

	targets, auto, err := resolveInstallTargets(nil)
	if err != nil {
		t.Fatalf("resolveInstallTargets failed: %v", err)
	}
	if auto || !slices.Equal(targetNames(targets), []string{"codex"}) {
		t.Errorf("expected explicit [codex], got %v (auto=%v)", targetNames(targets), auto)
	}
}

func contains(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

// TestRunInstallClaudeHonorsConfigDir checks that the Claude installer writes
// every file under $CLAUDE_CONFIG_DIR when it is set — including .claude.json,
// which Claude Code moves into that directory — and touches nothing in HOME.
func TestRunInstallClaudeHonorsConfigDir(t *testing.T) {
	for _, tc := range []struct {
		plugin bool
		files  []string
	}{
		{true, []string{"skills/lite-sandbox/.claude-plugin/plugin.json", "skills/lite-sandbox-file-tools/hooks/hooks.json", "skills/lite-sandbox-bash-ast/hooks/hooks.json"}},
		{false, []string{".claude.json", "settings.json", "CLAUDE.md"}},
	} {
		t.Run(fmt.Sprintf("plugin=%v", tc.plugin), func(t *testing.T) {
			prev := installPlugin
			installPlugin = tc.plugin
			t.Cleanup(func() { installPlugin = prev })
			testRunInstallClaudeHonorsConfigDir(t, tc.files)
		})
	}
}

func testRunInstallClaudeHonorsConfigDir(t *testing.T, files []string) {
	homeDir := t.TempDir()
	configDir := filepath.Join(t.TempDir(), "claude-config")
	t.Setenv("HOME", homeDir)
	t.Setenv("CLAUDE_CONFIG_DIR", configDir)
	t.Setenv("PATH", t.TempDir()) // so detectClaude cannot short-circuit on a real claude binary

	if err := runInstallClaude("/usr/local/bin/lite-sandbox"); err != nil {
		t.Fatalf("runInstallClaude failed: %v", err)
	}

	for _, name := range files {
		if _, err := os.Stat(filepath.Join(configDir, name)); err != nil {
			t.Errorf("expected %s under CLAUDE_CONFIG_DIR: %v", name, err)
		}
	}
	entries, err := os.ReadDir(homeDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("installer wrote into HOME despite CLAUDE_CONFIG_DIR: %v", entries)
	}
	if !detectClaude() {
		t.Error("detectClaude should see the CLAUDE_CONFIG_DIR directory")
	}
}

// TestConfigureCLAUDEMDReplacesSupersededDirective checks that an install
// over an earlier release's CLAUDE.md rewrites its config request directive
// in place, keeping the user's own text, instead of adding the new one beside
// it, and removes any further copy without leaving blank lines behind.
func TestConfigureCLAUDEMDReplacesSupersededDirective(t *testing.T) {
	old, cur := supersededClaudeDirectives[0], claudeDirectives[1]
	first := claudeDirectives[0]
	for _, c := range []struct{ name, before, want string }{
		{"in place", "# Mine\n\n" + first + "\n\n" + old + "\n\nMore of mine.\n",
			"# Mine\n\n" + first + "\n\n" + cur + "\n\nMore of mine.\n"},
		{"two old copies", first + "\n\n" + old + "\n\nMine.\n\n" + old + "\n",
			first + "\n\n" + cur + "\n\nMine.\n"},
		{"old beside new", first + "\n\n" + old + "\n\nMine.\n\n" + cur + "\n",
			first + "\n\nMine.\n\n" + cur + "\n"},
		{"old copies around new", old + "\n\n" + first + "\n\n" + cur + "\n\n" + old + "\n\n" + old,
			first + "\n\n" + cur + "\n"},
		{"no trailing newline", first + "\n\n" + old, first + "\n\n" + cur},
		{"CRLF", "# Mine\r\n\r\n" + first + "\r\n\r\n" + old + "\r\n",
			"# Mine\r\n\r\n" + first + "\r\n\r\n" + cur + "\r\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "CLAUDE.md")
			if err := os.WriteFile(path, []byte(c.before), 0644); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if err := configureCLAUDEMD(dir); err != nil {
					t.Fatal(err)
				}
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if got := string(data); got != c.want {
				t.Errorf("CLAUDE.md =\n%q\nwant\n%q", got, c.want)
			}
		})
	}
}

// TestSupersededClaudeDirectivesAreNotInCurrent checks that no superseded
// directive is part of the current one: replaceDirectives would otherwise cut
// it out of the directive it has just written.
func TestSupersededClaudeDirectivesAreNotInCurrent(t *testing.T) {
	for _, o := range supersededClaudeDirectives {
		for _, d := range claudeDirectives {
			if strings.Contains(d, o) {
				t.Errorf("superseded directive %q is part of a current one", o)
			}
		}
	}
}

// TestClaudeConfigRequestDirectiveLoadsGuide checks that the config request
// directive names the command that loads the sandbox-guide skill's text,
// exactly as the MCP server recognizes it, so it works with or without the
// skill installed.
func TestClaudeConfigRequestDirectiveLoadsGuide(t *testing.T) {
	cmd := "lite-sandbox skills " + skills.SandboxGuide
	if !strings.Contains(claudeDirectives[1], "`"+cmd+"`") {
		t.Errorf("directive doesn't name `%s`: %s", cmd, claudeDirectives[1])
	}
	if argv, ok := skills.ParseRequest(cmd); !ok || len(argv) != 3 {
		t.Errorf("the MCP server doesn't answer %q as a skills request", cmd)
	}
}
