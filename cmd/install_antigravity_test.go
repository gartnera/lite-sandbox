package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/gartnera/lite-sandbox/internal/hook"
)

// setupAntigravityHome points HOME at a fresh directory and resets the install
// flags the Antigravity installer reads.
func setupAntigravityHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	prevAST, prevLoad := installBashASTHookMode, installAlwaysLoad
	t.Cleanup(func() { installBashASTHookMode, installAlwaysLoad = prevAST, prevLoad })
	installBashASTHookMode, installAlwaysLoad = false, true
	return home
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := writeFileMkdir(path, []byte(content)); err != nil {
		t.Fatal(err)
	}
}

func readJSONFile(t *testing.T, path string, v any) {
	t.Helper()
	if err := json.Unmarshal([]byte(readFile(t, path)), v); err != nil {
		t.Fatalf("%s is not valid JSON: %v\n%s", path, err, readFile(t, path))
	}
}

func TestInstallAntigravity(t *testing.T) {
	home := setupAntigravityHome(t)
	cfgDir := filepath.Join(home, ".gemini", "config")
	cliDir := filepath.Join(home, ".gemini", "antigravity-cli")

	// Existing user configuration that must survive.
	writeFile(t, filepath.Join(cfgDir, "mcp_config.json"), `{"mcpServers": {"github": {"serverUrl": "https://example.com/mcp/"}}}`)
	writeFile(t, filepath.Join(cfgDir, "hooks.json"), "\xEF\xBB\xBF"+`{"my-linter": {"PostToolUse": [{"matcher": "run_command", "hooks": [{"command": "./lint.sh"}]}]}}`)
	writeFile(t, filepath.Join(cliDir, "settings.json"), `{"agentMode": "auto", "permissions": {"allow": ["command(git)"], "ask": ["mcp(sql/*)"]}}`)

	binPath := "/opt/lite sandbox/lite-sandbox"
	for range 2 { // idempotent
		if err := runInstallAntigravity(binPath); err != nil {
			t.Fatal(err)
		}
	}

	var mcp struct {
		MCPServers map[string]struct {
			Command   string                     `json:"command"`
			Args      []string                   `json:"args"`
			ServerURL string                     `json:"serverUrl"`
			Tools     map[string]map[string]bool `json:"tools"`
		} `json:"mcpServers"`
	}
	readJSONFile(t, filepath.Join(cfgDir, "mcp_config.json"), &mcp)
	srv := mcp.MCPServers["lite-sandbox"]
	if srv.Command != binPath || !slices.Equal(srv.Args, []string{"serve-mcp"}) {
		t.Errorf("lite-sandbox server = %+v", srv)
	}
	for _, tool := range []string{"bash", "kill_shell", "list_shells"} {
		if !srv.Tools[tool]["eager"] {
			t.Errorf("tool %s is not eager: %+v", tool, srv.Tools)
		}
	}
	if mcp.MCPServers["github"].ServerURL == "" {
		t.Error("the user's github server was dropped")
	}

	var hooks map[string]struct {
		PreToolUse []struct {
			Matcher string `json:"matcher"`
			Hooks   []struct {
				Type    string `json:"type"`
				Command string `json:"command"`
				Timeout int    `json:"timeout"`
			} `json:"hooks"`
		} `json:"PreToolUse"`
		PostToolUse []any `json:"PostToolUse"`
	}
	readJSONFile(t, filepath.Join(cfgDir, "hooks.json"), &hooks)
	if len(hooks["my-linter"].PostToolUse) != 1 {
		t.Error("the user's hook was dropped")
	}
	ours := hooks["lite-sandbox"].PreToolUse
	if len(ours) != 1 || len(ours[0].Hooks) != 1 {
		t.Fatalf("lite-sandbox hook = %+v", ours)
	}
	if got, want := ours[0].Hooks[0].Command, `'/opt/lite sandbox/lite-sandbox' hook`; got != want {
		t.Errorf("hook command = %q, want %q", got, want)
	}
	if ours[0].Matcher != hook.AntigravityHookMatcher || ours[0].Hooks[0].Timeout != antigravityHookTimeoutSec {
		t.Errorf("hook = %+v", ours[0])
	}

	var settings struct {
		AgentMode   string `json:"agentMode"`
		Permissions struct {
			Allow []string `json:"allow"`
			Deny  []string `json:"deny"`
			Ask   []string `json:"ask"`
		} `json:"permissions"`
	}
	readJSONFile(t, filepath.Join(cliDir, "settings.json"), &settings)
	if settings.AgentMode != "auto" || !slices.Equal(settings.Permissions.Ask, []string{"mcp(sql/*)"}) {
		t.Errorf("user settings were changed: %+v", settings)
	}
	if !slices.Equal(settings.Permissions.Allow, []string{"command(git)", "mcp(lite-sandbox/*)"}) {
		t.Errorf("allow = %v", settings.Permissions.Allow)
	}
	if !slices.Equal(settings.Permissions.Deny, []string{"command(*)"}) {
		t.Errorf("deny = %v", settings.Permissions.Deny)
	}

	rules := readFile(t, filepath.Join(cfgDir, "rules", "lite-sandbox.md"))
	if !regexp.MustCompile(`(?s)^---\ntrigger: always_on\n.*---\n`).MatchString(rules) {
		t.Errorf("rule lacks the always_on frontmatter Antigravity requires:\n%s", rules)
	}
}

func TestInstallAntigravityLazyTools(t *testing.T) {
	home := setupAntigravityHome(t)
	installAlwaysLoad = false
	if err := runInstallAntigravity("/bin/lite-sandbox"); err != nil {
		t.Fatal(err)
	}
	var mcp struct {
		MCPServers map[string]map[string]any `json:"mcpServers"`
	}
	readJSONFile(t, filepath.Join(home, ".gemini", "config", "mcp_config.json"), &mcp)
	if _, ok := mcp.MCPServers["lite-sandbox"]["tools"]; ok {
		t.Errorf("--always-load=false still marks tools eager: %v", mcp.MCPServers["lite-sandbox"])
	}
}

func TestInstallAntigravityBashASTHookModeSkips(t *testing.T) {
	home := setupAntigravityHome(t)
	installBashASTHookMode = true
	if err := runInstallAntigravity("/bin/lite-sandbox"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(home, ".gemini")); !os.IsNotExist(err) {
		t.Errorf("--bash-ast-hook-mode wrote Antigravity config (stat err %v)", err)
	}
}

func TestInstallAntigravityRejectsInvalidJSON(t *testing.T) {
	home := setupAntigravityHome(t)
	path := filepath.Join(home, ".gemini", "antigravity-cli", "settings.json")
	writeFile(t, path, `{permissions: {}}`)
	if err := runInstallAntigravity("/bin/lite-sandbox"); err == nil {
		t.Fatal("expected an error for a settings.json that isn't JSON")
	}
	if got := readFile(t, path); got != `{permissions: {}}` {
		t.Errorf("settings.json was rewritten: %s", got)
	}
}

func TestInstallAntigravityAlias(t *testing.T) {
	targets, _, err := resolveInstallTargets([]string{"antigravity", "agy"})
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 1 || targets[0].name != "agy" {
		t.Errorf("targets = %+v", targets)
	}
}

// TestAntigravityHookMatcher checks the registered matcher covers every
// governed tool and the sandbox's eager MCP tools, and nothing else.
func TestAntigravitySandboxMCPToolsInSync(t *testing.T) {
	var want []string
	for _, p := range mcpToolPermissions {
		want = append(want, strings.TrimPrefix(p, mcpToolPrefix))
	}
	if !slices.Equal(hook.AntigravitySandboxMCPTools, want) {
		t.Errorf("hook.AntigravitySandboxMCPTools = %v, the MCP server serves %v", hook.AntigravitySandboxMCPTools, want)
	}
}

func TestAntigravityHookMatcher(t *testing.T) {
	re := regexp.MustCompile(hook.AntigravityHookMatcher)
	for _, name := range append(slices.Clone(hook.AntigravityHookTools), "mcp_lite-sandbox_bash", "mcp_lite-sandbox_list_shells") {
		if !re.MatchString(name) {
			t.Errorf("matcher misses %s", name)
		}
	}
	for _, name := range []string{"read_url_content", "ask_question", "mcp_github_create_issue", "xrun_command", "run_command2",
		"mcp_lite-sandbox_x_run", "mcp_lite_sandbox_bash", "mcp_liteXsandbox_bash"} {
		if re.MatchString(name) {
			t.Errorf("matcher matches %s", name)
		}
	}
}
