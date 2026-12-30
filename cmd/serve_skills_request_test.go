package cmd

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/mcp"

	"github.com/gartnera/lite-sandbox/config"
	"github.com/gartnera/lite-sandbox/internal/configrequest"
	"github.com/gartnera/lite-sandbox/internal/hook"
	"github.com/gartnera/lite-sandbox/internal/skills"
	bash_sandboxed "github.com/gartnera/lite-sandbox/tool/bash_sandboxed"
)

// stubSkillsCommand replaces the `lite-sandbox skills` subprocess and records
// the arguments of each run.
func stubSkillsCommand(t *testing.T) *[][]string {
	t.Helper()
	var runs [][]string
	orig := runSkillsCommand
	runSkillsCommand = func(_ context.Context, _ string, args []string) (string, error) {
		runs = append(runs, args)
		return "# the guide\n", nil
	}
	t.Cleanup(func() { runSkillsCommand = orig })
	return &runs
}

// TestSkillsRequest checks that the server answers `lite-sandbox skills` on
// its own itself, without the sandbox (which does not allow lite-sandbox) and
// without config requests, that the hook pre-approves it, and that the same
// command in a pipeline still goes to the sandbox.
func TestSkillsRequest(t *testing.T) {
	isolateConfig(t)
	isolateConfigRequests(t)
	runs := stubSkillsCommand(t)
	for _, opts := range []serveOptions{{}, {configRequests: true}} {
		*runs = nil
		c := setupClientWith(t, opts)
		const command = "lite-sandbox skills " + skills.SandboxGuide
		if d := evaluate(bashEvent(t, command, false), hookOptions{configRequests: opts.configRequests}); decisionOf(d) != hook.DecisionAllow {
			t.Errorf("configRequests %v: hook decision = %+v, want allow", opts.configRequests, d)
		}
		if text, isErr := runBash(t, c, command); isErr || text != "# the guide\n" {
			t.Errorf("configRequests %v: got %q (error %v), want the guide", opts.configRequests, text, isErr)
		}
		if text, isErr := runBash(t, c, command+" | head"); !isErr || !strings.Contains(text, "lite-sandbox") {
			t.Errorf("configRequests %v: a pipeline should go to the sandbox and be refused, got %q (error %v)", opts.configRequests, text, isErr)
		}
		if want := [][]string{{skills.SandboxGuide}}; !slices.EqualFunc(*runs, want, slices.Equal) {
			t.Errorf("configRequests %v: runs = %q, want %q", opts.configRequests, *runs, want)
		}
	}
}

// TestSkillsRequestDenyAndAsk checks that the user's commands entries hold for
// a skills request: one a deny or ask entry matches goes to the sandbox, which
// refuses it or wants the user's approval, rather than being answered; in open
// mode, which enforces neither, it is answered as usual.
func TestSkillsRequestDenyAndAsk(t *testing.T) {
	isolateConfig(t)
	isolateConfigRequests(t)
	runs := stubSkillsCommand(t)
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	no, yes := false, true
	for _, c := range []struct {
		name    string
		cfg     config.Config
		refusal string // "" when the request is answered
	}{
		{"deny bare", config.Config{Commands: []config.CommandEntry{{Command: "lite-sandbox", Allow: &no}}}, "command deny list"},
		{"deny subcommand", config.Config{Commands: []config.CommandEntry{{Command: "lite-sandbox skills", Allow: &no}}}, "command deny list"},
		{"ask", config.Config{Commands: []config.CommandEntry{{Command: "lite-sandbox skills", Ask: true}}}, "needs the user's approval"},
		{"deny in open mode", config.Config{Mode: "open", Commands: []config.CommandEntry{{Command: "lite-sandbox", Allow: &no}}}, ""},
		{"unrelated deny", config.Config{Commands: []config.CommandEntry{{Command: "lite-sandbox version", Allow: &no}, {Command: "curl", Allow: &yes}}}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			*runs = nil
			sb := bash_sandboxed.NewSandbox()
			t.Cleanup(func() { sb.Close() })
			cfg := c.cfg
			sb.UpdateConfig(&cfg, cwd)
			cl, err := client.NewInProcessClient(newMCPServer(sb, serveOptions{configRequests: true}))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { cl.Close() })
			if _, err := cl.Initialize(context.Background(), mcp.InitializeRequest{Params: mcp.InitializeParams{
				ProtocolVersion: "2024-11-05", ClientInfo: mcp.Implementation{Name: "test-client", Version: "0.0.1"},
			}}); err != nil {
				t.Fatal(err)
			}
			text, isErr := runBash(t, cl, "lite-sandbox skills "+skills.SandboxGuide)
			if c.refusal == "" {
				if isErr || len(*runs) != 1 {
					t.Errorf("got %q (error %v, runs %q), want the request answered", text, isErr, *runs)
				}
				return
			}
			if !isErr || !strings.Contains(text, c.refusal) || len(*runs) != 0 {
				t.Errorf("got %q (error %v, runs %q), want the sandbox's %q", text, isErr, *runs, c.refusal)
			}
		})
	}
}

// TestSkillsRequestBackground checks that a skills request in the background
// from a client that runs tasks is answered at once, not made a task.
func TestSkillsRequestBackground(t *testing.T) {
	isolateConfig(t)
	stubSkillsCommand(t)
	s := newTaskTestServer(t)
	result := s.bash("lite-sandbox skills "+skills.SandboxGuide, true, true)
	if result["resultType"] == "task" {
		t.Fatalf("skills request became a task: %v", result)
	}
	if text, isErr := resultText(t, result); isErr || text != "# the guide\n" {
		t.Fatalf("got %q (error %v), want the guide", text, isErr)
	}
}

// TestSkillsCmd checks the hidden `lite-sandbox skills` command the server
// runs: it renders the skill from the config in effect for the working
// directory, overrides included.
func TestSkillsCmd(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	t.Setenv("LITE_SANDBOX_CONFIG", cfgPath)
	project := t.TempDir()
	t.Chdir(project)
	if !skillsCmd.Hidden {
		t.Error("skills should be hidden from --help")
	}
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		skillsCmd.SetOut(&out)
		defer skillsCmd.SetOut(nil)
		err := skillsCmd.RunE(skillsCmd, args)
		return out.String(), err
	}

	def, err := run(skills.SandboxGuide)
	if err != nil {
		t.Fatal(err)
	}
	if want, _ := skills.Render(skills.SandboxGuide, nil); def != want {
		t.Errorf("with no config, got %q, want the default guide", def)
	}

	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	yaml := "overrides:\n  - path: " + cwd + "\n    skills:\n      prefer_no_sandbox: true\n"
	if err := os.WriteFile(cfgPath, []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	pref, err := run(skills.SandboxGuide)
	if err != nil {
		t.Fatal(err)
	}
	if pref == def || !strings.Contains(pref, "--no-sandbox") || !strings.Contains(pref, "prefers commands to run on the host") {
		t.Errorf("with the project's prefer_no_sandbox, got %q", pref)
	}

	list, err := run()
	if err != nil || !strings.Contains(list, skills.SandboxGuide+"\t") {
		t.Errorf("listing: got %q, %v", list, err)
	}
	if _, err := run("blocked-command"); err == nil {
		t.Error("an unknown skill should be an error")
	}
}

// TestConfigSkillsRequests checks that the skills options read without
// approval and change with it.
func TestConfigSkillsRequests(t *testing.T) {
	for _, c := range []struct {
		args     []string
		readOnly bool
	}{
		{[]string{"skills", "show"}, true},
		{[]string{"skills", "prefer-no-sandbox", "enable"}, false},
		{[]string{"skills", "prefer-no-sandbox", "disable", "--global"}, false},
	} {
		scope, err := parseConfigRequest(configrequest.Request{Args: c.args})
		if err != nil {
			t.Errorf("%q: %v", c.args, err)
			continue
		}
		if scope.ReadOnly != c.readOnly {
			t.Errorf("%q: read-only = %v, want %v", c.args, scope.ReadOnly, c.readOnly)
		}
	}
}
