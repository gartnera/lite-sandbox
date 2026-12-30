package skills

import (
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/gartnera/lite-sandbox/config"
)

func TestRender(t *testing.T) {
	on := true
	def, err := Render(SandboxGuide, &config.Config{})
	if err != nil {
		t.Fatal(err)
	}
	pref, err := Render(SandboxGuide, &config.Config{Skills: &config.SkillsConfig{PreferNoSandbox: &on}})
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{def, pref} {
		for _, want := range []string{"# Working within lite-sandbox", "## Never work around a rejection", "lite-sandbox config show"} {
			if !strings.Contains(text, want) {
				t.Errorf("guide is missing %q", want)
			}
		}
		if strings.Contains(text, "{{") {
			t.Errorf("guide has unrendered template syntax:\n%s", text)
		}
	}
	// Both variants climb the same ladder above rung 1; only rung 1 differs.
	// (That the quoted errors are the sandbox's own is checked in
	// tool/bash_sandboxed, which emits them.)
	for _, text := range []string{def, pref} {
		flat := strings.Join(strings.Fields(text), " ")
		for _, want := range []string{
			"2. **Read**: `lite-sandbox config paths allow P`",
			"3. **Internal write**: `lite-sandbox config paths allow P --internal --write`",
			"4. **Write**: `lite-sandbox config paths allow P --write`",
			"prints warnings has worked, so that is no reason to move up",
			"Use your judgement: skip rungs that clearly won't help",
			"For a write, though, grant the directory the program writes in",
			"A grant replaces any earlier entry on the same path",
			"don't ask for a path the user denied",
			"An error that names none refuses on purpose",
			"Never ask for an allow the error doesn't name",
			"an agent's configuration (`~/.claude`",
			"When the error names no `paths allow`, the sandbox refuses that path on purpose",
			"never ask for your home directory or a directory above it",
			"never as a plain grant to every command",
		} {
			if !strings.Contains(flat, want) {
				t.Errorf("guide is missing %q", want)
			}
		}
	}
	if !strings.Contains(def, "1. **Allow the program, with paths granted to it alone**") ||
		!strings.Contains(def, "paths allow P --commands X") || strings.Contains(def, "1. **Run the program on the host**") {
		t.Errorf("default guide's rung 1 should be a confined allow with command-scoped paths:\n%s", def)
	}
	// Neither variant's --no-sandbox advice may lift an allowed program's
	// argument checks unqualified.
	for name, text := range map[string]string{"default": def, "prefer_no_sandbox": pref} {
		if !strings.Contains(strings.Join(strings.Fields(text), " "), "lifts the checks") &&
			!strings.Contains(strings.Join(strings.Fields(text), " "), "lift the checks") {
			t.Errorf("%s guide's --no-sandbox advice doesn't warn that it lifts argument checks", name)
		}
	}
	if !strings.Contains(pref, "1. **Run the program on the host**") || !strings.Contains(pref, "commands allow X --no-sandbox") ||
		strings.Contains(pref, "paths allow P --commands X") {
		t.Errorf("prefer_no_sandbox guide's rung 1 should be --no-sandbox:\n%s", pref)
	}
	// A nil config renders the defaults.
	if got, err := Render(SandboxGuide, nil); err != nil || got != def {
		t.Errorf("Render(nil) = %v, want the default guide", err)
	}
	if _, err := Render("blocked-command", nil); err == nil || !strings.Contains(err.Error(), SandboxGuide) {
		t.Errorf("an unknown skill should be refused, naming the skills: %v", err)
	}
}

func TestStub(t *testing.T) {
	for _, s := range All() {
		stub := s.Stub("mcp__x__bash")
		front, body, ok := strings.Cut(strings.TrimPrefix(stub, "---\n"), "\n---\n")
		if !strings.HasPrefix(stub, "---\n") || !ok {
			t.Fatalf("%s: stub has no frontmatter: %q", s.Name, stub)
		}
		var meta struct{ Name, Description string }
		if err := yaml.Unmarshal([]byte(front), &meta); err != nil {
			t.Fatalf("%s: frontmatter does not parse: %v", s.Name, err)
		}
		if meta.Name != s.Name || meta.Description != s.Description {
			t.Errorf("%s: frontmatter = %+v", s.Name, meta)
		}
		if !strings.Contains(body, "`mcp__x__bash`") || !strings.Contains(body, "lite-sandbox skills "+s.Name+"\n") {
			t.Errorf("%s: stub body does not have the agent run the skills command: %q", s.Name, body)
		}
		if _, err := Render(s.Name, nil); err != nil {
			t.Errorf("%s: %v", s.Name, err)
		}
	}
}

func TestParseRequest(t *testing.T) {
	for _, c := range []struct {
		command string
		want    []string
		ok      bool
	}{
		{"lite-sandbox skills sandbox-guide", []string{"lite-sandbox", "skills", "sandbox-guide"}, true},
		{"lite-sandbox skills", []string{"lite-sandbox", "skills"}, true},
		{"/usr/local/bin/lite-sandbox skills 'sandbox-guide'", []string{"/usr/local/bin/lite-sandbox", "skills", "sandbox-guide"}, true},
		{"lite-sandbox skills --help", []string{"lite-sandbox", "skills", "--help"}, true},
		{"lite-sandbox skills sandbox-guide | head", nil, false},
		{"lite-sandbox skills sandbox-guide > out.md", nil, false},
		{"lite-sandbox skills $NAME", nil, false},
		{"lite-sandbox skills sandbox-guide && rm -rf x", nil, false},
		{"cd /tmp; lite-sandbox skills sandbox-guide", nil, false},
		{"X=1 lite-sandbox skills sandbox-guide", nil, false},
		{"lite-sandbox config skills show", nil, false},
		{"other skills sandbox-guide", nil, false},
		{"echo skills", nil, false},
	} {
		got, ok := ParseRequest(c.command)
		if ok != c.ok || ok && !slices.Equal(got, c.want) {
			t.Errorf("ParseRequest(%q) = %q, %v; want %q, %v", c.command, got, ok, c.want, c.ok)
		}
	}
}
