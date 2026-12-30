// Package skills holds the text of lite-sandbox's agent skills.
//
// An agent's skill file (the SKILL.md lite-sandbox's Claude Code plugin
// ships) is only a stub: its description, so the agent knows when to load
// it, and an instruction to run `lite-sandbox skills <name>` with the sandbox
// bash tool. That command prints the full text, rendered from the config in
// effect for the working directory, so the config can change how the agent is
// instructed (the `skills` section, config.SkillsConfig) without reinstalling
// anything. Like a read-only config request (internal/configrequest), the
// MCP server runs it itself, on the host, rather than through the sandbox,
// which does not allow lite-sandbox and would hide its config (ParseRequest).
package skills

import (
	"bytes"
	"embed"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"text/template"

	"github.com/gartnera/lite-sandbox/config"
	"github.com/gartnera/lite-sandbox/internal/shellword"
)

// Skill is one agent skill.
type Skill struct {
	// Name is the skill's name, as the agent and `lite-sandbox skills` know
	// it.
	Name string
	// Description says when the agent should load the skill: the stub's
	// frontmatter description.
	Description string
	// file is the skill's full text, a text/template over templateData, in
	// the embedded files.
	file string
}

// SandboxGuide is the skill on working within the sandbox: its boundaries,
// what to do when a command is blocked, and how to ask for a config change.
const SandboxGuide = "sandbox-guide"

var all = []Skill{
	{
		Name: SandboxGuide,
		Description: "How to work within lite-sandbox's boundaries: what to do when it blocks or rejects a shell " +
			"command (a \"not allowed\", \"outside allowed directories\", \"outside the sandbox's readable paths\", " +
			"\"outside the sandbox's writable paths\", \"validation failed\", \"did not pass sandbox validation\" or \"Blocked by lite-sandbox\" error), " +
			"when a command needs a path, program or host the " +
			"sandbox does not allow or fails inside the OS sandbox, or when the user asks to allow a command, path, " +
			"toolchain or host in the sandbox, or to see the sandbox config.",
		file: "sandbox-guide.md",
	},
}

//go:embed *.md
var files embed.FS

// All returns every skill.
func All() []Skill {
	return slices.Clone(all)
}

// Names returns every skill's name.
func Names() []string {
	out := make([]string, len(all))
	for i, s := range all {
		out[i] = s.Name
	}
	return out
}

// Lookup returns the skill named name.
func Lookup(name string) (Skill, bool) {
	for _, s := range all {
		if s.Name == name {
			return s, true
		}
	}
	return Skill{}, false
}

// Command is the command an agent runs to load the skill's full text.
func (s Skill) Command() string {
	return "lite-sandbox skills " + s.Name
}

// Stub is the skill's SKILL.md: frontmatter naming and describing the skill,
// and a body telling the agent to load the full text with Command through
// tool, the sandbox bash tool's name.
func (s Skill) Stub(tool string) string {
	return "---\n" +
		"name: " + s.Name + "\n" +
		"description: " + yamlQuote(s.Description) + "\n" +
		"---\n\n" +
		"Run this with the `" + tool + "` tool, as a command of its own, and follow what it prints:\n\n" +
		"```bash\n" + s.Command() + "\n```\n\n" +
		"It prints this skill's instructions as the user's lite-sandbox config sets them up for this project, " +
		"and runs without a permission prompt.\n"
}

// templateData is what a skill's text is rendered from.
type templateData struct {
	// PreferNoSandbox: steer the agent toward --no-sandbox allows
	// (config.SkillsConfig.PreferNoSandbox).
	PreferNoSandbox bool
}

// Render returns the full text of the skill named name, as cfg (the config
// in effect for the working directory) sets it up.
func Render(name string, cfg *config.Config) (string, error) {
	s, ok := Lookup(name)
	if !ok {
		return "", fmt.Errorf("unknown skill %q; the skills are: %s", name, strings.Join(Names(), ", "))
	}
	src, err := files.ReadFile(s.file)
	if err != nil {
		return "", err
	}
	tmpl, err := template.New(s.file).Option("missingkey=error").Parse(string(src))
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, templateData{PreferNoSandbox: cfg.PrefersNoSandbox()}); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// ParseRequest reports whether command is a skills request: exactly one
// simple command, `lite-sandbox skills` (under any name this binary is
// installed as, with or without a path) followed by literal words. It
// returns the command's words, the name as written first. As with a config
// request (configrequest.Parse), anything more — a pipeline, a list, a
// redirection, a substitution, a variable — is not, and goes to the sandbox.
// The binary that runs is always this one, never the path the command names.
func ParseRequest(command string) ([]string, bool) {
	if !strings.Contains(command, "skills") {
		return nil, false // the fast path for every other command
	}
	words, ok := shellword.ParseConfig(command)
	if !ok {
		return nil, false
	}
	if !slices.Contains(config.SelfCommandNames(), filepath.Base(words[0])) || words[1] != "skills" {
		return nil, false
	}
	return words, true
}

// yamlQuote writes s as a YAML double-quoted scalar.
func yamlQuote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}
