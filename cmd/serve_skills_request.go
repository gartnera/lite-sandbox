package cmd

import (
	"context"
	"fmt"
	"os"
	"os/exec"

	"github.com/mark3labs/mcp-go/mcp"
)

// runSkillsCommand runs `lite-sandbox skills <args>` in dir and returns its
// combined output. Like runConfigCommand, it runs as a separate process
// because the command prints to stdout, which in this process is the MCP
// transport. A variable so tests can stand in for the binary.
var runSkillsCommand = func(ctx context.Context, dir string, args []string) (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("locating the lite-sandbox binary: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, configCommandTimeout)
	defer cancel()
	c := exec.CommandContext(ctx, exe, append([]string{"skills"}, args...)...)
	c.Dir = dir
	c.Env = append(c.Environ(), "PWD="+dir)
	out, err := c.CombinedOutput()
	return string(out), err
}

// runSkillsRequest answers a skills request — a bash tool command that is
// just `lite-sandbox skills ...` (skills.ParseRequest) — with the skill's
// text, as the config sets it up for cwd. The skill files lite-sandbox
// installs are stubs that tell the agent to run it. Like a read-only config
// request it only reads, so it runs on the host without the user's approval:
// the sandbox does not allow lite-sandbox, and its OS sandbox would hide the
// config the text is rendered from. It answers at once, in the background or
// not.
func runSkillsRequest(ctx context.Context, cwd string, args []string) *mcp.CallToolResult {
	out, err := runSkillsCommand(ctx, cwd, args)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("`lite-sandbox skills` failed: %v\n%s", err, out))
	}
	return mcp.NewToolResultText(out)
}
