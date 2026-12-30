package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/gartnera/lite-sandbox/config"
	"github.com/gartnera/lite-sandbox/internal/skills"
)

// skillsCmd prints an agent skill's full text. Agents run it through the
// sandbox bash tool, which answers it in process (see the bash_sandboxed
// package's validators_self.go) — the skill files lite-sandbox installs are
// stubs that say to. It is hidden from --help: it is for agents, and the same
// text comes out here so a user can see what their agent is told.
var skillsCmd = &cobra.Command{
	Use:    "skills [<name>]",
	Short:  "Print an agent skill's text, as the config sets it up for the working directory",
	Hidden: true,
	Args:   cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		out := cmd.OutOrStdout()
		if len(args) == 0 {
			for _, s := range skills.All() {
				fmt.Fprintf(out, "%s\t%s\n", s.Name, s.Description)
			}
			return nil
		}
		cwd, err := os.Getwd()
		if err != nil {
			return err
		}
		cfg, err := config.LoadSettingsForDirectory(cwd)
		if err != nil {
			return err
		}
		text, err := skills.Render(args[0], cfg)
		if err != nil {
			return err
		}
		_, err = fmt.Fprint(out, text)
		return err
	},
}

func init() {
	rootCmd.AddCommand(skillsCmd)
}
