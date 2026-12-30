package cmd

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/gartnera/lite-sandbox/config"
)

var configSkillsCmd = &cobra.Command{
	Use:   "skills",
	Short: "Manage how lite-sandbox's agent skills instruct the agent",
	Long: `The skill lite-sandbox installs for an agent is a stub that has the agent run
` + "`lite-sandbox skills <name>`" + ` for its full text, which follows these options.
They change only what the agent is told, never what the sandbox enforces, and
take effect the next time the agent loads the skill.`,
}

var configSkillsShowCmd = &cobra.Command{
	Annotations: readOnly,
	Use:         "show",
	Short:       "Show the skill options",
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := loadConfig()
		if err != nil {
			return err
		}
		fmt.Printf("Prefer --no-sandbox: %v\n", cfg.PrefersNoSandbox())
		return nil
	},
}

var configSkillsPreferNoSandboxCmd = &cobra.Command{
	Use:   "prefer-no-sandbox",
	Short: "Manage whether the skills steer the agent toward --no-sandbox command allows",
	Long: `When enabled, the skills tell the agent to ask for a command it needs allowed
with --no-sandbox (run on the host, outside the OS sandbox) and to ask for that
when the OS sandbox is what makes a command fail, rather than granting paths
one at a time. Each allow is still a config request the user approves.
Disabled (the default), they steer the agent to a confined allow and to
--no-sandbox only for a command that cannot run confined.`,
}

// setPreferNoSandbox sets skills.prefer_no_sandbox to on.
func setPreferNoSandbox(on bool) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	// A copy: in a --dir edit the section may be shared with the global config.
	s := config.SkillsConfig{}
	if cfg.Skills != nil {
		s = *cfg.Skills
	}
	s.PreferNoSandbox = &on
	cfg.Skills = &s
	if err := saveConfig(cfg); err != nil {
		return err
	}
	state := "disabled"
	if on {
		state = "enabled"
	}
	fmt.Printf("Prefer --no-sandbox in the skills %s\n", state)
	return nil
}

var configSkillsPreferNoSandboxEnableCmd = &cobra.Command{
	Use:   "enable",
	Short: "Have the skills steer the agent toward --no-sandbox command allows",
	RunE:  func(cmd *cobra.Command, args []string) error { return setPreferNoSandbox(true) },
}

var configSkillsPreferNoSandboxDisableCmd = &cobra.Command{
	Use:   "disable",
	Short: "Have the skills steer the agent toward confined command allows (the default)",
	RunE:  func(cmd *cobra.Command, args []string) error { return setPreferNoSandbox(false) },
}

func init() {
	configCmd.AddCommand(configSkillsCmd)
	configSkillsCmd.AddCommand(configSkillsShowCmd)
	configSkillsCmd.AddCommand(configSkillsPreferNoSandboxCmd)
	configSkillsPreferNoSandboxCmd.AddCommand(configSkillsPreferNoSandboxEnableCmd)
	configSkillsPreferNoSandboxCmd.AddCommand(configSkillsPreferNoSandboxDisableCmd)
}
