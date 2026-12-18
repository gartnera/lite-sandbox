package cmd

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/gartnera/lite-sandbox/config"
)

var configBackgroundLongTasksCmd = &cobra.Command{
	Use:   "background-long-tasks",
	Short: fmt.Sprintf("Manage whether commands that may run longer than %s must run in the background", config.LongTaskTimeout),
}

var configBackgroundLongTasksShowCmd = &cobra.Command{
	Annotations: readOnly,
	Use:         "show",
	Short:       "Show whether long commands must run in the background",
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := loadConfig()
		if err != nil {
			return err
		}
		fmt.Printf("Background long tasks: %v\n", cfg.RequiresBackgroundLongTasks())
		return nil
	},
}

var configBackgroundLongTasksEnableCmd = &cobra.Command{
	Use:   "enable",
	Short: fmt.Sprintf("Cap foreground bash commands at %s for MCP-tasks clients; longer ones must use run_in_background: true", config.LongTaskTimeout),
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := loadConfig()
		if err != nil {
			return err
		}
		t := true
		cfg.BackgroundLongTasks = &t
		if err := saveConfig(cfg); err != nil {
			return err
		}
		fmt.Println("Background long tasks enabled")
		return nil
	},
}

var configBackgroundLongTasksDisableCmd = &cobra.Command{
	Use:   "disable",
	Short: "Allow foreground bash commands up to the usual 10-minute timeout",
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := loadConfig()
		if err != nil {
			return err
		}
		f := false
		cfg.BackgroundLongTasks = &f
		if err := saveConfig(cfg); err != nil {
			return err
		}
		fmt.Println("Background long tasks disabled")
		return nil
	},
}

func init() {
	configCmd.AddCommand(configBackgroundLongTasksCmd)
	configBackgroundLongTasksCmd.AddCommand(configBackgroundLongTasksShowCmd)
	configBackgroundLongTasksCmd.AddCommand(configBackgroundLongTasksEnableCmd)
	configBackgroundLongTasksCmd.AddCommand(configBackgroundLongTasksDisableCmd)
}
