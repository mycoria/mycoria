package main

import (
	"os"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

var (
	rootCmd = &cobra.Command{
		Use: "mycoria",
	}

	dirFlag       = pflag.String("dir", "", "set both --config-dir and --state-dir")
	configDirFlag = pflag.String("config-dir", "", "set the directory of config.yaml and the identity files (default ~/.mycoria)")
	stateDirFlag  = pflag.String("state-dir", "", "set the state directory, which holds state.json, saved.json with what you save in the dashboard, mycoria.pid and, if the dashboard needs a login, dashboard-key (default ~/.mycoria)")
	identityFlag  = pflag.String("identity", "", "set the identity file, instead of the one that router.suite or the config directory selects")
	configFile    = pflag.String("config", "", "deprecated: set the config file, and --config-dir to its folder")
	logLevel      = pflag.String("log", "", "set log level")
	devMode       = pflag.Bool("devmode", false, "enable development mode")
)

func init() {
	// Only fails for an unknown flag or an empty message.
	_ = pflag.CommandLine.MarkDeprecated("config", "use --config-dir, which --config sets to the folder of the config file")
}

func main() {
	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}
