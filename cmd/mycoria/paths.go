package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/mycoria/mycoria/config"
)

// configFileName is the name of the config file in the config directory.
const configFileName = "config.yaml"

// paths are the config file and the directories that the flags select. A
// directory that no flag sets is empty; see withConfigDefaults and
// stateDirOrDefault.
type paths struct {
	configFile string
	configDir  string
	stateDir   string
}

// resolvePaths returns the paths that the flags select: --dir sets the
// config and the state directory, --config-dir and --state-dir one each, and
// the deprecated --config the config file and, as its folder, the config
// directory. The config file is config.yaml in the config directory unless
// --config names one. It refuses --dir together with another of these flags,
// and --config together with --config-dir, as they would disagree.
func resolvePaths(dir, configDir, stateDir, configFile string) (paths, error) {
	switch {
	case dir != "" && (configDir != "" || stateDir != "" || configFile != ""):
		return paths{}, errors.New("--dir sets --config-dir and --state-dir: use either")
	case configFile != "" && configDir != "":
		return paths{}, errors.New("--config sets --config-dir to its folder: use either")
	}

	p := paths{configDir: configDir, stateDir: stateDir}
	if dir != "" {
		p.configDir, p.stateDir = dir, dir
	}
	if configFile != "" {
		p.configFile, p.configDir = configFile, filepath.Dir(configFile)
	}
	return p, nil
}

// withConfigDefaults returns the paths with the config directory in
// ~/.mycoria if no flag sets it, and the config file in the config directory
// if --config does not name one. It fails if the config directory needs the
// default and the home directory is unknown, as when a service runs without
// HOME.
func (p paths) withConfigDefaults() (paths, error) {
	if p.configDir == "" {
		dir, err := defaultDir("config", "--dir, or --config-dir and --state-dir")
		if err != nil {
			return paths{}, err
		}
		p.configDir = dir
	}
	if p.configFile == "" {
		p.configFile = filepath.Join(p.configDir, configFileName)
	}
	return p, nil
}

// stateDirOrDefault returns the state directory, ~/.mycoria if no flag sets
// it. It is looked up only when needed, so that a config that sets the
// deprecated system.statePath runs without HOME.
func (p paths) stateDirOrDefault() (string, error) {
	if p.stateDir != "" {
		return p.stateDir, nil
	}
	// Only --state-dir: --dir conflicts with the flag that set the config
	// directory, or else withConfigDefaults found the home directory.
	return defaultDir("state", "--state-dir")
}

// loadConfig loads the config file of the paths; if there is none, the error
// names the command that generates one.
func loadConfig(p paths) (*config.Config, error) {
	c, err := config.LoadConfig(p.configFile)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("no config at %s: generate one with `mycoria config generate`, with the same --dir, --config-dir, --state-dir or --config flags", p.configFile)
	case err != nil:
		return nil, fmt.Errorf("failed to load config: %w", err)
	}
	return c, nil
}

// defaultDir returns ~/.mycoria, the default config and state directory. If
// the home directory is unknown, the error names the kind of directory and
// the flags that set it.
func defaultDir(kind, flags string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("no home directory for the default %s directory ~/.mycoria: %w: set %s", kind, err, flags)
	}
	return filepath.Join(home, ".mycoria"), nil
}
