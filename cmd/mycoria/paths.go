package main

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/config/storage"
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
// deprecated system.state_path runs without HOME.
func (p paths) stateDirOrDefault() (string, error) {
	if p.stateDir != "" {
		return p.stateDir, nil
	}
	// Only --state-dir: --dir conflicts with the flag that set the config
	// directory, or else withConfigDefaults found the home directory.
	return defaultDir("state", "--state-dir")
}

// statePathSetting names the setting in messages that send the user to it in the
// config. It is deprecated, so most of the configs that have it have its old name.
const statePathSetting = "system.state_path (or statePath)"

// stateDirOf returns the state directory: the one that --state-dir or --dir
// sets, else the folder of statePath, the config's deprecated
// system.state_path, if it is set, else ~/.mycoria. A statePath together with
// a directory flag is an error, as is one whose file is not named
// state.json, the state directory's state file, as the router would start
// without its state, such as its domain mappings, and leave it behind.
func (p paths) stateDirOf(statePath string) (string, error) {
	switch {
	case statePath == "":
		return p.stateDirOrDefault()
	case p.stateDir != "":
		hint := "remove " + statePathSetting + " from the config"
		target := filepath.Join(p.stateDir, stateFileName)
		abs, err := filepath.Abs(target)
		if err != nil || abs != filepath.Clean(statePath) {
			hint += fmt.Sprintf(", and to keep the router's state, such as its domain mappings, move %s to %s first, and saved.json next to it if there is one", statePath, target)
		}
		return "", fmt.Errorf("system.state_path %s and --state-dir or --dir both set the state directory: %s", statePath, hint)
	case filepath.Base(statePath) != stateFileName:
		// Not a rename in place: another router's statePath may name
		// state.json in the same folder.
		return "", fmt.Errorf(statePathSetting+" %s: the router keeps its state in %s in the state directory: "+
			"move the file to %s in a directory of its own, and replace system.state_path with --state-dir and that directory",
			statePath, stateFileName, stateFileName)
	}
	dir := filepath.Dir(statePath)
	slog.Warn(statePathSetting+" is deprecated: it sets the state directory to "+dir+": remove it from the config and pass --state-dir "+dir, "statePath", statePath)
	return dir, nil
}

// stateFileName is the name of the state file in the state directory.
const stateFileName = "state.json"

// loadConfig loads the config file of the paths; if there is none, the error
// names the command that generates one.
func loadConfig(p paths) (*config.Config, error) {
	c, err := storage.LoadConfig(p.configFile)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("no config at %s: generate one with `mycoria config generate`, with the same --dir, --config-dir, --state-dir or --config flags", p.configFile)
	case errors.Is(err, fs.ErrPermission):
		return nil, fmt.Errorf("failed to load config: %w: %s", err, storage.AccessHint(p.configFile, "u+r"))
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
