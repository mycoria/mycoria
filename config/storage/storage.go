// Package storage loads the router's config and identity from files and
// writes them, with the checks that keep the router's private key to its
// user, and sets up the state directory. Only the command and the instance
// use it: a program that uses Mycoria as a library builds its
// config.Config from a config.Store, without files.
package storage

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/m"
)

// LoadConfig loads the config from the given file. It also reads the names
// that settings had in v0.6.2, and refuses a config that has a setting
// under both its names in one section; it ignores other names that it does not
// know.
//
// On systems other than Windows, it refuses a config that holds
// router.address, which holds the router's private key, if its group or others
// have access to it, as LoadIdentity refuses such an identity file, unless it
// is a secret that Kubernetes mounts, or Docker under /run/secrets, on a tmpfs
// on Linux, which its group and others may read but not write; and, on Unix
// outside a container, such a config that belongs to another user than the
// router's or root, see checkKeyFileOwner.
func LoadConfig(filename string) (*config.Config, error) {
	f, err := os.Open(filename)
	if err != nil {
		return nil, fmt.Errorf("read config file at %s: %w", filename, err)
	}
	defer f.Close() //nolint:errcheck // Only read.
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, fmt.Errorf("read config file at %s: %w", filename, err)
	}

	store := &config.Store{}
	switch {
	case strings.HasSuffix(filename, ".json"):
		err = json.Unmarshal(data, store)
	case strings.HasSuffix(filename, ".yml"):
		fallthrough
	case strings.HasSuffix(filename, ".yaml"):
		err = yaml.Unmarshal(data, store)
	default:
		return nil, fmt.Errorf("unknown type of config file %s: name it .yaml, .yml or .json", filename)
	}
	if err != nil {
		return nil, fmt.Errorf("unmarshal %s: %w", filename, err)
	}
	if hasFileModes && store.Router.Address != (m.AddressStorage{}) {
		// Check the file that was read, not the name, which another program
		// may have pointed to another file since.
		info, err := f.Stat()
		if err != nil {
			return nil, fmt.Errorf("check config file %s: %w", filename, err)
		}
		if info.Mode().Perm()&keyFileMask(f) != 0 {
			return nil, fmt.Errorf("config %s holds the router's private key in router.address, but its group or others have access (mode %s): "+keyFileModeHint,
				filename, info.Mode().Perm(), filename)
		}
		err = checkKeyFileOwner(info, inContainer())
		if err != nil {
			return nil, fmt.Errorf("config %s holds the router's private key in router.address, but %w: "+keyFileOwnerHint, filename, err, filename)
		}
	}

	return store.Parse()
}

// SaveConfig writes the settings of the config c, its Store, to the file, as
// YAML or JSON by its name, with mode 0600, as they may hold the router's
// private key in router.address. It writes a new file and renames it over
// the old one, so that a failed write keeps the old settings. So it needs a
// writable directory, fails for a file mounted on its own, such as by a bind
// mount, and replaces a symbolic link at the name with the file; the new
// file belongs to the caller, and on Windows takes the directory's ACL. It
// writes the Store alone, not the config.Config that embeds it, so that
// LoadConfig reads the file back: a marshalled config.Config nests the
// settings under the name of the embedded Store, and adds the fields that
// Store.Parse derives.
func SaveConfig(c *config.Config, filename string) error {
	var (
		data []byte
		err  error
	)
	switch {
	case strings.HasSuffix(filename, ".json"):
		data, err = json.MarshalIndent(&c.Store, "", "  ")
	case strings.HasSuffix(filename, ".yml"):
		fallthrough
	case strings.HasSuffix(filename, ".yaml"):
		data, err = yaml.Marshal(&c.Store)
	default:
		return errors.New("unknown config file type")
	}
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	defer clear(data)

	// CreateTemp creates the file with mode 0600.
	f, err := os.CreateTemp(filepath.Dir(filename), ".config-*.tmp")
	if err != nil {
		return fmt.Errorf("write config to %s: %w", filename, err)
	}
	_, err = f.Write(data)
	// Sync before the rename, so that a crash cannot leave an empty config.
	err = errors.Join(err, f.Sync(), f.Close())
	if err == nil {
		err = os.Rename(f.Name(), filename)
	}
	if err != nil {
		_ = os.Remove(f.Name()) // Leaves no partial config; the write error says what failed.
		return fmt.Errorf("write config to %s: %w", filename, err)
	}
	return nil
}
