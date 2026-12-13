package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/mycoria/mycoria/m"
)

// hasFileModes is whether the system has Unix file modes, which LoadIdentity
// checks for access to the identity file; Windows has ACLs instead, which it
// does not check.
const hasFileModes = runtime.GOOS != "windows"

// badIdentityHint tells what to do about an identity file in the config
// directory that does not load.
const badIdentityHint = "restore it from a backup, or remove it: the router then moves router.address there if the config holds it, or asks for a new identity"

// maxIdentityFileSize bounds what LoadIdentity reads of an identity file: a
// SolidV1 identity takes about 6 KB.
const maxIdentityFileSize = 64 << 10

var (
	errNoIdentity        = errors.New("no identity file")
	errSeveralIdentities = errors.New("several identity files")
	errIdentityConflict  = errors.New("router.address and the identity file hold different identities")
)

// IdentityFile returns the path of the identity file of the suite in the
// config directory dir: identity-<suite in lower case>.json.
func IdentityFile(dir, suite string) string {
	return filepath.Join(dir, "identity-"+strings.ToLower(suite)+".json")
}

// LoadIdentity returns the router's own identity: from the identity file at
// path, which --identity names, if it is set; else from the identity file of
// router.suite in the config directory dir, else from the one identity file
// of a supported suite in dir. Without path, it first moves the identity of
// router.address, which configs from before identity files hold, into the
// identity file of its suite in dir; see moveAddressToIdentityFile. With
// path, router.address must hold the identity of that file, if it is set,
// and it writes nothing. It refuses an identity of another suite than
// router.suite, and, on systems other than Windows, an identity file that its
// group or others have access to, as it holds the router's private key.
func (c *Config) LoadIdentity(dir, path string) (*m.Address, error) {
	var (
		id  *m.Address
		err error
	)
	if path != "" {
		id, err = c.loadIdentityOfFlag(path)
	} else {
		id, path, err = c.loadIdentityOfDir(dir)
	}
	if err != nil {
		return nil, err
	}
	if c.Router.Suite != "" {
		suite, _ := m.SuiteOfKeyPairType(id.Type)
		if suite != c.Router.Suite {
			return nil, fmt.Errorf("identity file %s holds a %s identity, but router.suite is %s: set router.suite to %s, or select another identity file",
				path, suite, c.Router.Suite, suite)
		}
	}
	return id, nil
}

// loadIdentityOfFlag loads the identity file at path, which --identity
// names. If router.address is set, it must hold the same identity, so that
// the router does not leave the key of its address in the config unnoticed;
// as the router does not use the config directory's identity files then, it
// writes no file there, so that a copy of router.address can be checked in
// a read-only config directory before router.address is removed.
func (c *Config) loadIdentityOfFlag(path string) (*m.Address, error) {
	_, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		// Name the suite, so that the command does not generate one of the
		// default suite that router.suite refuses; and router.address, so
		// that its key is not replaced by a new one.
		generate := "mycoria config generate --identity " + path
		if c.Router.Suite != "" {
			generate += " --suite " + c.Router.Suite
		}
		drop := "or drop --identity"
		if c.Router.Address != (m.AddressStorage{}) {
			drop = "or drop --identity to use router.address"
		}
		return nil, fmt.Errorf("%w at %s, which --identity names: generate one with `%s`, with the same directory flags, %s",
			errNoIdentity, path, generate, drop)
	}
	id, err := readIdentity(path, "restore it from a backup, or pass another identity file with --identity")
	if err != nil {
		return nil, err
	}
	addr, err := c.routerAddress()
	switch {
	case err != nil:
		return nil, err
	case addr == nil:
		return id, nil
	case addr.IP != id.IP:
		return nil, fmt.Errorf("%w: router.address is %s, identity file %s, which --identity names, is %s: "+
			"to keep %s, pass a file that holds it with --identity; to use %s, remove router.address from the config, which deletes the private key of %s unless you keep a copy",
			errIdentityConflict, addr.IP, path, id.IP, addr.IP, id.IP, addr.IP)
	}
	slog.Info("router.address is not used, as the identity file holds it: remove it from the config", "file", path)
	return id, nil
}

// loadIdentityOfDir moves router.address into its identity file in the
// config directory dir, then loads the identity file that identityFile
// selects, and returns it with its path.
func (c *Config) loadIdentityOfDir(dir string) (*m.Address, string, error) {
	err := c.moveAddressToIdentityFile(dir)
	if err != nil {
		return nil, "", err
	}
	path, err := c.identityFile(dir)
	if err != nil {
		return nil, "", err
	}
	id, err := readIdentity(path, badIdentityHint)
	if err != nil {
		return nil, "", err
	}
	return id, path, nil
}

// identityFile returns the path of the identity file of router.suite in the
// config directory dir, or, if router.suite is not set, of the one identity
// file of a supported suite in dir. Other files in dir that look like
// identity files, such as a backup, do not count. If there is no such file,
// the error names the command that generates one.
func (c *Config) identityFile(dir string) (string, error) {
	if c.Router.Suite != "" {
		path := IdentityFile(dir, c.Router.Suite)
		_, err := os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("%w for router.suite %s in %s: generate one with `mycoria config generate --suite %s`, with the same directory flags",
				errNoIdentity, c.Router.Suite, dir, c.Router.Suite)
		}
		return path, nil
	}
	var found []string
	for _, suite := range m.SuiteNames() {
		path := IdentityFile(dir, suite)
		_, err := os.Lstat(path)
		switch {
		case err == nil:
			found = append(found, path)
		case !errors.Is(err, fs.ErrNotExist):
			return "", fmt.Errorf("check identity file: %w: %s", err, AccessHint(dir, "u+x"))
		}
	}
	switch len(found) {
	case 0:
		return "", fmt.Errorf("%w in %s: generate one with `mycoria config generate`, with the same directory flags", errNoIdentity, dir)
	case 1:
		return found[0], nil
	default:
		return "", fmt.Errorf("%w in %s (%s): set router.suite to the suite of the one to use", errSeveralIdentities, dir, strings.Join(found, ", "))
	}
}

// routerAddress returns the verified identity of router.address, or nil if
// it is not set.
func (c *Config) routerAddress() (*m.Address, error) {
	if c.Router.Address == (m.AddressStorage{}) {
		return nil, nil //nolint:nilnil // Not set is not an error.
	}
	if _, ok := m.SuiteOfKeyPairType(c.Router.Address.Type); !ok {
		return nil, errors.New("router.address: unsupported key pair type: remove router.address from the config")
	}
	addr, err := m.AddressFromStorage(c.Router.Address)
	if err != nil {
		return nil, fmt.Errorf("router.address: %w: remove router.address from the config", err)
	}
	return addr, nil
}

// moveAddressToIdentityFile writes the identity of router.address into the
// identity file of its suite in the config directory dir, if router.address
// is set, so that a router keeps its address when its config is from before
// identity files. It refuses an address that does not verify. If the file
// exists, it must hold the same identity, which makes router.address unused:
// it logs that it can be removed. If it holds another identity, as when
// `config generate` wrote one next to an old config, the error wraps
// errIdentityConflict, so that the router does not switch to another address
// unnoticed. If it cannot write the file, as in a read-only config
// directory, the error says how to move it.
func (c *Config) moveAddressToIdentityFile(dir string) error {
	addr, err := c.routerAddress()
	if err != nil || addr == nil {
		return err
	}
	suite, _ := m.SuiteOfKeyPairType(addr.Type)

	path := IdentityFile(dir, suite)
	_, err = os.Lstat(path)
	switch {
	case err == nil:
		return checkMovedAddress(path, addr)
	case !errors.Is(err, fs.ErrNotExist):
		// Moving router.address creates the identity file in dir.
		return fmt.Errorf("check identity file: %w: %s", err, AccessHint(dir, "u+wx"))
	}
	err = WriteIdentity(path, c.Router.Address, false)
	switch {
	case errors.Is(err, fs.ErrExist):
		// Another process wrote the file since the check.
		return checkMovedAddress(path, addr)
	case err != nil:
		return fmt.Errorf("move router.address into its identity file: %w: start once with write access to %s; "+
			"or copy router.address into a JSON file with the same fields and mode 0600, check that the router starts with it passed with --identity, "+
			"and only then remove router.address, which holds the only copy of the router's private key", err, dir)
	}
	slog.Warn("moved router.address into the identity file: remove router.address from the config", "file", path)
	return nil
}

// checkMovedAddress returns nil if the identity file at path in the config
// directory holds the identity addr of router.address, and logs that
// router.address can be removed; else an error that wraps
// errIdentityConflict.
func checkMovedAddress(path string, addr *m.Address) error {
	id, err := readIdentity(path, badIdentityHint)
	if err != nil {
		return err
	}
	if id.IP != addr.IP {
		return fmt.Errorf("%w: router.address is %s, identity file %s is %s: "+
			"to keep %s, move the identity file away; to use %s, remove router.address from the config, which deletes the private key of %s unless you keep a copy",
			errIdentityConflict, addr.IP, path, id.IP, addr.IP, id.IP, addr.IP)
	}
	slog.Info("router.address is not used, as the identity file holds it: remove it from the config", "file", path)
	return nil
}

// AccessHint returns the hint for a file or directory at path that the
// router may not access, as when a user other than the one who generated it
// runs the router, or when its mode, or that of a directory that holds it,
// denies access to its owner too, as after a restore that drops modes. chmod
// is the access that the router needs on path, as chmod's argument, such as
// u+r for a file that it only reads: the hint asks for no more, so that it
// never makes the identity file writable for nothing. For the directories
// that hold path, it names the access without a command, as another user may
// own them, for whom u+x would change nothing. It names what to do on
// Windows too, which has no chown or chmod, and there the read-only
// attribute for a file that the router writes; Windows ignores that
// attribute on a directory.
func AccessHint(path, chmod string) string {
	hint := "the router needs access to " + path + ": run it as the user who owns it, or chown it to the user who runs the router, " +
		"and give that user access with chmod " + chmod + " on it, and let that user search the directories that hold it; " +
		"on Windows, give that user access in its security settings"
	if strings.Contains(chmod, "w") && !strings.Contains(chmod, "x") {
		hint += " and clear its read-only attribute"
	}
	return hint
}

// readIdentity loads and verifies the identity in the identity file at path.
// It refuses, on systems other than Windows, a file that its group or others
// have access to, as it holds the router's private key; and anything but a
// regular file, a file over maxIdentityFileSize or with unknown fields, with
// an error that ends in hint, which says what to do about such a file. A
// file that the router may not open gets AccessHint instead.
func readIdentity(path, hint string) (*m.Address, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrPermission) {
		return nil, fmt.Errorf("open identity file: %w: %s", err, AccessHint(path, "u+r"))
	}
	if err != nil {
		return nil, fmt.Errorf("open identity file: %w: %s", err, hint)
	}
	defer f.Close() //nolint:errcheck // Only read.

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("check identity file: %w: %s", err, hint)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("identity file %s is not a regular file: %s", path, hint)
	}
	if hasFileModes && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf(
			"identity file %s holds the router's private key, but its group or others have access (mode %s): run chmod 600 %s",
			path, info.Mode().Perm(), path,
		)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxIdentityFileSize+1))
	defer clear(data)
	if err != nil {
		return nil, fmt.Errorf("read identity file: %w", err)
	}
	if len(data) > maxIdentityFileSize {
		return nil, fmt.Errorf("identity file %s is larger than %d bytes: %s", path, maxIdentityFileSize, hint)
	}

	var stored m.AddressStorage
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	err = dec.Decode(&stored)
	if err != nil {
		return nil, fmt.Errorf("identity file %s: %w: %s", path, err, hint)
	}
	id, err := m.AddressFromStorage(stored)
	if err != nil {
		return nil, fmt.Errorf("identity file %s: %w: %s", path, err, hint)
	}
	return id, nil
}

// WriteIdentity writes the stored identity into the identity file at path,
// with mode 0600, as it holds the router's private key. Without replace, it
// refuses to write over an existing file, with an error that wraps
// fs.ErrExist, as that file holds the private key of a router's address,
// which would be lost. With replace, it writes a new file and renames it over
// the old one, so that a failed write keeps the old identity.
func WriteIdentity(path string, stored m.AddressStorage, replace bool) error {
	data, err := json.MarshalIndent(stored, "", "  ") //nolint:gosec // The identity file holds the private key, with mode 0600.
	if err != nil {
		return fmt.Errorf("marshal identity: %w", err)
	}
	data = append(data, '\n')
	defer clear(data)

	if !replace {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return fmt.Errorf("write identity file: %w", err)
		}
		_, err = f.Write(data)
		// Sync, so that a crash cannot leave an empty file, which would stop
		// the router, and keep router.address from being moved again.
		err = errors.Join(err, f.Sync(), f.Close())
		if err != nil {
			_ = os.Remove(path) // Leaves no partial identity; the write error says what failed.
			return fmt.Errorf("write identity file %s: %w", path, err)
		}
		return nil
	}

	f, err := os.CreateTemp(filepath.Dir(path), ".identity-*.tmp")
	if err != nil {
		return fmt.Errorf("write identity file: %w", err)
	}
	_, err = f.Write(data)
	err = errors.Join(err, f.Sync(), f.Close())
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name()) // Leaves no partial identity; the write error says what failed.
		return fmt.Errorf("write identity file %s: %w", path, err)
	}
	return nil
}

// UseStateDir sets the state file to state.json in the state directory dir,
// which it creates with mode 0700 if needed, also if the config sets the
// deprecated system.statePath, whose folder the caller takes as dir. It
// returns the absolute path of dir.
func (c *Config) UseStateDir(dir string) (string, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("state directory: %w", err)
	}
	err = os.MkdirAll(dir, 0o700)
	if err != nil {
		return "", fmt.Errorf("create state directory: %w: pass --state-dir with a directory that the router can write to", err)
	}
	c.System.StatePath = filepath.Join(dir, "state.json")
	return dir, nil
}
