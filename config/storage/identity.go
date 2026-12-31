package storage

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

	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/m"
)

// hasFileModes is whether the system has Unix file modes, which LoadIdentity
// checks for access to the identity file, and LoadConfig for access to a
// config that holds router.address; Windows has ACLs instead, which they do
// not check.
const hasFileModes = runtime.GOOS != "windows"

// keyFileModeMask holds the mode bits that a file with the router's private
// key, an identity file or a config that holds router.address, must not
// have: any access by its group or others. Without group bits, the mask of
// a POSIX ACL on the file is empty too, which keeps out its named users and
// groups, whom the group bits would otherwise cover. NFSv4 ACLs have no
// mask: LoadIdentity and LoadConfig do not see who else they let in. A
// secret that Kubernetes or Docker provides has secretKeyFileModeMask
// instead.
const keyFileModeMask = 0o077

// keyFileModeHint says how to fix the mode of a file that holds the router's
// private key; it takes the file's path.
const keyFileModeHint = "run chmod 600 %s, or for a Docker Compose secret, on the file on the host, " +
	"or for a Nomad template, set perms = \"600\" and uid to the router's user; " +
	"its group and others may read, but not write, a secret on a read-only tmpfs in a Kubernetes pod, if $KUBERNETES_SERVICE_HOST reaches the router, " +
	"or on a tmpfs under /run/secrets in a Docker or Podman container"

// badIdentityHint tells what to do about an identity file in the config
// directory that does not load.
const badIdentityHint = "restore it from a backup, or remove it: the router then selects among the identities left, router.address included, or asks for a new identity"

// maxIdentityFileSize bounds what LoadIdentity reads of an identity file: a
// SolidV1 identity takes about 6 KB.
const maxIdentityFileSize = 64 << 10

var (
	errNoIdentity        = errors.New("no identity file")
	errSeveralIdentities = errors.New("several identities")
	errIdentityConflict  = errors.New("router.address and the identity file hold different identities")
)

// IdentityFile returns the path of the identity file of the suite in the
// config directory dir: identity-<suite in lower case>.json.
func IdentityFile(dir, suite string) string {
	return filepath.Join(dir, "identity-"+strings.ToLower(suite)+".json")
}

// LoadIdentity returns the router's own identity of the config c: from the
// identity file at path, which --identity names, if it is set; else the
// identity of router.suite, or, if router.suite is not set, the only
// identity, among the identity files in the config directory dir and
// router.address. A config holds an identity in router.address in place of
// an identity file, as for a deployment that writes one file; it counts as
// an identity of its suite. Without --identity, router.address must hold the
// same identity as the identity file of its suite in dir, if that exists,
// also if router.suite selects another suite; with --identity, the same
// identity as the file that it names; so that the router never switches
// between two addresses unnoticed. LoadIdentity writes nothing. It refuses
// an identity of another suite than router.suite, and, on systems other than
// Windows, an identity file that its group or others have access to, as it
// holds the router's private key, unless it is a secret that Kubernetes
// mounts, or Docker under /run/secrets, on a tmpfs on Linux, which its group
// and others may read but not write, see providedSecret; and, on Unix
// outside a container, an identity file that belongs to another user than
// the router's or root, see checkKeyFileOwner. LoadConfig refuses such a
// config with router.address.
func LoadIdentity(c *config.Config, dir, path string) (*m.Address, error) {
	var (
		id  *m.Address
		err error
	)
	if path != "" {
		id, err = loadIdentityOfFlag(c, path)
	} else {
		id, path, err = loadIdentityOfDir(c, dir)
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
// the router does not leave the key of its address in the config unnoticed.
func loadIdentityOfFlag(c *config.Config, path string) (*m.Address, error) {
	_, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		// A new identity would conflict with router.address, so offer no
		// generate command then.
		if c.Router.Address != (m.AddressStorage{}) {
			return nil, fmt.Errorf("%w at %s, which --identity names: the config holds router.address, which a new identity would conflict with: "+
				"copy router.address into an identity file there, or drop --identity, so that the router selects among router.address and the identity files of the config directory",
				errNoIdentity, path)
		}
		// Name the suite, so that the command does not generate one of the
		// default suite that router.suite refuses.
		generate := "mycoria config generate --identity " + path
		if c.Router.Suite != "" {
			generate += " --suite " + c.Router.Suite
		}
		return nil, fmt.Errorf("%w at %s, which --identity names: generate one with `%s`, with the same directory flags, or drop --identity",
			errNoIdentity, path, generate)
	}
	id, err := readIdentity(path, "restore it from a backup, or pass another identity file with --identity")
	if err != nil {
		return nil, err
	}
	addr, err := routerAddress(c)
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

// loadIdentityOfDir loads the identity that identityFile selects: an
// identity file in the config directory dir, or router.address. It returns
// the identity with where it is from. If router.address and the identity
// file of its suite both exist, they must hold the same identity, also if
// router.suite selects another suite, so that the conflict shows before
// router.suite changes to theirs.
func loadIdentityOfDir(c *config.Config, dir string) (*m.Address, string, error) {
	addr, err := routerAddress(c)
	if err != nil {
		return nil, "", err
	}
	addrSuite := ""
	if addr != nil {
		addrSuite, _ = m.SuiteOfKeyPairType(addr.Type) // routerAddress checked it.
	}
	path, err := identityFile(c, dir, addrSuite)
	switch {
	case err != nil:
		return nil, "", err
	case path == "":
		return addr, "router.address", nil
	}
	id, err := readIdentity(path, badIdentityHint)
	if err != nil {
		return nil, "", err
	}
	if addr == nil {
		return id, path, nil
	}
	addrPath := IdentityFile(dir, addrSuite)
	same := id
	if path != addrPath {
		same, err = readIdentity(addrPath, badIdentityHint)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			slog.Warn("router.address is not used, as router.suite selects another suite: "+
				"set router.suite to its suite to use it, or remove it, which deletes its private key unless you keep a copy",
				"address", addr.IP, "suite", addrSuite)
			return id, path, nil
		case err != nil:
			return nil, "", err
		}
	}
	if addr.IP != same.IP {
		return nil, "", fmt.Errorf("%w: router.address is %s, identity file %s is %s: "+
			"to keep %s, move the identity file away; to keep %s, remove router.address from the config, which deletes the private key of %s unless you keep a copy",
			errIdentityConflict, addr.IP, addrPath, same.IP, addr.IP, same.IP, addr.IP)
	}
	slog.Info("router.address holds the identity of the identity file: keep one of them", "file", addrPath)
	return id, path, nil
}

// identityFile returns the path of the identity file of router.suite in the
// config directory dir, or, if router.suite is not set, of the one identity
// of a supported suite, where router.address, of the suite addrSuite if that
// is not empty, counts as an identity of its suite. It returns an empty path
// for router.address, which it selects only where no identity file of its
// suite exists. Other files in dir that look like identity files, such as a
// backup, do not count. If there is no identity, the error names the command
// that generates one.
func identityFile(c *config.Config, dir, addrSuite string) (string, error) {
	if c.Router.Suite != "" {
		path := IdentityFile(dir, c.Router.Suite)
		_, err := os.Lstat(path)
		switch {
		case !errors.Is(err, fs.ErrNotExist):
			return path, nil
		case addrSuite == c.Router.Suite:
			return "", nil
		}
		var addrHint string
		if addrSuite != "" {
			addrHint = fmt.Sprintf("; router.address holds a %s identity: to use it, set router.suite to %s, and keep no other identity of %s in the config directory",
				addrSuite, addrSuite, addrSuite)
		}
		return "", fmt.Errorf("%w for router.suite %s in %s: generate one with `mycoria config generate --suite %s`, with the same directory flags%s",
			errNoIdentity, c.Router.Suite, dir, c.Router.Suite, addrHint)
	}
	var found []string
	addrCounts := addrSuite != ""
	for _, suite := range m.SuiteNames() {
		path := IdentityFile(dir, suite)
		_, err := os.Lstat(path)
		switch {
		case err == nil:
			found = append(found, path)
			// router.address holds the same identity, which the caller
			// checks.
			addrCounts = addrCounts && suite != addrSuite
		case !errors.Is(err, fs.ErrNotExist):
			return "", fmt.Errorf("check identity file: %w: %s", err, AccessHint(dir, "u+x"))
		}
	}
	switch {
	case len(found) == 0 && !addrCounts:
		return "", fmt.Errorf("%w in %s: generate one with `mycoria config generate`, with the same directory flags", errNoIdentity, dir)
	case len(found) == 0:
		return "", nil
	case len(found) == 1 && !addrCounts:
		return found[0], nil
	}
	if addrCounts {
		found = append(found, "router.address ("+addrSuite+")")
	}
	return "", fmt.Errorf("%w in %s (%s): set router.suite to the suite of the one to use", errSeveralIdentities, dir, strings.Join(found, ", "))
}

// routerAddress returns the verified identity of router.address, or nil if
// it is not set.
func routerAddress(c *config.Config) (*m.Address, error) {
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
// have access to, as it holds the router's private key, unless keyFileMask
// finds it a secret that Kubernetes or Docker provides, which its group and
// others may then read but not write; on Unix outside a container, a file
// that belongs to another user than the router's or root, see
// checkKeyFileOwner; and anything but a regular file, a
// file over maxIdentityFileSize or with unknown fields, with an error that
// ends in hint, which says what to do about such a file. A file that the
// router may not open gets AccessHint instead.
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
	if hasFileModes && info.Mode().Perm()&keyFileMask(f) != 0 {
		return nil, fmt.Errorf(
			"identity file %s holds the router's private key, but its group or others have access (mode %s): "+keyFileModeHint,
			path, info.Mode().Perm(), path,
		)
	}
	err = checkKeyFileOwner(info, inContainer())
	if err != nil {
		return nil, fmt.Errorf("identity file %s holds the router's private key, but %w: "+keyFileOwnerHint, path, err, path)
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
// the old one, so that a failed write keeps the old identity. The rename
// replaces a symbolic link at path with the new file, and leaves the file
// that the link names, with the old private key.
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
		// the router.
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

// UseStateDir sets the state file of the config c to state.json in the state
// directory dir, which it creates with mode 0700 if needed, also if the
// config sets the deprecated system.state_path, whose folder the caller takes
// as dir. It returns the absolute path of dir.
func UseStateDir(c *config.Config, dir string) (string, error) {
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
