package storage

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/mycoria/crop"
)

// dashboardKeyFile is the name of the file in the state directory that holds
// the key of the dashboard's login, in hex.
const dashboardKeyFile = "dashboard-key"

// dashboardKeySize is the size of the key in bytes.
const dashboardKeySize = 32

// errBadDashboardKey is returned for a file that holds no key.
var errBadDashboardKey = errors.New("not a dashboard key")

// ReadDashboardKey returns the key of the dashboard's login from the state
// directory dir, for a program that makes login codes. It fails with an error
// that wraps fs.ErrNotExist if no router whose dashboard needs a login started
// there yet. It does not check who else may read the file: the router does.
func ReadDashboardKey(dir string) ([]byte, error) {
	f, err := os.Open(filepath.Join(dir, dashboardKeyFile))
	if err != nil {
		return nil, fmt.Errorf("open dashboard key: %w", err)
	}
	defer f.Close() //nolint:errcheck // Only read.
	return readDashboardKey(f)
}

// DashboardKey returns the key of the dashboard's login from the state
// directory dir, for the router, which must hold the lock on it. If there is
// none, or one that others may know, it makes a new one, which ends every login:
// where files have a Unix mode and owner, the file must be closed to its group
// and others, and belong to the router's user or root, as an identity file.
func DashboardKey(dir string) ([]byte, error) {
	path := filepath.Join(dir, dashboardKeyFile)
	key, err := privateDashboardKey(path)
	switch {
	case err == nil:
		return key, nil
	case !errors.Is(err, fs.ErrNotExist):
		slog.Warn("making a new key for the dashboard, which ends every login", "file", path, "err", err)
	}

	// crop.NewSecret returns as many bytes from crypto/rand, at least 32.
	key = crop.NewSecret(dashboardKeySize)
	err = writeDashboardKey(path, key)
	if err != nil {
		return nil, err
	}
	return key, nil
}

// privateDashboardKey returns the key in the file at path, unless others may
// know or replace it.
func privateDashboardKey(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck // Only read.

	// Check the file that is read, not its name, which another program may
	// point to another file.
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if hasFileModes && info.Mode().Perm()&keyFileModeMask != 0 {
		return nil, fmt.Errorf("its group or others have access (mode %s)", info.Mode().Perm())
	}
	err = checkKeyFileOwner(info, inContainer())
	if err != nil {
		return nil, err
	}
	return readDashboardKey(f)
}

// readDashboardKey returns the key that the open file f holds.
func readDashboardKey(f *os.File) ([]byte, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("check dashboard key: %w", err)
	}
	// Something else holds no key, and reading a device, such as a terminal, could
	// block forever. A pipe blocks when it is opened, but only who may write to the
	// state directory, and so replace the key too, can put one there.
	if !info.Mode().IsRegular() {
		return nil, errBadDashboardKey
	}
	// The key and a line break, and one byte more to notice a longer file.
	data, err := io.ReadAll(io.LimitReader(f, 2*dashboardKeySize+2))
	defer clear(data)
	if err != nil {
		return nil, fmt.Errorf("read dashboard key: %w", err)
	}
	if len(data) != 2*dashboardKeySize+1 {
		return nil, errBadDashboardKey
	}
	key := make([]byte, dashboardKeySize)
	_, err = hex.Decode(key, data[:2*dashboardKeySize])
	if err != nil {
		// Leave out the error of Decode, which quotes a byte of the file.
		return nil, errBadDashboardKey
	}
	return key, nil
}

// writeDashboardKey writes the key into the file at path, with mode 0600. It
// renames a new file over an old one, so that nobody who opened the old one
// can read the new key, and a crash cannot leave a part of it.
func writeDashboardKey(path string, key []byte) error {
	// With room for the line break, so that append does not copy the key to
	// memory that is not cleared.
	data := make([]byte, 0, 2*dashboardKeySize+1)
	data = append(hex.AppendEncode(data, key), '\n')
	defer clear(data)

	// CreateTemp creates the file with mode 0600.
	f, err := os.CreateTemp(filepath.Dir(path), ".dashboard-key-*.tmp")
	if err != nil {
		return fmt.Errorf("write dashboard key: %w", err)
	}
	_, err = f.Write(data)
	err = errors.Join(err, f.Sync(), f.Close())
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name()) // Leaves no partial key; the write error says what failed.
		return fmt.Errorf("write dashboard key: %w", err)
	}
	return nil
}
