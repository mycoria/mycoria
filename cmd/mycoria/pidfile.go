package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/mycoria/mycoria/config/storage"
)

// unknownPID is what readPID returns for a PID file without a PID.
const unknownPID = "unknown"

// errLocked is what lockFile and lockDir return when another process holds
// the lock.
var errLocked = errors.New("locked by another process")

// stateLock keeps a second router off the router's state while it runs.
type stateLock struct {
	dir  *os.File // The locked state directory, on Unix; else nil.
	file *os.File // The locked PID file.
}

// Close releases the lock.
func (l *stateLock) Close() error {
	err := l.file.Close()
	if l.dir != nil {
		err = errors.Join(err, l.dir.Close())
	}
	return err
}

// pidFileName is the name of the PID file in the state directory.
const pidFileName = "mycoria.pid"

// lockState locks the state directory dir and writes the process ID into its
// PID file, mycoria.pid, so that a second router on the same state refuses
// to start instead of overwriting the state and announcing the same address
// twice; it also fails early if the router has no access there. If another
// process holds the lock, the error names the PID in the file. On a full disk, the
// file stays without a PID: the user may reach this device only through the router.
//
// On Unix, lockState locks the directory itself as well as the PID file, so
// that deleting the PID file, as one does with a file that looks stale,
// cannot let a second router in; Windows keeps an open file from being
// deleted. The locks last until Close or until the process ends, also when
// it crashes, so that the file left behind never blocks a start: the lock,
// not the file, tells whether a router runs. They do not keep a router with
// the same identity off another state directory.
func lockState(dir string) (*stateLock, error) {
	var (
		l       = &stateLock{}
		pidPath = filepath.Join(dir, pidFileName)
		openErr *fs.PathError
		err     error
	)
	l.dir, err = lockDir(dir)
	switch {
	case errors.Is(err, errLocked):
		return nil, lockedError(dir, readPIDFile(pidPath))
	case errors.As(err, &openErr):
		return nil, fmt.Errorf("lock state directory: %w: %s", err, storage.AccessHint(dir, stateDirAccess))
	case err != nil:
		return nil, fmt.Errorf("lock state directory %s: %w: its file system must support file locks", dir, err)
	}

	l.file, err = os.OpenFile(pidPath, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		closeDir(l)
		return nil, pidFileError(pidPath, err)
	}
	err = lockFile(l.file)
	switch {
	case errors.Is(err, errLocked):
		pid := readPID(l.file)
		_ = l.Close() // Only read.
		return nil, lockedError(dir, pid)
	case err != nil:
		_ = l.Close() // Not written.
		return nil, fmt.Errorf("lock PID file %s: %w: its file system must support file locks", pidPath, err)
	}

	err = l.file.Truncate(0)
	if err == nil {
		_, err = l.file.WriteAt([]byte(strconv.Itoa(os.Getpid())+"\n"), 0)
	}
	if err != nil {
		slog.Warn("failed to write the PID file, such as on a full disk", "file", pidPath, "err", err)
	}
	return l, nil
}

// routerRuns returns whether a router runs on the state directory dir, which is
// whether another process holds a lock that lockState takes. If none does, it takes
// the lock itself for a moment. A known limit: a router that starts in that moment
// finds the lock taken and fails.
func routerRuns(dir string) (bool, error) {
	f, err := lockDir(dir)
	if err == nil && f == nil {
		// Windows locks only the PID file, which a router leaves behind.
		f, err = os.Open(filepath.Join(dir, pidFileName))
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		if err == nil {
			err = lockFile(f)
		}
	}
	if f != nil {
		_ = f.Close() // Releases the lock.
	}
	if errors.Is(err, errLocked) {
		return true, nil
	}
	return false, err
}

// lockedError returns the error for a state directory dir that the router
// with the process ID pid holds. It points a second router to a config
// directory of its own too, as one with the same identity would announce the
// same address twice. On Unix, it also names the other holder that the lock
// may have: any local user who may read dir can lock it, as flock needs only
// a read-only descriptor, and so keep the router from starting; a private
// state directory, which the README asks for, prevents that.
func lockedError(dir, pid string) error {
	err := fmt.Errorf("another router runs on the state directory %s (PID %s): stop it; "+
		"a second router needs a config and a state directory of its own, as with --dir, so that it has an identity of its own", dir, pid)
	if runtime.GOOS != "windows" {
		err = fmt.Errorf("%w; if no router runs there, another local user who may read the directory holds its lock: "+
			"make it private with chmod 700 %s", err, dir)
	}
	return err
}

// closeDir releases the lock on the state directory of l, if it holds one.
func closeDir(l *stateLock) {
	if l.dir != nil {
		_ = l.dir.Close() // Only locked.
	}
}

// stateDirAccess is the access that the router needs on its state
// directory: to read it, which locks it, to write it, which creates
// mycoria.pid, state.json and saved.json, and to search it, which opens them.
const stateDirAccess = "u+rwx"

// pidFileError returns the error for a PID file at path that does not open,
// with a hint for the cause.
func pidFileError(path string, err error) error {
	info, statErr := os.Stat(path)
	switch {
	case statErr == nil && info.IsDir():
		return fmt.Errorf("open PID file: %s is a directory: remove it", path)
	case statErr == nil && errors.Is(err, fs.ErrPermission):
		// The file of a router that another user ran.
		return fmt.Errorf("open PID file: %w: %s", err, storage.AccessHint(path, "u+rw"))
	default:
		// A state directory that the router may not write, or search, as
		// when its mode is 0600: then Stat fails too.
		return fmt.Errorf("open PID file: %w: %s", err, storage.AccessHint(filepath.Dir(path), stateDirAccess))
	}
}

// readPIDFile returns the process ID in the PID file at path, or unknownPID.
func readPIDFile(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return unknownPID
	}
	defer f.Close() //nolint:errcheck // Only read.
	return readPID(f)
}

// readPID returns the process ID in the PID file f, or unknownPID if it
// holds none, as when its router is starting.
func readPID(f *os.File) string {
	data, err := io.ReadAll(io.NewSectionReader(f, 0, 32))
	if err != nil {
		return unknownPID
	}
	// Print only a number: the file could hold anything.
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		return unknownPID
	}
	return strconv.Itoa(pid)
}
