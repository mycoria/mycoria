package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// onWindows is whether the tests run on Windows, which has no Unix file
// modes and keeps open files from being deleted.
const onWindows = runtime.GOOS == "windows"

// TestLockState checks that a second lock on a state directory fails with an
// error that names the holder's PID, so that two routers never run on one
// state, and that points a second router to a config and a state directory
// of its own; that the PID file holds the PID alone, also over a longer one left
// behind, with mode 0600; and that the lock ends with Close, so that a file
// left behind never blocks a start.
func TestLockState(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	pidPath := filepath.Join(dir, pidFileName)
	pid := strconv.Itoa(os.Getpid())
	// A file left behind by a router that crashed, with a longer PID.
	err := os.WriteFile(pidPath, []byte("99999999999999\n"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	// The steps run in order on one state directory.
	l, err := lockState(dir)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(pidPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != pid+"\n" {
		t.Errorf("PID file holds %q, want %q", data, pid+"\n")
	}
	info, err := os.Stat(pidPath)
	if err != nil {
		t.Fatal(err)
	}
	if !onWindows && info.Mode().Perm() != 0o600 {
		t.Errorf("PID file has mode %s, want 0600", info.Mode().Perm())
	}

	_, err = lockState(dir)
	if err == nil {
		t.Fatal("locked twice")
	}
	if !strings.Contains(err.Error(), "PID "+pid) {
		t.Errorf("error %q does not name PID %s", err, pid)
	}
	// Only a config directory of its own gives a second router an identity of
	// its own.
	if !strings.Contains(err.Error(), "a config and a state directory of its own") {
		t.Errorf("error %q does not point to a config directory of its own", err)
	}

	err = l.Close()
	if err != nil {
		t.Fatal(err)
	}
	l, err = lockState(dir)
	if err != nil {
		t.Fatalf("lock after Close: %v", err)
	}
	err = l.Close()
	if err != nil {
		t.Fatal(err)
	}
}

// TestLockStateDeletedPIDFile checks that deleting the PID file of a router
// that runs, as one does with a file that looks stale, does not let a second
// router onto its state directory.
func TestLockStateDeletedPIDFile(t *testing.T) {
	t.Parallel()
	if onWindows {
		t.Skip("Windows keeps an open file from being deleted")
	}

	dir := t.TempDir()
	l, err := lockState(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close() //nolint:errcheck // Only releases the lock.
	err = os.Remove(filepath.Join(dir, pidFileName))
	if err != nil {
		t.Fatal(err)
	}
	_, err = lockState(dir)
	if err == nil || !strings.Contains(err.Error(), "another router runs") {
		t.Fatalf("got error %v, want one that another router runs", err)
	}
}

// TestLockStateLockedByReader checks that a state directory that another
// process locked through a read-only descriptor, as any local user who may
// read it can, stops the start with the hint to make the directory private,
// so that the owner learns how to keep such a user out.
func TestLockStateLockedByReader(t *testing.T) {
	t.Parallel()
	if onWindows {
		t.Skip("Windows locks no directories")
	}

	dir := t.TempDir()
	held, err := lockDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close() //nolint:errcheck // Only releases the lock.
	_, err = lockState(dir)
	if err == nil || !strings.Contains(err.Error(), "another local user who may read the directory") ||
		!strings.Contains(err.Error(), "chmod 700 "+dir) {
		t.Fatalf("got error %v, want the hint to make the directory private", err)
	}
}

// TestLockStateHints checks that a state directory or PID file that cannot be
// used stops the start with a hint for its cause; a state directory that the
// router may not read, write or search gets the access hint, which names all
// three, as the router locks it, creates its files and opens them.
func TestLockStateHints(t *testing.T) {
	t.Parallel()

	t.Run("directory", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		err := os.Mkdir(filepath.Join(dir, pidFileName), 0o700)
		if err != nil {
			t.Fatal(err)
		}
		_, err = lockState(dir)
		if err == nil || !strings.Contains(err.Error(), "is a directory: remove it") {
			t.Fatalf("got error %v, want one that says to remove the directory", err)
		}
	})

	t.Run("state directory that does not open", func(t *testing.T) {
		t.Parallel()
		if onWindows {
			t.Skip("Windows locks no directories")
		}

		dir := t.TempDir()
		err := os.Chmod(dir, 0o300) //nolint:gosec // Write and search, but no read.
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = os.Chmod(dir, 0o700) //nolint:gosec // Lets t.TempDir remove it; a failure shows there.
		})
		f, err := os.Open(dir)
		if err == nil {
			_ = f.Close() // Only a probe.
			t.Skip("an unreadable directory opens here")
		}
		_, err = lockState(dir)
		if err == nil || !strings.Contains(err.Error(), "needs access to "+dir) || !strings.Contains(err.Error(), "chmod u+rwx on it") {
			t.Fatalf("got error %v, want one that says it needs to read, write and search it", err)
		}
	})

	t.Run("state directory without search", func(t *testing.T) {
		t.Parallel()
		if onWindows {
			t.Skip("no Unix file modes")
		}

		dir := t.TempDir()
		err := os.Chmod(dir, 0o600) //nolint:gosec // Read and write, but no search.
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = os.Chmod(dir, 0o700) //nolint:gosec // Lets t.TempDir remove it; a failure shows there.
		})
		_, err = os.Stat(filepath.Join(dir, pidFileName))
		if !errors.Is(err, fs.ErrPermission) {
			t.Skip("a directory without search opens its files here, as for root")
		}
		_, err = lockState(dir)
		if err == nil || !strings.Contains(err.Error(), "needs access to "+dir) || !strings.Contains(err.Error(), "chmod u+rwx on it") {
			t.Fatalf("got error %v, want one that says it needs to read, write and search it", err)
		}
	})

	t.Run("PID file of another user", func(t *testing.T) {
		t.Parallel()
		if onWindows {
			t.Skip("no Unix file modes")
		}

		dir := t.TempDir()
		path := filepath.Join(dir, pidFileName)
		err := os.WriteFile(path, nil, 0o400)
		if err != nil {
			t.Fatal(err)
		}
		f, err := os.OpenFile(path, os.O_RDWR, 0)
		if err == nil {
			_ = f.Close() // Only a probe.
			t.Skip("a read-only file opens for writing here, as for root")
		}
		_, err = lockState(dir)
		if err == nil || !strings.Contains(err.Error(), "needs access to "+path) || !strings.Contains(err.Error(), "chmod u+rw on it") {
			t.Fatalf("got error %v, want one that says it needs to read and write the file", err)
		}
	})

	t.Run("read-only state directory", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		readOnlyDir(t, dir)
		_, err := lockState(dir)
		if err == nil || !strings.Contains(err.Error(), "needs access to "+dir) || !strings.Contains(err.Error(), "chmod u+rwx on it") {
			t.Fatalf("got error %v, want one that says it needs to read, write and search it", err)
		}
	})
}

// TestReadPID checks that the error for a second router prints only a number
// from the PID file, which could hold anything, such as escape sequences.
func TestReadPID(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name, data, want string
	}{
		{"pid", "1234\n", "1234"},
		{"empty", "", unknownPID},
		{"text", "router", unknownPID},
		{"escape sequence", "\x1b[2J", unknownPID},
		{"negative", "-5", unknownPID},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			path := filepath.Join(t.TempDir(), pidFileName)
			err := os.WriteFile(path, []byte(test.data), 0o600)
			if err != nil {
				t.Fatal(err)
			}
			if got := readPIDFile(path); got != test.want {
				t.Errorf("got %q, want %q", got, test.want)
			}
		})
	}
}

// readOnlyDir makes dir read-only until the test ends, or skips the test
// where that does not keep it from writing into dir, as for root or on
// Windows.
func readOnlyDir(t *testing.T, dir string) {
	t.Helper()

	err := os.Chmod(dir, 0o500) //nolint:gosec // A directory needs the execute bit to be read.
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(dir, 0o700) //nolint:gosec // Lets t.TempDir remove it; a failure shows there.
	})
	probe := filepath.Join(dir, "probe")
	err = os.WriteFile(probe, nil, 0o600)
	if err == nil {
		_ = os.Remove(probe) // Only a probe.
		t.Skip("a read-only directory is writable here")
	}
}

// TestRouterRuns checks that `mycoria dashboard` sees whether a router runs, also
// one whose PID file was deleted, which only Unix allows, and that the check leaves
// the state directory to the next router. Without a router, another program could
// get the login of the dashboard.
func TestRouterRuns(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	check := func(step string, want bool) {
		t.Helper()
		runs, err := routerRuns(dir)
		if err != nil || runs != want {
			t.Errorf("%s: got %v with error %v, want %v", step, runs, err, want)
		}
	}

	check("never started", false)
	lock, err := lockState(dir)
	if err != nil {
		t.Fatal(err)
	}
	check("running", true)
	if !onWindows {
		err = os.Remove(filepath.Join(dir, pidFileName))
		if err != nil {
			t.Fatal(err)
		}
		check("running without its PID file", true)
	}
	err = lock.Close()
	if err != nil {
		t.Fatal(err)
	}
	check("stopped", false)
	lock, err = lockState(dir)
	if err != nil {
		t.Fatalf("the check keeps the next router from starting: %v", err)
	}
	_ = lock.Close()

	_, err = routerRuns(filepath.Join(dir, "missing"))
	if (err == nil) != onWindows {
		t.Errorf("without a state directory, got error %v", err)
	}
}
