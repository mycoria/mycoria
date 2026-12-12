//go:build !windows

package main

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// lockDir locks the directory dir exclusively without waiting, with flock on
// a read-only descriptor of it, and returns the open directory, which holds
// the lock until it is closed. If dir does not open, the error is an
// *fs.PathError. A directory, unlike a file in it, cannot be
// deleted and replaced while it holds the state.
func lockDir(dir string) (*os.File, error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	err = lockFile(f)
	if err != nil {
		_ = f.Close() // Not locked.
		return nil, err
	}
	return f, nil
}

// lockFile locks f exclusively without waiting, with flock: the lock belongs
// to the open file, so a second open of the same file conflicts, also in the
// same process, and it ends when the file is closed or the process ends.
func lockFile(f *os.File) error {
	err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) //nolint:gosec // A file descriptor fits an int.
	if errors.Is(err, unix.EWOULDBLOCK) {
		return errLocked
	}
	return err
}
