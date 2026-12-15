package main

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

// lockDir returns nil: Windows locks no directories, and the locked PID file
// suffices, as Windows keeps an open file from being deleted.
func lockDir(string) (*os.File, error) {
	return nil, nil //nolint:nilnil // No directory to lock.
}

// lockFile locks f exclusively without waiting, with LockFileEx: the lock
// belongs to the file handle, so a second open of the same file conflicts,
// also in the same process, and it ends when the handle is closed or the
// process ends. It locks one byte at 4 GiB, past the PID, as Windows keeps
// other handles from reading a locked range, and the error for a second
// router names the PID.
func lockFile(f *os.File) error {
	ol := &windows.Overlapped{OffsetHigh: 1}
	err := windows.LockFileEx(
		windows.Handle(f.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0, 1, 0, ol,
	)
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return errLocked
	}
	return err
}
