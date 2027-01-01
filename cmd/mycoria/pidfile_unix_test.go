//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mycoria/mycoria/testutil"
	"github.com/mycoria/mycoria/testutil/fulldisk"
)

// TestLockStateOnFullDisk checks that a router starts although the disk has no room
// for its PID, as the user may reach the device only through it, and that the lock
// still keeps a second router out. It starts a process, which holds the open locks
// of other tests until it runs its program, so it does not run in parallel.
func TestLockStateOnFullDisk(t *testing.T) { //nolint:paralleltest // See above.
	if !fulldisk.OwnProcess(t) {
		return
	}

	dir := t.TempDir()
	err := os.WriteFile(filepath.Join(dir, pidFileName), []byte("1234\n"), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	logged := testutil.CaptureLog(t)
	err = fulldisk.Run(t, 0, func() error {
		lock, err := lockState(dir)
		if err != nil {
			return err
		}
		t.Cleanup(func() { _ = lock.Close() })
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logged.String(), "PID file") {
		t.Errorf("logged %q, want a warning about the PID file", logged)
	}
	_, err = lockState(dir)
	if err == nil || !strings.Contains(err.Error(), "(PID "+unknownPID+")") {
		t.Errorf("a second router got error %v, want one with an unknown PID, not that of an earlier router", err)
	}
}
