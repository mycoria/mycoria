//go:build !windows

// Package fulldisk stands in for a full disk in tests. It is not part of testutil,
// which imports packages that these tests are in.
package fulldisk

import (
	"syscall"
	"testing"
)

// Run runs f while no file can grow above room bytes, as on a disk that is
// almost full, and returns the error of f. The limit holds for the whole process, so
// the test must not run in parallel.
func Run(t *testing.T, room uint64, f func() error) error {
	t.Helper()

	var old syscall.Rlimit
	err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old)
	if err != nil {
		t.Fatal(err)
	}
	// Go ignores the signal of a write above the limit, so the write fails.
	err = syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: room, Max: old.Max})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old)
		if err != nil {
			t.Error(err)
		}
	}()
	return f()
}
