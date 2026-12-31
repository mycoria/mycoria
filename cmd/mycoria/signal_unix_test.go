//go:build !windows

package main

import (
	"testing"

	"golang.org/x/sys/unix"
)

// TestSigUSR1 checks that sigUSR1 is what the system calls SIGUSR1, so that
// `kill -USR1` prints a stack trace on every Unix: a signal with another
// number is one that the router does not handle, and it ends the router.
func TestSigUSR1(t *testing.T) {
	t.Parallel()

	if got := unix.SignalName(sigUSR1); got != "SIGUSR1" {
		t.Errorf("sigUSR1 is %s, want SIGUSR1", got)
	}
}
