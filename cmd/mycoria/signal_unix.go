//go:build !windows

package main

import "syscall"

// sigUSR1 makes the router print its stack trace and go on. Its number
// differs between systems: Linux's is SIGBUS on macOS.
const sigUSR1 = syscall.SIGUSR1
