package main

import "syscall"

// sigUSR1 is SIGUSR1's number on Linux: Windows has no such signal, and
// package syscall no name for it, so the router never gets it there.
const sigUSR1 = syscall.Signal(0xa)
