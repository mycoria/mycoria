//go:build !linux

package storage

import "os"

// mountOf reports whether the file f is on a tmpfs, and whether its mount is
// read-only. Outside Linux, it reports neither, so that the strict mode rule
// applies.
func mountOf(*os.File) (tmpfs, readOnly bool) {
	return false, false
}

// openedPath returns the path at which the file f is open, as the kernel
// resolved it. Outside Linux, it returns "", so that the strict mode rule
// applies.
func openedPath(*os.File) string {
	return ""
}
