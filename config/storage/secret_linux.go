package storage

import (
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"
)

// mountOf reports whether the file f is on a tmpfs, and whether its mount is
// read-only. If it cannot tell, it reports neither, so that the strict mode
// rule applies.
func mountOf(f *os.File) (tmpfs, readOnly bool) {
	var st unix.Statfs_t
	err := unix.Fstatfs(int(f.Fd()), &st) //nolint:gosec // A file descriptor fits in an int.
	if err != nil {
		return false, false
	}
	return st.Type == unix.TMPFS_MAGIC, st.Flags&unix.ST_RDONLY != 0
}

// openedPath returns the path where the open file f is now, as the kernel
// finds it from f: absolute, with symbolic links resolved, so that a link
// under /run/secrets to a file elsewhere is elsewhere, and a link re-pointed
// after the open does not change it. A rename of the file, or of a
// directory above it, does, which needs write access to both directories;
// an unlinked file gets " (deleted)" appended. It returns "" if it cannot
// tell, such as without /proc, and for a name that is no clean absolute
// path, such as that of a memfd, whose creator chooses it freely.
func openedPath(f *os.File) string {
	path, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(int(f.Fd()))) //nolint:gosec // A file descriptor fits in an int.
	if err != nil || !filepath.IsAbs(path) || path != filepath.Clean(path) {
		return ""
	}
	return path
}
