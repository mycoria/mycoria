//go:build unix

package storage

import (
	"io/fs"
	"syscall"
)

// hasFileOwners is whether files have a Unix owner, which LoadIdentity and
// LoadConfig check on a file that holds the router's private key; see
// checkKeyFileOwner.
const hasFileOwners = true

// fileOwner returns the user ID of the owner of the file of which info is the
// Stat, and whether it can tell.
func fileOwner(info fs.FileInfo) (uid int64, ok bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int64(st.Uid), true
}
