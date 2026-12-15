//go:build !unix

package storage

import "io/fs"

// hasFileOwners is whether files have a Unix owner, which LoadIdentity and
// LoadConfig check on a file that holds the router's private key; see
// checkKeyFileOwner. Outside Unix, as on Windows, they have none.
const hasFileOwners = false

// fileOwner reports that it cannot tell the owner of a file outside Unix.
func fileOwner(fs.FileInfo) (uid int64, ok bool) {
	return 0, false
}
