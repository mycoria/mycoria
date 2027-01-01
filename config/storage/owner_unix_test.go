//go:build unix

package storage

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// ownedInfo is the Stat of a file, with sys as its system data.
type ownedInfo struct {
	fs.FileInfo

	sys any
}

func (i ownedInfo) Sys() any { return i.sys }

// TestCheckKeyFileOwner checks that a file with the router's private key
// passes only if it belongs to the user who runs the router or to root, so
// that another user, who could read or replace the key whatever its mode,
// does not own it; that a file whose owner is unknown fails, so that the
// check fails closed; and that any owner passes in a container, where a
// bind-mounted secret keeps its owner on the host. The error for another user is
// ErrForeignKeyFile, by which `mycoria dashboard` gives a hint of its own.
func TestCheckKeyFileOwner(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "identity.json")
	err := os.WriteFile(path, nil, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	owned := func(uid uint32) fs.FileInfo { return ownedInfo{info, &syscall.Stat_t{Uid: uid}} }
	self := uint32(os.Geteuid()) //nolint:gosec // A Unix user ID fits in a uint32.
	other := self + 1
	if self == 0 {
		other = 1000
	}

	for _, test := range []struct {
		name      string
		info      fs.FileInfo
		container bool
		ok        bool
	}{
		{"own file", info, false, true},
		{"router's user", owned(self), false, true},
		{"root", owned(0), false, true},
		{"other user", owned(other), false, false},
		{"unknown owner", ownedInfo{info, nil}, false, false},
		{"other user in a container", owned(other), true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			err := checkKeyFileOwner(test.info, test.container)
			if (err == nil) != test.ok {
				t.Fatalf("got %v, want ok %v", err, test.ok)
			}
			foreign := test.name == "other user"
			if errors.Is(err, ErrForeignKeyFile) != foreign {
				t.Errorf("got %v, want ErrForeignKeyFile: %v", err, foreign)
			}
		})
	}
}
