package dns

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/mycoria/mycoria/config"
)

// resolverDir holds a file for each domain that macOS resolves with a DNS
// server of its own, see resolver(5). macOS watches it for changes.
const resolverDir = "/etc/resolver"

// resolverMark is the first line of the file that the router writes. A router
// only replaces and removes a file that starts with it. It must stay as it
// is: routers of other releases recognize the file by it.
const resolverMark = "# Written by Mycoria, which replaces and removes this file. Remove this line to keep your own version.\n"

// errForeignResolverFile is returned for a resolver file that the router did
// not write.
var errForeignResolverFile = errors.New("the resolver file is not from Mycoria")

// addToSystem makes macOS ask the DNS server for .myco names, as it ignores
// the router advertisement. A failure is only logged: everything but the
// names works without it. Encrypted DNS from a configuration profile ranks
// above the file, and above resolvers set in any other way, so the names then
// only work if the profile excludes the domain.
func (srv *Server) addToSystem() {
	err := writeResolverFile(resolverDir)
	if err != nil {
		srv.mgr.Warn("did not set up .myco names on macOS", "err", err)
		return
	}
	srv.mgr.Info("set up .myco names on macOS", "dir", resolverDir)
}

// removeFromSystem ends what addToSystem set up. Two routers on one Mac share
// the file: the first one that stops ends the names for both.
func (srv *Server) removeFromSystem() {
	err := removeResolverFile(resolverDir)
	if err != nil {
		srv.mgr.Warn("failed to remove the resolver file for .myco names", "err", err)
	}
}

// writeResolverFile writes the resolver file for .myco into dir, which it
// creates if it is missing. It replaces a file that a router left behind when
// it crashed, and returns errForeignResolverFile for any other file.
func writeResolverFile(dir string) error {
	err := os.MkdirAll(dir, 0o755) //nolint:gosec // It holds no secret.
	if err != nil {
		return err
	}
	err = removeResolverFile(dir)
	if err != nil {
		return err
	}

	// O_EXCL keeps a file that removeResolverFile left, and follows no
	// symbolic link.
	path := filepath.Join(dir, config.DefaultTLD)
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644) //nolint:gosec // It holds no secret.
	switch {
	case errors.Is(err, fs.ErrExist):
		return fmt.Errorf("%w: %s stays as it is: remove it and restart the router, unless you wrote it to set up .myco names yourself",
			errForeignResolverFile, path)
	case err != nil:
		return err
	}
	// Without the flags, which resolver(5) does not mention, macOS asks only
	// for A records while the Mac has no public IPv6, and Mycoria only has
	// AAAA records.
	_, err = fmt.Fprintf(file, "%snameserver %s\nflags a aaaa\n", resolverMark, config.DefaultAPIAddress)
	// Sync, as a power loss could leave the file empty later. Without the
	// mark, no router would replace it.
	err = errors.Join(err, file.Sync(), file.Close())
	if err != nil {
		_ = os.Remove(path) // Leaves no partial file; the write error says what failed.
	}
	return err
}

// removeResolverFile removes the resolver file for .myco from dir if a router
// wrote it. It leaves dir and any other file as they are, and without an
// error.
func removeResolverFile(dir string) error {
	path := filepath.Join(dir, config.DefaultTLD)
	// Check what was opened, not the path: some tools give the directory to a
	// user, whose programs could swap the file after a check. Don't follow a
	// symbolic link, and don't wait for a writer, as opening a named pipe
	// does, which would block the router for good.
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	switch {
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ELOOP): // ELOOP: a symbolic link.
		return nil
	case err != nil:
		return err
	}
	defer file.Close() //nolint:errcheck // Only read.

	info, err := file.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return nil
	}
	start, err := io.ReadAll(io.LimitReader(file, int64(len(resolverMark))))
	if err != nil {
		return err
	}
	if string(start) != resolverMark {
		return nil
	}
	return os.Remove(path)
}
