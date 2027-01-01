package storage

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/mgr"
)

// SavedFileName is the name of the file that holds what the user saves, in the
// folder of the state file.
const SavedFileName = "saved.json"

// JSONFileStorage is a simple storage implementation using two json files in one
// folder. The state file holds what the router learns by itself and can learn
// again: it is read and replaced on start, and replaced when stopped. The file
// SavedFileName holds what the user saves, domain mappings and other routers, which
// nothing else can bring back: it is replaced with every change.
type JSONFileStorage struct {
	MemStorage

	filename      string
	savedFilename string
	// savedLock is held while the user's data changes, so that the changes reach
	// the file one after the other. It is not the lock of the data itself, which
	// would let lookups wait for the disk.
	savedLock sync.Mutex
}

// JSONStorageFormat is the format in which the JSONFileStorage stores the state.
type JSONStorageFormat struct {
	Routers map[netip.Addr]*StoredRouter `json:"routers,omitempty" yaml:"routers,omitempty"`
	// Mappings are the domain mappings of releases without JSONSavedFormat. They
	// are only read, see NewJSONFileStorage.
	//
	// TODO(storage): drop the mappings in the state file — waits on the end of
	// updates from v0.6.
	Mappings map[string]StoredMapping `json:"mappings,omitempty" yaml:"mappings,omitempty"`
}

// JSONSavedFormat is the format in which the JSONFileStorage stores what the
// user saves. A file with a field that it does not have, such as one of a later
// release or one with a typo, stops the start: the next change would delete that
// field.
type JSONSavedFormat struct {
	Mappings  map[string]StoredMapping `json:"mappings,omitempty"   yaml:"mappings,omitempty"`
	MyRouters map[netip.Addr]MyRouter  `json:"my_routers,omitempty" yaml:"my_routers,omitempty"`
}

// NewJSONFileStorage loads the state file at the given location and
// SavedFileName next to it, and returns a new storage. It takes over the domain
// mappings of a state file that an older release wrote. It fails with
// ErrNotWritable if an existing state file cannot be written or replaced, as Stop
// does, and with ErrSavedFile if it is the other file that fails. If only the disk
// is full, and there are no mappings to take over, it logs a warning instead.
func NewJSONFileStorage(filename string) (*JSONFileStorage, error) {
	s := &JSONFileStorage{
		MemStorage: MemStorage{
			mgr: mgr.New("jsonstorage"),
		},
		filename:      filename,
		savedFilename: filepath.Join(filepath.Dir(filename), SavedFileName),
	}

	var stored JSONStorageFormat
	data, err := os.ReadFile(filename)
	switch {
	case err == nil:
		// Do not replace a file that the router may not write, such as one that
		// another user's router left.
		f, err := os.OpenFile(filename, os.O_WRONLY, 0)
		if err != nil {
			return nil, fmt.Errorf("%w: open file %q for writing: %w", ErrNotWritable, s.filename, err)
		}
		_ = f.Close() // Only a check; nothing written.

		if err := json.Unmarshal(data, &stored); err != nil {
			return nil, fmt.Errorf("unmarshal json: %w", err)
		}
		err = checkMappings(stored.Mappings)
		if err != nil {
			return nil, err
		}
		s.routers = stored.Routers

	case errors.Is(err, os.ErrNotExist):
		// File does not exist, start empty.

	default:
		return nil, fmt.Errorf("read file %q: %w", s.filename, err)
	}

	saved, err := loadSaved(s.savedFilename)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSavedFile, err)
	}
	s.mappings, s.myRouters = saved.Mappings, saved.MyRouters

	// Ensure maps are initialized.
	if s.routers == nil {
		s.routers = make(map[netip.Addr]*StoredRouter)
	}
	if s.mappings == nil {
		s.mappings = make(map[string]StoredMapping)
	}
	if s.myRouters == nil {
		s.myRouters = make(map[netip.Addr]MyRouter)
	}

	// Move the domain mappings of the state file to the other file. Only an older
	// release writes them there, so if both files have a domain, the user went back
	// to one and changed the mapping there last: that one counts.
	if len(stored.Mappings) > 0 {
		err = s.changeSaved(func(saved *JSONSavedFormat) { maps.Copy(saved.Mappings, stored.Mappings) })
		if err != nil {
			return nil, err
		}
	}
	// Write the state file at once, and not only when the router stops: after a
	// crash, the mappings would come back otherwise, also those that the user
	// deleted in the meantime. It also shows whether Stop can write the file, so
	// that the router does not run and lose what it learns.
	// Start all the same on a full disk, unless there were mappings to move: the
	// user may reach this device only through the router, and it learns the state
	// again.
	if len(data) > 0 {
		err = s.writeState()
		switch {
		case err == nil:
		case len(stored.Mappings) == 0 && errors.Is(err, errDiskFull):
			s.mgr.Warn("failed to write the state: without room on the disk, the router loses what it learns", "err", err)
		default:
			return nil, err
		}
	}
	return s, nil
}

// loadSaved returns what the user saved in the file at path, or nothing if it
// does not exist.
func loadSaved(path string) (*JSONSavedFormat, error) {
	saved := new(JSONSavedFormat)
	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return saved, nil // The user saved nothing yet.
	case err != nil:
		return nil, fmt.Errorf("read file: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields() // See JSONSavedFormat.
	err = dec.Decode(saved)
	if err != nil {
		return nil, fmt.Errorf("unmarshal json: %w", err)
	}
	// Decode leaves what follows the first value, which would get lost too.
	_, err = dec.Token()
	if !errors.Is(err, io.EOF) {
		return nil, errors.New("unmarshal json: more data after the end")
	}
	err = checkMappings(saved.Mappings)
	if err != nil {
		return nil, err
	}
	for address, router := range saved.MyRouters {
		// The dashboard links to it, and must not lead out of the network.
		if !m.RoutingAddressPrefix.Contains(address) {
			return nil, fmt.Errorf("the address %q of my_routers is not a valid mycoria address", address)
		}
		router.Address = address
		saved.MyRouters[address] = router
	}
	return saved, nil
}

// checkMappings checks the domain mappings of a file, which the user may have
// edited: it returns an error for one without a router. In one that has another
// domain, or none, it sets the one that it resolves, so that the dashboard shows
// that one.
func checkMappings(mappings map[string]StoredMapping) error {
	for domain, mapping := range mappings {
		if !mapping.Router.IsValid() {
			return fmt.Errorf("the mapping of %q has no router", domain)
		}
		mapping.Domain = domain
		mappings[domain] = mapping
	}
	return nil
}

// Stop writes the state to its file. If that fails, it returns ErrNotWritable.
func (s *JSONFileStorage) Stop() error {
	return s.writeState()
}

func (s *JSONFileStorage) writeState() error {
	data, err := json.Marshal(&JSONStorageFormat{Routers: s.routers})
	if err != nil {
		return fmt.Errorf("failed to marshal json storage: %w", err)
	}
	// Keep the mode of the file, which the user may have set.
	mode := os.FileMode(0o600)
	info, err := os.Stat(s.filename)
	if err == nil {
		mode = info.Mode().Perm()
	}
	err = replaceFile(s.filename, data, mode)
	if err != nil {
		return fmt.Errorf("%w: write json storage to %s: %w", ErrNotWritable, s.filename, err)
	}
	return nil
}

// SaveMapping saves a domain mapping, also to the file. If that fails, it returns
// ErrNotWritable, and the storage keeps what it had. Safe for concurrent use.
func (s *JSONFileStorage) SaveMapping(domain string, router netip.Addr) error {
	return s.changeSaved(func(saved *JSONSavedFormat) {
		saved.Mappings[domain] = StoredMapping{
			Domain:  domain,
			Router:  router,
			Created: time.Now().UTC(),
		}
	})
}

// DeleteMapping deletes a domain mapping, also from the file. If that fails, it
// returns ErrNotWritable, and the storage keeps what it had. Safe for concurrent
// use.
func (s *JSONFileStorage) DeleteMapping(domain string) error {
	return s.changeSaved(func(saved *JSONSavedFormat) { delete(saved.Mappings, domain) })
}

// SaveMyRouter saves the router with the address under the name, also to the
// file. If that fails, it returns ErrNotWritable, and the storage keeps what it
// had. Safe for concurrent use.
func (s *JSONFileStorage) SaveMyRouter(address netip.Addr, name string) error {
	return s.changeSaved(func(saved *JSONSavedFormat) {
		saved.MyRouters[address] = MyRouter{Address: address, Name: name, Created: time.Now().UTC()}
	})
}

// DeleteMyRouter deletes the router with the address, also from the file. If that
// fails, it returns ErrNotWritable, and the storage keeps what it had. Safe for
// concurrent use.
func (s *JSONFileStorage) DeleteMyRouter(address netip.Addr) error {
	return s.changeSaved(func(saved *JSONSavedFormat) { delete(saved.MyRouters, address) })
}

// changeSaved applies change to a copy of what the user saved, writes the copy to
// the file, and only then uses it, so that the router never shows anything that a
// restart would lose.
func (s *JSONFileStorage) changeSaved(change func(saved *JSONSavedFormat)) error {
	s.savedLock.Lock()
	defer s.savedLock.Unlock()

	// Only this method replaces the maps, and nothing changes them.
	saved := &JSONSavedFormat{Mappings: maps.Clone(s.mappings), MyRouters: maps.Clone(s.myRouters)}
	change(saved)
	data, err := json.MarshalIndent(saved, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal %s: %w", SavedFileName, err)
	}
	err = replaceFile(s.savedFilename, append(data, '\n'), 0o600)
	if err != nil {
		return fmt.Errorf("%w: %w: %w", ErrSavedFile, ErrNotWritable, err)
	}

	s.mappingsLock.Lock()
	s.mappings = saved.Mappings
	s.mappingsLock.Unlock()
	s.myRoutersLock.Lock()
	s.myRouters = saved.MyRouters
	s.myRoutersLock.Unlock()
	return nil
}

// linkedFile returns the file that a symbolic link points to, or the path itself
// if it is no link. A file that took the place of the link would not be on the disk
// that the user chose, and get lost with the state directory. The file may not
// exist yet, unless the link points to another link, or is a relative one in a
// directory that is a link too. A known limit: SavedFileName stays next to a link
// to the state file, so users should link the directory instead, as the README says.
func linkedFile(path string) string {
	target, err := filepath.EvalSymlinks(path)
	if err == nil {
		return target
	}
	target, err = os.Readlink(path)
	switch {
	case err != nil:
		return path // Not a link, but a new file.
	case filepath.IsAbs(target):
		return target
	default:
		return filepath.Join(filepath.Dir(path), target)
	}
}

// errDiskFull is returned by replaceFile if the disk does not take the data. It is
// also returned for a disk that fails in another way.
var errDiskFull = errors.New("the disk is full or fails")

// checkRoom returns err, wrapped into errDiskFull if the directory has no room for
// another name, or the user has used up their quota. A known limit: on Windows, a
// full disk has another error, which it does not know.
func checkRoom(err error) error {
	if errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT) {
		return fmt.Errorf("%w: %w", errDiskFull, err)
	}
	return err
}

// replaceFile writes data into the file at path, with the mode. It renames a new
// file over the old one, so that a crash leaves either of them, and never a part
// of one. It follows a symbolic link, see linkedFile. It needs a directory that
// takes new files, and it cannot replace a file that is mounted by itself, as into
// a container. The new file belongs to the user who runs the router, also if the
// old one belonged to another user.
func replaceFile(path string, data []byte, mode os.FileMode) error {
	path = linkedFile(path)

	// CreateTemp creates the file with mode 0600.
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*.tmp")
	if err != nil {
		return checkRoom(err)
	}
	_, err = f.Write(data)
	err = errors.Join(err, f.Sync(), f.Close())
	if err != nil {
		_ = os.Remove(f.Name()) // Leaves no partial file; the write error says what failed.
		return fmt.Errorf("%w: %w", errDiskFull, err)
	}
	err = os.Chmod(f.Name(), mode)
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name()) // As above.
		return checkRoom(err)
	}

	// The new name of the file is in the directory: sync it too, or a power cut
	// could bring the old file back. Ignore errors, as the file is replaced, and
	// Windows and some file systems cannot sync a directory.
	dir, err := os.Open(filepath.Dir(path))
	if err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return nil
}
