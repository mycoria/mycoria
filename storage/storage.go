package storage

import (
	"errors"
	"net/netip"

	"github.com/mycoria/mycoria/mgr"
)

// Errors.
var (
	ErrNotFound = errors.New("not found")

	// ErrNotWritable is the error for a storage file that the storage
	// cannot write, or could not write back when it stops.
	ErrNotWritable = errors.New("not writable")

	// ErrSavedFile is the error for the file SavedFileName, which holds what
	// the user saves. If it is not writable, the error is ErrNotWritable too.
	ErrSavedFile = errors.New("file " + SavedFileName)
)

// Storage includes all storage interfaces.
type Storage interface {
	DatabaseModule
	RouterStorage
	DomainMappingStorage
	MyRouterStorage
}

// DatabaseModule is an interface to a managed storage backend.
type DatabaseModule interface {
	Start() error
	Stop() error
	Manager() *mgr.Manager
}

// RouterStorage keeps the routers across restarts. While the router runs,
// the state holds them: it loads them at start and saves them at stop.
type RouterStorage interface {
	// LoadRouters returns the stored routers.
	LoadRouters() []*StoredRouter
	// SaveRouters replaces the stored routers.
	SaveRouters(routers []*StoredRouter)
}

// DomainMappingStorage is an interface to a domain mapping storage. A change
// that returns no error is kept, across restarts if the storage has a file.
type DomainMappingStorage interface {
	GetMapping(domain string) (router netip.Addr, err error)
	QueryMappings(search string) ([]StoredMapping, error)
	SaveMapping(domain string, router netip.Addr) error
	DeleteMapping(domain string) error
}

// MyRouterStorage keeps the other routers that the user saved. A change that
// returns no error is kept, across restarts if the storage has a file.
type MyRouterStorage interface {
	// MyRouters returns the saved routers, sorted by name, then by address.
	MyRouters() []MyRouter
	// SaveMyRouter saves the router with the address under the name, which
	// replaces the name that it had.
	SaveMyRouter(address netip.Addr, name string) error
	// DeleteMyRouter deletes the router with the address, if it is saved.
	DeleteMyRouter(address netip.Addr) error
}
