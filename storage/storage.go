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
	// cannot write back when it stops.
	ErrNotWritable = errors.New("not writable")
)

// Storage includes all storage interfaces.
type Storage interface {
	DatabaseModule
	RouterStorage
	DomainMappingStorage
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

// DomainMappingStorage is an interface to a domain mapping storage.
type DomainMappingStorage interface {
	GetMapping(domain string) (router netip.Addr, err error)
	QueryMappings(search string) ([]StoredMapping, error)
	SaveMapping(domain string, router netip.Addr) error
	DeleteMapping(domain string) error
}
