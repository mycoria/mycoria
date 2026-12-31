package storage

import (
	"cmp"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mycoria/mycoria/mgr"
)

// MemStorage is a simple storage implementation using memory only.
type MemStorage struct {
	mgr *mgr.Manager

	routers     map[netip.Addr]*StoredRouter
	routersLock sync.Mutex

	mappings     map[string]StoredMapping
	mappingsLock sync.RWMutex

	myRouters     map[netip.Addr]MyRouter
	myRoutersLock sync.RWMutex
}

// NewMemStorage returns an empty storage.
func NewMemStorage() *MemStorage {
	return &MemStorage{
		mgr:       mgr.New("memstorage"),
		routers:   make(map[netip.Addr]*StoredRouter),
		mappings:  make(map[string]StoredMapping),
		myRouters: make(map[netip.Addr]MyRouter),
	}
}

// Manager returns the module's manager.
func (s *MemStorage) Manager() *mgr.Manager {
	return s.mgr
}

// Start does nothing.
func (s *MemStorage) Start() error {
	return nil
}

// Stop does nothing.
func (s *MemStorage) Stop() error {
	return nil
}

// LoadRouters returns the stored routers.
func (s *MemStorage) LoadRouters() []*StoredRouter {
	s.routersLock.Lock()
	defer s.routersLock.Unlock()

	return slices.Collect(maps.Values(s.routers))
}

// SaveRouters replaces the stored routers. Routers without an address are
// left out.
func (s *MemStorage) SaveRouters(routers []*StoredRouter) {
	s.routersLock.Lock()
	defer s.routersLock.Unlock()

	s.routers = make(map[netip.Addr]*StoredRouter, len(routers))
	for _, router := range routers {
		if router != nil && router.Address != nil {
			s.routers[router.Address.IP] = router
		}
	}
}

// GetMapping returns a domain mapping from the storage.
func (s *MemStorage) GetMapping(domain string) (router netip.Addr, err error) {
	s.mappingsLock.RLock()
	defer s.mappingsLock.RUnlock()

	mapping, ok := s.mappings[domain]
	if !ok {
		return netip.Addr{}, ErrNotFound
	}
	return mapping.Router, nil
}

// QueryMappings queries the domain mappings with the given pattern.
func (s *MemStorage) QueryMappings(search string) ([]StoredMapping, error) {
	s.mappingsLock.RLock()
	defer s.mappingsLock.RUnlock()

	result := make([]StoredMapping, 0, 16)
	for domain, mapping := range s.mappings {
		if strings.Contains(domain, search) {
			result = append(result, mapping)
		}
	}

	slices.SortFunc[[]StoredMapping, StoredMapping](result, func(a, b StoredMapping) int {
		return strings.Compare(a.Domain, b.Domain)
	})

	return result, nil
}

// SaveMapping saves a domain mapping to the storage.
func (s *MemStorage) SaveMapping(domain string, router netip.Addr) error {
	s.mappingsLock.Lock()
	defer s.mappingsLock.Unlock()

	mapping := StoredMapping{
		Domain:  domain,
		Router:  router,
		Created: time.Now().UTC(),
	}
	s.mappings[domain] = mapping

	return nil
}

// DeleteMapping deletes a domain mapping from the storage.
func (s *MemStorage) DeleteMapping(domain string) error {
	s.mappingsLock.Lock()
	defer s.mappingsLock.Unlock()

	delete(s.mappings, domain)

	return nil
}

// MyRouters returns the saved routers, sorted by name, then by address.
func (s *MemStorage) MyRouters() []MyRouter {
	s.myRoutersLock.RLock()
	defer s.myRoutersLock.RUnlock()

	return slices.SortedFunc(maps.Values(s.myRouters), func(a, b MyRouter) int {
		return cmp.Or(strings.Compare(a.Name, b.Name), a.Address.Compare(b.Address))
	})
}

// SaveMyRouter saves the router with the address under the name.
func (s *MemStorage) SaveMyRouter(address netip.Addr, name string) error {
	s.myRoutersLock.Lock()
	defer s.myRoutersLock.Unlock()

	s.myRouters[address] = MyRouter{Address: address, Name: name, Created: time.Now().UTC()}
	return nil
}

// DeleteMyRouter deletes the router with the address, if it is saved.
func (s *MemStorage) DeleteMyRouter(address netip.Addr) error {
	s.myRoutersLock.Lock()
	defer s.myRoutersLock.Unlock()

	delete(s.myRouters, address)
	return nil
}
