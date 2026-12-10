package storage

import (
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/mycoria/mycoria/m"
)

// TestJSONFileStorageKeepsRouters checks that the routers that the state
// saves are written at stop and loaded at the next start, with their holds,
// and that routers without an address are left out.
func TestJSONFileStorageKeepsRouters(t *testing.T) {
	t.Parallel()

	file := filepath.Join(t.TempDir(), "state.json")
	keepUntil := time.Now().Add(time.Hour).Round(0).UTC()
	router := &StoredRouter{
		Address:   &m.PublicAddress{IP: netip.MustParseAddr("fd00::1")},
		KeepUntil: keepUntil,
	}

	s, err := NewJSONFileStorage(file)
	if err != nil {
		t.Fatal(err)
	}
	s.SaveRouters([]*StoredRouter{router, {}, nil})
	err = s.Stop()
	if err != nil {
		t.Fatal(err)
	}

	loaded, err := NewJSONFileStorage(file)
	if err != nil {
		t.Fatal(err)
	}
	routers := loaded.LoadRouters()
	if len(routers) != 1 || routers[0].Address.IP != router.Address.IP || !routers[0].KeepUntil.Equal(keepUntil) {
		t.Fatalf("loaded %+v, want the saved router with its hold", routers)
	}
}
