package storage

import (
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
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

// TestJSONFileStorageReadOnly checks that a state file that the router can
// read but not write fails to load, so that the router does not run and lose
// what it learns, such as new domain mappings, when it cannot save them at
// stop.
func TestJSONFileStorageReadOnly(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("no Unix file modes")
	}

	path := filepath.Join(t.TempDir(), "state.json")
	err := os.WriteFile(path, []byte("{}"), 0o400)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err == nil {
		_ = f.Close() // Only a probe.
		t.Skip("a read-only file opens for writing here, as for root")
	}
	_, err = NewJSONFileStorage(path)
	if !errors.Is(err, ErrNotWritable) || !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("got error %v, want one that wraps ErrNotWritable and fs.ErrPermission", err)
	}
}
