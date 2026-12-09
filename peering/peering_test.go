package peering

import (
	"net/netip"
	"testing"

	"github.com/mycoria/mycoria/config"
)

// TestCopyLinksLocksLinks checks that copying the link list, as Stop does,
// takes the lock that AddLink and RemoveLink write the list under: a copy that
// races a write aborts the process.
func TestCopyLinksLocksLinks(t *testing.T) {
	t.Parallel()

	p := New(getTestInstance(t, config.MakeTestConfig(config.Store{})), nil)
	router := netip.MustParseAddr("fd00::1")
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 10000 {
			p.linksLock.Lock()
			p.links[router] = nil
			p.linksLock.Unlock()
			p.linksLock.Lock()
			delete(p.links, router)
			p.linksLock.Unlock()
		}
	}()
	for {
		select {
		case <-done:
			return
		default:
			_ = p.copyLinksWithLocking()
		}
	}
}
