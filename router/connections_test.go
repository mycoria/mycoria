package router

import (
	"net/netip"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// TestUnreachableMarkExpires checks that an "unreachable" error from a router
// on the route marks the allowed connections to the router that it names as
// unreachable only for errorStatusTime, after which they are allowed again,
// also as the dashboard shows them, so that a router that is reachable again
// is tried again; and that it leaves connections that are prohibited or
// denied as they are, so that the mark's expiry cannot lift a refusal.
func TestUnreachableMarkExpires(t *testing.T) {
	t.Parallel()

	r := newTestRouter(t)
	dst, reporter := netip.MustParseAddr("fd00::1"), netip.MustParseAddr("fd00::2")
	addTestRoute(t, r, dst, reporter)
	allowed, allowedKey := testConn(r, dst, 1000, connStatusAllowed)
	prohibited, _ := testConn(r, dst, 1001, connStatusProhibited)
	denied, _ := testConn(r, dst, 1002, connStatusDenied)
	data, err := cbor.Marshal(&unreachableMsg{Unreachable: dst})
	if err != nil {
		t.Fatal(err)
	}

	err = r.ErrorPing.Handle(testWorker(t),
		testPingFrame(t, reporter, r.instance.Identity().IP, data),
		&PingHeader{PingType: errorPingType, PingCode: uint8(pingCodeErrorUnreachable)}, data,
	)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	if got := allowed.currentStatus(now); got != connStatusUnreachable {
		t.Fatalf("allowed connection is %s after the error, want unreachable", got.Name())
	}
	if prohibited.currentStatus(now) != connStatusProhibited || denied.currentStatus(now) != connStatusDenied {
		t.Fatal("marked a refused connection as unreachable")
	}
	allowed.unreachableAt.Add(-int64(errorStatusTime/time.Second) - 1)
	for _, conn := range r.exportConnsRaw(time.Minute) {
		if conn.LocalPort == allowedKey.localPort && conn.StatusName != connStatusAllowed.Name() {
			t.Fatalf("dashboard shows the connection as %s after the mark expired, want allowed", conn.StatusName)
		}
	}
	// Mark the connection again, with the expired time, as the dashboard
	// check expired it: checkPolicy must expire it itself.
	allowed.status.Store(uint32(connStatusUnreachable))
	status, _, _ := r.checkPolicy(testWorker(t), false, allowedKey, 10)
	if status != connStatusAllowed {
		t.Fatalf("connection is %s after the mark expired, want allowed", status.Name())
	}
}

// TestSimilarUnreachableExpires checks that a new connection to a router takes
// over another connection's unreachable mark only while the mark lasts, and
// with the time of the mark, so that both expire at once; and that a new
// connection that the policy prohibits stays prohibited.
func TestSimilarUnreachableExpires(t *testing.T) {
	t.Parallel()

	r := newTestRouter(t)
	w := testWorker(t)
	dst := netip.MustParseAddr("fd00::1")
	marked, _ := testConn(r, dst, 1000, connStatusAllowed)
	marked.markUnreachable(time.Now().Unix() - 1)

	fresh, freshKey := testConn(r, dst, 1001, connStatusAllowed)
	if got := r.checkSimilarOutboundStatus(w, freshKey); got != connStatusUnreachable ||
		fresh.unreachableAt.Load() != marked.unreachableAt.Load() {
		t.Fatalf("new connection is %s, marked at %d, want the mark of %d", got.Name(), fresh.unreachableAt.Load(), marked.unreachableAt.Load())
	}
	_, prohibitedKey := testConn(r, dst, 1002, connStatusProhibited)
	if got := r.checkSimilarOutboundStatus(w, prohibitedKey); got != connStatusProhibited {
		t.Fatalf("prohibited connection is %s, want prohibited", got.Name())
	}

	expired := time.Now().Add(-errorStatusTime - time.Second).Unix()
	marked.unreachableAt.Store(expired)
	fresh.unreachableAt.Store(expired)
	_, laterKey := testConn(r, dst, 1003, connStatusAllowed)
	if got := r.checkSimilarOutboundStatus(w, laterKey); got != connStatusAllowed {
		t.Fatalf("new connection is %s after the mark expired, want allowed", got.Name())
	}
}

// BenchmarkCheckSimilarOutboundStatus measures the check that every outbound
// packet runs, with 8192 connections, spread over 1024 routers.
func BenchmarkCheckSimilarOutboundStatus(b *testing.B) {
	r := newTestRouter(b)
	for i := range 8192 {
		remote := netip.AddrFrom16([16]byte{0xfd, 14: byte(i >> 8 & 3), 15: byte(i)})
		entry := &connStateEntry{}
		entry.lastSeen.Store(time.Now().Unix())
		entry.status.Store(uint32(connStatusAllowed))
		r.setConnState(connStateKey{remoteIP: remote, protocol: 6, remotePort: uint16(i)}, entry)
	}
	key := connStateKey{remoteIP: netip.AddrFrom16([16]byte{0xfd, 15: 1}), protocol: 6, remotePort: 1}
	w := testWorker(b)

	for b.Loop() {
		r.checkSimilarOutboundStatus(w, key)
	}
}

// TestConnStatesIndex checks that the index of the connection entries by
// remote router holds exactly the entries that the router keeps, after
// entries are saved, replaced and removed, also by the cleaner, so that the
// checks that look a router's entries up through it see every entry and no
// removed one, and that the index drops a router without entries, so that it
// does not grow with every router ever seen. The steps run in order on one
// router.
func TestConnStatesIndex(t *testing.T) {
	t.Parallel()

	r := newTestRouter(t)
	check := func(step string) {
		t.Helper()

		r.connStatesLock.RLock()
		defer r.connStatesLock.RUnlock()

		indexed := 0
		for remote, byKey := range r.connStatesByRemote {
			if len(byKey) == 0 {
				t.Errorf("%s: index keeps %s without entries", step, remote)
			}
			for key, entry := range byKey {
				indexed++
				if key.remoteIP != remote || r.connStates[key] != entry {
					t.Errorf("%s: index holds %v under %s, not as kept", step, key, remote)
				}
			}
		}
		if indexed != len(r.connStates) {
			t.Errorf("%s: index holds %d entries, router keeps %d", step, indexed, len(r.connStates))
		}
	}
	newEntry := func(lastSeen time.Time) *connStateEntry {
		entry := &connStateEntry{}
		entry.lastSeen.Store(lastSeen.Unix())
		return entry
	}

	a, b := testConnKey(r, "fd00::1", 1, 1), testConnKey(r, "fd00::2", 1, 1)
	r.setConnState(a, newEntry(time.Now()))
	r.setConnState(b, newEntry(time.Now().Add(-time.Hour)))
	check("saved")
	r.setConnState(a, newEntry(time.Now()))
	check("replaced")
	r.cleanConnStates()
	check("cleaned")
	if _, ok := r.connStatesByRemote[b.remoteIP]; ok {
		t.Error("index keeps a router whose entries the cleaner removed")
	}
	r.connStatesLock.Lock()
	r.removeConnState(a)
	r.connStatesLock.Unlock()
	check("removed")
}
