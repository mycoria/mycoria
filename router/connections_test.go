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
