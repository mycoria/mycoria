package state

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

// TestTimeSequenceNext checks that Next hands out increasing times near the
// clock, and that it restarts from the clock when its last time is more than
// maxTimeSkew ahead, as after the clock was set back, so that receivers do
// not refuse the router's signed frames as too new for as long.
func TestTimeSequenceNext(t *testing.T) {
	t.Parallel()

	sh := NewTimeSequenceHandler(0)
	first := sh.Next()
	second := sh.Next()
	if !second.After(first) {
		t.Fatalf("second time %s not after first %s", second, first)
	}
	if d := time.Since(first).Abs(); d > time.Second {
		t.Fatalf("first time is %s from the clock", d)
	}

	ahead := time.Now().Add(maxTimeSkew - time.Minute).Round(DefaultPrecision)
	sh.out = ahead
	if next := sh.Next(); !next.Equal(ahead.Add(DefaultPrecision)) {
		t.Fatalf("time after %s, within maxTimeSkew ahead, is %s", ahead, next)
	}

	sh.out = time.Now().Add(time.Hour)
	if d := time.Since(sh.Next()).Abs(); d > time.Second {
		t.Fatalf("time after a time an hour ahead is %s from the clock", d)
	}
}

// TestSigningSessionKeyError checks that the signing session of a router
// whose key does not load, as one restored from storage can, gives the load
// error for its key, rather than a key, so that its frames fail to verify for
// a reason that names the router.
func TestSigningSessionKeyError(t *testing.T) {
	t.Parallel()

	st := newTestTable(t, 10, netip.Addr{})
	s := addHeld(t, st, testIP(1), time.Time{})
	key, err := s.Signing().RemoteKey()
	if err == nil || key != nil {
		t.Fatal("router without a key gave a key")
	}
	if !strings.Contains(err.Error(), testIP(1).String()) {
		t.Fatalf("error %q does not name the router", err)
	}
}
