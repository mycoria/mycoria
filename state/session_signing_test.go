package state

import (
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
