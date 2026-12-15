package peering

import (
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"
)

// TestSetupLimits checks the limits on inbound setups: in each second, at
// most setupsPerSecond start in all and one from each IP address or IPv6 /48,
// and a refused setup takes no slot, so that the slots of a second go to
// setups that start; at most maxSetupsPerSource from one source run at once,
// where a release, also a second one, frees one; remotes without an IP
// address count against the total only; a time before the current second
// counts in it, so that it neither forgets the setups of the second nor gives
// a source a second slot; and the limits track at most maxSetupSources
// sources. The steps of each subtest run in order on one set of limits.
func TestSetupLimits(t *testing.T) {
	t.Parallel()

	tcp := func(s string) net.Addr { return net.TCPAddrFromAddrPort(netip.MustParseAddrPort(s)) }
	pipe := &net.UnixAddr{Name: pipeProtocol, Net: "unix"}
	// at returns a time within the given second of the limits.
	at := func(l *setupLimits, second int) time.Time {
		return l.epoch.Add(time.Duration(second)*time.Second + time.Millisecond)
	}

	t.Run("slots", func(t *testing.T) {
		t.Parallel()

		l := newSetupLimits()
		for _, step := range []struct {
			remote net.Addr
			second int
			ok     bool
		}{
			{tcp("192.0.2.1:1000"), 0, true},
			{tcp("192.0.2.1:2000"), 0, false},
			{tcp("[2001:db8:0:1::1]:1000"), 0, true},
			{tcp("[2001:db8:0:2::1]:1000"), 0, false},
			{tcp("[2001:db8:1::1]:1000"), 0, true},
			{tcp("192.0.2.1:3000"), 1, true},
			{tcp("192.0.2.1:3000"), 0, false},
		} {
			_, ok := l.start(step.remote, at(l, step.second))
			if ok != step.ok {
				t.Fatalf("setup from %s in second %d: %v, want %v", step.remote, step.second, ok, step.ok)
			}
		}

		// Refused setups of a source take no slot from the others.
		for range 5 {
			_, ok := l.start(tcp("192.0.2.1:4000"), at(l, 1))
			if ok {
				t.Fatal("started a second setup from one address in one second")
			}
		}
		for i := 1; i < setupsPerSecond; i++ {
			_, ok := l.start(tcp(fmt.Sprintf("10.0.%d.%d:1000", i>>8, i&0xff)), at(l, 1))
			if !ok {
				t.Fatalf("refused setup %d of the second", i+1)
			}
		}
		if _, ok := l.start(tcp("203.0.113.1:1000"), at(l, 1)); ok {
			t.Fatal("started a setup over the setups of the second")
		}
		if _, ok := l.start(pipe, at(l, 1)); ok {
			t.Fatal("started a setup from a pipe over the setups of the second")
		}
		if _, ok := l.start(tcp("203.0.113.2:1000"), at(l, 0)); ok {
			t.Fatal("a time before the current second forgot its setups")
		}
		if _, ok := l.start(tcp("203.0.113.1:1000"), at(l, 2)); !ok {
			t.Fatal("refused a setup in the next second")
		}
	})

	t.Run("at once", func(t *testing.T) {
		t.Parallel()

		l := newSetupLimits()
		releases := make([]func(), 0, maxSetupsPerSource)
		second := 0
		for ; second <= maxSetupsPerSource; second++ {
			release, ok := l.start(tcp("192.0.2.1:1000"), at(l, second))
			if ok != (second < maxSetupsPerSource) {
				t.Fatalf("setup %d at once from one address: %v", second+1, ok)
			}
			if ok {
				releases = append(releases, release)
			}
		}
		releases[0]()
		releases[0]()
		if _, ok := l.start(tcp("192.0.2.1:1000"), at(l, second)); !ok {
			t.Fatal("refused a setup after a release")
		}
		if _, ok := l.start(tcp("192.0.2.1:1000"), at(l, second+1)); ok {
			t.Fatal("a second release freed a second setup")
		}
		for range maxSetupsPerSource + 1 {
			release, ok := l.start(pipe, at(l, second+2))
			if !ok {
				t.Fatal("refused a setup from a pipe within the total")
			}
			release()
		}
	})

	t.Run("sources", func(t *testing.T) {
		t.Parallel()

		l := newSetupLimits()
		for i := range maxSetupSources {
			l.bySource[netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}), 32)] = &sourceSetups{second: -1}
		}
		if _, ok := l.start(tcp("192.0.2.1:1000"), at(l, 0)); !ok {
			t.Fatal("refused a new source while tracking the most sources")
		}
		if len(l.bySource) > maxSetupSources {
			t.Fatalf("tracks %d sources, want at most %d", len(l.bySource), maxSetupSources)
		}
	})
}
