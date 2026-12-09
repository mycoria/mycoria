package state

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/mycoria/mycoria/config"
)

// testIP returns a distinct IP for each i.
func testIP(i int) netip.Addr {
	return netip.MustParseAddr(fmt.Sprintf("fd00::%x", i+1))
}

// linkStub is the link that a frame came through.
type linkStub struct {
	peer     netip.Addr
	outgoing bool
}

func (l linkStub) Peer() netip.Addr { return l.peer }
func (l linkStub) Outgoing() bool   { return l.outgoing }

// TestReplayCheckTime checks that a signed frame is accepted only within
// maxTimeSkew of the receiver's clock, so that the table needs to keep a
// router only until a replay of its frames would be refused anyway; that a
// frame dated before the router started is refused, as the table is empty
// after a restart; that a refusal for the time says how far the frame is
// dated from the clock, so that a wrong clock can be found; and that a
// refused frame adds no entry.
func TestReplayCheckTime(t *testing.T) {
	t.Parallel()

	now := time.Now()
	tests := []struct {
		name    string
		started time.Time
		time    time.Time
		want    error
		dated   string
	}{
		{"too old", time.Time{}, now.Add(-maxTimeSkew - time.Minute), ErrTooOldFrame, "dated 16m0s before this router's clock"},
		{"too new", time.Time{}, now.Add(maxTimeSkew + time.Minute), ErrTooNewFrame, "dated 16m0s after this router's clock"},
		{"old", time.Time{}, now.Add(-maxTimeSkew + time.Minute), nil, ""},
		{"now", time.Time{}, now, nil, ""},
		{"new", time.Time{}, now.Add(maxTimeSkew - time.Minute), nil, ""},
		{"before start", now.Add(-time.Minute), now.Add(-time.Minute - time.Millisecond), ErrFrameBeforeStart, ""},
		{"at start", now.Add(-time.Minute), now.Add(-time.Minute), nil, ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			rt := newReplayTable(nil, test.started, 10)
			err := rt.check(testIP(0), test.time, netip.Addr{}, false, now)
			if !errors.Is(err, test.want) {
				t.Fatalf("got %v, want %v", err, test.want)
			}
			if test.dated != "" && !strings.HasSuffix(err.Error(), test.dated) {
				t.Fatalf("got %q, want it to end in %q", err, test.dated)
			}
			if test.want != nil && len(rt.entries) != 0 {
				t.Fatal("refused frame added an entry")
			}
		})
	}
}

// TestReplayCheckTakesOldFramesForReplays checks that a frame dated more than
// maxTimeSkew ago is refused as delayed while the router's latest accepted
// frame is dated less than maxTimeSkew ago, as it is then more likely a replay
// than a clock that went back, so that a kept old frame cannot make the
// router's clock look wrong; that it is refused as too old once that frame is
// dated maxTimeSkew ago or more, so that a clock that did go back is found;
// and that a frame dated too far ahead is refused as too new, as such a check
// would hide this router's own clock going back.
func TestReplayCheckTakesOldFramesForReplays(t *testing.T) {
	t.Parallel()

	start := time.Now()
	for _, test := range []struct {
		name  string
		at    time.Duration // Since the accepted frame, dated start.
		dated time.Duration // From then.
		want  error
	}{
		{"old frame after an accepted one", time.Minute, -maxTimeSkew - time.Minute, ErrDelayedFrame},
		{"old frame just before the accepted one ages", maxTimeSkew - time.Nanosecond, -maxTimeSkew - time.Minute, ErrDelayedFrame},
		{"old frame as the accepted one ages", maxTimeSkew, -maxTimeSkew - time.Minute, ErrTooOldFrame},
		{"old frame long after an accepted one", maxTimeSkew + time.Second, -maxTimeSkew - time.Minute, ErrTooOldFrame},
		{"new frame after an accepted one", time.Minute, maxTimeSkew + time.Minute, ErrTooNewFrame},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			rt := newReplayTable(nil, time.Time{}, 10)
			err := rt.check(testIP(0), start, netip.Addr{}, false, start)
			if err != nil {
				t.Fatal(err)
			}
			now := start.Add(test.at)
			err = rt.check(testIP(0), now.Add(test.dated), netip.Addr{}, false, now)
			if !errors.Is(err, test.want) || !strings.Contains(err.Error(), "dated 16m0s") {
				t.Fatalf("got %v, want %v with how far", err, test.want)
			}
			if !rt.entries[testIP(0)].latest.Equal(start) {
				t.Fatal("refused frame changed the entry")
			}
		})
	}
}

// TestReplayFloorFollowsClockSteps checks that the start-time floor counts
// back from the clock by the time since the start, so that a clock set back
// after the start does not refuse every frame until it catches up, and a
// clock set forward does not let a frame of the last run pass again.
func TestReplayFloorFollowsClockSteps(t *testing.T) {
	t.Parallel()

	started := time.Now()
	uptime := 10 * time.Minute
	tests := []struct {
		name string
		// step is how far the clock was set after the start.
		step time.Duration
		// dated is the frame's time, from the start as the clock showed it.
		dated time.Duration
		want  error
	}{
		{"set back, frame just now", -time.Hour, uptime - time.Hour, nil},
		{"set back, frame before the start", -time.Hour, -time.Hour - time.Minute, ErrFrameBeforeStart},
		{"set forward, frame of the last run", time.Hour, time.Hour - time.Minute, ErrFrameBeforeStart},
		{"set forward, frame just now", time.Hour, uptime + time.Hour, nil},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			rt := newReplayTable(nil, started, 10)
			rt.sinceStart = func(time.Time) time.Duration { return uptime }
			now := started.Add(uptime + test.step)
			err := rt.check(testIP(0), started.Add(test.dated), netip.Addr{}, false, now)
			if !errors.Is(err, test.want) {
				t.Fatalf("got %v, want %v", err, test.want)
			}
		})
	}
}

// TestStateRefusesFramesBeforeStart checks that the state refuses signed
// frames dated before the router started, which its config records, as its
// replay table is empty after a restart.
func TestStateRefusesFramesBeforeStart(t *testing.T) {
	t.Parallel()

	cfg := config.MakeTestConfig(config.Store{})
	st := New(&instanceStub{ConfigStub: cfg}, nil)
	s := &Session{id: testIP(0), state: st, lastActivity: time.Now()}
	err := s.CheckSignedTime(cfg.Started().Add(-time.Millisecond), nil)
	if !errors.Is(err, ErrFrameBeforeStart) {
		t.Fatalf("got %v, want %v", err, ErrFrameBeforeStart)
	}
}

// TestReplayCheckOrder checks that a router's signed frame is accepted once
// and only after the latest one, whichever link it comes through, so that a
// recorded frame cannot be replayed through another peer.
func TestReplayCheckOrder(t *testing.T) {
	t.Parallel()

	now := time.Now()
	rt := newReplayTable(nil, time.Time{}, 10)
	ip := testIP(0)
	steps := []struct {
		name string
		time time.Time
		via  netip.Addr
		want error
	}{
		{"first", now, testIP(10), nil},
		{"replay", now, testIP(10), ErrImmediateDuplicateFrame},
		{"replay through another link", now, testIP(11), ErrImmediateDuplicateFrame},
		{"earlier", now.Add(-time.Millisecond), testIP(11), ErrDelayedFrame},
		{"later", now.Add(time.Millisecond), testIP(11), nil},
		{"replay of the first after a later one", now, testIP(10), ErrDelayedFrame},
	}
	for _, step := range steps {
		err := rt.check(ip, step.time, step.via, false, now)
		if !errors.Is(err, step.want) {
			t.Fatalf("%s: got %v, want %v", step.name, err, step.want)
		}
	}
}

// TestReplayOutlivesSession checks that the replay state of a router stays
// when its idle session is dropped, so that a replay of its signed frame
// meets the latest time and not a fresh session that would accept it.
func TestReplayOutlivesSession(t *testing.T) {
	t.Parallel()

	st := New(&instanceStub{ConfigStub: &config.Config{}}, nil)
	ip := testIP(0)
	st.sessions[ip] = &Session{
		id:           ip,
		state:        st,
		lastActivity: time.Now().Add(-2 * time.Minute),
	}

	seqTime := time.Now()
	err := st.sessions[ip].CheckSignedTime(seqTime, nil)
	if err != nil {
		t.Fatal(err)
	}
	st.cleanSessions()
	if st.sessions[ip] != nil {
		t.Fatal("idle session without encryption kept")
	}

	// A new session, as GetSession creates one.
	s := &Session{id: ip, state: st, lastActivity: time.Now()}
	err = s.CheckSignedTime(seqTime, nil)
	if !errors.Is(err, ErrImmediateDuplicateFrame) {
		t.Fatalf("replay after the session was dropped: got %v, want %v", err, ErrImmediateDuplicateFrame)
	}
}

// TestReplayTableFull checks that a full table refuses routers without an
// entry, so that a flood of fresh identities cannot exhaust memory, while
// routers with an entry and pinned routers — configured friends, resolve and
// service "for" IPs, and current peers — keep working, as do the routers that
// this router dials; that a peer whose link went down is no longer pinned;
// and that expired entries make room again.
func TestReplayTableFull(t *testing.T) {
	t.Parallel()

	var (
		now      = time.Now()
		friend   = testIP(100)
		resolved = testIP(101)
		forIP    = testIP(102)
		peer     = testIP(103)
		oldPeer  = testIP(104)
	)
	cfg := &config.Config{
		Friends: []config.Friend{{Name: "friend", IP: friend}},
		Resolve: map[string]netip.Addr{"example.myco": resolved},
		Services: []config.Service{{
			Name: "service",
			For:  []netip.Addr{forIP},
		}},
	}
	rt := newReplayTable(cfg, time.Time{}, 3)
	rt.linkUp(peer)
	rt.linkUp(oldPeer)
	rt.linkDown(oldPeer)

	for i := range 3 {
		err := rt.check(testIP(i), now, peer, false, now)
		if err != nil {
			t.Fatalf("router %d: %v", i, err)
		}
	}

	steps := []struct {
		name   string
		ip     netip.Addr
		dialed bool
		want   error
	}{
		{"newcomer", testIP(3), false, ErrReplayTableFull},
		{"peer whose link went down", oldPeer, false, ErrReplayTableFull},
		{"router with an entry", testIP(0), false, nil},
		{"friend", friend, false, nil},
		{"resolve IP", resolved, false, nil},
		{"service for IP", forIP, false, nil},
		{"peer", peer, false, nil},
		{"dialed router", testIP(4), true, nil},
	}
	for _, step := range steps {
		err := rt.check(step.ip, now.Add(time.Millisecond), netip.Addr{}, step.dialed, now)
		if !errors.Is(err, step.want) {
			t.Fatalf("%s: got %v, want %v", step.name, err, step.want)
		}
	}

	rt.clean(now.Add(maxTimeSkew + replayMargin + time.Millisecond))
	if len(rt.entries) != 0 {
		t.Fatalf("%d entries left after all expired", len(rt.entries))
	}
	err := rt.check(testIP(3), now.Add(maxTimeSkew), netip.Addr{}, false, now.Add(maxTimeSkew))
	if err != nil {
		t.Fatalf("newcomer after the entries expired: %v", err)
	}
}

// TestReplayDialedHeadroom checks that handshakes on connections that this
// router opened are admitted past the limit only within dialedHeadroom, so
// that a host that answers each dial with a fresh identity cannot exhaust
// memory.
func TestReplayDialedHeadroom(t *testing.T) {
	t.Parallel()

	now := time.Now()
	rt := newReplayTable(nil, time.Time{}, 0)
	for i := range dialedHeadroom {
		err := rt.check(testIP(i), now, netip.Addr{}, true, now)
		if err != nil {
			t.Fatalf("dialed handshake %d: %v", i, err)
		}
	}
	err := rt.check(testIP(dialedHeadroom), now, netip.Addr{}, true, now)
	if !errors.Is(err, ErrReplayTableFull) {
		t.Fatalf("dialed handshake past the headroom: got %v, want %v", err, ErrReplayTableFull)
	}
}

// TestReplayLinkShare checks that, while at least two links are up, no link
// may hold more than half of the table, so that an attacker behind one link
// cannot lock out newcomers through the others; that the rule is off with a
// single link; and that expired entries free their link's share.
func TestReplayLinkShare(t *testing.T) {
	t.Parallel()

	var (
		now      = time.Now()
		attacker = testIP(100)
		other    = testIP(101)
		next     = 0
	)
	rt := newReplayTable(nil, time.Time{}, 6)
	rt.linkUp(attacker)
	rt.linkUp(other)
	newcomer := func(via netip.Addr) error {
		next++
		return rt.check(testIP(next), now, via, false, now)
	}

	for i := range 3 {
		err := newcomer(attacker)
		if err != nil {
			t.Fatalf("newcomer %d through the attacker's link: %v", i, err)
		}
	}
	err := newcomer(attacker)
	if !errors.Is(err, ErrLinkShareFull) {
		t.Fatalf("newcomer beyond the link's share: got %v, want %v", err, ErrLinkShareFull)
	}
	err = newcomer(other)
	if err != nil {
		t.Fatalf("newcomer through the other link: %v", err)
	}
	err = newcomer(netip.Addr{})
	if err != nil {
		t.Fatalf("newcomer through no link: %v", err)
	}

	rt.linkDown(other)
	err = newcomer(attacker)
	if err != nil {
		t.Fatalf("newcomer through the only link: %v", err)
	}
	err = newcomer(attacker)
	if !errors.Is(err, ErrReplayTableFull) {
		t.Fatalf("newcomer to a full table: got %v, want %v", err, ErrReplayTableFull)
	}

	rt.clean(now.Add(maxTimeSkew + replayMargin + time.Millisecond))
	if len(rt.perLink) != 0 {
		t.Fatalf("link counts left after all entries expired: %v", rt.perLink)
	}
}

// TestReplayNoLinkShare checks that routers whose first frame came through no
// link, as peering handshakes do, hold at most half of the table, also while
// fewer than two links are up, so that an attacker who opens connections to a
// listener cannot lock out newcomers through the links.
func TestReplayNoLinkShare(t *testing.T) {
	t.Parallel()

	now := time.Now()
	rt := newReplayTable(nil, time.Time{}, 4)
	rt.linkUp(testIP(100))
	for i := range 2 {
		err := rt.check(testIP(i), now, netip.Addr{}, false, now)
		if err != nil {
			t.Fatalf("handshake %d: %v", i, err)
		}
	}
	err := rt.check(testIP(2), now, netip.Addr{}, false, now)
	if !errors.Is(err, ErrLinkShareFull) {
		t.Fatalf("handshake beyond the share: got %v, want %v", err, ErrLinkShareFull)
	}
	err = rt.check(testIP(3), now, testIP(100), false, now)
	if err != nil {
		t.Fatalf("newcomer through the link: %v", err)
	}
}

// TestReplayStanding checks when an entry expires: a single signed frame buys
// only its replay window; signed frames add standing once per announcement,
// up to an hour; each minute with traffic adds five minutes, up to twelve
// hours; and the clock drains standing, so that an attacker must keep sending
// to hold an entry.
func TestReplayStanding(t *testing.T) {
	t.Parallel()

	start := time.Now().Truncate(time.Minute)
	window := maxTimeSkew + replayMargin
	tests := []struct {
		name string
		// signedEvery and signedFor send signed frames from start on.
		signedEvery, signedFor time.Duration
		// trafficFor credits one minute of traffic per minute from start on.
		trafficFor time.Duration
		// expires is when the entry expires, from start.
		expires time.Duration
	}{
		{"single signed frame", 0, 0, 0, window},
		{"signed frame every minute for four minutes", time.Minute, 4 * time.Minute, 0, 4*time.Minute + window},
		{"announcing for twenty minutes", 5 * time.Minute, 20 * time.Minute, 0, 20*time.Minute + 30*time.Minute},
		{"announcing for two hours", 5 * time.Minute, 2 * time.Hour, 0, 2*time.Hour + maxSignedStanding},
		{"traffic for an hour", 0, 0, time.Hour, 10*time.Minute + 60*trafficStanding},
		{"traffic for a day", 0, 0, 24 * time.Hour, 24*time.Hour + maxTrafficStanding},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			rt := newReplayTable(nil, time.Time{}, 10)
			ip := testIP(0)
			for at := time.Duration(0); at <= test.signedFor; at += max(test.signedEvery, 1) {
				err := rt.check(ip, start.Add(at), netip.Addr{}, false, start.Add(at))
				if err != nil {
					t.Fatal(err)
				}
			}
			for at := time.Minute; at <= test.trafficFor; at += time.Minute {
				rt.addTraffic(ip, start.Add(at))
			}

			expires := start.Add(test.expires)
			if got := rt.entries[ip].expires(); !got.Equal(expires) {
				t.Fatalf("expires %s after start, want %s", got.Sub(start), test.expires)
			}
			rt.clean(expires.Add(-time.Millisecond))
			if rt.entries[ip] == nil {
				t.Fatal("entry removed before it expired")
			}
			rt.clean(expires)
			if rt.entries[ip] != nil {
				t.Fatal("entry kept after it expired")
			}
		})
	}
}

// TestReplayStandingKept checks that a signed frame does not cut the
// standing that traffic earned down to the hour that signed frames earn.
func TestReplayStandingKept(t *testing.T) {
	t.Parallel()

	start := time.Now().Truncate(time.Minute)
	rt := newReplayTable(nil, time.Time{}, 10)
	ip := testIP(0)
	err := rt.check(ip, start, netip.Addr{}, false, start)
	if err != nil {
		t.Fatal(err)
	}
	for at := time.Minute; at <= time.Hour; at += time.Minute {
		rt.addTraffic(ip, start.Add(at))
	}
	earned := rt.entries[ip].keepUntil

	signed := start.Add(time.Hour + time.Minute)
	err = rt.check(ip, signed, netip.Addr{}, false, signed)
	if err != nil {
		t.Fatal(err)
	}
	if got := rt.entries[ip].keepUntil; !got.Equal(earned) {
		t.Fatalf("keep until %s after a signed frame, want %s", got.Sub(start), earned.Sub(start))
	}
}

// TestReplayTrafficNeedsEntry checks that traffic adds standing only to a
// router that has an entry, so that sealed frames cannot add entries past the
// limit.
func TestReplayTrafficNeedsEntry(t *testing.T) {
	t.Parallel()

	rt := newReplayTable(nil, time.Time{}, 10)
	rt.addTraffic(testIP(0), time.Now())
	if len(rt.entries) != 0 {
		t.Fatal("traffic added an entry")
	}
}

// TestRecordOpenedFrame checks that opened frames add standing once per
// minute, however many arrive in it, so that a burst of traffic does not buy
// hours of standing.
func TestRecordOpenedFrame(t *testing.T) {
	t.Parallel()

	st := New(&instanceStub{ConfigStub: &config.Config{}}, nil)
	ip := testIP(0)
	s := &Session{id: ip, state: st, lastActivity: time.Now()}
	start := time.Now().Truncate(time.Minute)
	err := st.replay.check(ip, start, netip.Addr{}, false, start)
	if err != nil {
		t.Fatal(err)
	}
	signed := st.replay.entries[ip].keepUntil

	for _, at := range []time.Duration{time.Minute, time.Minute + time.Second, 2*time.Minute - time.Millisecond} {
		s.recordOpenedFrame(start.Add(at))
	}
	if got, want := st.replay.entries[ip].keepUntil, signed.Add(trafficStanding); !got.Equal(want) {
		t.Fatalf("keep until %s after one minute with traffic, want %s", got.Sub(start), want.Sub(start))
	}

	s.recordOpenedFrame(start.Add(2 * time.Minute))
	if got, want := st.replay.entries[ip].keepUntil, signed.Add(2*trafficStanding); !got.Equal(want) {
		t.Fatalf("keep until %s after two minutes with traffic, want %s", got.Sub(start), want.Sub(start))
	}
}

// TestCheckSignedTimeLink checks that a session passes the peer of the link
// that a frame came through to the replay table, which the link share needs,
// and admits a full table's newcomer only for a handshake on a connection
// that this router opened.
func TestCheckSignedTimeLink(t *testing.T) {
	t.Parallel()

	st := New(&instanceStub{ConfigStub: &config.Config{}}, nil)
	newcomer := func(i int, link RecvLink) error {
		s := &Session{id: testIP(i), state: st, lastActivity: time.Now()}
		return s.CheckSignedTime(time.Now(), link)
	}

	err := newcomer(0, linkStub{peer: testIP(10)})
	if err != nil {
		t.Fatal(err)
	}
	if info := st.ReplayInfo(testIP(0)); !info.Known || info.Via != testIP(10) {
		t.Fatalf("entry %+v, want one through link %s", info, testIP(10))
	}

	st.replay.limit = 1
	tests := []struct {
		name string
		link RecvLink
		want error
	}{
		{"no link", nil, ErrReplayTableFull},
		{"handshake on an incoming connection", linkStub{}, ErrReplayTableFull},
		{"through an outgoing link", linkStub{peer: testIP(10), outgoing: true}, ErrReplayTableFull},
		{"handshake on an outgoing connection", linkStub{outgoing: true}, nil},
	}
	for i, test := range tests {
		err := newcomer(i+1, test.link)
		if !errors.Is(err, test.want) {
			t.Fatalf("%s: got %v, want %v", test.name, err, test.want)
		}
	}
}
