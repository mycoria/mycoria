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

// TestReplayCheckTime checks that a signed frame is accepted only within
// maxTimeSkew of the receiver's clock, so that the table needs to keep a
// router only until a replay of its frames would be refused anyway; that a
// frame dated before the router started is refused, as the table holds no
// latest times after a restart; that a refusal for the time says how far the
// frame is dated from the clock, so that a wrong clock can be found; that a
// refused frame changes nothing; and that the check of a frame of a router
// that is not in the table yet refuses the same frames, so that a replay of an
// old frame does not add the router.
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

			s := testSession(test.started)
			err := s.checkSignedTime(test.time, now)
			if !errors.Is(err, test.want) {
				t.Fatalf("got %v, want %v", err, test.want)
			}
			if test.dated != "" && !strings.HasSuffix(err.Error(), test.dated) {
				t.Fatalf("got %q, want it to end in %q", err, test.dated)
			}
			if test.want != nil && (!s.latest.IsZero() || !s.keptUntil().IsZero()) {
				t.Fatal("refused frame changed the entry")
			}
			err = s.state.checkNewRouterTime(test.time, now)
			if !errors.Is(err, test.want) {
				t.Fatalf("new router: got %v, want %v", err, test.want)
			}
			if test.dated != "" && !strings.HasSuffix(err.Error(), test.dated) {
				t.Fatalf("new router: got %q, want it to end in %q", err, test.dated)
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

			s := testSession(time.Time{})
			err := s.checkSignedTime(start, start)
			if err != nil {
				t.Fatal(err)
			}
			now := start.Add(test.at)
			err = s.checkSignedTime(now.Add(test.dated), now)
			if !errors.Is(err, test.want) || !strings.Contains(err.Error(), "dated 16m0s") {
				t.Fatalf("got %v, want %v with how far", err, test.want)
			}
			if !s.latest.Equal(start) {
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

			s := testSession(started)
			s.state.sinceStart = func(time.Time) time.Duration { return uptime }
			now := started.Add(uptime + test.step)
			err := s.checkSignedTime(started.Add(test.dated), now)
			if !errors.Is(err, test.want) {
				t.Fatalf("got %v, want %v", err, test.want)
			}
		})
	}
}

// TestStateRefusesFramesBeforeStart checks that the state refuses signed
// frames dated before the router started, which its config records, as its
// router table holds no latest times after a restart.
func TestStateRefusesFramesBeforeStart(t *testing.T) {
	t.Parallel()

	cfg := config.MakeTestConfig(config.Store{})
	st := New(&instanceStub{ConfigStub: cfg}, nil)
	s := &Session{id: testIP(0), state: st}
	err := s.CheckSignedTime(cfg.Started().Add(-time.Millisecond))
	if !errors.Is(err, ErrFrameBeforeStart) {
		t.Fatalf("got %v, want %v", err, ErrFrameBeforeStart)
	}
}

// TestReplayCheckOrder checks that a router's signed frame is accepted once
// and only after the latest one, so that a recorded frame cannot be replayed.
// The steps run in order on one session.
func TestReplayCheckOrder(t *testing.T) {
	t.Parallel()

	now := time.Now()
	s := testSession(time.Time{})
	steps := []struct {
		name string
		time time.Time
		want error
	}{
		{"first", now, nil},
		{"replay", now, ErrImmediateDuplicateFrame},
		{"earlier", now.Add(-time.Millisecond), ErrDelayedFrame},
		{"later", now.Add(time.Millisecond), nil},
		{"replay of the first after a later one", now, ErrDelayedFrame},
	}
	for _, step := range steps {
		err := s.checkSignedTime(step.time, now)
		if !errors.Is(err, step.want) {
			t.Fatalf("%s: got %v, want %v", step.name, err, step.want)
		}
	}
}

// TestFirstHopDelivery checks that a router's hop frame is taken once per
// peer that delivers it, and only while it is dated as the router's latest
// accepted frame, and not after the router was evicted, so that a peer cannot
// replay the router's latest announcement, while the copies that other peers
// deliver are still taken. The steps run in order on one session.
func TestFirstHopDelivery(t *testing.T) {
	t.Parallel()

	now := time.Now()
	later := now.Add(time.Millisecond)
	a, b, c := testIP(1), testIP(2), testIP(3)
	s := testSession(time.Time{})
	steps := []struct {
		name   string
		accept time.Time // a time that the replay check accepts first
		time   time.Time
		peer   netip.Addr
		want   bool
	}{
		{name: "first copy", accept: now, time: now, peer: a, want: true},
		{name: "replay", time: now, peer: a, want: false},
		{name: "copy from another peer", time: now, peer: b, want: true},
		{name: "earlier than the latest", time: now.Add(-time.Millisecond), peer: c, want: false},
		{name: "copy after a later frame", accept: later, time: now, peer: c, want: false},
		{name: "later frame from the first peer", time: later, peer: a, want: true},
		{name: "replay of the later frame", time: later, peer: a, want: false},
	}
	for _, step := range steps {
		if !step.accept.IsZero() {
			err := s.checkSignedTime(step.accept, now)
			if err != nil {
				t.Fatalf("%s: %v", step.name, err)
			}
		}
		if got := s.FirstHopDelivery(step.time, step.peer); got != step.want {
			t.Fatalf("%s: got %v, want %v", step.name, got, step.want)
		}
	}

	s.evicted = true
	if s.FirstHopDelivery(later, b) {
		t.Fatal("took a copy for an evicted router")
	}
}

// TestSignedFrameHoldsRouter checks that an accepted signed frame holds the
// router until a replay of the frame would be refused as too old, also after
// the clock is set back by up to replayMargin, counted from the frame's time,
// which may be ahead of the clock; so that the router's entry, and with it its
// latest time, is not evicted while a replay could pass.
func TestSignedFrameHoldsRouter(t *testing.T) {
	t.Parallel()

	now := time.Now()
	for _, test := range []struct {
		name  string
		dated time.Duration
	}{
		{"dated now", 0},
		{"dated ahead", maxTimeSkew - time.Minute},
		{"dated behind", -maxTimeSkew + time.Minute},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			s := testSession(time.Time{})
			seqTime := now.Add(test.dated)
			err := s.checkSignedTime(seqTime, now)
			if err != nil {
				t.Fatal(err)
			}
			want := seqTime.Add(maxTimeSkew + replayMargin)
			if got := s.keptUntil(); !got.Equal(want) {
				t.Fatalf("held until %v, want %v", got, want)
			}
		})
	}
}

// testSession returns a session of a state that started at started, or that
// sets no floor if it is zero.
func testSession(started time.Time) *Session {
	st := &State{started: started}
	st.sinceStart = func(now time.Time) time.Duration { return now.Sub(started) }
	return &Session{id: testIP(0), state: st}
}

// TestForwardHop checks that a router's hop frame is forwarded only if it is
// the one forwarded last, as a copy that another peer delivers, or if it is
// dated at least the given interval after that one: so that a router that
// dates a new announcement every millisecond does not make every router
// verify, sign and forward each of them, and a peer that holds one back until
// just before the next cannot keep that from being forwarded. The steps run in
// order on one session.
func TestForwardHop(t *testing.T) {
	t.Parallel()

	const interval = 30 * time.Second
	now := time.Now()
	s := testSession(time.Time{})
	steps := []struct {
		name string
		time time.Time
		want bool
	}{
		{"first frame", now, true},
		{"copy of the first", now, true},
		{"frame dated within the interval", now.Add(interval - time.Millisecond), false},
		{"its copy", now.Add(interval - time.Millisecond), false},
		{"frame dated after the interval", now.Add(interval), true},
		{"its copy", now.Add(interval), true},
		{"frame dated within the interval after it", now.Add(2*interval - time.Millisecond), false},
	}
	for _, step := range steps {
		if got := s.ForwardHop(step.time, interval); got != step.want {
			t.Fatalf("%s: got %v, want %v", step.name, got, step.want)
		}
	}
}
