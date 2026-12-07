package state

import (
	"errors"
	"testing"
	"time"
)

// TestTimeSequenceSkew checks that a signed frame is accepted only within
// maxTimeSkew of the receiver's clock, so that a recorded frame cannot be
// replayed to a session that no longer knows the latest time it accepted, and
// that a refused time does not move the latest time.
func TestTimeSequenceSkew(t *testing.T) {
	t.Parallel()

	now := time.Now()
	tests := []struct {
		name string
		time time.Time
		want error
	}{
		{"too old", now.Add(-maxTimeSkew - time.Minute), ErrTooOldFrame},
		{"too new", now.Add(maxTimeSkew + time.Minute), ErrTooNewFrame},
		{"old", now.Add(-maxTimeSkew + time.Minute), nil},
		{"now", now, nil},
		{"new", now.Add(maxTimeSkew - time.Minute), nil},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			sh := NewTimeSequenceHandler(0)
			err := sh.Check(test.time)
			if !errors.Is(err, test.want) {
				t.Fatalf("got %v, want %v", err, test.want)
			}
			if test.want != nil && !sh.latest.IsZero() {
				t.Fatal("refused time moved the latest time")
			}
		})
	}
}

// TestSessionKeepsReplayState checks that a session is kept, whatever its
// activity, while a signed frame that it accepted could still pass the skew
// check, also after the clock is set back by up to replayMargin, so that a
// replay of it meets the latest time and not a new session; also when the
// frame's time is ahead of the clock.
func TestSessionKeepsReplayState(t *testing.T) {
	t.Parallel()

	now := time.Now()
	tests := []struct {
		name     string
		latest   time.Time
		killable bool
	}{
		{"no signed frame", time.Time{}, true},
		{"frame just now", now, false},
		{"frame ahead of the clock", now.Add(maxTimeSkew - time.Minute), false},
		{"frame almost too old", now.Add(-maxTimeSkew + time.Minute), false},
		{"frame too old, within the margin", now.Add(-maxTimeSkew - replayMargin + time.Second), false},
		{"frame too old to replay", now.Add(-maxTimeSkew - replayMargin - time.Second), true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			s := &Session{
				signing:      NewSigningSession(nil, nil),
				lastActivity: now.Add(-2 * time.Hour),
			}
			s.signing.seqHandler.latest = test.latest
			if got := s.killable(); got != test.killable {
				t.Fatalf("killable %v, want %v", got, test.killable)
			}
		})
	}
}

// TestTimeSequenceReplayable checks that an accepted time stays replayable
// until maxTimeSkew plus replayMargin after it, also when it was ahead of the
// clock: until then, a replay of it passes the skew check, also after the
// clock is set back by up to replayMargin.
func TestTimeSequenceReplayable(t *testing.T) {
	t.Parallel()

	sh := NewTimeSequenceHandler(0)
	sh.latest = time.Now().Add(maxTimeSkew - time.Minute)
	if !sh.replayable(sh.latest.Add(maxTimeSkew + replayMargin - time.Millisecond)) {
		t.Fatal("not replayable just before maxTimeSkew plus replayMargin after the latest time")
	}
	if sh.replayable(sh.latest.Add(maxTimeSkew + replayMargin)) {
		t.Fatal("replayable maxTimeSkew plus replayMargin after the latest time")
	}
}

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
