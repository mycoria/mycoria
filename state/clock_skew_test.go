package state

import (
	"bytes"
	"errors"
	"io"
	"log"
	"log/slog"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/mycoria/mycoria/config"
)

// TestClockSkewWarnsAboutRouter checks that a router whose signed frame is
// refused for its time is warned about at most once per clockSkewWindow, and
// routers at most once per clockSkewWarnInterval, so that neither a router
// with a wrong clock nor routers with new identities flood the log. The steps
// run in order on one clock skew tracker.
func TestClockSkewWarnsAboutRouter(t *testing.T) {
	t.Parallel()

	now := time.Now()
	offset := maxTimeSkew + time.Minute
	c := newClockSkew()
	for _, step := range []struct {
		name    string
		router  int
		at      time.Duration
		refused bool
		warn    bool
	}{
		{"first refusal", 0, 0, true, true},
		{"same router", 0, 30 * time.Second, true, false},
		{"other router within the interval", 1, 30 * time.Second, true, false},
		{"other router after the interval", 1, 2 * time.Minute, true, true},
		{"same router within the window", 0, 10 * time.Minute, true, false},
		{"same router after the window", 0, 16 * time.Minute, true, true},
		{"accepted", 2, 17 * time.Minute, false, false},
	} {
		warn, _, _ := c.observe(testIP(step.router), offset, step.refused, now.Add(step.at))
		if warn != step.warn {
			t.Fatalf("%s: warn %v, want %v", step.name, warn, step.warn)
		}
	}
}

// TestDescribeOffset checks that an offset reads as how far a frame is dated
// before or after this router's clock, without a sign, also for the most
// negative offset, whose negation overflows.
func TestDescribeOffset(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name   string
		offset time.Duration
		want   string
	}{
		{"before", 16 * time.Minute, "16m0s before this router's clock"},
		{"after", -16 * time.Minute, "16m0s after this router's clock"},
		{"most negative", math.MinInt64, time.Duration(math.MaxInt64).String() + " after this router's clock"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := describeOffset(test.offset); got != test.want {
				t.Errorf("describeOffset(%d) = %q, want %q", test.offset, got, test.want)
			}
		})
	}
}

// TestClockSkewReportsOwnClock checks that this router's clock is reported
// off only when at least clockSkewMinRouters routers sent a frame within
// clockSkewWindow and more than half of them are off by
// clockSkewReportOffset or more in the same direction, with the median of
// their offsets, so that a few routers with wrong clocks do not make this
// router blame its own.
func TestClockSkewReportsOwnClock(t *testing.T) {
	t.Parallel()

	type frame struct {
		offset time.Duration
		ago    time.Duration
	}
	for _, test := range []struct {
		name   string
		frames []frame
		report bool
		want   time.Duration
	}{
		{"most ahead", []frame{{0, 0}, {20 * time.Minute, 0}, {21 * time.Minute, 0}}, true, 21 * time.Minute},
		{"most behind", []frame{{0, 0}, {-20 * time.Minute, 0}, {-21 * time.Minute, 0}}, true, -21 * time.Minute},
		{"within the window", []frame{{0, 0}, {2 * time.Minute, 0}, {3 * time.Minute, 0}}, true, 3 * time.Minute},
		{"two routers", []frame{{20 * time.Minute, 0}, {21 * time.Minute, 0}}, false, 0},
		{"split", []frame{{0, 0}, {-20 * time.Minute, 0}, {20 * time.Minute, 0}}, false, 0},
		{"half", []frame{{0, 0}, {0, 0}, {20 * time.Minute, 0}, {21 * time.Minute, 0}}, false, 0},
		{"under the report offset", []frame{{50 * time.Second, 0}, {50 * time.Second, 0}, {50 * time.Second, 0}}, false, 0},
		{"one under the report offset", []frame{{0, 0}, {30 * time.Second, 0}, {20 * time.Minute, 0}}, false, 0},
		{"stale", []frame{{20 * time.Minute, 20 * time.Minute}, {20 * time.Minute, 20 * time.Minute}, {0, 0}, {21 * time.Minute, 0}}, false, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			now := time.Now()
			c := newClockSkew()
			var (
				got    time.Duration
				report bool
			)
			for i, f := range test.frames {
				_, got, report = c.observe(testIP(i), f.offset, false, now.Add(-f.ago))
			}
			if report != test.report || got != test.want {
				t.Fatalf("got %v (report %v), want %v (report %v)", got, report, test.want, test.report)
			}
		})
	}
}

// TestClockSkewReportsOncePerWindow checks that this router's clock is
// reported at most once per clockSkewWindow, so that a wrong clock does not
// flood the log.
func TestClockSkewReportsOncePerWindow(t *testing.T) {
	t.Parallel()

	now := time.Now()
	c := newClockSkew()
	// observeAll has every router send a frame, and returns whether any
	// frame made clockSkew report.
	observeAll := func(at time.Duration) (reported bool) {
		for i := range clockSkewMinRouters {
			_, _, report := c.observe(testIP(i), 20*time.Minute, false, now.Add(at))
			reported = reported || report
		}
		return reported
	}
	if !observeAll(0) {
		t.Fatal("not reported")
	}
	if observeAll(time.Minute) {
		t.Fatal("reported again within the window")
	}
	if !observeAll(clockSkewWindow) {
		t.Fatal("not reported again after the window")
	}
}

// TestClockSkewBounded checks that clockSkew keeps at most
// clockSkewMaxRouters routers, so that routers that send signed frames cannot
// grow it without bound, and that it drops the routers that sent no frame
// within clockSkewWindow first.
func TestClockSkewBounded(t *testing.T) {
	t.Parallel()

	now := time.Now()
	c := newClockSkew()
	for i := range clockSkewMaxRouters + 10 {
		c.observe(testIP(i), 0, false, now.Add(time.Duration(i)*time.Millisecond))
		if len(c.routers) > clockSkewMaxRouters {
			t.Fatalf("%d routers kept, want at most %d", len(c.routers), clockSkewMaxRouters)
		}
	}
	if c.routers[testIP(0)] != nil || c.routers[testIP(clockSkewMaxRouters+9)] == nil {
		t.Fatal("did not drop the router that sent its last frame first")
	}

	c.observe(testIP(clockSkewMaxRouters+10), 0, false, now.Add(clockSkewWindow+time.Second))
	if len(c.routers) != 1 {
		t.Fatalf("%d routers kept, want the stale ones dropped", len(c.routers))
	}
}

// TestStateWarnsAboutClocks checks what the state logs about clocks: that it
// warns about a router whose frame it refuses for its time, with how far, and
// that it reports its own clock as behind when most routers date their frames
// ahead of it, and as ahead when they date them behind. It changes the
// default logger, which the state's manager takes when it is made, and with
// it the output of the log package, so it does not run in parallel, and it
// restores both.
func TestStateWarnsAboutClocks(t *testing.T) {
	// Setting a logger that is not the default one redirects the log
	// package, which restoring the default one does not undo.
	defer func(old *slog.Logger, w io.Writer, flags int) {
		slog.SetDefault(old)
		log.SetOutput(w)
		log.SetFlags(flags)
	}(slog.Default(), log.Writer(), log.Flags())

	off := maxTimeSkew + time.Minute
	router := `router=` + testIP(0).String()
	for _, test := range []struct {
		name  string
		dated []time.Duration // Of a frame of each router, from now.
		want  []string
	}{
		{"behind", []time.Duration{off, 5 * time.Minute, 5 * time.Minute}, []string{
			router + ` dated="16m0s after this router's clock"`,
			`behind=5m0s`,
		}},
		{"ahead", []time.Duration{-off, -off, -off}, []string{
			router + ` dated="16m0s before this router's clock"`,
			`ahead=16m0s`,
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var logged bytes.Buffer
			slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))

			cfg := config.MakeTestConfig(config.Store{})
			st := New(&instanceStub{ConfigStub: cfg}, nil)
			for i, dated := range test.dated {
				s := &Session{id: testIP(i), state: st}
				_ = s.CheckSignedTime(time.Now().Add(dated)) // The log tells.
			}

			for _, want := range append(test.want,
				`refused signed frames of a router dated too far from this router's clock`,
				`this router's clock seems off from most routers`,
			) {
				if !strings.Contains(logged.String(), want) {
					t.Errorf("log lacks %q:\n%s", want, logged.String())
				}
			}
		})
	}
}

// TestStateObservesSignedFrameTimes checks that the state records how far an
// authenticated signed frame is dated from its clock, also when the replay
// check refuses it for its time, and that the refusal says how far; and that
// it leaves out an old frame of a router whose recent frame it accepted, which
// the check takes for a replay, as anyone who kept an old frame of the router
// could otherwise make it blame the router's clock.
func TestStateObservesSignedFrameTimes(t *testing.T) {
	t.Parallel()

	cfg := config.MakeTestConfig(config.Store{})
	st := New(&instanceStub{ConfigStub: cfg}, nil)
	s := &Session{id: testIP(0), state: st}
	err := s.CheckSignedTime(time.Now().Add(-maxTimeSkew - time.Minute))
	if !errors.Is(err, ErrTooOldFrame) || !strings.Contains(err.Error(), "before this router's clock") {
		t.Fatalf("got %v, want %v with the offset", err, ErrTooOldFrame)
	}
	sample := st.clockSkew.routers[testIP(0)]
	if sample == nil || sample.offset < maxTimeSkew+time.Minute {
		t.Fatalf("got sample %+v, want the frame's offset", sample)
	}

	// Date the accepted frame after the router's start, which the config
	// recorded just before.
	time.Sleep(2 * time.Millisecond)
	accepted := time.Now()
	err = s.CheckSignedTime(accepted)
	if err != nil {
		t.Fatal(err)
	}
	recorded := *st.clockSkew.routers[testIP(0)]
	err = s.CheckSignedTime(accepted.Add(-maxTimeSkew - time.Minute))
	if !errors.Is(err, ErrDelayedFrame) {
		t.Fatalf("got %v, want %v", err, ErrDelayedFrame)
	}
	if got := *st.clockSkew.routers[testIP(0)]; got != recorded {
		t.Fatalf("replayed frame recorded: %+v, want %+v", got, recorded)
	}
}
