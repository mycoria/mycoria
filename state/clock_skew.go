package state

import (
	"cmp"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"time"
)

const (
	// clockSkewWindow is how long clockSkew keeps the offset of a router's
	// last signed frame, and how often it warns about one router, or about
	// this router's clock, at most.
	clockSkewWindow = 15 * time.Minute
	// clockSkewWarnInterval is the shortest time between two warnings about
	// routers, so that routers with new identities cannot flood the log.
	clockSkewWarnInterval = time.Minute
	// clockSkewMaxRouters bounds the routers whose offsets clockSkew keeps,
	// so that the routers that send signed frames cannot grow it without
	// bound.
	clockSkewMaxRouters = 256
	// clockSkewMinRouters is how many routers must have sent a signed frame
	// within clockSkewWindow before clockSkew judges this router's clock, so
	// that one or two routers with a wrong clock do not make it blame this
	// one.
	clockSkewMinRouters = 3
	// clockSkewReportOffset is how far more than half of those routers must
	// be off, in the same direction, for clockSkew to report this router's
	// clock: far more than network delay and clocks that a time service
	// synchronizes add, and well before maxTimeSkew refuses their frames.
	clockSkewReportOffset = time.Minute
)

// clockSkew keeps the offset of the last authenticated signed frame of each
// router, to tell when the clock of a router, or of this router, is off. An
// offset is how long before this router's clock a frame is dated: positive
// for a frame dated in the past. Routers can make it warn wrongly: by sending
// signed frames with wrong times, by delaying the frames that they relay, by
// replaying old frames of routers without an accepted frame dated within
// maxTimeSkew (see replayTable.tooOld), or by replaying frames that routers
// signed while their clocks were ahead (while those are still dated more than
// maxTimeSkew ahead). Routers with many identities can keep it from warning.
// It only warns. It is safe for concurrent use.
type clockSkew struct {
	lock           sync.Mutex
	routers        map[netip.Addr]*clockSample
	lastRouterWarn time.Time
	lastReport     time.Time
}

// clockSample is what clockSkew keeps of a router.
type clockSample struct {
	offset     time.Duration // Of the router's last signed frame.
	seen       time.Time     // When it came.
	lastWarned time.Time     // When observe last warned about the router.
}

func newClockSkew() *clockSkew {
	return &clockSkew{routers: make(map[netip.Addr]*clockSample)}
}

// observe records the offset of an authenticated signed frame of router,
// which the replay table accepted, or refused for its time if refused is
// set.
//
// It returns whether to warn about the router: if its frame was refused, it
// was not warned about within clockSkewWindow and no router was within
// clockSkewWarnInterval. It also returns the offset of this router's clock
// from most routers, positive if this router's clock is ahead, and whether
// to report it: at most once per clockSkewWindow, if at least
// clockSkewMinRouters routers sent a frame within clockSkewWindow and more
// than half of them are off by clockSkewReportOffset or more in the same
// direction. The offset is the median of theirs by size.
func (c *clockSkew) observe(router netip.Addr, offset time.Duration, refused bool, now time.Time) (warnRouter bool, ownOffset time.Duration, report bool) {
	c.lock.Lock()
	defer c.lock.Unlock()

	sample := c.routers[router]
	if sample == nil {
		c.makeRoom(now)
		sample = &clockSample{}
		c.routers[router] = sample
	}
	sample.offset, sample.seen = offset, now

	if refused &&
		now.Sub(sample.lastWarned) >= clockSkewWindow &&
		now.Sub(c.lastRouterWarn) >= clockSkewWarnInterval {
		sample.lastWarned, c.lastRouterWarn = now, now
		warnRouter = true
	}
	// Only a router that is off can tip the majority.
	if offset.Abs() >= clockSkewReportOffset && now.Sub(c.lastReport) >= clockSkewWindow {
		ownOffset, report = c.ownOffset(now)
		if report {
			c.lastReport = now
		}
	}
	return warnRouter, ownOffset, report
}

// ownOffset returns the median offset by size of the routers that are off by
// clockSkewReportOffset or more in the direction of more than half of the
// routers seen within clockSkewWindow, and whether there are such routers
// and at least clockSkewMinRouters seen. Of an even number of offsets, it
// returns the larger of the middle two, in either direction. c.lock must be
// held.
func (c *clockSkew) ownOffset(now time.Time) (time.Duration, bool) {
	var ahead, behind []time.Duration
	seen := 0
	for _, sample := range c.routers {
		if now.Sub(sample.seen) >= clockSkewWindow {
			continue
		}
		seen++
		switch {
		case sample.offset >= clockSkewReportOffset:
			ahead = append(ahead, sample.offset)
		case sample.offset <= -clockSkewReportOffset:
			behind = append(behind, sample.offset)
		}
	}
	if seen < clockSkewMinRouters {
		return 0, false
	}
	for _, offsets := range [][]time.Duration{ahead, behind} {
		if 2*len(offsets) > seen {
			slices.SortFunc(offsets, func(a, b time.Duration) int {
				return cmp.Compare(a.Abs(), b.Abs())
			})
			return offsets[len(offsets)/2], true
		}
	}
	return 0, false
}

// makeRoom makes room for a new router if clockSkewMaxRouters are kept: it
// drops the routers that sent no frame within clockSkewWindow and, if none
// did, the one that sent its last frame first. c.lock must be held.
func (c *clockSkew) makeRoom(now time.Time) {
	if len(c.routers) < clockSkewMaxRouters {
		return
	}
	var oldest netip.Addr
	for ip, sample := range c.routers {
		switch {
		case now.Sub(sample.seen) >= clockSkewWindow:
			delete(c.routers, ip)
		case !oldest.IsValid() || sample.seen.Before(c.routers[oldest].seen):
			oldest = ip
		}
	}
	if len(c.routers) >= clockSkewMaxRouters {
		delete(c.routers, oldest)
	}
}

// observeClock records the offset of an authenticated signed frame of
// router, which the replay table checked with the result err, and warns
// about a router whose frame it refused for its time, and about this
// router's clock if most routers disagree with it; see clockSkew.observe.
// Frames that the table refused for other reasons, such as replays, are
// left out, as are old frames that it takes for replays; see
// replayTable.tooOld.
func (state *State) observeClock(router netip.Addr, seqTime, now time.Time, err error) {
	refused := errors.Is(err, ErrTooOldFrame) || errors.Is(err, ErrTooNewFrame)
	if err != nil && !refused {
		return
	}
	offset := now.Sub(seqTime)
	warnRouter, ownOffset, report := state.clockSkew.observe(router, offset, refused, now)
	if state.mgr == nil {
		return
	}
	if warnRouter {
		state.mgr.Warn(
			"refused signed frames of a router dated too far from this router's clock; the clock of one of them is off",
			"router", router,
			"dated", describeOffset(offset),
		)
	}
	if report {
		direction := "ahead"
		if ownOffset < 0 {
			direction = "behind"
		}
		state.mgr.Warn(
			"this router's clock seems off from most routers; check its time synchronization",
			direction, ownOffset.Abs().Round(time.Second),
		)
	}
}

// describeOffset describes an offset as when a frame is dated against this
// router's clock. It takes the offset's size with Abs, which, unlike negation,
// does not overflow for the most negative offset, the one of a frame dated
// centuries ahead.
func describeOffset(offset time.Duration) string {
	if offset < 0 {
		return offset.Abs().Round(time.Second).String() + " after this router's clock"
	}
	return offset.Round(time.Second).String() + " before this router's clock"
}
