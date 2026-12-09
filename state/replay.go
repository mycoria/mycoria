package state

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/mycoria/mycoria/config"
)

// maxTimeSkew is how far the sequence time of a signed frame may be from the
// receiver's clock, in either direction. A signed frame outside of it is
// refused, so that the replay table needs to keep the latest time of a router
// only until a replay of its frames would be refused anyway. Next keeps the
// times that a router sends within maxTimeSkew of its clock.
const maxTimeSkew = 15 * time.Minute

// replayMargin is how much longer than maxTimeSkew the replay table keeps the
// latest time that it accepted from a router, so that a receiver's clock that
// is set back by up to that much, as a time sync may do, does not let a
// replay of the frame pass the maxTimeSkew check after its entry is gone.
const replayMargin = time.Minute

// Limits and standing of the replay table. A router that is active keeps its
// entry beyond its replay window through standing: each opened sealed frame
// and each accepted signed frame moves its "keep until" time ahead, and the
// clock drains it again. An attacker therefore pays for each entry it holds
// with frames that keep coming, at least one every replay window, as with
// fresh identities.
const (
	// maxReplayEntries is how many routers the replay table holds. When it is
	// full, routers without an entry are refused, except pinned ones and
	// those of dialed handshakes, so that a flood of signed frames from fresh
	// identities cannot exhaust memory.
	maxReplayEntries = 100_000

	// dialedHeadroom is how many entries past maxReplayEntries peering
	// handshakes on connections that this router opened may add, so that a
	// full table does not keep this router from peering. It needs a bound of
	// its own: the identity on such a connection is whatever the answering
	// host presents, and a failed handshake is dialled again.
	dialedHeadroom = 1_000

	// trafficStanding is the standing that a minute in which a sealed frame
	// from the router opened adds, up to maxTrafficStanding ahead of the
	// clock. Session.RecordOpenedFrame credits it once per minute.
	trafficStanding    = 5 * time.Minute
	maxTrafficStanding = 12 * time.Hour

	// signedStanding is the standing that an accepted signed frame adds, at
	// most once per signedStandingGap and up to maxSignedStanding ahead of
	// the clock. The gap is a little shorter than the five minutes between
	// announcements, so that jitter does not skip one.
	signedStanding    = 10 * time.Minute
	signedStandingGap = 4*time.Minute + 30*time.Second
	maxSignedStanding = time.Hour
)

// Replay table errors.
var (
	ErrFrameBeforeStart = errors.New("frame dated before this router started")
	ErrReplayTableFull  = errors.New("replay table is full")
	ErrLinkShareFull    = errors.New("link holds its share of the replay table")
)

// replayTable keeps, for each router whose signed frames this router
// accepted, the latest sequence time of them, so that a recorded signed frame
// cannot be accepted twice. It lives apart from the sessions, which are
// dropped when idle, and holds at most maxReplayEntries routers, plus up to
// dialedHeadroom from dialed handshakes and the pinned ones.
//
// Pinned routers — configured friends, the IPs of resolve mappings, the IPs
// in services' "for" lists and current peers — are admitted also when the
// table is full or their link holds its share, so that routers known by
// trusted means keep working during a flood; their frames get the same replay
// check. Their entries count towards the limit and expire like any other, as
// a replay of their frames is refused by maxTimeSkew once the entry expires.
//
// The table lives in memory only, which is a known limit: a router that
// restarted accepts once more each signed frame that is dated after its start
// and still within maxTimeSkew of its clock. Only the frames of routers whose
// clocks are ahead of this router's can be such frames. The frames of routers
// whose clocks lag this router's by d are refused for d after the start.
//
// Its methods are safe for concurrent use.
type replayTable struct {
	lock sync.Mutex

	entries map[netip.Addr]*replayEntry
	// perLink counts the entries by the peer whose link their first frame
	// came through; the zero address counts those that came through none.
	perLink map[netip.Addr]int
	// peers holds the current peers, which are pinned.
	peers map[netip.Addr]struct{}
	// pinned holds the routers that the config names.
	pinned map[netip.Addr]struct{}

	// started is when the router started; see floor.
	started time.Time
	// sinceStart returns how long before now the router started:
	// now.Sub(started), which Go measures with the monotonic clock when both
	// times come from time.Now. Tests replace it to step the clock.
	sinceStart func(now time.Time) time.Duration
	// limit is the maximum number of entries; maxReplayEntries outside tests.
	limit int
}

// replayEntry is the replay state of one router.
type replayEntry struct {
	// latest is the latest sequence time accepted from the router.
	latest time.Time
	// keepUntil is the standing that the router earned: its entry is kept at
	// least until then.
	keepUntil time.Time
	// signedCredit is when a signed frame last added standing.
	signedCredit time.Time
	// via is the peer whose link the router's first frame came through, or
	// the zero address if it came through none, as the frames of a peering
	// handshake do.
	via netip.Addr
}

// newReplayTable returns a replay table that refuses signed frames dated
// before started, see floor, and pins the routers that cfg names. cfg may be
// nil.
func newReplayTable(cfg *config.Config, started time.Time, limit int) *replayTable {
	t := &replayTable{
		entries: make(map[netip.Addr]*replayEntry),
		perLink: make(map[netip.Addr]int),
		peers:   make(map[netip.Addr]struct{}),
		pinned:  make(map[netip.Addr]struct{}),
		started: started,
		limit:   limit,
	}
	t.sinceStart = func(now time.Time) time.Duration { return now.Sub(started) }
	if cfg != nil {
		for _, friend := range cfg.Friends {
			t.pinned[friend.IP] = struct{}{}
		}
		for _, ip := range cfg.Resolve {
			t.pinned[ip] = struct{}{}
		}
		for _, service := range cfg.Services {
			for _, ip := range service.For {
				t.pinned[ip] = struct{}{}
			}
		}
	}
	return t
}

// check checks whether the signed frame of router ip with the given sequence
// time, which came through the link to the peer via, is accepted, and records
// it if so. The time must be within maxTimeSkew of now, not before the
// table's floor and after the latest time accepted from the router. A router
// without an entry is admitted only if it is pinned; if dialed is set — the
// frame belongs to a peering handshake on a connection that this router
// opened — and the table holds fewer than dialedHeadroom entries past its
// limit; or if the table is not full and its link holds less than half of
// it: while at least two links are up, and always for frames that came
// through no link.
//
// It returns ErrTooOldFrame or ErrTooNewFrame, wrapped with how far the frame
// is dated from now, ErrFrameBeforeStart, ErrImmediateDuplicateFrame,
// ErrDelayedFrame, ErrReplayTableFull or ErrLinkShareFull; a refused frame
// changes nothing. A frame dated more than maxTimeSkew before now is refused
// as delayed, also wrapped with how far, if the router's latest accepted
// frame is dated less than maxTimeSkew before now; see tooOld.
func (t *replayTable) check(ip netip.Addr, seqTime time.Time, via netip.Addr, dialed bool, now time.Time) error {
	switch {
	case seqTime.Before(now.Add(-maxTimeSkew)):
		return t.tooOld(ip, seqTime, now)
	case seqTime.After(now.Add(maxTimeSkew)):
		return fmt.Errorf("%w: dated %s", ErrTooNewFrame, describeOffset(now.Sub(seqTime)))
	case seqTime.Before(t.floor(now)):
		// The table is empty after a restart: refuse what it may have
		// accepted before.
		return ErrFrameBeforeStart
	}

	t.lock.Lock()
	defer t.lock.Unlock()

	e := t.entries[ip]
	if e == nil {
		err := t.admit(ip, via, dialed)
		if err != nil {
			return err
		}
		e = &replayEntry{via: via}
		t.entries[ip] = e
		t.perLink[via]++
	} else {
		switch {
		case seqTime.Equal(e.latest):
			return ErrImmediateDuplicateFrame
		case seqTime.Before(e.latest):
			return ErrDelayedFrame
		}
	}

	e.latest = seqTime
	if e.signedCredit.IsZero() || now.Sub(e.signedCredit) >= signedStandingGap {
		e.signedCredit = now
		e.keepUntil = addStanding(e.keepUntil, now, signedStanding, maxSignedStanding)
	}
	return nil
}

// tooOld returns the error for a frame of router ip dated more than
// maxTimeSkew before now. If the router's latest accepted frame is dated less
// than maxTimeSkew before now, the frame is older than that one, and the
// router's clock agreed with this router's recently: the frame is more likely
// a replay than a sign that the router's clock went back, and is refused as
// delayed, so that State.observeClock does not take it for a wrong clock, as
// anyone who kept an old frame of the router could make it do. Once the
// router's latest accepted frame is dated maxTimeSkew before now or more,
// such frames are refused as too old again, so that a router whose clock did
// go back is still found.
//
// This covers every frame dated more than maxTimeSkew before now, also one
// that this router refused when it came. Frames dated too far ahead get no
// such check, which would hide this router's own clock going back for longer
// than it went back; so a kept frame that a router signed while its clock was
// ahead can make this router warn wrongly about that router while the frame
// is still dated more than maxTimeSkew ahead.
func (t *replayTable) tooOld(ip netip.Addr, seqTime, now time.Time) error {
	t.lock.Lock()
	e := t.entries[ip]
	recent := e != nil && now.Sub(e.latest) < maxTimeSkew
	t.lock.Unlock()

	if recent {
		return fmt.Errorf("%w: dated %s", ErrDelayedFrame, describeOffset(now.Sub(seqTime)))
	}
	return fmt.Errorf("%w: dated %s", ErrTooOldFrame, describeOffset(now.Sub(seqTime)))
}

// admit returns whether a new entry for router ip, whose first frame came
// through the link to the peer via, may be added; see check for dialed.
// t.lock must be held.
func (t *replayTable) admit(ip, via netip.Addr, dialed bool) error {
	if t.isPinned(ip) {
		return nil
	}
	if dialed {
		if len(t.entries) >= t.limit+dialedHeadroom {
			return ErrReplayTableFull
		}
		return nil
	}
	if len(t.entries) >= t.limit {
		return ErrReplayTableFull
	}
	// Keep an attacker behind one link from holding the whole table, so that
	// newcomers through the other links still get in. Peering handshakes come
	// through no link yet, so an attacker who opens connections to a listener
	// shares a half of the table, also while fewer than two links are up.
	if t.perLink[via] >= t.limit/2 && (len(t.peers) >= 2 || !via.IsValid()) {
		return ErrLinkShareFull
	}
	return nil
}

// floor returns the time from which signed frames are accepted: the start, as
// the clock shows it at now. It counts back from now by the time since the
// start, see sinceStart, so that the floor moves with steps of the wall clock:
// a clock set back after the start does not refuse every frame until it
// catches up, and a clock set forward does not let the frames of the last run
// pass again. A zero start sets no floor.
func (t *replayTable) floor(now time.Time) time.Time {
	if t.started.IsZero() {
		return time.Time{}
	}
	return now.Add(-t.sinceStart(now))
}

// isPinned returns whether router ip is pinned. t.lock must be held.
func (t *replayTable) isPinned(ip netip.Addr) bool {
	if _, ok := t.pinned[ip]; ok {
		return true
	}
	_, ok := t.peers[ip]
	return ok
}

// ReplayInfo is what the replay table holds for a router, for diagnostics.
type ReplayInfo struct {
	// Known is whether the router has an entry; Latest, KeepUntil and Via are
	// zero if not.
	Known bool
	// Latest is the latest sequence time accepted from the router.
	Latest time.Time
	// KeepUntil is the standing that the router earned.
	KeepUntil time.Time
	// Via is the peer whose link the router's first frame came through, or
	// the zero address if it came through none.
	Via netip.Addr
	// Pinned is whether the router is admitted also when the table is full.
	Pinned bool
}

// info returns what the table holds for router ip.
func (t *replayTable) info(ip netip.Addr) ReplayInfo {
	t.lock.Lock()
	defer t.lock.Unlock()

	info := ReplayInfo{Pinned: t.isPinned(ip)}
	if e := t.entries[ip]; e != nil {
		info.Known = true
		info.Latest = e.latest
		info.KeepUntil = e.keepUntil
		info.Via = e.via
	}
	return info
}

// addTraffic adds trafficStanding to the entry of router ip, if it has one.
// The caller credits each minute once.
func (t *replayTable) addTraffic(ip netip.Addr, now time.Time) {
	t.lock.Lock()
	defer t.lock.Unlock()

	if e := t.entries[ip]; e != nil {
		e.keepUntil = addStanding(e.keepUntil, now, trafficStanding, maxTrafficStanding)
	}
}

// addStanding returns keepUntil with credit added, counted from now if
// keepUntil is earlier, and capped at maxAhead of now. It never returns less
// than keepUntil, so that one kind of standing does not cut another.
func addStanding(keepUntil, now time.Time, credit, maxAhead time.Duration) time.Time {
	next := keepUntil
	if next.Before(now) {
		next = now
	}
	next = next.Add(credit)
	if limit := now.Add(maxAhead); next.After(limit) {
		next = limit
	}
	if next.Before(keepUntil) {
		return keepUntil
	}
	return next
}

// expires returns when the entry may be removed: when its standing has
// drained and a replay of its latest frame would be refused as too old, also
// after the clock is set back by up to replayMargin.
func (e *replayEntry) expires() time.Time {
	replayable := e.latest.Add(maxTimeSkew + replayMargin)
	if e.keepUntil.After(replayable) {
		return e.keepUntil
	}
	return replayable
}

// clean removes the entries that expired by now.
func (t *replayTable) clean(now time.Time) {
	t.lock.Lock()
	defer t.lock.Unlock()

	for ip, e := range t.entries {
		if now.Before(e.expires()) {
			continue
		}
		delete(t.entries, ip)
		t.perLink[e.via]--
		if t.perLink[e.via] <= 0 {
			delete(t.perLink, e.via)
		}
	}
}

// linkUp records that a link to peer is up: it pins the peer and counts the
// link for the link share.
func (t *replayTable) linkUp(peer netip.Addr) {
	t.lock.Lock()
	defer t.lock.Unlock()

	t.peers[peer] = struct{}{}
}

// linkDown records that the link to peer is down.
func (t *replayTable) linkDown(peer netip.Addr) {
	t.lock.Lock()
	defer t.lock.Unlock()

	delete(t.peers, peer)
}
