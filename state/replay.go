package state

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/mycoria/crop"
)

// maxTimeSkew is how far the sequence time of a signed frame may be from the
// receiver's clock, in either direction. A signed frame outside of it is
// refused, so that the router table needs to keep the latest time of a router
// only until a replay of its frames would be refused anyway. Next keeps the
// times that a router sends within maxTimeSkew of its clock.
const maxTimeSkew = 15 * time.Minute

// replayMargin is how much longer than maxTimeSkew the router table keeps the
// latest time that it accepted from a router, so that a receiver's clock that
// is set back by up to that much, as a time sync may do, does not let a
// replay of the frame pass the maxTimeSkew check after its entry is gone.
const replayMargin = time.Minute

// ErrFrameBeforeStart is returned for a signed frame dated before this router
// started; see State.floor.
var ErrFrameBeforeStart = errors.New("frame dated before this router started")

// checkSignedTime checks whether the signed frame of the router with the
// given sequence time is accepted, and records it if so. The time must be
// within maxTimeSkew of now, not before the state's floor and after the
// latest time accepted from the router. An accepted frame holds the router
// in the table until a replay of the frame would be refused as too old, also
// after the clock is set back by up to replayMargin, so that its entry, and
// with it the latest time, is not evicted before, but for a newcomer to a
// full table; see makeRoom.
//
// It returns ErrTooOldFrame or ErrTooNewFrame, wrapped with how far the frame
// is dated from now, ErrFrameBeforeStart, ErrRouterEvicted,
// ErrImmediateDuplicateFrame or ErrDelayedFrame; a refused frame changes
// nothing. A frame dated more than
// maxTimeSkew before now is refused as delayed, also wrapped with how far, if
// the router's latest accepted frame is dated less than maxTimeSkew before
// now; see tooOld.
func (s *Session) checkSignedTime(seqTime, now time.Time) error {
	return s.checkSignedTimeAndRecord(seqTime, now, true)
}

// checkSignedTimeAndRecord is checkSignedTime, which records an accepted time
// only if record is true.
func (s *Session) checkSignedTimeAndRecord(seqTime, now time.Time, record bool) error {
	switch {
	case seqTime.Before(now.Add(-maxTimeSkew)):
		return s.tooOld(seqTime, now)
	case seqTime.After(now.Add(maxTimeSkew)):
		return fmt.Errorf("%w: dated %s", ErrTooNewFrame, describeOffset(now.Sub(seqTime)))
	case seqTime.Before(s.state.floor(now)):
		// The table holds no latest times after a restart: refuse what it may
		// have accepted before.
		return ErrFrameBeforeStart
	}

	s.lock.Lock()
	defer s.lock.Unlock()

	switch {
	case s.evicted:
		return ErrRouterEvicted
	case seqTime.Equal(s.latest):
		return ErrImmediateDuplicateFrame
	case seqTime.Before(s.latest):
		return ErrDelayedFrame
	case !record:
		return nil
	}
	s.latest = seqTime
	s.holdForReplay(seqTime.Add(maxTimeSkew + replayMargin))
	return nil
}

// TakeHopCopy reports whether this router takes the copy of the router's hop
// frame dated seqTime, which the replay check accepted, that the peer
// delivered along path, the routers that forwarded it, the peer first, and
// records it if so. A hop frame, such as an announcement, reaches a router
// through every peer that forwards it, and a peer forwards each copy that
// reaches it on another path; the replay check accepts the copies as
// immediate duplicates. Taking the copy of each path once lets the router see
// the paths, also a better one that a peer forwards after another, while a
// peer cannot make it handle and forward a path again, by replaying its copy
// or by changing what the copy says of the hops, such as their delays; and
// taking at most maxPerPeer copies from each peer bounds the work that a peer
// can cause with paths of its own making, as each one costs the router the
// verification of its attachments. The first maxPerPeer paths of a peer are
// taken: a better one that the peer delivers after them waits for the
// router's next hop frame. Of the copies after a peer's first one, it takes at
// most maxFurther from all peers together, so that a node with many links can
// make this router neither verify nor remember that many for each of them; a
// peer's first copy is always taken, so that such a node cannot keep out the
// path of another peer. It refuses a frame that is not dated as the
// router's latest accepted frame, as one dated later followed it, so that it
// records the copies of the latest time only.
//
// The path is as the copy claims it: the caller takes the copy before it
// verifies the hops, so that a copy that the router refuses costs no
// verification, and drops a copy whose hops fail. The router's signature over
// the frame is verified, and peer must be the peer of the authenticated link
// that the copy came over, so that a copy whose hops fail spends no slot of
// another peer, but, if it is not its peer's first, one of the maxFurther. A
// known limit: a node with enough links can use those up with such copies, so
// that the router takes only the first copy of each peer until the router's
// next hop frame. It is safe for concurrent use.
func (s *Session) TakeHopCopy(seqTime time.Time, peer netip.Addr, path []netip.Addr, maxPerPeer, maxFurther int) bool {
	// Hash the path, rather than keep it, so that each copy takes the same
	// small space, for every router in the table. 8 bytes are enough: a path
	// is compared only with those of the same peer, which gains nothing from
	// two that are taken for one. Every address takes 16 bytes, so that the
	// bytes in a row tell the paths apart; addresses that differ only in their
	// zone or IPv4 form count as one, which only refuses more.
	routers := make([]byte, 0, 16*len(path))
	for _, router := range path {
		b := router.As16()
		routers = append(routers, b[:]...)
	}
	// crop.Hash.Digest panics for a hash that crop does not know; BLAKE3 is a
	// constant that it knows, with a digest of 32 bytes.
	digest := binary.BigEndian.Uint64(crop.BLAKE3.Digest(routers))

	s.lock.Lock()
	defer s.lock.Unlock()

	if s.evicted || !seqTime.Equal(s.latest) {
		return false
	}
	if !seqTime.Equal(s.hopTime) {
		// Drop the copies of the frame before, with their memory, so that
		// one that came through many peers does not keep it for good.
		s.hopTime = seqTime
		s.hopCopies = nil
		s.furtherHopCopies = 0
	}
	fromPeer := 0
	for _, c := range s.hopCopies {
		if c.peer != peer {
			continue
		}
		if c.digest == digest {
			return false
		}
		fromPeer++
	}
	if fromPeer > 0 {
		if fromPeer >= maxPerPeer || s.furtherHopCopies >= maxFurther {
			return false
		}
		s.furtherHopCopies++
	}
	s.hopCopies = append(s.hopCopies, hopCopy{peer: peer, digest: digest})
	return true
}

// hopCopy is a copy of a router's hop frame that a peer delivered, by the
// digest of the path that it came along; see TakeHopCopy.
type hopCopy struct {
	peer   netip.Addr
	digest uint64
}

// ForwardHop reports whether this router forwards the router's hop frame dated
// seqTime, such as an announcement, and records it if so: a copy of the frame
// that it forwarded last, as each peer that delivers one adds a path, and a
// frame dated otherwise only if it is dated at least minInterval after that
// one. Each router that forwards a new announcement verifies, signs and
// forwards it again on all its links, so that a router that dates one every
// millisecond would otherwise make every router in the network do so; this
// router still takes the routes of the frames that it does not forward.
//
// It compares the dates, which the router signed, not when the frames arrive,
// so that a peer cannot keep the router's next frame from being forwarded by
// holding back one that only it got until just before that. A known limit: a
// router can date frames from maxTimeSkew before now to maxTimeSkew after it,
// and so have as many forwarded at once as fit into that time, but on average
// no more than one per minInterval. It is safe for concurrent use.
func (s *Session) ForwardHop(seqTime time.Time, minInterval time.Duration) bool {
	s.lock.Lock()
	defer s.lock.Unlock()

	switch {
	case seqTime.Equal(s.forwardedHop):
		return true
	case seqTime.Sub(s.forwardedHop) < minInterval:
		return false
	}
	s.forwardedHop = seqTime
	return true
}

// ForwardDisconnect reports whether this router forwards a disconnect ping of
// the router, and records it if so: at most one every minInterval of those
// that say that the router goes offline, and one of those that name lost
// links, so that a router that lost a link just before it goes offline still
// tells the routers beyond its peers. Each router that forwards one sends it
// on all its links, so that a router that sends one again and again, and
// announces itself in between, so that each removes routes, would otherwise
// make the routers beyond its peers verify each one; this router still removes
// the routes of those that it does not forward. It is safe for concurrent use.
func (s *Session) ForwardDisconnect(offline bool, minInterval time.Duration) bool {
	return s.forwardDisconnect(offline, minInterval, time.Now())
}

// forwardDisconnect is ForwardDisconnect at now.
func (s *Session) forwardDisconnect(offline bool, minInterval time.Duration, now time.Time) bool {
	s.lock.Lock()
	defer s.lock.Unlock()

	forwardedAt := &s.disconnectForwardedAt
	if offline {
		forwardedAt = &s.offlineForwardedAt
	}
	if !forwardedAt.IsZero() && now.Sub(*forwardedAt) < minInterval {
		return false
	}
	*forwardedAt = now
	return true
}

// CheckNewRouterTime checks the sequence time of a signed frame from the
// router, which is not in the table yet and whose signature verified, before
// the router is added: it refuses a frame dated more than maxTimeSkew from now
// or before this router started, as Session.CheckSignedTime does, so that a
// replay of an old ping or peering request of the router, which any node that
// kept one can send, does not add the router to the table. It records how far
// a refused frame is dated from this router's clock, as CheckSignedTime does;
// see State.observeClock. It returns ErrTooOldFrame or ErrTooNewFrame,
// wrapped with how far the frame is dated from now, or ErrFrameBeforeStart.
// It is safe for concurrent use.
func (state *State) CheckNewRouterTime(router netip.Addr, seqTime time.Time) error {
	now := time.Now()
	err := state.checkNewRouterTime(seqTime, now)
	if err != nil {
		state.observeClock(router, seqTime, now, err)
	}
	return err
}

// checkNewRouterTime is CheckNewRouterTime at now, without recording.
func (state *State) checkNewRouterTime(seqTime, now time.Time) error {
	switch {
	case seqTime.Before(now.Add(-maxTimeSkew)):
		return fmt.Errorf("%w: dated %s", ErrTooOldFrame, describeOffset(now.Sub(seqTime)))
	case seqTime.After(now.Add(maxTimeSkew)):
		return fmt.Errorf("%w: dated %s", ErrTooNewFrame, describeOffset(now.Sub(seqTime)))
	case seqTime.Before(state.floor(now)):
		return ErrFrameBeforeStart
	}
	return nil
}

// tooOld returns the error for a frame of the router dated more than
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
func (s *Session) tooOld(seqTime, now time.Time) error {
	s.lock.Lock()
	recent := now.Sub(s.latest) < maxTimeSkew
	s.lock.Unlock()

	if recent {
		return fmt.Errorf("%w: dated %s", ErrDelayedFrame, describeOffset(now.Sub(seqTime)))
	}
	return fmt.Errorf("%w: dated %s", ErrTooOldFrame, describeOffset(now.Sub(seqTime)))
}

// floor returns the time from which signed frames are accepted: the start, as
// the clock shows it at now. It counts back from now by the time since the
// start, see sinceStart, so that the floor moves with steps of the wall clock:
// a clock set back after the start does not refuse every frame until it
// catches up, and a clock set forward does not let the frames of the last run
// pass again. A zero start sets no floor.
//
// A known limit: a router whose clock is behind dates its frames before the
// start until this router has run for longer than the clock is behind, at most
// maxTimeSkew, and is refused until then. Its frames cannot be told from a
// replay of those that this router took before it restarted.
func (state *State) floor(now time.Time) time.Time {
	if state.started.IsZero() {
		return time.Time{}
	}
	return now.Add(-state.sinceStart(now))
}
