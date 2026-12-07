package state

import (
	"crypto/ed25519"
	"sync"
	"time"
)

// DefaultPrecision is the default precision for time sequences.
const DefaultPrecision = time.Millisecond

// maxTimeSkew is how far the sequence time of a signed frame may be from the
// receiver's clock, in either direction. A signed frame outside of it is
// refused, so that a recorded frame cannot be replayed once its session, and
// with it the latest time that the session accepted, is gone. Sessions live
// in memory only, which is a known limit: a router that restarted accepts once
// more each signed frame whose time is still within maxTimeSkew of its clock,
// which is up to twice maxTimeSkew after the frame was sent, as its time may
// be ahead by that much. Next keeps the times that a router sends within
// maxTimeSkew of its clock.
const maxTimeSkew = 15 * time.Minute

// replayMargin is how much longer than maxTimeSkew a session keeps the latest
// time that it accepted, so that a receiver's clock that is set back by up to
// that much, as a time sync may do, does not let a replay of the frame pass
// the maxTimeSkew check after the session is gone.
const replayMargin = time.Minute

// SigningSession holds all necessary information for signing (unreliable) packets.
type SigningSession struct {
	routerPrivKey ed25519.PrivateKey
	remotePubKey  ed25519.PublicKey

	// Replay Attack Mitigation
	seqHandler *TimeSequenceHandler
}

// NewSigningSession returns a new signing session.
func NewSigningSession(routerPrivKey ed25519.PrivateKey, remotePubKey ed25519.PublicKey) *SigningSession {
	return &SigningSession{
		routerPrivKey: routerPrivKey,
		remotePubKey:  remotePubKey,
		seqHandler:    NewTimeSequenceHandler(0),
	}
}

// RouterPrivKey returns the private key of the router.
func (s *SigningSession) RouterPrivKey() ed25519.PrivateKey {
	return s.routerPrivKey
}

// RemotePubKey returns the public key of the remote peer.
func (s *SigningSession) RemotePubKey() ed25519.PublicKey {
	return s.remotePubKey
}

// Seq returns the sequence handler.
func (s *SigningSession) Seq() *TimeSequenceHandler {
	return s.seqHandler
}

// TimeSequenceHandler is a simple timestamp based sequence handler.
type TimeSequenceHandler struct {
	lock   sync.Mutex
	latest time.Time
	out    time.Time

	precision time.Duration
}

// NewTimeSequenceHandler returns a new TimeSequenceHandler.
func NewTimeSequenceHandler(precision time.Duration) *TimeSequenceHandler {
	// Apply defaults.
	if precision == 0 {
		precision = DefaultPrecision
	}

	return &TimeSequenceHandler{
		precision: precision,
	}
}

// Next returns the next sequence time: the clock, rounded to the precision,
// or the last time plus the precision if that is later. It restarts from the
// clock when the last time is more than maxTimeSkew ahead of it, as after the
// clock was set back, because receivers refuse such times; they then refuse
// the next times as delayed only until their latest time passes.
func (sh *TimeSequenceHandler) Next() time.Time {
	sh.lock.Lock()
	defer sh.lock.Unlock()

	now := time.Now().Round(sh.precision)
	next := sh.out.Add(sh.precision)
	if next.Before(now) || next.After(now.Add(maxTimeSkew)) {
		next = now
	}

	// Save next as last outgoing sequence time.
	sh.out = next
	return next
}

// Check checks if the given sequence time should be accepted: it must be
// within maxTimeSkew of the clock and after the latest one accepted. It
// returns ErrTooOldFrame or ErrTooNewFrame for a time outside of maxTimeSkew,
// and ErrImmediateDuplicateFrame or ErrDelayedFrame for one not after the
// latest.
func (sh *TimeSequenceHandler) Check(seqTime time.Time) error {
	sh.lock.Lock()
	defer sh.lock.Unlock()

	now := time.Now()
	switch {
	case seqTime.Before(now.Add(-maxTimeSkew)):
		return ErrTooOldFrame

	case seqTime.After(now.Add(maxTimeSkew)):
		return ErrTooNewFrame

	case seqTime.Equal(sh.latest):
		return ErrImmediateDuplicateFrame

	case seqTime.Before(sh.latest):
		return ErrDelayedFrame

	default:
		sh.latest = seqTime
		return nil
	}
}

// replayable returns whether a frame that Check accepted could still pass
// the maxTimeSkew check, also after the clock is set back by up to
// replayMargin, so that only the latest time keeps it from being accepted
// again. The latest time can be up to maxTimeSkew ahead of the clock.
func (sh *TimeSequenceHandler) replayable(now time.Time) bool {
	sh.lock.Lock()
	defer sh.lock.Unlock()

	return now.Before(sh.latest.Add(maxTimeSkew + replayMargin))
}
