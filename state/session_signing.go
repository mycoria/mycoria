package state

import (
	"crypto/ed25519"
	"sync"
	"time"
)

// DefaultPrecision is the default precision for time sequences.
const DefaultPrecision = time.Millisecond

// SigningSession holds all necessary information for signing (unreliable) packets.
type SigningSession struct {
	routerPrivKey ed25519.PrivateKey
	remotePubKey  ed25519.PublicKey

	// seqHandler hands out the sequence times of the signed frames that this
	// router sends; the replay table checks those that it receives.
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

// TimeSequenceHandler hands out increasing sequence times for signed frames.
type TimeSequenceHandler struct {
	lock sync.Mutex
	out  time.Time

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
