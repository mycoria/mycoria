package state

import (
	"sync"
	"time"

	"github.com/mycoria/crop"
)

// DefaultPrecision is the default precision for time sequences.
const DefaultPrecision = time.Millisecond

// SigningSession holds all necessary information for signing (unreliable) packets.
type SigningSession struct {
	routerKey    crop.KeyPair
	remoteKey    crop.KeyPair
	remoteKeyErr error

	// seqHandler hands out the sequence times of the signed frames that this
	// router sends; the replay check checks those that it receives.
	seqHandler *TimeSequenceHandler
}

// NewSigningSession returns a new signing session with the router's private
// key pair and the remote router's public key, which it shares, or the error
// that loading the remote key gave, which RemoteKey returns.
func NewSigningSession(routerKey, remoteKey crop.KeyPair, remoteKeyErr error) *SigningSession {
	return &SigningSession{
		routerKey:    routerKey,
		remoteKey:    remoteKey,
		remoteKeyErr: remoteKeyErr,
		seqHandler:   NewTimeSequenceHandler(0),
	}
}

// RouterKey returns the private key pair of the router.
func (s *SigningSession) RouterKey() crop.KeyPair {
	return s.routerKey
}

// RemoteKey returns the public key of the remote router, or the error that
// loading it gave.
func (s *SigningSession) RemoteKey() (crop.KeyPair, error) {
	if s.remoteKeyErr != nil {
		return nil, s.remoteKeyErr
	}
	return s.remoteKey, nil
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
