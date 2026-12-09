package state

import (
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mycoria/mycoria/m"
)

// Sequence Errors.
var (
	ErrImmediateDuplicateFrame = errors.New("immediate duplicate frame")
	ErrDelayedDuplicateFrame   = errors.New("delayed duplicate frame")
	ErrUnknownDelayedFrame     = errors.New("unknown delayed frame")
	ErrDelayedFrame            = errors.New("delayed frame")
	ErrTooOldFrame             = errors.New("too old frame")
	ErrTooNewFrame             = errors.New("too new frame")
)

// Encryption Errors.
var (
	ErrEncryptionNotSetUp = errors.New("encryption is not set up")
)

// Session is a logical session with another router.
type Session struct {
	id      netip.Addr
	address *m.PublicAddress

	lastActivity time.Time

	signing    *SigningSession
	encryption *EncryptionSession
	mtu        atomic.Int32

	// trafficMinute is the last minute, in Unix minutes, in which a sealed
	// frame from the router opened.
	trafficMinute atomic.Int64

	lock  sync.Mutex
	state *State
}

// For returns who this session is for.
func (s *Session) For() netip.Addr {
	return s.id
}

// Address returns the public address of the router this session is for.
func (s *Session) Address() *m.PublicAddress {
	return s.address
}

// Signing returns the signing session.
func (s *Session) Signing() *SigningSession {
	s.lock.Lock()
	defer s.lock.Unlock()

	// Create a new signing session, if it does not exist yet.
	if s.signing == nil {
		s.signing = NewSigningSession(
			s.state.instance.Identity().PrivateKey,
			s.address.PublicKey,
		)
	}

	return s.signing
}

// SetEncryptionSession sets the encryption session.
func (s *Session) SetEncryptionSession(encSession *EncryptionSession) {
	s.lock.Lock()
	defer s.lock.Unlock()

	s.encryption = encSession
}

// Encryption returns the encryption session.
func (s *Session) Encryption() *EncryptionSession {
	s.lock.Lock()
	defer s.lock.Unlock()

	// Create a new encryption session, if it does not exist yet.
	if s.encryption == nil {
		s.encryption = NewEncryptionSession()
	}

	return s.encryption
}

// RecvLink is the link that a frame came through, as frame.LinkAccessor.
type RecvLink interface {
	// Peer returns the IP of the peer at the other end of the link; it is the
	// zero address until the link's peering handshake is done.
	Peer() netip.Addr
	// Outgoing returns whether this router opened the connection.
	Outgoing() bool
}

// CheckSignedTime checks the sequence time of a signed frame from the router
// whose signature verified, against the replay table, and records it if it is
// accepted. recvLink is the link that the frame came through, or nil. A frame
// of a peering handshake on a connection that this router opened is admitted
// past the table's limit, within a headroom of its own, so that a full table
// does not keep this router from peering. See replayTable.check for the
// errors it returns. It also records how far the frame is dated from this
// router's clock, and warns if that is too far; see State.observeClock. It
// is safe for concurrent use.
func (s *Session) CheckSignedTime(seqTime time.Time, recvLink RecvLink) error {
	var (
		via    netip.Addr
		dialed bool
	)
	if recvLink != nil {
		via = recvLink.Peer()
		dialed = !via.IsValid() && recvLink.Outgoing()
	}
	now := time.Now()
	err := s.state.replay.check(s.id, seqTime, via, dialed, now)
	s.state.observeClock(s.id, seqTime, now, err)
	return err
}

// RecordOpenedFrame records that a sealed frame from the router opened: the
// first one in each minute adds standing to the router's entry in the replay
// table, if it has one. The session keeps the minute, so that the data path
// takes the table's lock once per router and minute. It is safe for
// concurrent use.
func (s *Session) RecordOpenedFrame() {
	s.recordOpenedFrame(time.Now())
}

func (s *Session) recordOpenedFrame(now time.Time) {
	minute := now.Unix() / 60
	if s.trafficMinute.Swap(minute) == minute {
		return
	}
	s.state.replay.addTraffic(s.id, now)
}

// SetTunMTU sets the reported tun device MTU of that router.
func (s *Session) SetTunMTU(mtu int) {
	// Raise to minimum 1280 mtu.
	if mtu > 0 && mtu < 1280 {
		mtu = 1280
	}

	s.mtu.Store(int32(mtu))
}

// TunMTU returns the tun device MTU of that router.
func (s *Session) TunMTU() int {
	return int(s.mtu.Load())
}

// inUse marks the session as in use.
func (s *Session) inUse() {
	s.lock.Lock()
	defer s.lock.Unlock()

	s.lastActivity = time.Now()
}

// killable checks if the session may be destroyed.
func (s *Session) killable() bool {
	s.lock.Lock()
	defer s.lock.Unlock()

	// Check if the session is old enough to kill.
	ttl := time.Hour
	if s.encryption == nil {
		// If no encryption is set up, clear faster.
		ttl = time.Minute
	}
	return time.Since(s.lastActivity) > ttl
}
