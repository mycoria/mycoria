package state

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/storage"
)

// Sequence Errors.
var (
	ErrImmediateDuplicateFrame = errors.New("immediate duplicate frame")
	ErrDelayedFrame            = errors.New("delayed frame")
	ErrTooOldFrame             = errors.New("too old frame")
	ErrTooNewFrame             = errors.New("too new frame")
)

// Encryption Errors.
var (
	ErrEncryptionNotSetUp = errors.New("encryption is not set up")
	// ErrNoCommonSuite is returned when a router offers a key exchange of
	// none of the suites that this router sets up encryption with.
	ErrNoCommonSuite = errors.New("no common suite")
	// ErrKeysDoNotOpen is returned for a frame that failed to open under keys
	// that never opened one, once enough did; see EncryptionSession.Open.
	ErrKeysDoNotOpen = errors.New("encryption keys do not open frames")
)

// Session is a router's entry in the router table: what this router knows
// of the router, its keys and its replay state. See AddRouter for when a
// router gets one and makeRoom for when it loses it.
type Session struct {
	id      netip.Addr
	address *m.PublicAddress

	// What the router announced, as the storage keeps it; guarded by lock.
	info      *m.RouterInfo
	universe  string
	offline   bool
	createdAt time.Time
	updatedAt time.Time

	signing    *SigningSession
	encryption *EncryptionSession
	// keysUsed is when the encryption session was created or its keys were
	// set up, or when they last sealed or opened a frame; see dropIdleKeys.
	keysUsed time.Time
	mtu      atomic.Int32

	// latest is the latest sequence time accepted from the router; see
	// checkSignedTime.
	latest time.Time
	// hopTime is the sequence time of the router's hop frame whose copies
	// this router took, which hopCopies holds, at most maxPerPeer for each
	// peer that delivered one, and furtherHopCopies is how many of them came
	// after the first one of their peer; see TakeHopCopy.
	hopTime          time.Time
	hopCopies        []hopCopy
	furtherHopCopies int
	// forwardedHop is the sequence time of the router's hop frame that this
	// router forwarded last; see ForwardHop.
	forwardedHop time.Time
	// disconnectForwardedAt is when this router forwarded the router's last
	// disconnect ping that names lost links, and offlineForwardedAt the last
	// one that says that the router goes offline; see ForwardDisconnect.
	disconnectForwardedAt time.Time
	offlineForwardedAt    time.Time
	// evicted is whether the session was evicted from the router table; see
	// evict.
	evicted bool

	// keepUntil is until when the router's holds keep it in the table, in
	// Unix nanoseconds, or zero; see hold. firmUntil is the same without the
	// replay holds of signed frames, which a newcomer to a full table may
	// cut; see holdForReplay. formerUntil is the hold of a former peer, which
	// the next former peer of its network cuts; see State.LinkDown. They are
	// atomic, so that makeRoom reads them without the session's lock.
	keepUntil   atomic.Int64
	firmUntil   atomic.Int64
	formerUntil atomic.Int64
	// formerNetwork is the network of the link through which the router was
	// last a peer, if it is the former peer that State.LinkDown holds for
	// it. state.routersLock guards it.
	formerNetwork netip.Prefix
	// keysMinute, hereMinute and thereMinute are the last minute, in Unix
	// minutes, in which the keys sealed or opened a frame, and in which a
	// packet of a connection opened here or there passed, so that the data
	// path holds the router once a minute.
	keysMinute  atomic.Int64
	hereMinute  atomic.Int64
	thereMinute atomic.Int64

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

	// Create a new signing session, if it does not exist yet. The key loads:
	// every router's address is verified, which loads its key, before the
	// router enters the table, also when the state restores it from storage
	// (see State.load). Should it fail all the same, the session verifies
	// nothing.
	if s.signing == nil {
		remoteKey, err := s.address.Key()
		if err != nil {
			err = fmt.Errorf("load key of %s: %w", s.address.IP, err)
		}
		s.signing = NewSigningSession(s.state.instance.Identity().KeyPair, remoteKey, err)
	}

	return s.signing
}

// SetEncryptionSession sets the encryption session, and burns the one it
// replaces. A session that is set up counts as a use of its keys: it holds the
// router for keepKeys, after which unused keys are dropped; see dropIdleKeys.
func (s *Session) SetEncryptionSession(encSession *EncryptionSession) {
	now := time.Now()
	keys := encSession != nil && encSession.IsSetUp()

	s.lock.Lock()
	old := s.encryption
	s.encryption = encSession
	if keys {
		s.keysUsed = now
	}
	s.lock.Unlock()

	if old != nil && old != encSession {
		old.Burn()
	}

	if keys {
		s.hold(now.Add(keepKeys))
	}
}

// RecordKeysSetUp records that the keys of encSession, which a key exchange
// set up in place, are set up, as SetEncryptionSession does, if encSession is
// still the router's encryption session; and returns whether it is. A session
// that was replaced or dropped during the key exchange is burned: it is not
// put back, which would burn the session that replaced it.
func (s *Session) RecordKeysSetUp(encSession *EncryptionSession) bool {
	now := time.Now()

	s.lock.Lock()
	current := encSession != nil && s.encryption == encSession && encSession.IsSetUp()
	if current {
		s.keysUsed = now
	}
	s.lock.Unlock()

	if current {
		s.hold(now.Add(keepKeys))
	}
	return current
}

// DropEncryptionSession drops and burns encSession if it is the router's
// encryption session, so that the next frame to the router sets up new keys,
// and returns whether it did. A session that replaced it stays. Keys that a
// key exchange set up in encSession in place, as a hello's server side does,
// after the caller found its keys broken are dropped with it: a rare race,
// which costs another key exchange and the frames until it completes.
func (s *Session) DropEncryptionSession(encSession *EncryptionSession) bool {
	s.lock.Lock()
	dropped := encSession != nil && s.encryption == encSession
	if dropped {
		s.encryption = nil
	}
	s.lock.Unlock()

	if dropped {
		encSession.Burn()
	}
	return dropped
}

// currentEncryption returns the encryption session, or nil if there is none. It
// makes none, as Encryption does, so that going through all routers does not
// make one for each of them.
func (s *Session) currentEncryption() *EncryptionSession {
	s.lock.Lock()
	defer s.lock.Unlock()

	return s.encryption
}

// Encryption returns the encryption session.
func (s *Session) Encryption() *EncryptionSession {
	s.lock.Lock()
	defer s.lock.Unlock()

	// Create a new encryption session, if it does not exist yet. Its creation
	// counts as a use, so that the cleaner does not drop it during the key
	// exchange that it is created for.
	if s.encryption == nil {
		s.encryption = NewEncryptionSession(s.state.instance.Identity().IP, s.id)
		s.keysUsed = time.Now()
	}

	return s.encryption
}

// CheckSignedTime checks the sequence time of a signed frame from the router
// whose signature verified, and records it if it is accepted; see
// checkSignedTime for the errors it returns. It also records how far the frame
// is dated from this router's clock, and warns if that is too far; see
// State.observeClock. It is safe for concurrent use.
func (s *Session) CheckSignedTime(seqTime time.Time) error {
	now := time.Now()
	err := s.checkSignedTime(seqTime, now)
	s.state.observeClock(s.id, seqTime, now, err)
	return err
}

// PeekSignedTime checks the sequence time of a signed frame from the router
// whose signature verified, as CheckSignedTime does, but records no time: for
// a frame that anyone may have relayed from elsewhere, such as a peering
// request, so that it cannot make this router refuse the router's frames
// dated before it. It observes how far a refused frame is dated from this
// router's clock, as CheckNewRouterTime does, but not an accepted one, which
// a replay could repeat with an ever older time; see State.observeClock. It
// is safe for concurrent use.
func (s *Session) PeekSignedTime(seqTime time.Time) error {
	now := time.Now()
	err := s.checkSignedTimeAndRecord(seqTime, now, false)
	if err != nil {
		s.state.observeClock(s.id, seqTime, now, err)
	}
	return err
}

// RecordKeysUsed records that the keys sealed a frame to the router or
// opened one from it: the first use in each minute holds the router for
// keepKeys and keeps the keys from being dropped as unused. It is safe for
// concurrent use.
func (s *Session) RecordKeysUsed() {
	s.recordKeysUsed(time.Now())
}

func (s *Session) recordKeysUsed(now time.Time) {
	minute := now.Unix() / 60
	if s.keysMinute.Swap(minute) == minute {
		return
	}
	s.lock.Lock()
	s.keysUsed = now
	s.lock.Unlock()
	s.hold(now.Add(keepKeys))
}

// RecordTraffic records that a packet of a connection with the router passed
// the policy, in either direction; openedHere is whether this router opened
// the connection. The first packet in each minute holds the router for
// keepOpenedHere or keepOpenedThere. It is safe for concurrent use.
func (s *Session) RecordTraffic(openedHere bool) {
	now := time.Now()
	minute := now.Unix() / 60
	if openedHere {
		if s.hereMinute.Swap(minute) != minute {
			s.hold(now.Add(keepOpenedHere))
		}
		return
	}
	if s.thereMinute.Swap(minute) != minute {
		s.hold(now.Add(keepOpenedThere))
	}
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

// hold keeps the router in the router table at least until t: a later
// hold stays, so that one hold does not cut another.
func (s *Session) hold(t time.Time) {
	raiseUnixNano(&s.keepUntil, t)
	raiseUnixNano(&s.firmUntil, t)
}

// HoldUntil keeps the router in the router table at least until t, also
// against newcomers to a full table, as for a link setup in progress, which
// fails if the router is evicted. It is safe for concurrent use.
func (s *Session) HoldUntil(t time.Time) {
	s.hold(t)
}

// holdForReplay keeps the router in the router table at least until t, for
// the replay check of its signed frames; see checkSignedTime. Unlike the
// other holds, it gives way to a newcomer to a full table; see makeRoom.
func (s *Session) holdForReplay(t time.Time) {
	raiseUnixNano(&s.keepUntil, t)
}

// raiseUnixNano sets v to t in Unix nanoseconds if that is later.
func raiseUnixNano(v *atomic.Int64, t time.Time) {
	until := t.UnixNano()
	for {
		current := v.Load()
		if current >= until || v.CompareAndSwap(current, until) {
			return
		}
	}
}

// keptUntil returns until when the router's holds keep it, or the zero time.
func (s *Session) keptUntil() time.Time {
	return unixNanoTime(max(s.keepUntil.Load(), s.formerUntil.Load()))
}

// firmlyKeptUntil returns until when the router's holds other than its
// replay holds keep it, or the zero time.
func (s *Session) firmlyKeptUntil() time.Time {
	return unixNanoTime(max(s.firmUntil.Load(), s.formerUntil.Load()))
}

// unixNanoTime returns the time of the Unix nanoseconds, or the zero time
// for zero.
func unixNanoTime(nanos int64) time.Time {
	if nanos == 0 {
		return time.Time{}
	}
	return time.Unix(0, nanos)
}

// dropIdleKeys drops and burns the encryption session if it was not used for
// keepKeys since it was created or its keys were set up, so that keys of idle
// routers do not stay.
func (s *Session) dropIdleKeys(now time.Time) {
	s.lock.Lock()
	defer s.lock.Unlock()

	if s.encryption != nil && now.Sub(s.keysUsed) > keepKeys {
		s.encryption.Burn()
		s.encryption = nil
	}
}

// evict marks the session as evicted from the router table, unless a hold
// keeps it past now, and returns whether it did; with cutReplayHold, a replay
// hold does not keep it. It checks the hold under the session's lock, under
// which checkSignedTime raises it, and an evicted session refuses signed
// frames: a frame checked while the router is evicted would otherwise pass the
// replay check again on the router's next entry. It burns the encryption
// session, so that the keys of an evicted router do not stay.
func (s *Session) evict(now time.Time, cutReplayHold bool) bool {
	s.lock.Lock()
	defer s.lock.Unlock()

	keptUntil := s.keptUntil()
	if cutReplayHold {
		keptUntil = s.firmlyKeptUntil()
	}
	if keptUntil.After(now) {
		return false
	}
	s.evicted = true
	if s.encryption != nil {
		s.encryption.Burn()
		s.encryption = nil
	}
	return true
}

// stored returns the router as the storage keeps it, without its replay
// holds: the replay state is not stored, and the state's floor refuses the
// frames that they held the router for after a restart.
func (s *Session) stored() *storage.StoredRouter {
	s.lock.Lock()
	defer s.lock.Unlock()

	return &storage.StoredRouter{
		Address:    s.address,
		PublicInfo: s.info,
		Universe:   s.universe,
		Offline:    s.offline,
		CreatedAt:  s.createdAt,
		UpdatedAt:  s.updatedAt,
		KeepUntil:  s.firmlyKeptUntil(),
	}
}
