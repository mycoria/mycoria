package state

import (
	"errors"
	"fmt"
	"math/bits"
	"net/netip"
	"sync"

	"github.com/mycoria/crop"
	"github.com/mycoria/mycoria/m"
)

// suiteOfKXType returns the name of the suite of a key exchange type, or an
// error if routers do not support it. Routers send each other a suite's name
// as its key exchange type.
func suiteOfKXType(kxType string) (string, error) {
	if _, ok := m.GetSuite(kxType); !ok {
		return "", fmt.Errorf("kx type %q not supported", kxType)
	}
	return kxType, nil
}

// EncryptionSession holds the encryption between this router and another one:
// the key exchange that sets it up, and a session cipher for each class of
// frames, which seals the frames to the router and opens the ones from it. A
// key exchange makes the ciphers of the purpose "frames"; DeriveSessionFromKX
// makes those of another purpose, such as a link's. Its methods are safe for
// concurrent use.
type EncryptionSession struct {
	lock sync.Mutex

	// local and remote are the parties of the session keys: the 16 bytes of
	// this router's and the other router's IP address, which commit to their
	// identities. A session's keys thus differ between every two routers, and
	// a frame sealed for another router does not open here.
	local, remote string

	// Key exchange.
	suite      string           // Suite whose key exchange set up the session.
	kxSuite    string           // Suite of the key exchange that a client started.
	kx         crop.KeyExchange // Key exchange of a client, until the server replies.
	kxKeyMaker crop.KeyMaker    // Completed key exchange, until InitCleanup.

	// Session ciphers of the priority and the regular frames; nil until a key
	// exchange set them up, and after Burn.
	prio, regular *sessionClass

	// burned is set by Burn, after which no key exchange sets up keys again.
	burned bool
}

// errSessionBurned is the error of a key exchange on a burned session.
var errSessionBurned = errors.New("encryption session burned")

// sessionClass is the session cipher of a class of frames, with the record of
// what it opened.
type sessionClass struct {
	cipher crop.SessionCipher
	recv   receiveTracker
}

const (
	// framesPurpose is the purpose of the ciphers that a key exchange makes:
	// those of the frames between two routers.
	framesPurpose = "frames"
	// prioClass and regularClass name the classes of frames in the key
	// contexts of their ciphers.
	prioClass    = "priority"
	regularClass = "regular"
)

// NewEncryptionSession returns an encryption session between this router, at
// local, and the router at remote. It holds no keys until a key exchange sets
// them up; a session between two equal addresses fails to set them up.
func NewEncryptionSession(local, remote netip.Addr) *EncryptionSession {
	return &EncryptionSession{
		local:  sessionParty(local),
		remote: sessionParty(remote),
	}
}

// NewEncryptionSessionWithKeys returns an encryption session between this
// router, at local, and the router at remote, set up with the session
// ciphers of the purpose that the key maker makes, as a key exchange of the
// suite sets up its own. It burns the key maker. Routers set up sessions only
// through key exchanges; the known-answer tests of what sessions seal use it
// with fixed key makers.
func NewEncryptionSessionWithKeys(local, remote netip.Addr, suite, purpose string, keyMaker crop.KeyMaker) (*EncryptionSession, error) {
	s := NewEncryptionSession(local, remote)
	s.kxKeyMaker = keyMaker
	err := s.initFinalize(suite, purpose)
	keyMaker.Burn()
	s.kxKeyMaker = nil
	if err != nil {
		return nil, err
	}
	return s, nil
}

// sessionParty returns the party of a router in the session keys: the 16 bytes
// of its IP address.
func sessionParty(ip netip.Addr) string {
	b := ip.As16()
	return string(b[:])
}

// IsSetUp returns whether the encryption is set up and ready to use.
func (s *EncryptionSession) IsSetUp() bool {
	s.lock.Lock()
	defer s.lock.Unlock()

	return s.prio != nil && s.regular != nil
}

// InitKeyClientStart starts the key exchange of the given suite on the client,
// and returns the exchange key and key exchange type to send to the server.
// The suite is the one that m.OfferSuite returns for the server. It replaces
// a key exchange that the client started before. The started key exchange is
// kept apart from the keys of completed ones, so that a server key exchange
// with the same peer, which crosses it, does not change what the client
// completes with.
func (s *EncryptionSession) InitKeyClientStart(suite string) (kxKey []byte, kxType string, err error) {
	s.lock.Lock()
	defer s.lock.Unlock()

	if s.burned {
		return nil, "", errSessionBurned
	}
	cropSuite, ok := m.GetSuite(suite)
	if !ok {
		return nil, "", fmt.Errorf("suite %q not supported", suite)
	}
	kx, err := crop.NewKeyExchange(cropSuite.KeyExchangeType())
	if err != nil {
		return nil, "", fmt.Errorf("start key exchange: %w", err)
	}
	kxKey, err = kx.ExchangeMsg()
	if err != nil {
		kx.Burn()
		return nil, "", fmt.Errorf("get exchange message: %w", err)
	}
	s.dropClientKeyExchange()
	s.kx = kx
	s.kxSuite = suite
	return kxKey, suite, nil
}

// InitKeyClientCancel drops a key exchange that the client started and did
// not complete, so that a hello that failed or got no reply does not keep its
// key. It burns the key exchange, so that a later reply fails to complete.
func (s *EncryptionSession) InitKeyClientCancel() {
	s.lock.Lock()
	defer s.lock.Unlock()

	s.dropClientKeyExchange()
}

// dropClientKeyExchange drops a key exchange that the client started.
func (s *EncryptionSession) dropClientKeyExchange() {
	if s.kx != nil {
		s.kx.Burn()
		s.kx = nil
	}
	s.kxSuite = ""
}

// InitKeyServer takes the exchange key that the client offers and generates
// the exchange key of the server, for every suite that routers support,
// whichever this router selected. The exchange key is only as authentic as
// the message that carries it.
// It already uses that information to finalize the encryption keys. It does
// not touch a key exchange that this router started as client.
// Call InitCleanup() when done with key setup.
func (s *EncryptionSession) InitKeyServer(kxKey []byte, kxType string) (returnKxKey []byte, returnKxType string, err error) {
	s.lock.Lock()
	defer s.lock.Unlock()

	if s.burned {
		return nil, "", errSessionBurned
	}
	suite, err := suiteOfKXType(kxType)
	if err != nil {
		return nil, "", err
	}
	cropSuite, _ := m.GetSuite(suite) // Checked by suiteOfKXType.

	// Respond to the client's key exchange.
	kx, err := crop.NewKeyExchangeResponder(cropSuite.KeyExchangeType())
	if err != nil {
		return nil, "", fmt.Errorf("start key exchange: %w", err)
	}
	defer kx.Burn()
	keyMaker, err := kx.MakeKeys(kxKey, cropSuite.KeyMakerType())
	if err != nil {
		return nil, "", fmt.Errorf("complete key exchange: %w", err)
	}
	reply, err := kx.ExchangeMsg()
	if err != nil {
		keyMaker.Burn()
		return nil, "", fmt.Errorf("get exchange message: %w", err)
	}
	s.setKeyMaker(keyMaker)

	// Make the ciphers from the key maker.
	err = s.initFinalize(suite, framesPurpose)
	if err != nil {
		return nil, "", fmt.Errorf("finalize keys: %w", err)
	}
	return reply, kxType, nil
}

// InitKeyClientComplete takes the exchange key of the server to finalize the
// encryption keys. The key exchange type must be the one that the client
// offered.
// Call InitCleanup() when done with key setup.
func (s *EncryptionSession) InitKeyClientComplete(kxKey []byte, kxType string) error {
	s.lock.Lock()
	defer s.lock.Unlock()

	if s.kxSuite == "" || s.kx == nil {
		return errors.New("key exchange not started")
	}
	suite, err := suiteOfKXType(kxType)
	if err != nil || suite != s.kxSuite {
		return fmt.Errorf("server replied with kx type %q to an offer of suite %s", kxType, s.kxSuite)
	}
	cropSuite, _ := m.GetSuite(s.kxSuite) // Checked by InitKeyClientStart.

	// Complete the key exchange. It is single-use: burn it either way, so
	// that a later reply cannot change the keys.
	keyMaker, err := s.kx.MakeKeys(kxKey, cropSuite.KeyMakerType())
	s.kx.Burn()
	s.kx = nil
	if err != nil {
		return fmt.Errorf("complete key exchange: %w", err)
	}
	s.setKeyMaker(keyMaker)

	// Make the ciphers from the key maker.
	err = s.initFinalize(s.kxSuite, framesPurpose)
	if err != nil {
		return fmt.Errorf("finalize keys: %w", err)
	}
	s.kxSuite = ""
	return nil
}

// setKeyMaker sets the key maker of a completed key exchange, and burns the
// one before.
func (s *EncryptionSession) setKeyMaker(keyMaker crop.KeyMaker) {
	if s.kxKeyMaker != nil {
		s.kxKeyMaker.Burn()
	}
	s.kxKeyMaker = keyMaker
}

// initFinalize makes the session ciphers of the purpose from the key maker of
// the completed key exchange, and burns the ones they replace. Their key
// contexts name the suite, the purpose and the class, and their parties are
// the two routers, so that every suite, purpose, class and pair of routers
// gets keys of its own. A purpose that the key maker made ciphers for already
// fails with crop.ErrCannotReuse, as a second cipher with the same keys would
// reuse their nonces.
func (s *EncryptionSession) initFinalize(suite, purpose string) error {
	if s.kxKeyMaker == nil {
		return errors.New("no key exchange keys")
	}
	cropSuite, ok := m.GetSuite(suite)
	if !ok {
		return fmt.Errorf("suite %q not supported", suite)
	}

	prio, err := s.newSessionClass(cropSuite.CipherType(), suite, purpose, prioClass)
	if err != nil {
		return err
	}
	regular, err := s.newSessionClass(cropSuite.CipherType(), suite, purpose, regularClass)
	if err != nil {
		prio.cipher.Burn()
		return err
	}

	s.burnCiphers()
	s.prio, s.regular = prio, regular
	s.suite = suite
	return nil
}

// newSessionClass makes the session cipher of a class of frames. It accepts
// messages up to 64 sequence numbers out of order, as frames take different
// paths through the network.
func (s *EncryptionSession) newSessionClass(ct crop.CipherType, suite, purpose, class string) (*sessionClass, error) {
	keyContext := "mycoria " + suite + " session - " + purpose + " - " + class
	c, err := crop.NewSessionCipher(ct, s.kxKeyMaker, keyContext, s.local, s.remote, false)
	if err != nil {
		return nil, fmt.Errorf("make %s cipher: %w", class, err)
	}
	return &sessionClass{
		cipher: c,
		recv:   receiveTracker{received: fullReceived},
	}, nil
}

// burnCiphers burns the session ciphers, so that the keys they hold are
// cleared once nothing seals or opens with them any more.
func (s *EncryptionSession) burnCiphers() {
	for _, class := range []*sessionClass{s.prio, s.regular} {
		if class != nil {
			class.cipher.Burn()
		}
	}
	s.prio, s.regular = nil, nil
}

// InitCleanup cleans up the exchange keys of the completed key exchange after
// the initial setup, so that no more sessions can be derived from them. It
// does not touch a key exchange that the client started and did not complete
// yet: a server key exchange with the same peer, which crossed it, must not
// cancel it; InitKeyClientCancel does.
func (s *EncryptionSession) InitCleanup() {
	s.lock.Lock()
	defer s.lock.Unlock()

	if s.kxKeyMaker != nil {
		s.kxKeyMaker.Burn()
		s.kxKeyMaker = nil
	}
}

// Suite returns the name of the suite whose key exchange set up the session,
// or an empty string if none did.
func (s *EncryptionSession) Suite() string {
	s.lock.Lock()
	defer s.lock.Unlock()

	return s.suite
}

// DeriveSessionFromKX returns a new encryption session with the ciphers of
// the given purpose, from the completed key exchange of this one, which it
// must call before InitCleanup. It fails for the purpose "frames", which is
// this session's own, and for a purpose that it derived already, as its
// ciphers would reuse nonces (see initFinalize).
func (s *EncryptionSession) DeriveSessionFromKX(purpose string) (*EncryptionSession, error) {
	s.lock.Lock()
	defer s.lock.Unlock()

	// Check if we have the keys.
	if s.suite == "" || s.kxKeyMaker == nil {
		return nil, errors.New("can only derive session if kx keys are present")
	}
	// Check if a purpose is given.
	if purpose == "" {
		return nil, errors.New("invalid purpose")
	}

	// Make the new session's ciphers with this session's key maker, which
	// stays this session's until its InitCleanup.
	newS := &EncryptionSession{
		local:      s.local,
		remote:     s.remote,
		kxKeyMaker: s.kxKeyMaker,
	}
	err := newS.initFinalize(s.suite, purpose)
	newS.kxKeyMaker = nil
	if err != nil {
		return nil, fmt.Errorf("finalize keys: %w", err)
	}
	return newS, nil
}

// Burn makes the session unusable: it burns the session ciphers and the key
// exchange it holds, so that every later Out and Open fails with
// ErrEncryptionNotSetUp, a key exchange in progress fails to complete, and a
// new one fails to start. Routers burn the sessions they drop, evict or
// replace, and links burn theirs when they close.
func (s *EncryptionSession) Burn() {
	s.lock.Lock()
	defer s.lock.Unlock()

	s.burned = true
	s.dropClientKeyExchange()
	if s.kxKeyMaker != nil {
		s.kxKeyMaker.Burn()
		s.kxKeyMaker = nil
	}
	s.burnCiphers()
}

// class returns the session cipher of the priority or the regular frames, or
// nil if the encryption is not set up.
func (s *EncryptionSession) class(prio bool) *sessionClass {
	s.lock.Lock()
	defer s.lock.Unlock()

	if prio {
		return s.prio
	}
	return s.regular
}

// Out returns the session cipher that seals the priority or the regular
// frames to the router, with the acknowledgement and receive rate to put on
// them, from the frames of the class that the session opened: see
// receiveTracker.ack. The caller seals with the cipher and checks that it
// sealed in place, as the frame layouts need. It returns
// ErrEncryptionNotSetUp before a key exchange set up the ciphers.
func (s *EncryptionSession) Out(prio bool) (c crop.SessionCipher, ack uint64, recvRate uint8, err error) {
	class := s.class(prio)
	if class == nil {
		return nil, 0, 0, ErrEncryptionNotSetUp
	}
	ack, recvRate = class.recv.ack()
	return class.cipher, ack, recvRate, nil
}

// Open authenticates and decrypts a sealed message from the router with the
// session cipher of the priority or the regular frames, and returns its
// plaintext: see crop.SessionCipher.Open for dst, sealed and additionalData.
// The cipher rejects every message that does not authenticate, and every
// sequence number it accepted before or that is more than 64 behind the
// highest. Only once a message authenticated does Open record its sequence
// number for the acknowledgements, so that a forged message changes no
// state. It returns ErrEncryptionNotSetUp before a key exchange set up the
// ciphers.
func (s *EncryptionSession) Open(prio bool, dst, sealed, additionalData []byte) ([]byte, error) {
	class := s.class(prio)
	if class == nil {
		return nil, ErrEncryptionNotSetUp
	}
	plaintext, seq, err := class.cipher.Open(dst, sealed, additionalData)
	if err != nil {
		return nil, err
	}
	class.recv.record(seq)
	return plaintext, nil
}

// fullReceived is the record of a receive tracker that misses nothing.
const fullReceived = ^uint64(0)

// receiveTracker records the sequence numbers of the messages that a session
// cipher opened, for the acknowledgement and receive rate of the frames sent
// back. It sees each sequence number once, after it authenticated, as the
// cipher opens each message at most once. It is safe for concurrent use.
type receiveTracker struct {
	lock    sync.Mutex
	highest uint64
	// received has bit i set if the message i+1 below the highest was
	// received. It starts full, so that a new session reports no loss.
	received uint64
}

// record records an opened sequence number.
func (rt *receiveTracker) record(seq uint64) {
	rt.lock.Lock()
	defer rt.lock.Unlock()

	switch {
	case seq > rt.highest:
		// Move the record up to the new highest, and record the old one. A
		// shift by 64 or more clears it, as Go defines.
		diff := seq - rt.highest
		rt.received <<= diff
		if diff <= 64 {
			rt.received |= 1 << (diff - 1)
		}
		rt.highest = seq
	case seq < rt.highest && rt.highest-seq <= 64:
		rt.received |= 1 << (rt.highest - seq - 1)
	}
}

// ack returns the highest sequence number opened so far, and the receive rate:
// the percentage of the 64 messages below it that were opened.
func (rt *receiveTracker) ack() (highest uint64, recvRate uint8) {
	rt.lock.Lock()
	defer rt.lock.Unlock()

	return rt.highest, uint8(bits.OnesCount64(rt.received) * 100 / 64) //nolint:gosec // At most 100.
}

// EncryptionSessionTestHelper gives the tests of other packages access to the
// state of an encryption session.
type EncryptionSessionTestHelper struct {
	*EncryptionSession
}

// Ciphers returns the session ciphers, which every key exchange replaces, or
// nil if the encryption is not set up.
func (h *EncryptionSessionTestHelper) Ciphers() (prio, regular crop.SessionCipher) {
	h.lock.Lock()
	defer h.lock.Unlock()

	if h.prio == nil || h.regular == nil {
		return nil, nil
	}
	return h.prio.cipher, h.regular.cipher
}

// ClientKeyExchangePending returns whether a key exchange that this router
// started as client is pending.
func (h *EncryptionSessionTestHelper) ClientKeyExchangePending() bool {
	h.lock.Lock()
	defer h.lock.Unlock()

	return h.kx != nil
}

// CompletedKeyExchangeKept returns whether the session keeps the keys of a
// completed key exchange, which InitCleanup drops.
func (h *EncryptionSessionTestHelper) CompletedKeyExchangeKept() bool {
	h.lock.Lock()
	defer h.lock.Unlock()

	return h.kxKeyMaker != nil
}
