package state

import (
	"bytes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"fmt"
	"math/bits"
	"sync"
	"sync/atomic"

	"github.com/zeebo/blake3"
	_ "golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/chacha20poly1305"

	"github.com/mycoria/crop"
	"github.com/mycoria/mycoria/m"
)

const (
	// legacyKXType is the key exchange type of m.LegacySuite, under which
	// routers from before suites know it: X25519, with the session keys
	// derived by BLAKE3. Routers send every other suite's name as its key
	// exchange type.
	legacyKXType = "ECDH-X25519/BLAKE3"

	rolloverLowerBound = 0x0000_00FF // 255
	rolloverUpperBound = 0xFFFF_FF00 // 255 below max
)

// kxTypeOf returns the key exchange type that routers send each other for a
// suite.
func kxTypeOf(suite string) string {
	if suite == m.LegacySuite {
		return legacyKXType
	}
	return suite
}

// suiteOfKXType returns the name of the suite of a key exchange type, or an
// error if routers do not support it. It accepts only the type that kxTypeOf
// returns, so that a suite has one key exchange type.
func suiteOfKXType(kxType string) (string, error) {
	switch kxType {
	case legacyKXType:
		return m.LegacySuite, nil
	case m.LegacySuite:
		return "", fmt.Errorf("kx type %q not supported, %s is %q", kxType, m.LegacySuite, legacyKXType)
	}
	if _, ok := m.GetSuite(kxType); !ok {
		return "", fmt.Errorf("kx type %q not supported", kxType)
	}
	return kxType, nil
}

// EncryptionSession holds all necessary information for encrypting a duplex packet stream.
type EncryptionSession struct {
	lock sync.Mutex

	// Key exchange and keys.
	suite           string           // Suite whose key exchange set up the session.
	kxSuite         string           // Suite of the key exchange that a client started.
	kxClientPrivate *ecdh.PrivateKey // Legacy key exchange of a client, until the server replies.
	kx              crop.KeyExchange // Key exchange of a client, until the server replies.
	kxRouterPrivate *ecdh.PrivateKey // Completed legacy key exchange.
	kxRemotePublic  *ecdh.PublicKey  // Completed legacy key exchange.
	kxKeyMaker      crop.KeyMaker    // Completed key exchange of a suite other than the legacy one.
	inKey           []byte
	outKey          []byte

	// Active ciphers.
	inCipher  cipher.AEAD
	outCipher cipher.AEAD

	// Replay Attack Mitigation
	prioSeqHandler *SequenceHandler
	reglSeqHandler *SequenceHandler
}

// NewEncryptionSession returns a new encryption session.
// It does not hold any keys.
func NewEncryptionSession() *EncryptionSession {
	return &EncryptionSession{
		prioSeqHandler: new(SequenceHandler),
		reglSeqHandler: new(SequenceHandler),
	}
}

// IsSetUp returns whether the encryption is set up and ready to use.
func (s *EncryptionSession) IsSetUp() bool {
	s.lock.Lock()
	defer s.lock.Unlock()

	return s.inCipher != nil && s.outCipher != nil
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

	if suite == m.LegacySuite {
		// Generate new private key.
		private, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, "", fmt.Errorf("generate key: %w", err)
		}
		s.dropClientKeyExchange()
		s.kxClientPrivate = private
		s.kxSuite = suite
		return private.PublicKey().Bytes(), kxTypeOf(suite), nil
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
	return kxKey, kxTypeOf(suite), nil
}

// InitKeyClientCancel drops a key exchange that the client started and did
// not complete, so that a hello that failed or got no reply does not keep its
// key. It burns the key exchange of a crop suite; the X25519 key of the legacy
// suite it only drops, as Go cannot wipe it. A later reply then fails to
// complete.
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
	s.kxClientPrivate = nil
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

	suite, err := suiteOfKXType(kxType)
	if err != nil {
		return nil, "", err
	}
	if suite == m.LegacySuite {
		returnKxKey, err = s.initLegacyKeyServer(kxKey)
	} else {
		returnKxKey, err = s.initCropKeyServer(kxKey, suite)
	}
	if err != nil {
		return nil, "", err
	}
	s.suite = suite
	return returnKxKey, kxType, nil
}

func (s *EncryptionSession) initLegacyKeyServer(kxKey []byte) (returnKxKey []byte, err error) {
	// Parse given public key.
	public, err := ecdh.X25519().NewPublicKey(kxKey)
	if err != nil {
		return nil, fmt.Errorf("parse remote public key: %w", err)
	}

	// Generate new private key.
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate key: %w", err)
	}
	s.setLegacyKeys(private, public)

	// Make keys and ciphers from new shared secret.
	if err := s.initFinalize(false, kxSetupContext); err != nil {
		return nil, fmt.Errorf("finalize keys: %w", err)
	}

	return s.kxRouterPrivate.PublicKey().Bytes(), nil
}

func (s *EncryptionSession) initCropKeyServer(kxKey []byte, suite string) (returnKxKey []byte, err error) {
	cropSuite, _ := m.GetSuite(suite) // Checked by suiteOfKXType.

	// Respond to the client's key exchange.
	kx, err := crop.NewKeyExchangeResponder(cropSuite.KeyExchangeType())
	if err != nil {
		return nil, fmt.Errorf("start key exchange: %w", err)
	}
	defer kx.Burn()
	keyMaker, err := kx.MakeKeys(kxKey, cropSuite.KeyMakerType())
	if err != nil {
		return nil, fmt.Errorf("complete key exchange: %w", err)
	}
	reply, err := kx.ExchangeMsg()
	if err != nil {
		keyMaker.Burn()
		return nil, fmt.Errorf("get exchange message: %w", err)
	}
	s.setKeyMaker(keyMaker)

	// Make keys and ciphers from the key maker.
	err = s.initFinalize(false, kxSetupContext)
	if err != nil {
		return nil, fmt.Errorf("finalize keys: %w", err)
	}

	return reply, nil
}

// InitKeyClientComplete takes the exchange key of the server to finalize the
// encryption keys. The key exchange type must be the one that the client
// offered.
// Call InitCleanup() when done with key setup.
func (s *EncryptionSession) InitKeyClientComplete(kxKey []byte, kxType string) error {
	s.lock.Lock()
	defer s.lock.Unlock()

	switch {
	case s.kxSuite == m.LegacySuite && s.kxClientPrivate != nil:
	case s.kxSuite != "" && s.kx != nil:
	default:
		return errors.New("key exchange not started")
	}
	suite, err := suiteOfKXType(kxType)
	if err != nil || suite != s.kxSuite {
		return fmt.Errorf("server replied with kx type %q to an offer of suite %s", kxType, s.kxSuite)
	}

	if s.kxSuite == m.LegacySuite {
		err = s.completeLegacyKeyClient(kxKey)
	} else {
		err = s.completeCropKeyClient(kxKey)
	}
	if err != nil {
		return err
	}
	// Complete a key exchange once, so that a later reply cannot change the
	// keys.
	s.suite, s.kxSuite = s.kxSuite, ""
	s.kxClientPrivate = nil
	return nil
}

func (s *EncryptionSession) completeLegacyKeyClient(kxKey []byte) error {
	// Parse given public key.
	public, err := ecdh.X25519().NewPublicKey(kxKey)
	if err != nil {
		return fmt.Errorf("parse remote public key: %w", err)
	}
	s.setLegacyKeys(s.kxClientPrivate, public)

	// Make keys and ciphers from new shared secret.
	if err := s.initFinalize(true, kxSetupContext); err != nil {
		return fmt.Errorf("finalize keys: %w", err)
	}
	return nil
}

func (s *EncryptionSession) completeCropKeyClient(kxKey []byte) error {
	cropSuite, _ := m.GetSuite(s.kxSuite) // Checked by InitKeyClientStart.

	// Complete the key exchange. It is single-use: burn it either way.
	keyMaker, err := s.kx.MakeKeys(kxKey, cropSuite.KeyMakerType())
	s.kx.Burn()
	s.kx = nil
	if err != nil {
		return fmt.Errorf("complete key exchange: %w", err)
	}
	s.setKeyMaker(keyMaker)

	// Make keys and ciphers from the key maker.
	err = s.initFinalize(true, kxSetupContext)
	if err != nil {
		return fmt.Errorf("finalize keys: %w", err)
	}
	return nil
}

// setLegacyKeys sets the keys of a legacy key exchange, and drops any other.
func (s *EncryptionSession) setLegacyKeys(private *ecdh.PrivateKey, public *ecdh.PublicKey) {
	if s.kxKeyMaker != nil {
		s.kxKeyMaker.Burn()
		s.kxKeyMaker = nil
	}
	s.kxRouterPrivate = private
	s.kxRemotePublic = public
}

// setKeyMaker sets the key maker of a completed key exchange of a suite other
// than the legacy one, and drops any other.
func (s *EncryptionSession) setKeyMaker(keyMaker crop.KeyMaker) {
	if s.kxKeyMaker != nil {
		s.kxKeyMaker.Burn()
	}
	s.kxKeyMaker = keyMaker
	s.kxRouterPrivate = nil
	s.kxRemotePublic = nil
}

const (
	kxBaseContext     = "mycoria key exch"
	kxSetupContext    = " - initial setup"
	kxExtraContext    = " - extra keys - "
	kxRolloverContext = " - key rollover "

	// sessionKeyContext starts the context of the session keys that a key
	// maker derives. It names the cipher, so that a cipher that a later suite
	// brings gets keys of its own.
	sessionKeyContext = "mycoria session keys for ChaCha20-Poly1305"
	// serverParty and clientParty name the side whose frames a key that a key
	// maker derives encrypts.
	serverParty = "server"
	clientParty = "client"
)

func (s *EncryptionSession) initFinalize(reverse bool, keyContext string) error {
	if keyContext == "" {
		return errors.New("invalid key context")
	}

	// Derive keys: key1 for the frames of the server, key2 for the ones of
	// the client.
	var key1, key2 []byte
	switch {
	case s.kxKeyMaker != nil:
		var err error
		key1, err = s.kxKeyMaker.DeriveKey(sessionKeyContext+keyContext, serverParty, chacha20poly1305.KeySize)
		if err != nil {
			return fmt.Errorf("derive server key: %w", err)
		}
		key2, err = s.kxKeyMaker.DeriveKey(sessionKeyContext+keyContext, clientParty, chacha20poly1305.KeySize)
		if err != nil {
			return fmt.Errorf("derive client key: %w", err)
		}

	case s.kxRouterPrivate != nil && s.kxRemotePublic != nil:
		// Compute shared key.
		sharedKey, err := s.kxRouterPrivate.ECDH(s.kxRemotePublic)
		if err != nil {
			return fmt.Errorf("compute shared key: %w", err)
		}

		keys := make([]byte, chacha20poly1305.KeySize*2)
		blake3.DeriveKey(kxBaseContext+keyContext, sharedKey, keys)
		key1 = keys[:chacha20poly1305.KeySize]
		key2 = keys[chacha20poly1305.KeySize:]

	default:
		return errors.New("no key exchange keys")
	}
	if len(key1) != chacha20poly1305.KeySize ||
		len(key2) != chacha20poly1305.KeySize ||
		bytes.Equal(key1, key2) {
		return errors.New("derived keys are faulty")
	}

	// Create ciphers.
	c1, err := chacha20poly1305.New(key1)
	if err != nil {
		return fmt.Errorf("create first cipher: %w", err)
	}
	c2, err := chacha20poly1305.New(key2)
	if err != nil {
		return fmt.Errorf("create second cipher: %w", err)
	}

	// Assign to session.
	if reverse {
		s.inKey = key1
		s.inCipher = c1
		s.outKey = key2
		s.outCipher = c2
	} else {
		s.inKey = key2
		s.inCipher = c2
		s.outKey = key1
		s.outCipher = c1
	}

	// Reset sequence handlers.
	s.prioSeqHandler.Reset()
	s.reglSeqHandler.Reset()

	return nil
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
	s.kxRouterPrivate = nil
	s.kxRemotePublic = nil
}

// Suite returns the name of the suite whose key exchange set up the session,
// or an empty string if none did.
func (s *EncryptionSession) Suite() string {
	s.lock.Lock()
	defer s.lock.Unlock()

	return s.suite
}

// DeriveSessionFromKX derives a new encryption session with the current key
// exchange keys and a different context.
func (s *EncryptionSession) DeriveSessionFromKX(reverse bool, purpose string) (*EncryptionSession, error) {
	s.lock.Lock()
	defer s.lock.Unlock()

	// Check if we have the keys.
	if s.suite == "" || (s.kxKeyMaker == nil && (s.kxRemotePublic == nil || s.kxRouterPrivate == nil)) {
		return nil, errors.New("can only derive session if kx keys are present")
	}
	// Check if a purpose is given.
	if purpose == "" {
		return nil, errors.New("invalid purpose")
	}

	// Create new session, but share the keys.
	newS := NewEncryptionSession()
	newS.suite = s.suite
	newS.kxRemotePublic = s.kxRemotePublic
	newS.kxRouterPrivate = s.kxRouterPrivate
	newS.kxKeyMaker = s.kxKeyMaker
	// Finalize with different context.
	if err := newS.initFinalize(reverse, kxExtraContext+purpose); err != nil {
		return nil, fmt.Errorf("finalize keys: %w", err)
	}
	// Drop the shared keys without burning them: they are still this
	// session's until its InitCleanup.
	newS.kxRemotePublic = nil
	newS.kxRouterPrivate = nil
	newS.kxKeyMaker = nil

	return newS, nil
}

// Open decrypts and authenticates an incoming frame in place: sealed holds the
// encrypted data and the tag, and the decrypted data replaces the start of it.
// The sequence number chooses the key: the current one, or for a regular frame
// that starts the next key period, the next one. Only once the frame
// authenticated does Open install the next key and record the sequence number,
// so that a forged frame, whose sequence number is not authenticated yet,
// changes no state. It returns ErrEncryptionNotSetUp before a key exchange set
// up the keys, and an error for a frame that does not authenticate, and for a
// duplicate or a frame that is too late. It is safe for concurrent use.
func (s *EncryptionSession) Open(seqNum uint32, prio bool, nonce, sealed, additionalData []byte) error {
	s.lock.Lock()
	defer s.lock.Unlock()

	// Check if encryption is set up.
	if s.inCipher == nil {
		return ErrEncryptionNotSetUp
	}

	// Get correct sequence handler.
	sh := s.reglSeqHandler
	if prio {
		sh = s.prioSeqHandler
	}

	// Choose the key. A frame that starts the next key period opens with the
	// next key only, which is installed once the frame authenticated: a frame
	// can be tried with one key only, as x/crypto's ChaCha20-Poly1305 clears
	// the buffer when it fails to open in place.
	c := s.inCipher
	var nextKey []byte
	if sh.rolloverRequired(seqNum) {
		if prio {
			return errors.New("prio sequence handler requested key rollover")
		}
		var err error
		nextKey, c, err = rolloverKey(s.inKey)
		if err != nil {
			return fmt.Errorf("rollover in key: %w", err)
		}
	}

	// Decrypt and authenticate.
	_, err := c.Open(sealed[:0], nonce, sealed, additionalData)
	if err != nil {
		return err
	}

	// Install the next key, and restart the incoming sequences under it. The
	// outgoing ones keep counting, as the outgoing key stays.
	if nextKey != nil {
		s.inKey = nextKey
		s.inCipher = c
		s.reglSeqHandler.resetIn()
		s.prioSeqHandler.resetIn()
	}

	// Check the sequence number, which is authenticated now.
	return sh.Check(seqNum)
}

// Out returns all data to set on the outgoing frame and the cipher to encrypt it.
func (s *EncryptionSession) Out(prio bool) (
	seqNum uint32,
	ack uint32,
	recvRate uint8,
	c cipher.AEAD,
	err error,
) {
	s.lock.Lock()
	defer s.lock.Unlock()

	// Check if encryption is set up.
	if s.outCipher == nil {
		return 0, 0, 0, nil, errors.New("encryption is not set up")
	}

	// Get correct sequence handler.
	sh := s.reglSeqHandler
	if prio {
		sh = s.prioSeqHandler
	}

	// Get sequence number and check if we need to do a key rollover.
	seqNum, rollover := sh.NextOut()
	if rollover {
		if prio {
			return 0, 0, 0, nil, errors.New("prio sequence handler requested key rollover")
		}
		// Restart the outgoing priority sequence under the next key. The
		// incoming ones keep their place, as the incoming key stays.
		s.prioSeqHandler.resetOut()
		if err := s.rolloverOutKey(); err != nil {
			return 0, 0, 0, nil, fmt.Errorf("rollover out key: %w", err)
		}
	}

	ack, recvRate = sh.Ack()
	return seqNum, ack, recvRate, s.outCipher, nil
}

// rolloverOutKey rolls over the outgoing encryption key.
func (s *EncryptionSession) rolloverOutKey() error {
	newKey, newCipher, err := rolloverKey(s.outKey)
	if err != nil {
		return err
	}

	s.outKey = newKey
	s.outCipher = newCipher
	return nil
}

func rolloverKey(oldKey []byte) (newKey []byte, newCipher cipher.AEAD, err error) {
	// Roll over key.
	newKey = make([]byte, chacha20poly1305.KeySize)
	blake3.DeriveKey(kxBaseContext+kxRolloverContext, oldKey, newKey)

	// Create new ciper.
	newCipher, err = chacha20poly1305.New(newKey)
	if err != nil {
		return nil, nil, fmt.Errorf("create cipher: %w", err)
	}

	return newKey, newCipher, nil
}

// SequenceHandler checks sequence numbers to detect duplicate messages.
type SequenceHandler struct {
	lock    sync.Mutex
	bitMap  uint64
	highest uint32

	outSeq atomic.Uint32
}

const fullBitMap = 0xFFFF_FFFF_FFFF_FFFF

// NewSequenceHandler returns a new sequence handler.
func NewSequenceHandler() *SequenceHandler {
	return &SequenceHandler{
		bitMap: fullBitMap, // Start with full bit map.
	}
}

// NextOut returns the next outgoing sequence number and if a key rollover is required.
// It makes sure rollover only returns true once per key rollover.
// Therefore, the rollover must be executed.
func (sh *SequenceHandler) NextOut() (seqNum uint32, rollover bool) {
	seqNum = sh.outSeq.Add(1)

	if seqNum == 0 {
		// Zero is only used as a rollover indicator and safeguard.
		seqNum = sh.outSeq.Add(1)
		rollover = true
	}

	return
}

// rolloverRequired returns whether an incoming sequence number starts the
// next key period: a low number after the highest one came close to the end.
// It changes no state, as the sequence number is not authenticated yet; the
// rollover happens once a frame authenticated under the next key.
func (sh *SequenceHandler) rolloverRequired(seqNum uint32) bool {
	sh.lock.Lock()
	defer sh.lock.Unlock()

	return sh.highest >= rolloverUpperBound && seqNum <= rolloverLowerBound
}

// Reset restarts the incoming and the outgoing sequence, for new keys in both
// directions.
func (sh *SequenceHandler) Reset() {
	sh.resetIn()
	sh.resetOut()
}

// resetIn restarts the incoming sequence, for a new incoming key.
func (sh *SequenceHandler) resetIn() {
	sh.lock.Lock()
	defer sh.lock.Unlock()

	sh.highest = 0
}

// resetOut restarts the outgoing sequence, for a new outgoing key. Under the
// same key, a sequence number must never repeat, as it is part of the nonce.
func (sh *SequenceHandler) resetOut() {
	sh.outSeq.Store(0)
}

// Ack returns the highest sequence number received so far,
// as well as the current frame recv rate.
func (sh *SequenceHandler) Ack() (seqNum uint32, recvRate uint8) {
	sh.lock.Lock()
	defer sh.lock.Unlock()

	return sh.highest, sh.recvRate()
}

const oneCountToPercentRate = 1.5625

func (sh *SequenceHandler) recvRate() uint8 {
	return uint8(float32(bits.OnesCount64(sh.bitMap)) * oneCountToPercentRate)
}

// Check checks the given sequence number and returns an error if there is an issue.
func (sh *SequenceHandler) Check(seqNum uint32) error {
	sh.lock.Lock()
	defer sh.lock.Unlock()

	switch {
	case seqNum == sh.highest:
		// This is the same as the highest sequence number we already received.
		// Must be a duplicate.
		return ErrImmediateDuplicateFrame

	case seqNum > sh.highest:
		// The received sequence number is higher the previous highest sequence number.
		// Update view bitmap and highest sequence number.
		diff := seqNum - sh.highest
		// Shift bitmap by diff
		sh.bitMap <<= diff
		// Update highest value
		sh.highest = seqNum
		return nil

	case seqNum < sh.highest:
		// The received sequence number is lower the previous highest sequence number.
		// This means this is either a duplicate or late packet.
		// Check the view bitmap.
		diff := sh.highest - seqNum
		// Return if the position would be out of view.
		if diff > 64 {
			return ErrDelayedFrame
		}
		// Calculate position in view bitmap.
		var bitMapPosition uint64 = 1 << (diff - 1)
		// Check if received flag is set in vie bitmap.
		if sh.bitMap&bitMapPosition > 0 {
			// Received flag is set, this must be a duplicate.
			return ErrDelayedDuplicateFrame
		}
		// Otherwise, set the received flag.
		sh.bitMap |= bitMapPosition
		return nil
	}

	// In case something goes wrong, don't accept the packet.
	return ErrUnknownDelayedFrame
}

// EncryptionSessionTestHelper is test helper.
type EncryptionSessionTestHelper struct {
	*EncryptionSession
}

// PrioSeq returns the priority sequence handler.
func (h *EncryptionSessionTestHelper) PrioSeq() *SequenceHandler {
	return h.prioSeqHandler
}

// ReglSeq returns the regular sequence handler.
func (h *EncryptionSessionTestHelper) ReglSeq() *SequenceHandler {
	return h.reglSeqHandler
}

// ReglSetOut sets the regular outgoing sequence number.
func (h *EncryptionSessionTestHelper) ReglSetOut(seq uint32) {
	h.reglSeqHandler.outSeq.Store(seq)
}

// PrioSetOut sets the priority outgoing sequence number.
func (h *EncryptionSessionTestHelper) PrioSetOut(seq uint32) {
	h.prioSeqHandler.outSeq.Store(seq)
}

// InKey returns the in key.
func (h *EncryptionSessionTestHelper) InKey() []byte {
	return h.inKey
}

// OutKey returns the out key.
func (h *EncryptionSessionTestHelper) OutKey() []byte {
	return h.outKey
}

// ClientKeyExchangePending returns whether a key exchange that this router
// started as client is pending.
func (h *EncryptionSessionTestHelper) ClientKeyExchangePending() bool {
	h.lock.Lock()
	defer h.lock.Unlock()

	return h.kx != nil || h.kxClientPrivate != nil
}

// CompletedKeyExchangeKept returns whether the session keeps the keys of a
// completed key exchange, which InitCleanup drops.
func (h *EncryptionSessionTestHelper) CompletedKeyExchangeKept() bool {
	h.lock.Lock()
	defer h.lock.Unlock()

	return h.kxKeyMaker != nil || h.kxRouterPrivate != nil
}
