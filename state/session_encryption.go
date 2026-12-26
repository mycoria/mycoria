package state

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"math/bits"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mycoria/crop"
	"github.com/mycoria/mycoria/m"
)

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
	suite      string                      // Suite whose key exchange set up the session.
	kx         map[string]crop.KeyExchange // Key exchanges of a client by suite, until the server replies or dropClientKeyExchange.
	kxKeyMaker crop.KeyMaker               // Completed key exchange, until InitCleanup.
	// kxDeferred holds the ciphers of the completed key exchange, if a server
	// deferred it and InitKeyServerInstall was not called yet; see
	// InitKeyServerDeferred.
	kxDeferred *sessionKeys

	// Session ciphers of the priority and the regular frames; nil until a key
	// exchange set them up, and after Burn.
	prio, regular *sessionClass

	// unconfirmed holds the ciphers of the last deferred key exchange, until
	// the client shows that it has them: the session then seals with them,
	// and until then only opens with them what the ones above do not open.
	// It keeps them also when the handshake of the exchange failed here, as
	// the client may have completed it all the same. See confirm and
	// dropUnconfirmed.
	unconfirmed *sessionKeys

	// burned is set by Burn, after which no key exchange sets up keys again.
	burned bool
}

// sessionKeys are the ciphers that a key exchange made, one for each class of
// frames.
type sessionKeys struct {
	suite         string
	prio, regular *sessionClass
	madeAt        time.Time
}

// class returns the session cipher of the priority or the regular frames.
func (k *sessionKeys) class(prio bool) *sessionClass {
	if prio {
		return k.prio
	}
	return k.regular
}

// unconfirmedKeysTime is how long after a deferred key exchange a frame that
// opens under the keys from before it no longer may be one that the client
// sealed before it completed the exchange: twice the 30 seconds that a
// handshake may take.
const unconfirmedKeysTime = time.Minute

// errSessionBurned is the error of a key exchange on a burned session.
var errSessionBurned = errors.New("encryption session burned")

// sessionClass is the session cipher of a class of frames, with the record of
// what it sealed and opened. It is the Sealer that Out returns.
type sessionClass struct {
	cipher crop.SessionCipher
	recv   receiveTracker
	// sealed is the highest sequence number that the cipher sealed.
	sealed atomic.Uint64
	// acked is the highest acknowledgement of the class that the router sent
	// on a frame that opened.
	acked atomic.Uint64
	// keys is the state of the keys that the cipher has from its key
	// exchange, which the classes share.
	keys *keyState
	// traffic is whether the class is that of the regular frames, such as of
	// traffic, which the router acknowledges also when it sends nothing
	// back; see ackAfter.
	traffic bool
	// quality measures how the frames of the class get to the router, only
	// if traffic is set.
	quality sendQuality
}

// Sealer seals the frames of a class with its session cipher: see
// crop.SessionCipher for Overhead and Seal. It records the highest sequence
// number that it sealed, against which the session checks the router's
// acknowledgements; see OpenAcked.
type Sealer interface {
	Overhead() int
	Seal(dst, plaintext, additionalData []byte) (sealed []byte, seq uint64, err error)
}

// Overhead returns how many bytes a sealed message is longer than its
// plaintext.
func (c *sessionClass) Overhead() int {
	// crop.SessionCipher.Overhead: 20 bytes for ChaCha20-Poly1305, 32 for
	// AES-256-GCM.
	return c.cipher.Overhead()
}

// Seal seals with the session cipher, and records the sequence number and,
// for AckDue and Silent, that the keys sealed a frame.
func (c *sessionClass) Seal(dst, plaintext, additionalData []byte) ([]byte, uint64, error) {
	// crop.SessionCipher.Seal gives every message a new sequence number, from
	// which the nonce derives, so nonces never repeat under a key; in Go's
	// FIPS 140 mode, AES-GCM takes random nonces instead, whose chance to
	// collide crop's key periods bound to about 2⁻⁵⁷. It seals in place where
	// dst leaves the room its doc describes; otherwise its output must not
	// overlap the plaintext. additionalData must never overlap the output.
	// Once the keys are used up, it fails with an error that matches
	// ErrNewKeyNeeded, and so does every later Seal of a message within its
	// size limit until the cipher is burned, after which Seal fails with
	// ErrBurned.
	sealed, seq, err := c.cipher.Seal(dst, plaintext, additionalData)
	if err != nil {
		return nil, 0, err
	}
	// Seals may return in another order than they took their numbers: keep
	// the highest.
	raiseTo(&c.sealed, seq)
	c.keys.unansweredTraffic.Store(0)
	if c.traffic {
		startClock(&c.keys.unansweredSeal)
		// Time only the highest frame: the router may have acknowledged a
		// later one than a frame whose Seal returned late already.
		if seq == c.sealed.Load() {
			c.quality.frameSealed(seq)
		}
	}
	return sealed, seq, nil
}

// raiseTo sets v to x if x is higher.
func raiseTo(v *atomic.Uint64, x uint64) {
	for {
		highest := v.Load()
		if x <= highest || v.CompareAndSwap(highest, x) {
			return
		}
	}
}

// keyState is what a session knows about the keys of a key exchange: the secret
// of their ID, whether they opened a frame, and the frames that failed to open
// while they never did. Its methods are safe for concurrent use.
type keyState struct {
	// idKeys derives the ID of the keys, see id, from a secret of the key
	// exchange. sessionKeys.burn clears it with the keys.
	idKeys crop.KeyMaker
	opened atomic.Bool
	// unansweredTraffic is when the keys opened the first regular frame since
	// they last sealed a frame, and unansweredSeal when they sealed the first
	// regular frame since they last opened a frame, as clock readings, or
	// zero; see clockReading, EncryptionSession.AckDue and
	// EncryptionSession.Silent. A known limit: where the monotonic clock
	// stops while the host sleeps, as on Linux, they stop too, so after the
	// host wakes, keys that the other router lost are dropped up to
	// silentAfter later, if its "no encryption keys" errors do not come.
	unansweredTraffic atomic.Int64
	unansweredSeal    atomic.Int64

	lock         sync.Mutex
	failures     int
	firstFailure time.Time
}

const (
	// keysFailFrames and keysFailTime are how many frames must fail to open
	// under keys that never opened one, and over how long, before the session
	// reports that the router seals with other keys, upon which the keys are
	// dropped. A few failures, such as of frames sealed before a key exchange
	// that crossed this one completed, are not enough. Injected frames cannot
	// break keys that opened a frame before; keys that only sealed, as of a
	// one-way flow, they can make the router replace, at the cost of a key
	// exchange, and of the frames to the router while it runs, per
	// keysFailTime.
	keysFailFrames = 10
	keysFailTime   = 10 * time.Second

	// ackLagLimit is how far the highest acknowledgement that the router sent
	// for a class of frames may lag behind the highest sequence number sealed
	// in it, before the session takes the router as soon unable to open them:
	// a receiver that missed a whole crop key period of frames in a row never
	// opens again.
	// It is half the shortest key period, AES-256-GCM's 2²⁰ frames, and far
	// more than the frames in flight on any path, some 10⁵ at 10 Gbit/s and a
	// round trip of 100 ms. A router that sends nothing back acks after
	// ackAfter.
	ackLagLimit = 1 << 19

	// ackAfter is how long after the keys opened a regular frame, such as of
	// traffic, without sealing a frame since, the router sends an ack, so that
	// a router that sends to it alone learns that its frames open; see
	// AckDue. silentAfter is how long the keys seal regular frames without
	// opening a frame back before they are taken as unable to reach the
	// router, as after it lost them in a restart; see Silent. Its "no
	// encryption keys" errors say so sooner, but errors answer frames whose
	// source is not authenticated, out of budgets that a flood can use up.
	// silentAfter is four times ackAfter, so that while traffic flows, the
	// second ack, which goes at most 80 s after the frame with the router's
	// 10 s check for due acks, comes in time also when the first is lost. As
	// in WireGuard's passive keepalive, acks elicit no acks, so that two
	// routers that send nothing do not ack each other. The clocks run from
	// the first unanswered frame, not the last frame, so that a pause in
	// traffic, however long, changes no keys: the ack of the frames before it
	// comes during the pause. A known limit: when the last ack before a pause
	// is lost, the next frame after the pause sets up new keys, which costs a
	// hello.
	ackAfter    = 30 * time.Second
	silentAfter = 4 * ackAfter
)

// failed records a frame that failed to open at now, and returns whether the
// session reports that the keys do not open frames; see keysFailFrames.
func (k *keyState) failed(now time.Time) (report bool) {
	if k.opened.Load() {
		return false
	}

	k.lock.Lock()
	defer k.lock.Unlock()

	if k.failures == 0 {
		k.firstFailure = now
	}
	k.failures++
	return k.failures >= keysFailFrames && now.Sub(k.firstFailure) >= keysFailTime
}

const (
	// framesPurpose is the purpose of the ciphers that a key exchange makes:
	// those of the frames between two routers.
	framesPurpose = "frames"
	// prioClass and regularClass name the classes of frames in the key
	// contexts of their ciphers.
	prioClass    = "priority"
	regularClass = "regular"
	// keysIDClass takes the place of the class in the key context of the
	// secret of the keys' ID, and keysIDContext is the context of the ID; see
	// keyState.id.
	keysIDClass   = "keys id"
	keysIDContext = "mycoria session keys id v1"
	keysIDSecret  = 32
	keysIDSize    = 16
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
	// crop.KeyMaker.Burn clears the key material; the ciphers keep the keys
	// that they derived.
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

// KeysID returns the ID of the session's keys for the key exchanges that this
// router offers the other one: it tells the other one which keys this one has;
// see InitKeyServerDeferred. The other router computes the same ID from the same
// offers if it has the keys. If the session has no keys, the ID is random.
//
// To everyone else, every ID looks random. A relay that this router dials, and
// that passes on the request of another router, sees the ID in the response: it
// must not learn whether the two have keys, use them or replaced them. So the
// caller must make new offers for each ID, and send one also without keys; if
// KeysID fails, it must give up the key exchange rather than leave the ID out.
// A known limit: a random ID is made some microseconds faster. A relay would
// have to time many dials to see that, as the time that the router takes for
// the offers and the signature of each varies by more.
func (s *EncryptionSession) KeysID(offers []KeyShare) ([]byte, error) {
	s.lock.Lock()
	defer s.lock.Unlock()

	if s.prio == nil {
		// crypto/rand.Read never returns an error; it crashes the program
		// instead. So an ID without keys is always random.
		id := make([]byte, keysIDSize)
		_, err := rand.Read(id)
		if err != nil {
			return nil, fmt.Errorf("make random keys ID: %w", err)
		}
		return id, nil
	}
	return s.prio.keys.id(offers)
}

// id returns the ID of the keys for the offers; see EncryptionSession.KeysID.
//
// It is a keyed function of the offers. The key is a secret that only the two
// routers have: their key exchange makes it, as it makes the keys, but under a
// context of its own, so that neither tells anything about the other. The
// function is crop's key derivation, HKDF-SHA512 or BLAKE3's, whose keys look
// random and independent of each other to anyone without the secret, for each
// context and party. The party is a hash of all offers with their suites, in
// their order, which no other offers have.
func (k *keyState) id(offers []KeyShare) ([]byte, error) {
	// crop.NewValueHasher writes every field with its position, type and
	// length, so that no two lists of offers hash alike; its methods panic for
	// a nil hash, which crop.Hash.New returns for an unknown name only, not for
	// the constant BLAKE3. crop.KeyMaker.DeriveKey(context, party, length)
	// returns the same key for the same arguments, as both routers need, and
	// fails with ErrBurned once the keys are burned. It takes a length of 16
	// bytes or more.
	vh := crop.NewValueHasher(crop.BLAKE3.New())
	vh.AddUint(uint64(len(offers)))
	for _, offer := range offers {
		vh.AddString(offer.Type)
		vh.Add(offer.Key)
	}
	id, err := k.idKeys.DeriveKey(keysIDContext, string(vh.Sum(nil)), keysIDSize)
	if err != nil {
		return nil, fmt.Errorf("make keys ID: %w", err)
	}
	return id, nil
}

// hasID returns whether id is the ID of the keys for the offers. It takes the
// same time for every id of the right size, so that nobody can find the ID byte
// by byte.
func (k *keyState) hasID(id []byte, offers []KeyShare) bool {
	want, err := k.id(offers)
	// Without this check, an empty ID would match keys whose ID cannot be made.
	if err != nil {
		return false
	}
	// subtle.ConstantTimeCompare returns 0 at once for an ID of another size,
	// and 1 only for equal ones, in a time that depends on their size alone.
	return subtle.ConstantTimeCompare(id, want) == 1
}

// IsSetUp returns whether the encryption is set up and ready to use.
func (s *EncryptionSession) IsSetUp() bool {
	s.lock.Lock()
	defer s.lock.Unlock()

	return s.prio != nil && s.regular != nil
}

// KeyShare is the exchange key that a client offers for a suite: Type is the
// suite's name, which routers send each other as its key exchange type.
type KeyShare struct {
	Type string `cbor:"t,omitempty" json:"t,omitempty"`
	Key  []byte `cbor:"k,omitempty" json:"k,omitempty"`
}

// InitKeyClientStart starts a key exchange of each of the given suites on the
// client, and returns their exchange keys to offer to the server, which
// completes the one of its choice; see InitKeyServer. It replaces the key
// exchanges that the client started before. The started key exchanges are
// kept apart from the keys of completed ones, so that a server key exchange
// with the same peer, which crosses them, does not change what the client
// completes with; InitKeyServerDeferred drops them instead.
func (s *EncryptionSession) InitKeyClientStart(suites []string) ([]KeyShare, error) {
	s.lock.Lock()
	defer s.lock.Unlock()

	if s.burned {
		return nil, errSessionBurned
	}
	if len(suites) == 0 {
		return nil, errors.New("no suite to offer")
	}

	kxs := make(map[string]crop.KeyExchange, len(suites))
	offers := make([]KeyShare, 0, len(suites))
	for _, suite := range suites {
		kxKey, err := startKeyExchange(kxs, suite)
		if err != nil {
			// Burn drops the private keys of the exchanges started so far.
			for _, kx := range kxs {
				kx.Burn()
			}
			return nil, err
		}
		offers = append(offers, KeyShare{Type: suite, Key: kxKey})
	}
	s.dropClientKeyExchange()
	s.kx = kxs
	return offers, nil
}

// startKeyExchange starts the key exchange of the suite into kxs, and returns
// its exchange key. It refuses a suite that routers do not support, and one
// in kxs already, as an offer holds each suite once.
func startKeyExchange(kxs map[string]crop.KeyExchange, suite string) ([]byte, error) {
	cropSuite, ok := m.GetSuite(suite)
	if !ok {
		return nil, fmt.Errorf("suite %q not supported", suite)
	}
	if kxs[suite] != nil {
		return nil, fmt.Errorf("suite %s offered twice", suite)
	}
	// crop.NewKeyExchange(type) (KeyExchange, error) makes the initiator of
	// the suite's key exchange, and fails with ErrNotAllowed for a type that
	// the allow list does not allow; its ExchangeMsg is a fresh public key.
	// The exchange makes keys once (see InitKeyClientComplete), and Burn
	// drops its private key, which crypto/ecdh and crypto/hpke cannot clear.
	kx, err := crop.NewKeyExchange(cropSuite.KeyExchangeType())
	if err != nil {
		return nil, fmt.Errorf("start key exchange: %w", err)
	}
	kxKey, err := kx.ExchangeMsg()
	if err != nil {
		kx.Burn()
		return nil, fmt.Errorf("get exchange message: %w", err)
	}
	kxs[suite] = kx
	return kxKey, nil
}

// InitKeyClientCancel drops the key exchanges that the client started and did
// not complete, so that a hello that failed or got no reply does not keep
// their keys. It burns them, so that a later reply fails to complete.
func (s *EncryptionSession) InitKeyClientCancel() {
	s.lock.Lock()
	defer s.lock.Unlock()

	s.dropClientKeyExchange()
}

// dropClientKeyExchange drops the key exchanges that the client started.
func (s *EncryptionSession) dropClientKeyExchange() {
	// crop.KeyExchange.Burn drops the private key, and a later MakeKeys
	// fails with ErrBurned.
	for _, kx := range s.kx {
		kx.Burn()
	}
	s.kx = nil
}

// InitKeyServer completes the key exchange of the first suite of preference
// that the client offers, and returns the server's exchange key and the
// suite, as the key exchange type, to reply with. It fails with
// ErrNoCommonSuite if the client offers none of them, and for offers that
// hold a suite twice, or more than maxOffers, which no client sends. Offers
// of suites that this router does not know are skipped, as a newer router
// may offer them. The offers are only as authentic as the message that
// carries them, which must be signed, so that no one can strip the preferred
// suites from them. It already uses the exchange to finalize the encryption
// keys. It does not touch a key exchange that this router started as client,
// unlike InitKeyServerDeferred.
// Call InitCleanup() when done with key setup.
func (s *EncryptionSession) InitKeyServer(offers []KeyShare, preference []string) (returnKxKey []byte, returnKxType string, err error) {
	return s.initKeyServer(offers, preference, nil, true)
}

// InitKeyServerDeferred is InitKeyServer, but keeps the ciphers that the
// session has, so that a server keeps the keys that the client has until the
// client showed that it completed the exchange: the session seals with the new
// ciphers only once InitKeyServerInstall is called, a frame from the client
// opens under them, or the client names them in the next deferred exchange, see
// clientKeysID below. Until then it opens frames under either. So the two
// routers share keys whether the client completes the exchange or gives it up,
// also when the server never learns which, as when the handshake fails at its
// last message.
//
// clientKeysID is what KeysID of the client's session returned for the offers,
// or empty if the client sent none. If it names the ciphers of the deferred
// exchange before this one, the client completed that one and gave up the keys
// from before it for them, although this router did not learn it: they become
// the session's then, before the new ciphers take their place as the ones to
// confirm. The client holds either these or the new ones after this exchange, so
// the session keeps both. Any other ID changes nothing, whatever its size, and
// what this method returns does not show whether it did, so that no one learns
// from the server's answer which keys it has. A known limit: with ciphers to
// confirm, it takes some microseconds longer, whether or not the ID names them. A
// relay that times many dials may see from that, at most, that an exchange of
// the two before was not confirmed. The offers must be the newest that
// this router got from the client: with older ones, the session would keep keys
// that the client gave up.
//
// It drops the key exchanges that this router started as client, so that they
// fail to complete: completing one would burn the new ciphers, which the client
// may have by then. If the client of this one did the same with an exchange that
// it completed as server, as a relay between two routers that both dial it can
// arrange, each router would have the keys of another exchange.
//
// A key exchange that completes in between, as a hello's, replaces the new
// ciphers, so that InitKeyServerInstall fails. A second deferred one takes
// their place, so that InitKeyServerInstall then installs its ciphers: the
// caller must not run two at a time.
func (s *EncryptionSession) InitKeyServerDeferred(offers []KeyShare, preference []string, clientKeysID []byte) (returnKxKey []byte, returnKxType string, err error) {
	return s.initKeyServer(offers, preference, clientKeysID, false)
}

// InitKeyServerInstall makes the ciphers of the key exchange that
// InitKeyServerDeferred completed the session's, and burns the ones they
// replace, unless a frame from the client did so already. It fails if no such
// key exchange is kept, as after InitCleanup.
func (s *EncryptionSession) InitKeyServerInstall() error {
	s.lock.Lock()
	defer s.lock.Unlock()

	if s.kxDeferred == nil {
		return errors.New("no deferred key exchange")
	}
	if s.unconfirmed == s.kxDeferred {
		s.setKeys(s.kxDeferred)
	}
	s.kxDeferred = nil
	return nil
}

// initKeyServer is InitKeyServer, which makes the ciphers the session's only if
// install is true, and uses clientKeysID only if it is not; see
// InitKeyServerDeferred.
func (s *EncryptionSession) initKeyServer(offers []KeyShare, preference []string, clientKeysID []byte, install bool) (returnKxKey []byte, returnKxType string, err error) {
	s.lock.Lock()
	defer s.lock.Unlock()

	if s.burned {
		return nil, "", errSessionBurned
	}
	offer, err := chooseOffer(offers, preference)
	if err != nil {
		return nil, "", err
	}
	suite := offer.Type
	kxKey := offer.Key
	cropSuite, ok := m.GetSuite(suite)
	if !ok {
		return nil, "", fmt.Errorf("kx type %q not supported", suite)
	}

	// Respond to the client's key exchange. crop.NewKeyExchangeResponder
	// makes the responder, with ErrNotAllowed as NewKeyExchange. MakeKeys
	// checks the client's exchange key, which comes from the peer, and fails
	// with ErrInvalidFormat for one that is malformed or unsafe, such as a
	// low-order point, and with ErrZeroKey for a hybrid one whose ML-KEM part
	// is all zeros; it succeeds once. ExchangeMsg is then the reply: a
	// public key, or for a KEM its ciphertext. A key exchange authenticates
	// no one: the signed frames that carry the offers and the reply, which
	// name both routers, do; the peering handshake and hellos take no others.
	// The responder is burned on return; the key maker here if ExchangeMsg
	// fails, else by setKeyMaker, InitCleanup or Burn.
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
	keys, err := s.makeKeys(suite, framesPurpose)
	if err != nil {
		return nil, "", fmt.Errorf("finalize keys: %w", err)
	}
	if !install {
		s.dropClientKeyExchange()
		if s.unconfirmed != nil && s.unconfirmed.prio.keys.hasID(clientKeysID, offers) {
			s.setKeys(s.unconfirmed)
		}
		s.unconfirmed.burn()
		s.unconfirmed, s.kxDeferred = keys, keys
		return reply, suite, nil
	}
	s.setKeys(keys)
	return reply, suite, nil
}

// maxOffers is the most key exchanges that a server takes in one offer: a
// router offers each suite once, and routers support far fewer suites.
const maxOffers = 16

// chooseOffer returns the offer of the first suite of preference that offers
// holds. It fails for more than maxOffers offers, so that a peer cannot make
// it build a map of thousands, for offers that hold a suite twice, and with
// ErrNoCommonSuite if they hold none of preference. Decoding the offers is
// bounded by the size of the message only, as for the other arrays that
// routers send.
func chooseOffer(offers []KeyShare, preference []string) (KeyShare, error) {
	if len(offers) > maxOffers {
		return KeyShare{}, fmt.Errorf("%d key exchanges offered, at most %d taken", len(offers), maxOffers)
	}
	offered := make(map[string]KeyShare, len(offers))
	for _, offer := range offers {
		if _, ok := offered[offer.Type]; ok {
			return KeyShare{}, fmt.Errorf("kx type %q offered twice", offer.Type)
		}
		offered[offer.Type] = offer
	}
	for _, suite := range preference {
		if offer, ok := offered[suite]; ok {
			return offer, nil
		}
	}
	return KeyShare{}, fmt.Errorf("%w: offered %d suites", ErrNoCommonSuite, len(offers))
}

// InitKeyClientComplete takes the exchange key of the server to finalize the
// encryption keys. The key exchange type must be the suite of one of the key
// exchanges that the client offered, so that the server can only choose among
// the client's suites.
// Call InitCleanup() when done with key setup.
func (s *EncryptionSession) InitKeyClientComplete(kxKey []byte, kxType string) error {
	s.lock.Lock()
	defer s.lock.Unlock()

	if s.kx == nil {
		return errors.New("key exchange not started")
	}
	kx := s.kx[kxType]
	if kx == nil {
		return fmt.Errorf("server replied with kx type %q, which the client did not offer", kxType)
	}
	cropSuite, _ := m.GetSuite(kxType) // Checked by InitKeyClientStart.

	// Complete the key exchange. The key exchanges are single-use: burn all
	// either way, so that a later reply cannot change the keys.
	// crop.KeyExchange.MakeKeys(reply, kmType) (KeyMaker, error) fails with
	// ErrInvalidFormat for a reply of the wrong size or with an unsafe curve
	// point, such as one of low order. A KEM does not detect a changed
	// ciphertext, but makes other keys from it: the signature of the frame that
	// carries the reply shows the change.
	keyMaker, err := kx.MakeKeys(kxKey, cropSuite.KeyMakerType())
	s.dropClientKeyExchange()
	if err != nil {
		return fmt.Errorf("complete key exchange: %w", err)
	}
	s.setKeyMaker(keyMaker)

	// Make the ciphers from the key maker.
	err = s.initFinalize(kxType, framesPurpose)
	if err != nil {
		return fmt.Errorf("finalize keys: %w", err)
	}
	return nil
}

// setKeyMaker sets the key maker of a completed key exchange, or none, and
// burns the one before, also a deferred one, whose ciphers stay.
func (s *EncryptionSession) setKeyMaker(keyMaker crop.KeyMaker) {
	// crop.KeyMaker.Burn clears the key material, and later derivations
	// fail with ErrBurned.
	if s.kxKeyMaker != nil {
		s.kxKeyMaker.Burn()
	}
	s.kxKeyMaker = keyMaker
	s.kxDeferred = nil
}

// initFinalize makes the session ciphers of the purpose from the key maker of
// the completed key exchange, and burns the ones they replace; see makeKeys.
func (s *EncryptionSession) initFinalize(suite, purpose string) error {
	keys, err := s.makeKeys(suite, purpose)
	if err != nil {
		return err
	}
	s.setKeys(keys)
	return nil
}

// makeKeys makes the session ciphers of the purpose from the key maker of the
// completed key exchange. Their key contexts name the suite, the purpose and
// the class, and their parties are the two routers, so that every suite,
// purpose, class and pair of routers gets keys of its own. A purpose that the
// key maker made ciphers for already fails with crop.ErrCannotReuse, as a
// second cipher with the same keys would reuse their nonces. The keys of every
// purpose get the secret of an ID, although only those of end-to-end frames are
// named; see KeysID.
func (s *EncryptionSession) makeKeys(suite, purpose string) (*sessionKeys, error) {
	if s.kxKeyMaker == nil {
		return nil, errors.New("no key exchange keys")
	}
	cropSuite, ok := m.GetSuite(suite)
	if !ok {
		return nil, fmt.Errorf("suite %q not supported", suite)
	}

	// crop.KeyMaker.DeriveKey derives keys for each context and party that are
	// independent of each other, and those of the ciphers have other contexts.
	// crop does not refuse to derive a key again that only DeriveKey made:
	// crop.NewSessionCipher, for the first cipher below, refuses a purpose that
	// has ciphers already.
	idSecret, err := s.kxKeyMaker.DeriveKey("mycoria "+suite+" session - "+purpose+" - "+keysIDClass, "", keysIDSecret)
	if err != nil {
		return nil, fmt.Errorf("make secret of keys ID: %w", err)
	}
	// crop.NewKeyMaker keeps the secret itself, without a copy, and Burn clears
	// it. It takes 16 bytes or more for BLAKE3, and 32 for HKDF-SHA512.
	idKeys, err := crop.NewKeyMaker(cropSuite.KeyMakerType(), idSecret)
	if err != nil {
		clear(idSecret)
		return nil, fmt.Errorf("make key maker of keys ID: %w", err)
	}
	// A cipher made before an error is burned, so that no keys of a failed
	// setup stay.
	keys := &keyState{idKeys: idKeys}
	prio, err := s.newSessionClass(cropSuite.CipherType(), suite, purpose, prioClass, keys)
	if err != nil {
		idKeys.Burn()
		return nil, err
	}
	regular, err := s.newSessionClass(cropSuite.CipherType(), suite, purpose, regularClass, keys)
	if err != nil {
		prio.cipher.Burn()
		idKeys.Burn()
		return nil, err
	}
	return &sessionKeys{suite: suite, prio: prio, regular: regular, madeAt: time.Now()}, nil
}

// setKeys makes keys the session's, and burns the ones they replace, and
// unconfirmed ones other than keys. The session's lock must be held.
func (s *EncryptionSession) setKeys(keys *sessionKeys) {
	if s.unconfirmed == keys {
		s.unconfirmed = nil
	}
	s.burnCiphers()
	s.prio, s.regular = keys.prio, keys.regular
	s.suite = keys.suite
}

// confirm makes keys, under which a frame from the router opened, the
// session's, if they are still the unconfirmed ones: the router seals such a
// frame only once it completed the key exchange, which burned its keys from
// before.
func (s *EncryptionSession) confirm(keys *sessionKeys) {
	s.lock.Lock()
	defer s.lock.Unlock()

	if s.unconfirmed == keys {
		s.setKeys(keys)
	}
}

// dropUnconfirmed drops keys, if they are still the unconfirmed ones, after a
// frame opened under the session's keys, if that is later than
// unconfirmedKeysTime after they were made: the router did not complete their
// key exchange then, and trying them would only cost time. A known limit: a
// relay that held back a frame that the router sealed before it completed the
// exchange can have the keys dropped with it, if no frame under them arrived
// by then. The routers are then on different keys until those that do not open
// are replaced; the relay could cut them off by dropping their frames, too.
func (s *EncryptionSession) dropUnconfirmed(keys *sessionKeys) {
	if time.Since(keys.madeAt) <= unconfirmedKeysTime {
		return
	}
	s.lock.Lock()
	defer s.lock.Unlock()

	if s.unconfirmed == keys {
		keys.burn()
		s.unconfirmed, s.kxDeferred = nil, nil
	}
}

// newSessionClass makes the session cipher of a class of frames. It accepts
// messages up to 64 sequence numbers out of order, as frames take different
// paths through the network.
func (s *EncryptionSession) newSessionClass(ct crop.CipherType, suite, purpose, class string, keys *keyState) (*sessionClass, error) {
	// crop.NewSessionCipher(ct, km, keyContext, local, remote, strict)
	// derives the cipher's keys from the key maker: it seals with those of
	// local and opens with those of remote, which the other router passes
	// swapped. The parties are the routers' addresses, which commit to their
	// keys, and must differ. The key context joins fixed names only, of
	// suites that m.GetSuite knows and of constant purposes and classes, so
	// the concatenation is unambiguous. It takes only crop's key makers, and
	// refuses a second cipher on the same keys with ErrCannotReuse, so each
	// purpose and class needs a context of its own. That error quotes the
	// context and a party, which hold no secret. Not strict: it opens frames
	// up to 64 out of order, as they take different paths.
	keyContext := "mycoria " + suite + " session - " + purpose + " - " + class
	c, err := crop.NewSessionCipher(ct, s.kxKeyMaker, keyContext, s.local, s.remote, false)
	if err != nil {
		return nil, fmt.Errorf("make %s cipher: %w", class, err)
	}
	return &sessionClass{
		cipher:  c,
		recv:    receiveTracker{received: fullReceived},
		keys:    keys,
		traffic: class == regularClass,
	}, nil
}

// burn burns the ciphers, so that the keys they hold are cleared once nothing
// seals or opens with them any more, and the secret of their ID. It accepts nil.
func (k *sessionKeys) burn() {
	if k == nil {
		return
	}
	// crop.SessionCipher.Burn clears the chain keys, and crop.KeyMaker.Burn the
	// key material: whatever uses them later fails with ErrBurned.
	for _, class := range []*sessionClass{k.prio, k.regular} {
		if class != nil {
			class.cipher.Burn()
			class.keys.idKeys.Burn() // The classes share it: burning it twice is fine.
		}
	}
}

// burnCiphers burns the session ciphers, also the unconfirmed ones; see
// sessionKeys.burn.
func (s *EncryptionSession) burnCiphers() {
	(&sessionKeys{prio: s.prio, regular: s.regular}).burn()
	s.prio, s.regular = nil, nil
	s.unconfirmed.burn()
	s.unconfirmed = nil
}

// InitCleanup cleans up the exchange keys of the completed key exchange after
// the initial setup, so that no more sessions can be derived from them. The
// ciphers of a deferred one stay for the client to confirm; see
// InitKeyServerDeferred. It does not touch a key exchange that the client
// started and did not complete yet: a server key exchange with the same peer,
// which crossed it, must not cancel it here; InitKeyClientCancel does.
func (s *EncryptionSession) InitCleanup() {
	s.lock.Lock()
	defer s.lock.Unlock()

	s.setKeyMaker(nil)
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

	// Check if we have the keys. A deferred key exchange may be of another
	// suite than the session's ciphers.
	if s.suite == "" || s.kxKeyMaker == nil || s.kxDeferred != nil {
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
	s.setKeyMaker(nil)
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

// openingKeys returns the session cipher of the priority or the regular
// frames, or nil if the encryption is not set up, and the unconfirmed keys, or
// nil if there are none.
func (s *EncryptionSession) openingKeys(prio bool) (class *sessionClass, unconfirmed *sessionKeys) {
	s.lock.Lock()
	defer s.lock.Unlock()

	if prio {
		return s.prio, s.unconfirmed
	}
	return s.regular, s.unconfirmed
}

// Out returns the sealer of the priority or the regular frames to the router,
// with the acknowledgement and receive rate to put on them, from the frames of
// the class that the session opened: see receiveTracker.ack. The caller seals
// with the sealer and checks that it sealed in place, as the frame layouts
// need. It returns ErrEncryptionNotSetUp before a key exchange set up the
// ciphers.
func (s *EncryptionSession) Out(prio bool) (sealer Sealer, ack uint64, recvRate uint8, err error) {
	class := s.class(prio)
	if class == nil {
		return nil, 0, 0, ErrEncryptionNotSetUp
	}
	ack, recvRate = class.recv.ack()
	return class, ack, recvRate, nil
}

// Open authenticates and decrypts a sealed message from the router with the
// session cipher of the priority or the regular frames, and returns its
// plaintext: see crop.SessionCipher.Open for dst, sealed and additionalData.
// The cipher rejects every message that does not authenticate, and every
// sequence number it accepted before or that is more than 64 behind the
// highest. Only once a message authenticated does Open record its sequence
// number for the acknowledgements, so that a forged message changes none. It
// returns ErrEncryptionNotSetUp before a key exchange set up the ciphers.
//
// A message that fails to open under keys that never opened one counts
// against them: once keysFailFrames did over keysFailTime, Open fails with
// ErrKeysDoNotOpen, as the router then seals with other keys, such as those
// of a key exchange that crossed this one.
//
// After a deferred key exchange, a message that does not open under the
// session's keys may open under the unconfirmed ones, which then become the
// session's; see InitKeyServerDeferred. If the session has no keys but
// unconfirmed ones, a message that they do not open fails with
// ErrEncryptionNotSetUp, as the router may have given up the exchange and seal
// with keys that this session never had.
func (s *EncryptionSession) Open(prio bool, dst, sealed, additionalData []byte) ([]byte, error) {
	plaintext, _, err := s.open(prio, dst, sealed, additionalData)
	return plaintext, err
}

// OpenAcked is Open for a message that carries the router's acknowledgement
// of the class's frames, ack, and its receive rate, recvRate, which must be
// authenticated with the message, as part of additionalData. Once the message opened, it records the ack and
// returns whether the highest one lags more than ackLagLimit, half a crop key
// period, behind the highest sequence number sealed in the class: close to
// where the router can no longer open them, as a receiver that missed a whole
// key period of frames in a row, as through a one-way outage, never opens
// again. It compares the highest ack, as a frame that opens late, up to 64
// behind, carries an older one. It takes the ack only from a message that
// opened, so that no one but the router can make the session give up its keys
// through an ack, and records it with the cipher that opened the message, so
// that an ack never counts for the keys of a key exchange that replaced them
// meanwhile, whose numbers start again. The highest ack of the regular frames
// and the receive rate with it make up the session's Quality.
func (s *EncryptionSession) OpenAcked(prio bool, dst, sealed, additionalData []byte, ack uint64, recvRate uint8) (plaintext []byte, ackBehind bool, err error) {
	plaintext, class, err := s.open(prio, dst, sealed, additionalData)
	if err != nil {
		return nil, false, err
	}
	raiseTo(&class.acked, ack)
	acked, sealedSeq := class.acked.Load(), class.sealed.Load()
	if class.traffic && ack != 0 && ack == acked {
		class.quality.frameAcked(ack, recvRate)
	}
	return plaintext, sealedSeq > acked && sealedSeq-acked > ackLagLimit, nil
}

// open is Open, and returns the class whose cipher opened the message.
func (s *EncryptionSession) open(prio bool, dst, sealed, additionalData []byte) ([]byte, *sessionClass, error) {
	// crop.SessionCipher.Open authenticates the message before it records its
	// sequence number, accepts each number once and up to 64 behind the
	// highest, and fails with ErrDecryptionFailed for every message that it
	// rejects, after which it may have overwritten the bytes past dst: in
	// place, those of the message. It counts no rejections: keys.failed counts
	// those of keys that never opened one.
	class, unconfirmed := s.openingKeys(prio)
	plaintext, seq, err := []byte(nil), uint64(0), ErrEncryptionNotSetUp
	switch {
	case class != nil && unconfirmed != nil:
		// A cipher clears a message that it fails to open in place: keep a
		// copy for the unconfirmed keys.
		kept := bytes.Clone(sealed)
		plaintext, seq, err = class.cipher.Open(dst, sealed, additionalData)
		if err == nil {
			s.dropUnconfirmed(unconfirmed)
			break
		}
		copy(sealed, kept)
	case class != nil:
		plaintext, seq, err = class.cipher.Open(dst, sealed, additionalData)
	}
	if err != nil && unconfirmed != nil {
		newClass := unconfirmed.class(prio)
		newPlaintext, newSeq, newErr := newClass.cipher.Open(dst, sealed, additionalData)
		if newErr == nil {
			s.confirm(unconfirmed)
			class, plaintext, seq, err = newClass, newPlaintext, newSeq, nil
		}
	}
	if err != nil {
		if class != nil && class.keys.failed(time.Now()) {
			return nil, nil, fmt.Errorf("%w: %w", ErrKeysDoNotOpen, err)
		}
		return nil, nil, err
	}
	if !class.keys.opened.Load() {
		class.keys.opened.Store(true)
	}
	class.keys.unansweredSeal.Store(0)
	if class.traffic {
		startClock(&class.keys.unansweredTraffic)
	}
	class.recv.record(seq)
	return plaintext, class, nil
}

// AckDue reports whether the keys opened a regular frame, such as of traffic,
// at least ackAfter before now, and sealed no frame since: the router then
// sends an ack, so that the other router learns that its frames open. now
// is to carry the monotonic clock reading of time.Now, as a ticker's time
// does; see clockReading. It reports false for a session without keys. It is
// safe for concurrent use.
func (s *EncryptionSession) AckDue(now time.Time) bool {
	keys := s.keyState()
	return keys != nil && since(&keys.unansweredTraffic, now) >= ackAfter
}

// Silent reports whether the keys sealed regular frames, such as of traffic,
// for at least silentAfter before now without opening a frame back: they
// then do not reach the router, as after it lost them in a restart, and are
// to be dropped, so that the next frame sets up new ones. A router that opens
// the frames acks them after ackAfter; see AckDue. now is to carry the
// monotonic clock reading of time.Now; see clockReading. It reports false
// for a session without keys. It is safe for concurrent use.
func (s *EncryptionSession) Silent(now time.Time) bool {
	keys := s.keyState()
	return keys != nil && since(&keys.unansweredSeal, now) >= silentAfter
}

// keyState returns the state of the session's keys, or nil before a key
// exchange set them up and after Burn.
func (s *EncryptionSession) keyState() *keyState {
	if s == nil {
		return nil
	}
	s.lock.Lock()
	defer s.lock.Unlock()

	if s.regular == nil {
		return nil
	}
	return s.regular.keys
}

// clockStart is when the process started, which clockReading counts from.
var clockStart = time.Now()

// clockReading returns t as nanoseconds since clockStart, by the monotonic
// clock, so that steps of the wall clock do not move it. t is to carry the
// monotonic reading of time.Now: of a time without it, such as one that
// time.Unix made or Round(0) stripped, the reading is off by every step of
// the wall clock and, where the monotonic clock stops during suspend, every
// suspend since clockStart. Zero means none: a time at clockStart itself
// reads as 1 ns later.
func clockReading(t time.Time) int64 {
	reading := int64(t.Sub(clockStart))
	if reading == 0 {
		return 1
	}
	return reading
}

// startClock sets clock to the reading of now if it is zero. It reads the
// time only then, not for every frame, and allocates nothing, as two-way
// traffic starts a clock for about every frame.
func startClock(clock *atomic.Int64) {
	if clock.Load() == 0 {
		clock.CompareAndSwap(0, clockReading(time.Now()))
	}
}

// since returns how long before now the reading in clock is, or zero if
// clock is zero.
func since(clock *atomic.Int64, now time.Time) time.Duration {
	reading := clock.Load()
	if reading == 0 {
		return 0
	}
	return time.Duration(clockReading(now) - reading)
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

// SetUnanswered makes the session's keys take traffic as when they opened
// the first regular frame since they last sealed one, and seal as when they
// sealed the first regular frame since they last opened one; a zero time
// sets none. See AckDue and Silent.
func (h *EncryptionSessionTestHelper) SetUnanswered(traffic, seal time.Time) {
	keys := h.keyState()
	if keys == nil {
		return
	}
	keys.unansweredTraffic.Store(readingOrZero(traffic))
	keys.unansweredSeal.Store(readingOrZero(seal))
}

// readingOrZero returns the clock reading of t, or zero for the zero time.
func readingOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return clockReading(t)
}

// SetHighestSealed makes the session take seq as the highest sequence number
// sealed in the class, as if it had sealed that many frames.
func (h *EncryptionSessionTestHelper) SetHighestSealed(prio bool, seq uint64) {
	if class := h.class(prio); class != nil {
		class.sealed.Store(seq)
	}
}

// WrapCipher replaces the session cipher of the class with what wrap returns
// for it, such as one that fails. Call it before the session is used.
func (h *EncryptionSessionTestHelper) WrapCipher(prio bool, wrap func(crop.SessionCipher) crop.SessionCipher) {
	if class := h.class(prio); class != nil {
		class.cipher = wrap(class.cipher)
	}
}

// BackdateOpenFailures moves the first frame that failed to open under the
// session's keys back by d.
func (h *EncryptionSessionTestHelper) BackdateOpenFailures(d time.Duration) {
	class := h.class(false)
	if class == nil {
		return
	}
	class.keys.lock.Lock()
	defer class.keys.lock.Unlock()

	class.keys.firstFailure = class.keys.firstFailure.Add(-d)
}
