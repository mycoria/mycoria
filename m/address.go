package m

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"

	"github.com/tevino/abool"

	"github.com/mycoria/crop"
)

// Address cryptography: AddressDigestAlg derives addresses from keys, and
// AddressKeyToolID is the key pair type of LegacySuite's identities, of which
// GeneratePrivacyAddress and GenerateRoutableAddress make addresses; the
// variants whose names end in OfType make addresses of every suite's
// identity type, as `mycoria config generate --suite` does.
const (
	AddressDigestAlg = crop.BLAKE3
	AddressKeyToolID = crop.KeyPairTypeEd25519
)

// ClassicV1 addresses are made from Ed25519 key pairs, which crop's allow list
// leaves out by default, as Ed25519 is not post-quantum: allow it, so that
// every existing address keeps working.
func init() {
	// crop.AddAllowedAlgorithms adds to crop's allow list, which is
	// process-wide, and fails only for an algorithm that crop does not know:
	// for this constant, a failure is a programming error.
	err := crop.AddAllowedAlgorithms(AddressKeyToolID)
	if err != nil {
		panic(fmt.Sprintf("allow address key type: %s", err))
	}
}

// Errors.
var (
	ErrMaxTriesReached = errors.New("maximum tries to generate address reached")
)

// Address is an address with the associated private key.
type Address struct {
	PublicAddress `cbor:"-" json:"-" yaml:"-"` // Prevent serializing.

	// KeyPair is the address's private key pair, of the address's key pair
	// type, without signature options, which each use sets: see
	// SignWithContext.
	KeyPair crop.KeyPair `cbor:"-" json:"-" yaml:"-"` // Prevent serializing.
}

// SignWithContext signs the data with the address's private key and the
// signature context, which separates the uses of the key: a signature made
// for one context does not verify for another.
func (addr *Address) SignWithContext(data, context []byte) (sig []byte, err error) {
	// crop.WithSignatureOptions fails for a key pair that has options
	// already, which addr.KeyPair never has, and for a context over 255
	// bytes; crop.KeyPair.Sign then signs data as it is, bound to the
	// context.
	kp, err := crop.WithSignatureOptions(addr.KeyPair, crop.SignatureOptions{Context: context})
	if err != nil {
		return nil, fmt.Errorf("signature options: %w", err)
	}
	return kp.Sign(data)
}

// errUnsupportedKeyType is returned for a key pair type that is not the
// identity key pair type of a suite that routers support.
var errUnsupportedKeyType = errors.New("unsupported key type")

// PublicAddress is the public part of an address in a shareable form. Its
// PublicKey is in crop's encoding of the key pair type: the key of a public
// crop.StoredKey.
type PublicAddress struct {
	IP        netip.Addr       `cbor:"i,omitempty" json:"ip,omitzero"      yaml:"ip,omitempty"`
	Hash      crop.Hash        `cbor:"h,omitempty" json:"hash,omitempty"   yaml:"hash,omitempty"`
	Type      crop.KeyPairType `cbor:"t,omitempty" json:"type,omitempty"   yaml:"type,omitempty"`
	PublicKey []byte           `cbor:"k,omitempty" json:"key,omitempty"    yaml:"key,omitempty"`
	Easing    uint64           `cbor:"e,omitempty" json:"easing,omitempty" yaml:"easing,omitempty"`
}

// Key returns the address's public key as a crop key pair, which crop checks
// as it loads it: that the allow list allows the key pair type, and that the
// key is canonically encoded and, for Ed25519, not of small order, for which
// anyone can make signatures that verify. It fails for a key pair type that
// is not the identity key pair type of a suite that routers support. It does
// not check that the address's IP derives from the key: for the key of an
// address that is not yet verified, use VerifiedKey.
func (addr *PublicAddress) Key() (crop.KeyPair, error) {
	return loadPublicKey(addr.Type, addr.PublicKey)
}

// loadPublicKey loads the public key of the key pair type t; see Key.
func loadPublicKey(t crop.KeyPairType, key []byte) (crop.KeyPair, error) {
	// Check the type exactly, as crop matches type names without regard to
	// case, but the address derives from the type's name as it is.
	if _, ok := SuiteOfKeyPairType(t); !ok {
		return nil, errUnsupportedKeyType
	}
	// crop.NewStoredKey copies the key and checks nothing. crop.LoadKeyPair
	// loads any type that the allow list allows, hence the exact check above,
	// and checks the key's size, that it is canonically encoded, and that it
	// is none of the keys that crop knows anyone can forge signatures for, such
	// as a point of small order. Neither knows whose key it is.
	kp, err := crop.LoadKeyPair(crop.NewStoredKey(string(t), false, key))
	if err != nil {
		return nil, fmt.Errorf("load public key: %w", err)
	}
	return kp, nil
}

// VerifySigWithContext verifies the signature of the data with the address's
// public key and the signature context; see Key for what it checks of the
// key, and VerifyWithContext.
func (addr *PublicAddress) VerifySigWithContext(data, sig, context []byte) error {
	key, err := addr.Key()
	if err != nil {
		return err
	}
	return VerifyWithContext(key, data, sig, context)
}

// VerifyWithContext verifies the signature of the data with the public key
// and the signature context. The key must have no signature options.
func VerifyWithContext(key crop.KeyPair, data, sig, context []byte) error {
	// crop.WithSignatureOptions fails for a key that has options already;
	// callers pass keys loaded without. crop.KeyPair.Verify checks the
	// signature, but neither the key's type nor whose it is; that the key is
	// valid, crop.LoadKeyPair checked as loadPublicKey loaded it, and Verify
	// checks again only for an Ed25519 key made without loading. Unlike
	// frames, it accepts the high-s twin of an ECDSA signature, which its
	// uses allow: the private key check verifies a signature that it just
	// made, and nothing uses a hop attachment's signature as an identifier.
	// Only the next hop, before it signs over the attachment, or for the
	// outermost the peer that delivers it, could swap in the twin, and either
	// could as well not deliver the announcement.
	kp, err := crop.WithSignatureOptions(key, crop.SignatureOptions{Context: context})
	if err != nil {
		return fmt.Errorf("signature options: %w", err)
	}
	return kp.Verify(data, sig)
}

// GeneratePrivacyAddress generates a new privacy address with an Ed25519
// key.
func GeneratePrivacyAddress(ctx context.Context) (*Address, int, error) {
	return GeneratePrivacyAddressOfType(ctx, AddressKeyToolID)
}

// GeneratePrivacyAddressOfType generates a new privacy address with a key of
// the key pair type t, which must be the identity key pair type of a suite
// that routers support.
func GeneratePrivacyAddressOfType(ctx context.Context, t crop.KeyPairType) (*Address, int, error) {
	if _, ok := SuiteOfKeyPairType(t); !ok {
		return nil, 0, errUnsupportedKeyType
	}

	// With 9 bits to get right, there 512 possibilities
	// and we should need 256 tries on average.
	// Allow for 100 times of that.
	addr, n, err := generateAddressSingleCore(ctx, t, []netip.Prefix{PrivacyAddressPrefix}, nil, 25600, 0)
	if err != nil {
		return nil, 0, err
	}

	// Set metadata and return.
	return addr, n, nil
}

// GenerateRoutableAddress generates a new routable address within the given
// acceptable prefixes, with a key of the key pair type AddressKeyToolID; see
// GenerateRoutableAddressOfType.
func GenerateRoutableAddress(ctx context.Context, acceptablePrefixes, ignorePrefixes []netip.Prefix, maxEasing uint64) (*Address, int, error) {
	return GenerateRoutableAddressOfType(ctx, AddressKeyToolID, acceptablePrefixes, ignorePrefixes, maxEasing)
}

// GenerateRoutableAddressOfType generates a new routable address within the
// given acceptable prefixes, outside the ignored ones, with a key of the key
// pair type t, which must be the identity key pair type of a suite. It tries
// up to maxEasing easing values per key before it makes a new key, which
// makes generation faster, most of all for post-quantum key pair types,
// whose keys take long to make.
func GenerateRoutableAddressOfType(ctx context.Context, t crop.KeyPairType, acceptablePrefixes, ignorePrefixes []netip.Prefix, maxEasing uint64) (*Address, int, error) {
	if _, ok := SuiteOfKeyPairType(t); !ok {
		return nil, 0, errUnsupportedKeyType
	}

	var highestBits int
	for _, prefix := range acceptablePrefixes {
		prefixBits := prefix.Bits()
		if prefixBits > highestBits {
			highestBits = prefixBits
		}
	}

	// Use 100 times the average guessing tries as limit.
	maxTries := int(math.Pow(2, float64(highestBits))) / 2 * 100

	// Generate in the most adequate way.
	return generateAddressWithTries(ctx, t, acceptablePrefixes, ignorePrefixes, maxTries, maxEasing)
}

func generateAddressWithTries(ctx context.Context, t crop.KeyPairType, acceptablePrefixes, ignorePrefixes []netip.Prefix, tries int, maxEasing uint64) (*Address, int, error) {
	if tries < 10000 || runtime.NumCPU() < 2 {
		return generateAddressSingleCore(ctx, t, acceptablePrefixes, ignorePrefixes, tries, maxEasing)
	}
	return generateAddressMultiCore(ctx, t, acceptablePrefixes, ignorePrefixes, tries, maxEasing)
}

func generateAddressSingleCore(ctx context.Context, t crop.KeyPairType, acceptablePrefixes, ignorePrefixes []netip.Prefix, tries int, maxEasing uint64) (*Address, int, error) {
	for i := 1; i <= tries; i++ {
		addr, _, err := tryToGenerateAddress(t, acceptablePrefixes, ignorePrefixes, maxEasing)
		if err != nil {
			return nil, 0, err
		}
		if addr != nil {
			return addr, i, nil
		}
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
	}

	return nil, 0, ErrMaxTriesReached
}

func generateAddressMultiCore(ctx context.Context, t crop.KeyPairType, acceptablePrefixes, ignorePrefixes []netip.Prefix, tries int, maxEasing uint64) (*Address, int, error) {
	var wg sync.WaitGroup
	var failedTries atomic.Uint32

	// Use one worker per core.
	workers := runtime.NumCPU()
	if workers <= 0 {
		workers = 1
	}

	done := abool.New()
	result := make(chan *Address, 1)
	errs := make(chan error, 1)
	maxTriesPerWorker := tries / workers

	// Start workers
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			for i := 1; i <= maxTriesPerWorker; i++ {
				addr, _, err := tryToGenerateAddress(t, acceptablePrefixes, ignorePrefixes, maxEasing)
				// Report error.
				if err != nil {
					select {
					case errs <- err:
					default:
					}
					return
				}
				// Report found address.
				if addr != nil {
					done.Set()
					select {
					case result <- addr:
					default:
					}
					return
				}
				// Report when context was canceled.
				if ctx.Err() != nil {
					select {
					case errs <- ctx.Err():
					default:
					}
					return
				}

				// Report failed try, stop when done.
				failedTries.Add(1)
				if done.IsSet() {
					return
				}
			}
		}()
	}

	// Wait for workers to finish.
	wg.Wait()

	// Check result.
	select {
	case addr := <-result:
		return addr, int(failedTries.Load()) + 1, nil
	default:
		select {
		case err := <-errs:
			return nil, 0, err
		default:
			return nil, 0, ErrMaxTriesReached
		}
	}
}

func tryToGenerateAddress(t crop.KeyPairType, acceptablePrefixes, ignorePrefixes []netip.Prefix, maxEasing uint64) (*Address, uint64, error) {
	// Generate new key pair. crop.NewKeyPair(t) (KeyPair, error) draws the
	// key from crypto/rand, and fails with ErrNotAllowed for a type that the
	// allow list does not allow.
	keyPair, err := crop.NewKeyPair(t)
	if err != nil {
		return nil, 0, fmt.Errorf("generate key pair: %w", err)
	}
	pubKey, err := publicKeyData(keyPair)
	if err != nil {
		return nil, 0, err
	}

	// Prepare for hashing. crop.Hash.New returns nil for a hash that crop
	// does not know; AddressDigestAlg is a constant that it knows. The
	// hash.Hash's Write never fails, Reset starts over, and Sum appends the
	// digest.
	h := AddressDigestAlg.New()
	baseBuf, err := makeAddressDigestData(t, pubKey)
	if err != nil {
		return nil, 0, err
	}
	easingBuf := make([]byte, 8)
	digestBuf := make([]byte, 512/8)

	for easing := uint64(0); easing <= maxEasing; easing++ {
		// Make digest.
		h.Reset()
		_, _ = h.Write(baseBuf) // hash.Hash never returns an error on Write().
		if easing > 0 {
			PutUint64(easingBuf, easing)
			h.Write(easingBuf)
		}
		digestBuf = digestBuf[:0]
		digestBuf = h.Sum(digestBuf)

		// Make address from digest.
		generatedIP, err := digestToAddress(digestBuf)
		if err != nil {
			return nil, 0, err
		}

		// Skip if address is in internal scope.
		if InternalPrefix.Contains(generatedIP) {
			return nil, 0, nil
		}

		// Skip if range should be ignored.
		for _, ignore := range ignorePrefixes {
			if ignore.Contains(generatedIP) {
				return nil, 0, nil
			}
		}

		// Check if address matches of the acceptable prefixes.
		for _, prefix := range acceptablePrefixes {
			if prefix.Contains(generatedIP) {
				return &Address{
					PublicAddress: PublicAddress{
						IP:        generatedIP,
						Hash:      AddressDigestAlg,
						Type:      t,
						PublicKey: pubKey,
						Easing:    easing,
					},
					KeyPair: keyPair,
				}, easing + 1, nil
			}
		}
	}

	return nil, 0, nil
}

// VerifyAddressKey checks that the IP is derived from the public key, with the
// given hash, key type and easing. The values usually come from other nodes,
// before anything is authenticated, so it checks them before it hashes: the
// hash must be known, as crop's Hash.New returns nil for an unknown name, and
// the key pair type must be the identity key pair type of a suite that
// routers support. Once the IP matches, it loads the key through crop, which
// checks it (see PublicAddress.Key), so that an address of a key that cannot
// verify signatures, or that crop knows anyone can make them for, does not
// verify.
func VerifyAddressKey(ip netip.Addr, digestAlg crop.Hash, keyType crop.KeyPairType, pubKeyData []byte, easing uint64) error {
	_, err := verifyAddressKey(ip, digestAlg, keyType, pubKeyData, easing)
	return err
}

// verifyAddressKey is VerifyAddressKey, and returns the key that it loaded.
func verifyAddressKey(ip netip.Addr, digestAlg crop.Hash, keyType crop.KeyPairType, pubKeyData []byte, easing uint64) (crop.KeyPair, error) {
	// Check parameters.
	switch {
	case !ip.IsValid():
		return nil, errors.New("IP not specified")
	case digestAlg == "":
		return nil, errors.New("hash algorithm not specified")
	case !digestAlg.IsValid():
		return nil, errors.New("unknown hash algorithm")
	case keyType == "":
		return nil, errors.New("key type not specified")
	}
	if _, ok := SuiteOfKeyPairType(keyType); !ok {
		return nil, errUnsupportedKeyType
	}

	// Make comparison.
	digest, err := makeAddressDigest(digestAlg, keyType, pubKeyData, easing)
	if err != nil {
		return nil, err
	}
	if len(digest) < 16 {
		return nil, fmt.Errorf("digest has only %d/16 of required bytes", len(digest))
	}
	// subtle.ConstantTimeCompare returns 1 only for equal slices. The digest
	// and the IP are public: constant time is not needed, only harmless.
	if subtle.ConstantTimeCompare(digest[:16], ip.AsSlice()) != 1 {
		return nil, errors.New("address verification failed, key does not match address")
	}
	return loadPublicKey(keyType, pubKeyData)
}

// DigestToAddress derives an IP address from the given parameters.
func DigestToAddress(digestAlg crop.Hash, keyToolID crop.KeyPairType, pubKeyData []byte, easing uint64) (ip netip.Addr, err error) {
	digest, err := makeAddressDigest(digestAlg, keyToolID, pubKeyData, easing)
	if err != nil {
		return netip.Addr{}, err
	}
	return digestToAddress(digest)
}

func digestToAddress(digest []byte) (ip netip.Addr, err error) {
	// Digest to IP.
	if len(digest) < 16 {
		return netip.Addr{}, fmt.Errorf("digest has only %d/16 of required bytes", len(digest))
	}
	ip = netip.AddrFrom16([16]byte(digest[:16]))

	return ip, nil
}

func makeAddressDigest(digestAlg crop.Hash, keyToolID crop.KeyPairType, pubKeyData []byte, easing uint64) ([]byte, error) {
	// Create hasher. New returns nil for an unknown hash name.
	h := digestAlg.New()
	if h == nil {
		return nil, errors.New("unknown hash algorithm")
	}

	// Hash data.
	data, err := makeAddressDigestData(keyToolID, pubKeyData)
	if err != nil {
		return nil, err
	}
	_, _ = h.Write(data) // hash.Hash never returns an error on Write().

	// Hash easing, if used.
	if easing > 0 {
		easingBuf := make([]byte, 8)
		PutUint64(easingBuf, easing)
		_, _ = h.Write(easingBuf) // hash.Hash never returns an error on Write().
	}

	// Return result. Sum appends the digest to nil: a new slice.
	return h.Sum(nil), nil
}

func makeAddressDigestData(keyToolID crop.KeyPairType, pubKeyData []byte) ([]byte, error) {
	// Check sizes, so that the lengths fit their fields. Key types and keys
	// from other nodes can be of any size.
	keyToolData := []byte(keyToolID)
	if len(keyToolData) > 0xFF || len(pubKeyData) > 0xFFFF {
		return nil, errors.New("key type or key too long for an address")
	}

	// Create buf in the right size.
	buf := make([]byte, 4+len(keyToolID)+len(pubKeyData))

	// Metadata.
	buf[0] = 1                                   // Version
	buf[1] = uint8(len(keyToolData))             // Key Type Length
	PutUint16(buf[2:4], uint16(len(pubKeyData))) // Public Key Length

	// Data.
	if copy(buf[4:], keyToolData) != len(keyToolData) {
		panic("buf too small")
	}
	if copy(buf[4+len(keyToolData):], pubKeyData) != len(pubKeyData) {
		panic("buf too small")
	}

	return buf, nil
}

// AddressStorage is an address in a storable format. Its yaml tags use
// omitempty, which is omitzero for these fields: the YAML library panics on
// omitzero.
type AddressStorage struct {
	IP         string           `json:"ip,omitzero"      yaml:"ip,omitempty"`
	Hash       crop.Hash        `json:"hash,omitzero"    yaml:"hash,omitempty"`
	Type       crop.KeyPairType `json:"type,omitzero"    yaml:"type,omitempty"`
	PublicKey  string           `json:"public,omitzero"  yaml:"public,omitempty"`
	PrivateKey string           `json:"private,omitzero" yaml:"private,omitempty"`
	Easing     uint64           `json:"easing,omitzero"  yaml:"easing,omitempty"`
}

// Store returns the address in a storable format, with the private key in
// crop's encoding of the key pair type: for Ed25519, Go's 64-byte private key.
func (addr *Address) Store() (AddressStorage, error) {
	if addr.KeyPair == nil {
		return AddressStorage{}, errors.New("address has no key pair")
	}
	// crop.KeyPair.Export returns a stored key with a copy of the private
	// key, or of the public key if the pair holds no other, and fails with
	// ErrBurned after Burn. StoredKey.Key returns another copy, and Burn
	// clears the stored key's own: neither touches the key pair.
	stored, err := addr.KeyPair.Export()
	if err != nil {
		return AddressStorage{}, fmt.Errorf("export private key: %w", err)
	}
	defer stored.Burn()
	if !stored.IsPrivate {
		return AddressStorage{}, errors.New("address has no private key")
	}
	privKey := stored.Key()
	defer clear(privKey)
	return AddressStorage{
		IP:         addr.IP.String(),
		Hash:       addr.Hash,
		Type:       addr.Type,
		PublicKey:  hex.EncodeToString(addr.PublicKey),
		PrivateKey: hex.EncodeToString(privKey),
		Easing:     addr.Easing,
	}, nil
}

// AddressFromStorage loads and verifies an address from storage.
func AddressFromStorage(s AddressStorage) (*Address, error) {
	ip, err := netip.ParseAddr(s.IP)
	if err != nil {
		return nil, fmt.Errorf("failed to parse IP: %w", err)
	}
	pubKey, err := hex.DecodeString(s.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to parse public key: %w", err)
	}
	privKey, err := hex.DecodeString(s.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to parse private key: %w", err)
	}

	keyPair, err := loadPrivateKey(s.Type, privKey)
	clear(privKey)
	if err != nil {
		return nil, err
	}

	addr := &Address{
		PublicAddress: PublicAddress{
			IP:        ip,
			Hash:      s.Hash,
			Type:      s.Type,
			PublicKey: pubKey,
			Easing:    s.Easing,
		},
		KeyPair: keyPair,
	}
	// crop.Hash.IsValid reports whether crop knows the stored hash name, also
	// one from before crop v0.4.0, so that hashing with it cannot panic.
	if !addr.Hash.IsValid() {
		return nil, errors.New("invalid address hash algorithm")
	}
	if err := addr.VerifyAddress(); err != nil {
		return nil, err
	}
	if err := addr.verifyPrivateKey(); err != nil {
		return nil, err
	}
	return addr, nil
}

// PublicAddressFromKeyPair loads and verifies a public address from a key pair and custom data.
func PublicAddressFromKeyPair(keyPair crop.KeyPair, ip netip.Addr, hash crop.Hash, easing uint64) (*PublicAddress, error) {
	pubKey, err := publicKeyData(keyPair)
	if err != nil {
		return nil, err
	}

	// Create and check address. crop.KeyPair.Type is the key pair's type,
	// and crop.Hash.IsValid whether crop knows the hash name.
	addr := &PublicAddress{
		IP:        ip,
		Hash:      hash,
		Type:      keyPair.Type(),
		PublicKey: pubKey,
		Easing:    easing,
	}
	if !addr.Hash.IsValid() {
		return nil, errors.New("invalid address hash algorithm")
	}
	if err := addr.VerifyAddress(); err != nil {
		return nil, err
	}
	return addr, nil
}

// AddressFromKeyPair loads and verifies an address from a key pair and custom
// data. It copies the private key, so that the address does not share the
// key pair's options.
func AddressFromKeyPair(keyPair crop.KeyPair, ip netip.Addr, hash crop.Hash, easing uint64) (*Address, error) {
	pubKey, err := publicKeyData(keyPair)
	if err != nil {
		return nil, err
	}
	// crop.KeyPair.Export returns a stored key with a copy of the key,
	// without the pair's signature options, StoredKey.Key another copy, and
	// Burn clears the stored key's own. crop.KeyPair.Type is the key pair's
	// type, and crop.Hash.IsValid below reports whether crop knows the hash
	// name.
	stored, err := keyPair.Export()
	if err != nil {
		return nil, fmt.Errorf("export private key: %w", err)
	}
	if !stored.IsPrivate {
		return nil, errors.New("key pair has no private key")
	}
	privKey := stored.Key()
	stored.Burn()
	ownKeyPair, err := loadPrivateKey(keyPair.Type(), privKey)
	clear(privKey)
	if err != nil {
		return nil, err
	}

	// Create and check address.
	addr := &Address{
		PublicAddress: PublicAddress{
			IP:        ip,
			Hash:      hash,
			Type:      keyPair.Type(),
			PublicKey: pubKey,
			Easing:    easing,
		},
		KeyPair: ownKeyPair,
	}
	if !addr.Hash.IsValid() {
		return nil, errors.New("invalid address hash algorithm")
	}
	if err := addr.VerifyAddress(); err != nil {
		return nil, err
	}
	if err := addr.verifyPrivateKey(); err != nil {
		return nil, err
	}
	return addr, nil
}

// VerifyAddress checks that the address is a mycoria IP that derives from its
// key, as VerifiedKey does, without returning the key.
func (addr *PublicAddress) VerifyAddress() error {
	_, err := addr.VerifiedKey()
	return err
}

// VerifiedKey verifies the address as VerifyAddress does, and returns its
// key, which the check loads, so that a caller that verifies signatures with
// the key does not load it again.
func (addr *PublicAddress) VerifiedKey() (crop.KeyPair, error) {
	// Check if the address is in the base prefix.
	if !BaseNetPrefix.Contains(addr.IP) {
		return nil, errors.New("invalid ip address")
	}

	return verifyAddressKey(addr.IP, addr.Hash, addr.Type, addr.PublicKey, addr.Easing)
}

var (
	privateKeyVerificationData    = []byte("The quick brown fox jumps over the lazy dog. ")
	privateKeyVerificationContext = []byte("mycoria private key check")
)

// verifyPrivateKey checks that the address's private key is of its key pair
// type and belongs to its public key, and that a signature of it verifies
// with the public key.
func (addr *Address) verifyPrivateKey() error {
	// crop.KeyPair.Type is the key pair's type, compared exactly, as the
	// address derives from the type's name.
	if addr.KeyPair == nil || addr.KeyPair.Type() != addr.Type {
		return errors.New("private key is not of the address's key pair type")
	}
	pubKey, err := publicKeyData(addr.KeyPair)
	if err != nil {
		return err
	}
	if !bytes.Equal(pubKey, addr.PublicKey) {
		return errors.New("private and public key do not fit together: public keys do not match")
	}
	sig, err := addr.SignWithContext(privateKeyVerificationData, privateKeyVerificationContext)
	if err != nil {
		return fmt.Errorf("private and public key do not fit together: sign: %w", err)
	}
	err = addr.VerifySigWithContext(privateKeyVerificationData, sig, privateKeyVerificationContext)
	if err != nil {
		return fmt.Errorf("private and public key do not fit together: verify: %w", err)
	}
	return nil
}

// loadPrivateKey loads the private key of the key pair type t, in crop's
// encoding, which crop checks for consistency as it loads it.
func loadPrivateKey(t crop.KeyPairType, key []byte) (crop.KeyPair, error) {
	if _, ok := SuiteOfKeyPairType(t); !ok {
		return nil, errUnsupportedKeyType
	}
	// crop.NewStoredKey copies the key, and Burn clears that copy; the caller
	// clears its own. crop.LoadKeyPair copies the key too, and checks its
	// size, that it is not all zeros, and for Ed25519 that the public key
	// that it holds belongs to its seed. A composite private key holds no
	// public key: crop derives it. That the key belongs to the address,
	// verifyPrivateKey checks.
	stored := crop.NewStoredKey(string(t), true, key)
	defer stored.Burn()
	kp, err := crop.LoadKeyPair(stored)
	if err != nil {
		return nil, fmt.Errorf("load private key: %w", err)
	}
	return kp, nil
}

// publicKeyData returns a copy of the key pair's public key, in crop's
// encoding of its type.
func publicKeyData(kp crop.KeyPair) ([]byte, error) {
	if kp == nil {
		return nil, errors.New("no key pair")
	}
	// crop.KeyPair.ToPublic returns a key pair without the private key, and
	// Export a stored key with a copy of the public key. StoredKey.Key
	// returns another copy, which the caller owns.
	stored, err := kp.ToPublic().Export()
	if err != nil {
		return nil, fmt.Errorf("export public key: %w", err)
	}
	return stored.Key(), nil
}
