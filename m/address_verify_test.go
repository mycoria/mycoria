package m

import (
	"bytes"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/mycoria/crop"
)

// TestVerifyAddressKeyRejects checks that VerifyAddressKey rejects the address
// fields that other nodes can send: a hash that crop does not know, on which
// hashing panics; a key type that is not a suite's identity key pair type,
// also one that differs only in case, which crop would load, or one too long
// for the digest's length field; a key that crop does not load for its type,
// one of the wrong size or of another type; and an Ed25519 key of small
// order, for which anyone can make signatures that verify. Where an address
// can be derived from the fields, the test derives it, so that only these
// checks can reject it, not a digest that does not match.
func TestVerifyAddressKeyRejects(t *testing.T) {
	t.Parallel()

	addr, _, err := GeneratePrivacyAddress(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	key := addr.PublicKey

	tests := []struct {
		name    string
		hash    crop.Hash
		keyType crop.KeyPairType
		key     []byte
	}{
		{name: "unknown hash", hash: "unknown", keyType: addr.Type, key: key},
		{name: "other key type", hash: addr.Hash, keyType: crop.KeyPairTypeMLDSA65Ed25519, key: key},
		{name: "unsupported key type", hash: addr.Hash, keyType: "X25519", key: key},
		{name: "key type in lower case", hash: addr.Hash, keyType: "ed25519", key: key},
		{name: "small-order key", hash: addr.Hash, keyType: addr.Type, key: smallOrderKey},
		{name: "key type too long", hash: addr.Hash, keyType: crop.KeyPairType(strings.Repeat("a", 300)), key: key},
		{name: "short key", hash: addr.Hash, keyType: addr.Type, key: key[:31]},
		{name: "long key", hash: addr.Hash, keyType: addr.Type, key: append(bytes.Clone(key), 0)},
		{name: "key too long for the digest", hash: addr.Hash, keyType: addr.Type, key: make([]byte, 0x10000)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ip, err := DigestToAddress(tt.hash, tt.keyType, tt.key, addr.Easing)
			if err != nil {
				ip = addr.IP
			}
			err = VerifyAddressKey(ip, tt.hash, tt.keyType, tt.key, addr.Easing)
			if err == nil {
				t.Fatal("address verified")
			}
		})
	}

	err = VerifyAddressKey(addr.IP, addr.Hash, addr.Type, key, addr.Easing)
	if err != nil {
		t.Fatalf("valid address rejected: %s", err)
	}
	_, err = DigestToAddress("unknown", addr.Type, key, 0)
	if err == nil {
		t.Fatal("digest made with an unknown hash")
	}
}

// smallOrderKey is the Ed25519 public key of the identity point, of small
// order: the signature of the base point and a scalar of one verifies for
// every message under it with Go's ed25519 package.
var smallOrderKey = append([]byte{1}, make([]byte, 31)...)

// TestVerifySigRejectsKeys checks that signature verification fails, instead
// of panicking or verifying, for a public key that crop does not load: one of
// the wrong size, and one of small order, under which a signature that anyone
// can make verifies with Go's ed25519 package; and for a key type that is not
// a suite's identity key pair type, also one that differs only in case,
// which crop would load.
func TestVerifySigRejectsKeys(t *testing.T) {
	t.Parallel()

	addr, _, err := GeneratePrivacyAddress(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("data")
	sig, err := addr.SignWithContext(data, []byte("context"))
	if err != nil {
		t.Fatal(err)
	}
	// R is the base point, S is one.
	universal := append([]byte{0x58}, bytes.Repeat([]byte{0x66}, 31)...)
	universal = append(universal, append([]byte{1}, make([]byte, 31)...)...)

	for _, tt := range []struct {
		name    string
		keyType crop.KeyPairType
		key     []byte
		sig     []byte
	}{
		{name: "short key", keyType: addr.Type, key: addr.PublicKey[:31], sig: sig},
		{name: "small-order key", keyType: addr.Type, key: smallOrderKey, sig: universal},
		{name: "key type in lower case", keyType: "ed25519", key: addr.PublicKey, sig: sig},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			pub := addr.PublicAddress
			pub.Type = tt.keyType
			pub.PublicKey = tt.key
			if pub.VerifySigWithContext(data, tt.sig, []byte("context")) == nil {
				t.Fatal("signature verified")
			}
		})
	}
}

// TestAddressKeyTypes checks that a privacy and a routable address of each
// suite's identity key pair type are generated in their prefixes and verify,
// and that the privacy address signs with a context and survives storage,
// so that routers can have post-quantum identities; and that a signature does
// not verify for another context, nor with another address's key.
func TestAddressKeyTypes(t *testing.T) {
	t.Parallel()

	for _, name := range DefaultEncryptionSuites() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			suite, ok := GetSuite(name)
			if !ok {
				t.Fatalf("suite %s unknown", name)
			}
			addr, _, err := GeneratePrivacyAddressOfType(t.Context(), suite.KeyPairType())
			if err != nil {
				t.Fatal(err)
			}
			other, _, err := GenerateRoutableAddressOfType(t.Context(), suite.KeyPairType(), []netip.Prefix{BaseNetPrefix}, nil, 0xFFFF)
			if err != nil {
				t.Fatal(err)
			}
			for _, a := range []*Address{addr, other} {
				if a.Type != suite.KeyPairType() || a.VerifyAddress() != nil || a.verifyPrivateKey() != nil {
					t.Fatal("generated address does not verify")
				}
			}
			if !PrivacyAddressPrefix.Contains(addr.IP) || !BaseNetPrefix.Contains(other.IP) {
				t.Fatal("generated address outside its prefix")
			}

			stored, err := addr.Store()
			if err != nil {
				t.Fatal(err)
			}
			loaded, err := AddressFromStorage(stored)
			if err != nil {
				t.Fatal(err)
			}
			if loaded.IP != addr.IP || !bytes.Equal(loaded.PublicKey, addr.PublicKey) {
				t.Fatal("stored address changed")
			}

			data, ctx := []byte("data"), []byte("context")
			sig, err := loaded.SignWithContext(data, ctx)
			if err != nil {
				t.Fatal(err)
			}
			err = addr.VerifySigWithContext(data, sig, ctx)
			if err != nil {
				t.Fatal(err)
			}
			if addr.VerifySigWithContext(data, sig, []byte("other context")) == nil {
				t.Fatal("signature verified for another context")
			}
			if other.VerifySigWithContext(data, sig, ctx) == nil {
				t.Fatal("signature verified with another key")
			}

			// A stored address whose private key belongs to another address.
			otherStored, err := other.Store()
			if err != nil {
				t.Fatal(err)
			}
			stored.PrivateKey = otherStored.PrivateKey
			_, err = AddressFromStorage(stored)
			if err == nil {
				t.Fatal("address loaded with another private key")
			}
		})
	}

	_, _, err := GeneratePrivacyAddressOfType(t.Context(), "X25519")
	if err == nil {
		t.Fatal("generated a privacy address of an unsupported key type")
	}
	_, _, err = GenerateRoutableAddressOfType(t.Context(), "X25519", []netip.Prefix{ExperimentsPrefix}, nil, 0)
	if err == nil {
		t.Fatal("generated a routable address of an unsupported key type")
	}
}

// TestNextRotateSwitchBlockNoRoom checks that rotating a switch block that
// leaves no room for the return label fails instead of slicing past the
// block, which another node can send in any frame.
func TestNextRotateSwitchBlockNoRoom(t *testing.T) {
	t.Parallel()

	for _, block := range [][]byte{{5}, {0x81, 0x01}, {1, 2, 3, 4, 5, 6, 7, 8}} {
		_, err := NextRotateSwitchBlock(bytes.Clone(block), 300)
		if !errors.Is(err, ErrBufTooSmall) {
			t.Fatalf("block %v: got %v, want %v", block, err, ErrBufTooSmall)
		}
	}
}

// TestBuildBlocksTooLarge checks that a switch path whose labels need a block
// larger than a frame holds is refused, instead of a block size that wraps
// and a write past the block: the hops come from announcements of other
// nodes, which can carry up to 99 hops with 3-byte labels; and that a path
// whose blocks fill a frame's switch block is built.
func TestBuildBlocksTooLarge(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		hops int
		ok   bool
	}{
		{name: "fills the block", hops: 86, ok: true}, // 85 labels of 3 bytes: 255 bytes.
		{name: "one hop too many", hops: 87, ok: false},
		{name: "most hops of an announcement", hops: 99, ok: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			path := SwitchPath{Hops: make([]SwitchHop, tt.hops)}
			for i := range path.Hops {
				if i > 0 {
					path.Hops[i].ReturnLabel = MaxPrivateSwitchLabel + 1
				}
				if i < tt.hops-1 {
					path.Hops[i].ForwardLabel = MaxPrivateSwitchLabel + 1
				}
			}
			err := path.BuildBlocks()
			if (err == nil) != tt.ok {
				t.Errorf("%d hops: got %v, want ok %v", tt.hops, err, tt.ok)
			}
		})
	}
}

// TestNilKeyPair checks that storing an address without a key pair, and
// making an address from a nil key pair, fail rather than panic, so that a
// caller that dropped the error of a failed load gets an error.
func TestNilKeyPair(t *testing.T) {
	t.Parallel()

	ip := netip.MustParseAddr("fd00::1")
	for _, tt := range []struct {
		name string
		call func() error
	}{
		{name: "store", call: func() error {
			_, err := (&Address{}).Store()
			return err
		}},
		{name: "address", call: func() error {
			_, err := AddressFromKeyPair(nil, ip, AddressDigestAlg, 0)
			return err
		}},
		{name: "public address", call: func() error {
			_, err := PublicAddressFromKeyPair(nil, ip, AddressDigestAlg, 0)
			return err
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if tt.call() == nil {
				t.Fatal("nil key pair accepted")
			}
		})
	}
}
