package m

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/mycoria/crop"
)

// TestVerifyAddressKeyRejects checks that VerifyAddressKey rejects the address
// fields that other nodes can send, before it hashes them: a hash that crop
// does not know, on which hashing panics; a key type that is not the one
// addresses are made from, or one too long for the digest's length field; and
// a key of the wrong size, on which signature verification panics. Where an
// address can be derived from the fields, the test derives it, so that only
// these checks can reject it, not a digest that does not match.
func TestVerifyAddressKeyRejects(t *testing.T) {
	t.Parallel()

	addr, _, err := GeneratePrivacyAddress(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	key := []byte(addr.PublicKey)

	tests := []struct {
		name    string
		hash    crop.Hash
		keyType crop.KeyPairType
		key     []byte
	}{
		{name: "unknown hash", hash: "unknown", keyType: addr.Type, key: key},
		{name: "other key type", hash: addr.Hash, keyType: crop.KeyPairTypeMLDSA65Ed25519, key: key},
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

// TestVerifySigKeySize checks that signature verification fails, instead of
// panicking, for a stored public key that is not an Ed25519 key.
func TestVerifySigKeySize(t *testing.T) {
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

	pub := addr.PublicAddress
	pub.PublicKey = pub.PublicKey[:31]
	if pub.VerifySig(data, addr.Sign(data)) {
		t.Fatal("signature verified with a short key")
	}
	err = pub.VerifySigWithContext(data, sig, []byte("context"))
	if !errors.Is(err, errInvalidPublicKeySize) {
		t.Fatalf("got %v, want %v", err, errInvalidPublicKeySize)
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
		hops int
		ok   bool
	}{
		{hops: 86, ok: true}, // 85 labels of 3 bytes: 255 bytes.
		{hops: 87, ok: false},
		{hops: 99, ok: false},
	}
	for _, tt := range tests {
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
	}
}
