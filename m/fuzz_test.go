package m

import (
	"net/netip"
	"testing"

	"github.com/mycoria/crop"
)

// FuzzVerifyAddressKey feeds VerifyAddressKey the address fields that pings,
// announcements and peering requests carry from any node. Whatever they are,
// verification fails or succeeds, but never panics, so that no address can
// stop the worker that checks it.
func FuzzVerifyAddressKey(f *testing.F) {
	addr, _, err := GeneratePrivacyAddress(f.Context())
	if err != nil {
		f.Fatal(err)
	}
	f.Add(addr.IP.AsSlice(), string(addr.Hash), string(addr.Type), []byte(addr.PublicKey), addr.Easing)
	f.Add(addr.IP.AsSlice(), "unknown-hash", string(addr.Type), []byte(addr.PublicKey), uint64(0))
	f.Add(addr.IP.AsSlice(), string(addr.Hash), string(make([]byte, 300)), []byte(addr.PublicKey), uint64(1))

	f.Fuzz(func(t *testing.T, ip []byte, hash, keyType string, key []byte, easing uint64) {
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			return
		}
		_ = VerifyAddressKey(addr, crop.Hash(hash), crop.KeyPairType(keyType), key, easing)
	})
}

// FuzzNextRotateSwitchBlock feeds NextRotateSwitchBlock the switch blocks of
// frames from any node, with any return label. Whatever they are, it returns
// an error or the next hop, but never panics or writes outside the block, so
// that no frame can stop the switch.
func FuzzNextRotateSwitchBlock(f *testing.F) {
	f.Add([]byte{1, 2, 3, 0, 0, 0}, uint16(5))
	f.Add([]byte{0x81}, uint16(300))
	f.Add([]byte{5}, uint16(200))

	f.Fuzz(func(t *testing.T, input []byte, returnLabel uint16) {
		// Rotate a copy of exactly the input's length: a write past the block
		// then panics instead of landing in spare capacity, and the fuzzer
		// keeps the input that it passed, not the rotated block.
		block := make([]byte, len(input))
		copy(block, input)
		_, _ = NextRotateSwitchBlock(block, SwitchLabel(returnLabel))
	})
}
