package router

import (
	"bytes"
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"github.com/mycoria/mycoria/frame"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/state"
)

// FuzzPingMessages feeds the ping parsers the message of a ping frame from any
// node: the ping header, the address check that a ping from an unknown router
// runs on it before any signature is checked, and every ping body. Whatever
// the message is, they fail or succeed, but never panic, so that no ping can
// stop a router's frame handlers.
func FuzzPingMessages(f *testing.F) {
	addr, _, err := m.GeneratePrivacyAddress(f.Context())
	if err != nil {
		f.Fatal(err)
	}
	hdr, err := cbor.Marshal(&PingHeader{
		PingID:    1,
		PingType:  "hello",
		AddrHash:  addr.Hash,
		KeyType:   addr.Type,
		PublicKey: addr.PublicKey,
		Easing:    1,
	})
	if err != nil {
		f.Fatal(err)
	}
	body, err := cbor.Marshal(&HelloPingRequest{KeyExchanges: []state.KeyShare{{Type: m.LegacySuite, Key: []byte("kx")}}})
	if err != nil {
		f.Fatal(err)
	}
	if len(hdr) > maxPingHeaderSize {
		f.Fatalf("ping header of %d bytes", len(hdr))
	}
	fixed := []byte{pingVersion, 0, 0, 0}
	m.PutUint16(fixed[2:], uint16(len(hdr))) //nolint:gosec // The length is checked above.
	f.Add(addr.IP.AsSlice(), slices.Concat(fixed, hdr, body))
	f.Add(addr.IP.AsSlice(), []byte{pingVersion, 0, 0, 200, 0xa0})
	f.Add(addr.IP.AsSlice(), []byte{pingVersion, 0, 0x10, 0x01, 0xa0})

	b := frame.NewFrameBuilder()
	f.Fuzz(func(t *testing.T, srcIP, msg []byte) {
		src, ok := netip.AddrFromSlice(srcIP)
		if !ok {
			return
		}
		fr, err := b.NewFrameV2(src, m.RouterAddress, frame.RouterPing, nil, msg, nil)
		if err != nil {
			return // Not a frame that a builder makes.
		}
		defer fr.ReturnToPool()

		hdr, offset, err := parsePingHeader(fr)
		if err != nil {
			return
		}
		pubAddr := m.PublicAddress{IP: src, Hash: hdr.AddrHash, Type: hdr.KeyType, PublicKey: hdr.PublicKey, Easing: hdr.Easing}
		_ = pubAddr.VerifyAddress()

		body := fr.MessageData()[offset:]
		for _, v := range []any{
			new(HelloPingRequest), new(HelloPingResponse), new(pingPongMsg),
			new(unreachableMsg), new(accessDeniedMsg), new(AnnouncePingMsg), new(DisconnectPingMsg),
		} {
			_ = cbor.Unmarshal(body, v)
		}
	})
}

// FuzzAnnounceAttachment feeds the parser of hop attachments the appendix of
// an announcement from any node, and the address check that an attachment
// of an unknown router runs before its signature is checked, and the check of
// the chain of the attachments nested in it. Whatever the appendix is, they
// fail or succeed, but never panic, so that no announcement can stop a
// router's handlers; a parsed attachment and its signature are the appendix,
// split where its CBOR ends; and the chain check fails only as a broken
// chain, and takes a chain whose attachments name no router.
// TestAnnounceChain pins which chains it takes.
func FuzzAnnounceAttachment(f *testing.F) {
	addr, _, err := m.GeneratePrivacyAddress(f.Context())
	if err != nil {
		f.Fatal(err)
	}
	data, err := cbor.Marshal(&AnnouncePingAttachment{Router: addr.PublicAddress, Delay: 5, ForwardLabel: 1, ReturnLabel: 2})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(data)
	f.Add(slices.Concat(data, make([]byte, 64)))
	f.Add(slices.Concat(data, make([]byte, 3373)))
	// Attachments that name a router: this router, or another one, around
	// one that names the router of the outer one.
	inner, err := cbor.Marshal(&AnnouncePingAttachment{Router: addr.PublicAddress, To: fuzzSelf})
	if err != nil {
		f.Fatal(err)
	}
	inner = slices.Concat(inner, make([]byte, 64))
	for _, to := range []netip.Addr{fuzzSelf, netip.MustParseAddr("fd00::2")} {
		outer, err := cbor.Marshal(&AnnouncePingAttachment{Router: m.PublicAddress{IP: fuzzSelf}, To: to, NextAttachment: inner})
		if err != nil {
			f.Fatal(err)
		}
		f.Add(slices.Concat(outer, make([]byte, 64)))
	}

	f.Fuzz(func(t *testing.T, apx []byte) {
		attached, signed, sig, err := parseAnnounceAttachment(apx)
		if err != nil {
			return
		}
		if len(sig) == 0 || !bytes.Equal(slices.Concat(signed, sig), apx) {
			t.Fatalf("split into %d and %d bytes of %d", len(signed), len(sig), len(apx))
		}
		_ = attached.Router.VerifyAddress()

		// The attachments nested in this one, as far as they parse.
		chain := []signedAttachment{{attached, signed, sig}}
		for next := attached.NextAttachment; len(next) > 0 && len(chain) < maxAnnounceHops; {
			a, s, g, err := parseAnnounceAttachment(next)
			if err != nil {
				break
			}
			chain = append(chain, signedAttachment{a, s, g})
			next = a.NextAttachment
		}
		err = checkAnnounceChain(fuzzSelf, netip.Addr{}, chain)
		if err != nil && !errors.Is(err, errAnnounceChainBroken) {
			t.Fatalf("chain check: %v", err)
		}
		named := slices.ContainsFunc(chain, func(a signedAttachment) bool { return a.attached.To.IsValid() })
		if err != nil && !named {
			t.Fatalf("chain check refused attachments that name no router: %v", err)
		}
	})
}

// fuzzSelf is the address of the router that checks the fuzzed chains.
var fuzzSelf = netip.MustParseAddr("fd00::1")
