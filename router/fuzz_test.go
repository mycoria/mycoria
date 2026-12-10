package router

import (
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

// FuzzAnnounceAttachment feeds the decoder of announcement attachments the
// appendix of an announcement from any node, without its signature, and
// checks the hop's address as the announcement handler does before it
// verifies the signature. Whatever the attachment is, they fail or succeed,
// but never panic, so that no announcement can stop a router's handlers.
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

	f.Fuzz(func(t *testing.T, data []byte) {
		attached := AnnouncePingAttachment{}
		if cbor.Unmarshal(data, &attached) != nil {
			return
		}
		_ = attached.Router.VerifyAddress()
	})
}
