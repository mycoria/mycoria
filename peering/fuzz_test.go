package peering

import (
	"testing"

	"github.com/fxamacker/cbor/v2"

	"github.com/mycoria/mycoria/m"
)

// FuzzLinkFrameUnseal feeds a link's Unseal the bytes that the link reads
// from its peer, after their length prefix. Whatever they are, Unseal fails or
// opens them, but never panics, so that no peer can stop the link reader with
// a short or malformed link frame.
func FuzzLinkFrameUnseal(f *testing.F) {
	client, server := newTestLinkSessions(f, m.LegacySuite)

	sealed := make(LinkFrame, FrameOffset+5+FrameOverhead)
	copy(sealed[FrameOffset:], "hello")
	err := sealed.Seal(client)
	if err != nil {
		f.Fatal(err)
	}
	f.Add([]byte(sealed))
	f.Add([]byte{0, 5, 1, 0})

	f.Fuzz(func(t *testing.T, data []byte) {
		_ = LinkFrame(append([]byte(nil), data...)).Unseal(server)
	})
}

// FuzzPeeringMessages feeds the decoders of the peering handshake the messages
// that a peer sends, and checks the address of a request as the handshake
// does. Whatever they are, decoding and checking fail or succeed, but never
// panic, so that no peer can stop a handshake worker.
func FuzzPeeringMessages(f *testing.F) {
	addr, _, err := m.GeneratePrivacyAddress(f.Context())
	if err != nil {
		f.Fatal(err)
	}
	for _, msg := range []any{
		peeringRequest{Address: addr.PublicAddress, Challenge: []byte("challenge"), LinkVersion: 1},
		peeringResponse{Challenge: []byte("challenge"), KeyExchangeType: m.LegacySuite},
		peeringAck{Ack: true},
		peeringErr{Err: "error"},
	} {
		data, err := cbor.Marshal(msg)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		r := new(peeringRequest)
		if cbor.Unmarshal(data, r) == nil {
			_ = r.Address.VerifyAddress()
		}
		_ = cbor.Unmarshal(data, new(peeringResponse))
		_ = cbor.Unmarshal(data, new(peeringAck))
		_ = cbor.Unmarshal(data, new(peeringErr))
	})
}
