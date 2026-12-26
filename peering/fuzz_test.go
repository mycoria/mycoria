package peering

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/fxamacker/cbor/v2"

	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/state"
)

// FuzzLinkFrameUnseal feeds a link's Unseal the bytes that the link reads
// from its peer, after their length prefix. Whatever they are, Unseal fails or
// opens them, but never panics, so that no peer can stop the link reader with
// a short or malformed link frame.
func FuzzLinkFrameUnseal(f *testing.F) {
	client, server := newTestLinkSessions(f, m.LegacySuite)

	f.Add([]byte(sealTestLinkFrame(f, client, []byte("hello"))))
	f.Add([]byte{0, 0, 0, 5, 2})

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = LinkFrame(append([]byte(nil), data...)).Unseal(server)
	})
}

// FuzzPeeringMessages feeds the decoders of the peering handshake the messages
// that a peer sends, and checks the address of a request as the handshake
// does. Whatever they are, decoding and checking fail or succeed, but never
// panic, so that no peer can stop a handshake worker, and the reason of an
// error reply, which this router logs, stays bounded, valid UTF-8 and free of
// control characters and backslashes.
func FuzzPeeringMessages(f *testing.F) {
	addr, _, err := m.GeneratePrivacyAddress(f.Context())
	if err != nil {
		f.Fatal(err)
	}
	for _, msg := range []any{
		peeringRequest{Address: addr.PublicAddress, Challenge: []byte("challenge"), LinkVersion: 1},
		peeringResponse{Challenge: []byte("challenge"), KeyExchanges: []state.KeyShare{{Type: m.LegacySuite, Key: []byte("kx")}}},
		peeringResponse{Challenge: []byte("challenge"), KeysID: []byte("keys id")},
		peeringAck{Ack: true},
		peeringAck{KeyExchange: []byte("kx"), KeyExchangeType: m.LegacySuite, Handshake: []byte("hash")},
		peeringErr{Err: "error"},
		peeringErr{Err: strings.Repeat("\u00e9", maxRefusalReason)},
		peeringErr{Err: "\x1b[2K\\x1b\n"},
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
		reason := refusalReason(data)
		if len(reason) > maxRefusalReason || !utf8.ValidString(reason) {
			t.Fatalf("refusal reason %q is not bounded valid UTF-8", reason)
		}
		if i := strings.IndexFunc(reason, func(r rune) bool { return r == '\\' || !unicode.IsPrint(r) }); i >= 0 {
			t.Fatalf("refusal reason %q holds %q", reason, reason[i:])
		}
	})
}
