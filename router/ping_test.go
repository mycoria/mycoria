package router

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/mycoria/crop"
	"github.com/mycoria/mycoria/frame"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/state"
)

// TestPingMessageKnownAnswers pins the encoding of ping messages: a signed
// ping carries the sender's address, with its easing, and a sealed ping
// carries none of it, so that a change of the format, which routers must
// agree on, fails here. A ping with a header of maxPingHeaderSize is built,
// and one with a larger header, which every router refuses, is not.
func TestPingMessageKnownAnswers(t *testing.T) {
	t.Parallel()

	r := &Router{instance: &testInstance{identity: &m.Address{
		IP:        netip.MustParseAddr("fd00::1"),
		Hash:      crop.BLAKE3,
		Type:      crop.KeyPairTypeEd25519,
		PublicKey: bytes.Repeat([]byte{0x11}, 32),
		Easing:    3,
	}}}
	for _, tt := range []struct {
		name    string
		msgType frame.MessageType
		want    string
	}{
		{name: "signed", msgType: frame.RouterPing, want: "02000053a861691b0102030405060708617464706f6e676163016166f5616866424c414b453361616745643235353139616b58201111111111111111111111111111111111111111111111111111111111111111616503a0"},
		{name: "sealed", msgType: frame.RouterCtrl, want: "02000019a461691b0102030405060708617464706f6e676163016166f5a0"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := r.pingMessage(sendPingOpts{
				msgType:  tt.msgType,
				pingID:   0x0102030405060708,
				pingType: "pong",
				pingCode: 1,
				followUp: true,
				pingData: []byte{0xa0},
			})
			if err != nil {
				t.Fatal(err)
			}
			if hex.EncodeToString(got) != tt.want {
				t.Errorf("message %x, want %s", got, tt.want)
			}
		})
	}

	// A sealed ping's header is a map of its ping type alone, which takes 6
	// bytes besides the type.
	for _, tt := range []struct {
		name string
		size int
		ok   bool
	}{
		{name: "largest header", size: maxPingHeaderSize, ok: true},
		{name: "header over the limit", size: maxPingHeaderSize + 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			msg, err := r.pingMessage(sendPingOpts{
				msgType:  frame.RouterCtrl,
				pingType: strings.Repeat("x", tt.size-6),
				pingData: []byte{0xa0},
			})
			switch {
			case tt.ok && err != nil:
				t.Fatal(err)
			case tt.ok && int(m.GetUint16(msg[2:4])) != tt.size:
				t.Fatalf("header of %d bytes, want %d", m.GetUint16(msg[2:4]), tt.size)
			case !tt.ok && err == nil:
				t.Fatal("built")
			}
		})
	}
}

// TestParsePingHeader checks the bounds that the ping header parser applies
// to a ping from any router before it decodes: a message too short for the
// fixed part, another version, a header longer than the message, and a header
// over maxPingHeaderSize are refused, the last also when it is valid, so that
// a ping cannot make a router decode a larger header; a header that would
// end after the message is refused, so that the parser reads nothing past
// the message; a header of maxPingHeaderSize and a set reserved byte are
// taken.
//
// A signed frame's signature length follows its message, and its first byte
// is zero, so a header that ends in an explicit zero ping code would decode
// from the message and that byte.
func TestParsePingHeader(t *testing.T) {
	t.Parallel()

	// header returns a valid header of size bytes.
	header := func(size int) []byte {
		h, err := cbor.Marshal(&PingHeader{PingType: strings.Repeat("x", size-6)})
		if err != nil {
			t.Fatal(err)
		}
		if len(h) != size {
			t.Fatalf("header of %d bytes, want %d", len(h), size)
		}
		return h
	}
	// fixed returns the fixed part of a ping message.
	fixed := func(version, reserved byte, length int) []byte {
		b := []byte{version, reserved, 0, 0}
		m.PutUint16(b[2:], uint16(length)) //nolint:gosec // Test lengths fit.
		return b
	}
	body := []byte{0xa0}
	h300, largest := header(300), header(maxPingHeaderSize)
	// A header of 301 bytes whose last byte is the zero ping code: a map of
	// the ping type of 292 bytes and the ping code.
	h301 := slices.Concat([]byte{0xa2, 0x61, 't', 0x79, 0x01, 0x24}, bytes.Repeat([]byte{'x'}, 292), []byte{0x61, 'c', 0x00})
	for _, tt := range []struct {
		name string
		msg  []byte
		ok   bool
	}{
		{name: "too short", msg: []byte{pingVersion, 0, 0}},
		{name: "version 1", msg: slices.Concat(fixed(1, 0, 300), h300, body)},
		{name: "header longer than the message", msg: slices.Concat(fixed(pingVersion, 0, 302), h300, body)},
		{name: "header ending after the message", msg: slices.Concat(fixed(pingVersion, 0, 301), h301[:300])},
		{name: "header over the limit", msg: slices.Concat(fixed(pingVersion, 0, maxPingHeaderSize+1), header(maxPingHeaderSize+1), body)},
		{name: "invalid header", msg: slices.Concat(fixed(pingVersion, 0, 5), []byte{0xa1, 0x61, 0x74, 0x61, 0x41})},
		{name: "largest header", msg: slices.Concat(fixed(pingVersion, 0, maxPingHeaderSize), largest, body), ok: true},
		{name: "reserved byte set", msg: slices.Concat(fixed(pingVersion, 0xff, 300), h300, body), ok: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			f, err := frame.NewFrameBuilder().NewFrameV2(
				netip.MustParseAddr("fd00::1"), netip.MustParseAddr("fd00::2"), frame.RouterPing, nil, tt.msg, nil,
			)
			if err != nil {
				t.Fatal(err)
			}
			defer f.ReturnToPool()
			hdr, offset, err := parsePingHeader(f)
			switch {
			case !tt.ok && err == nil:
				t.Error("parsed")
			case tt.ok && err != nil:
				t.Error(err)
			case tt.ok && !bytes.Equal(f.MessageData()[offset:], body):
				t.Errorf("body at %d, ping type %q", offset, hdr.PingType)
			}
		})
	}
}

// TestPingFromAddressWithEasing checks that a router takes a signed ping from
// a router that it does not know whose address has an easing, which the
// address check needs: without it, routers with such addresses cannot reach
// routers that do not know them yet.
func TestPingFromAddressWithEasing(t *testing.T) {
	t.Parallel()

	var id *m.Address
	for id == nil || id.Easing == 0 {
		var err error
		id, _, err = m.GenerateRoutableAddress(context.Background(), []netip.Prefix{m.ExperimentsPrefix}, nil, 0xFFFF_FFFF)
		if err != nil {
			t.Fatal(err)
		}
	}
	sender := newTestRouter(t)
	sender.instance.(*testInstance).identity = id //nolint:forcetypeassert // The test router's instance.
	receiver := newTestRouter(t)

	f := testSignedPing(t, sender, receiver.instance.Identity().IP)
	_, _, err := receiver.parsePingMsg(f)
	if err != nil {
		t.Fatal(err)
	}
	session := receiver.instance.State().GetSession(id.IP)
	if session == nil || session.Address().Easing != id.Easing {
		t.Fatal("router with an easing not taken with it")
	}
}

// TestPingWithBadSignatureAddsNoRouter checks that a signed ping from a router
// that the receiver does not know, with a valid address but a signature that
// fails, is refused and leaves the router out of the table, as any node can
// make up such a ping from the router's public address.
func TestPingWithBadSignatureAddsNoRouter(t *testing.T) {
	t.Parallel()

	sender := newTestRouter(t)
	receiver := newTestRouter(t)
	f := testSignedPing(t, sender, receiver.instance.Identity().IP)
	f.Signature()[0] ^= 1

	_, _, err := receiver.parsePingMsg(f)
	if err == nil {
		t.Fatal("ping with a bad signature taken")
	}
	if receiver.instance.State().GetSession(sender.instance.Identity().IP) != nil {
		t.Fatal("router of a ping with a bad signature got into the table")
	}
}

// TestOldPingAddsNoRouter checks that a signed ping from a router that the
// receiver does not know, dated more than the allowed skew before or after
// its clock, is refused for its time and leaves the router out of the table,
// so that a replay of an old ping of the router, which any node that kept one
// can send, does not add it.
func TestOldPingAddsNoRouter(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name   string
		offset time.Duration
		want   error
	}{
		{"old", -16 * time.Minute, state.ErrTooOldFrame},
		{"ahead", 16 * time.Minute, state.ErrTooNewFrame},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			sender := newTestRouter(t)
			receiver := newTestRouter(t)
			f := testSignedPingAt(t, sender, receiver.instance.Identity().IP, time.Now().Add(test.offset))

			_, _, err := receiver.parsePingMsg(f)
			if !errors.Is(err, test.want) {
				t.Fatalf("got %v, want %v", err, test.want)
			}
			if receiver.instance.State().GetSession(sender.instance.Identity().IP) != nil {
				t.Fatal("router of a ping outside the time window got into the table")
			}
		})
	}
}

// TestSealedPingFromUnknownRouterAddsNoRouter checks that a ping of a sealed
// message type from a router that the receiver does not know is refused and
// leaves the router out of the table, even when its message holds a valid
// ping header with the router's address: a sealed message is unauthenticated
// until it opens, and nothing signs it.
func TestSealedPingFromUnknownRouterAddsNoRouter(t *testing.T) {
	t.Parallel()

	sender := newTestRouter(t)
	receiver := newTestRouter(t)
	id := sender.instance.Identity()
	hdr, err := cbor.Marshal(&PingHeader{
		PingID:    1,
		PingType:  helloPingType,
		AddrHash:  id.Hash,
		KeyType:   id.Type,
		PublicKey: id.PublicKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	fixed := []byte{pingVersion, 0, 0, 0}
	m.PutUint16(fixed[2:], uint16(len(hdr))) //nolint:gosec // A header of a few hundred bytes.
	f, err := frame.NewFrameBuilder().NewFrameV2(
		id.IP, receiver.instance.Identity().IP, frame.RouterCtrl, nil, slices.Concat(fixed, hdr, []byte{0xa0}), nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer f.ReturnToPool()

	_, _, err = receiver.parsePingMsg(f)
	if err == nil {
		t.Fatal("sealed ping from an unknown router taken")
	}
	if receiver.instance.State().GetSession(id.IP) != nil {
		t.Fatal("router of a sealed ping got into the table")
	}
}

// TestPingFromPostQuantumIdentity checks that a router takes a signed ping
// from a router that it does not know whose identity is of the LiteV1 key pair
// type, and verifies the router's later frames with its key, so that routers
// with post-quantum identities can reach other routers.
func TestPingFromPostQuantumIdentity(t *testing.T) {
	t.Parallel()

	id, _, err := m.GeneratePrivacyAddressOfType(context.Background(), crop.KeyPairTypeMLDSA65Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	sender := newTestRouter(t)
	sender.instance.(*testInstance).identity = id //nolint:forcetypeassert // The test router's instance.
	receiver := newTestRouter(t)

	f := testSignedPing(t, sender, receiver.instance.Identity().IP)
	_, _, err = receiver.parsePingMsg(f)
	if err != nil {
		t.Fatal(err)
	}
	session := receiver.instance.State().GetSession(id.IP)
	if session == nil || session.Address().Type != id.Type {
		t.Fatal("router with a post-quantum identity not taken")
	}
	key, err := session.Signing().RemoteKey()
	if err != nil {
		t.Fatal(err)
	}
	err = f.Verify(key)
	if err != nil {
		t.Fatalf("session does not verify the router's frames: %v", err)
	}
}

// TestHopPingsAreAnnouncements checks that a router takes a hop ping, of
// either message type, only if it is an announcement, and then also a second
// copy of it, which comes through each peer that forwards it: a hop ping of
// another type, which routers do not send, is refused at once, as the replay
// check lets duplicates of hop pings through, so that its effect could be
// repeated. An ordinary ping of any type is taken once.
func TestHopPingsAreAnnouncements(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		msgType  frame.MessageType
		pingType string
		err      error // of the first copy
		again    error // of the second copy
	}{
		{frame.RouterHopPing, announcePingType, nil, nil},
		{frame.RouterHopPingDeprecated, announcePingType, nil, nil},
		{frame.RouterHopPing, errorPingType, errHopPingType, errHopPingType},
		{frame.RouterHopPing, helloPingType, errHopPingType, errHopPingType},
		{frame.RouterHopPingDeprecated, disconnectPingType, errHopPingType, errHopPingType},
		{frame.RouterPing, disconnectPingType, nil, state.ErrImmediateDuplicateFrame},
	} {
		t.Run(fmt.Sprintf("%s type %d", test.pingType, test.msgType), func(t *testing.T) {
			t.Parallel()

			sender, receiver := newTestRouter(t), newTestRouter(t)
			id := sender.instance.Identity()
			data, err := sender.pingMessage(sendPingOpts{
				msgType:  test.msgType,
				pingID:   newPingID(),
				pingType: test.pingType,
			})
			if err != nil {
				t.Fatal(err)
			}
			f, err := frame.NewFrameBuilder().NewFrameV2(id.IP, m.RouterAddress, test.msgType, nil, data, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer f.ReturnToPool()
			f.SetSequenceTime(time.Now())
			err = f.Sign(id.KeyPair)
			if err != nil {
				t.Fatal(err)
			}

			_, _, err = receiver.parsePingMsg(f)
			if !errors.Is(err, test.err) {
				t.Errorf("first copy: got %v, want %v", err, test.err)
			}
			_, _, err = receiver.parsePingMsg(f)
			if !errors.Is(err, test.again) {
				t.Errorf("second copy: got %v, want %v", err, test.again)
			}
		})
	}
}
