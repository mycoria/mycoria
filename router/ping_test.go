package router

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/mycoria/crop"
	"github.com/mycoria/mycoria/frame"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/mgr"
	"github.com/mycoria/mycoria/peering"
	"github.com/mycoria/mycoria/state"
	"github.com/mycoria/mycoria/testutil"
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
// repeated. Of the other pings to all routers, it takes disconnect pings, once
// each, and refuses those of other types, each copy for its type, so that a
// hello to all routers does not have each of them answer.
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
		{frame.RouterPing, helloPingType, errPingToAllType, errPingToAllType},
		{frame.RouterPing, announcePingType, errPingToAllType, errPingToAllType},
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

// TestPingsToAllRoutersOnly checks that a router refuses a disconnect ping and
// an announcement that is sent to it alone: a signed one before its time is
// recorded, so that a ping that the sender dated before it is still taken, and
// a sealed one once it is open. Neither removes the routes through the sender,
// nor is it passed on to other routers, for which it is not meant.
func TestPingsToAllRoutersOnly(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		pingType string
		msg      any
		msgType  frame.MessageType
	}{
		{disconnectPingType, &DisconnectPingMsg{GoingDown: true}, frame.RouterPing},
		{disconnectPingType, &DisconnectPingMsg{GoingDown: true}, frame.RouterCtrl},
		{announcePingType, &AnnouncePingMsg{}, frame.RouterPing},
		{announcePingType, &AnnouncePingMsg{}, frame.RouterCtrl},
		{announcePingType, &AnnouncePingMsg{}, frame.RouterHopPing},
		{announcePingType, &AnnouncePingMsg{}, frame.RouterHopPingDeprecated},
	} {
		t.Run(fmt.Sprintf("%s type %d", test.pingType, test.msgType), func(t *testing.T) {
			t.Parallel()

			sender, receiver := newTestRouter(t), newTestRouter(t)
			introduceTestRouters(t, sender, receiver)
			senderIP, receiverIP := sender.instance.Identity().IP, receiver.instance.Identity().IP
			client, server := testKeys(t, senderIP, receiverIP)
			sender.instance.State().GetSession(receiverIP).SetEncryptionSession(client)
			receiver.instance.State().GetSession(senderIP).SetEncryptionSession(server)
			dst := netip.MustParseAddr("fd00::2")
			addTestRoute(t, receiver, dst, senderIP, senderIP)
			links := func() []peering.Link {
				return []peering.Link{testLink{peer: netip.MustParseAddr("fd00::3")}}
			}
			send := func(f frame.Frame, _ netip.Addr) error {
				t.Errorf("forwarded as %s: %q", f.MessageType(), f.MessageData())
				return nil
			}
			receiver.DisconnectPing.links, receiver.DisconnectPing.send = links, send
			receiver.AnnouncePing.links, receiver.AnnouncePing.send = links, send
			w := testWorker(t)

			data, err := cbor.Marshal(test.msg)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			f, err := sender.pingFrame(sendPingOpts{dst: receiverIP, msgType: test.msgType, pingType: test.pingType, pingData: data}, now)
			if err != nil {
				t.Fatal(err)
			}
			f.SetRecvLink(testLink{peer: senderIP})
			err = receiver.handleFrame(w, f)
			if !errors.Is(err, errPingNotToAll) {
				t.Errorf("got %v, want %v", err, errPingNotToAll)
			}

			if rte, _ := receiver.table.LookupNearestRoute(dst); rte == nil || rte.DstIP != dst {
				t.Error("refused ping removed the route through its sender")
			}
			earlier := testSignedPingOfType(t, sender, receiverIP, errorPingType, now.Add(-10*time.Millisecond))
			err = receiver.handleFrame(w, earlier)
			if err != nil {
				t.Errorf("ping dated before the refused one: %v", err)
			}
		})
	}
}

// TestPeeringFrameAsPingChangesNothing checks that each message of a peering
// handshake that comes as a ping, as any node that connects to its router can
// pass it on, is refused before its signed time is recorded: the receiver still
// takes a ping that the router dated before it and that is on its way. The
// steps run in order on one receiver.
func TestPeeringFrameAsPingChangesNothing(t *testing.T) {
	t.Parallel()

	sender, receiver := newTestRouter(t), newTestRouter(t)
	introduceTestRouters(t, sender, receiver)
	w := testWorker(t)
	request, response, ack := testPeeringFrames(t, sender, receiver)
	before := request.SequenceTime().Add(-time.Second)
	for _, step := range []struct {
		name string
		f    frame.Frame
	}{{"request", request}, {"response", response}, {"ack", ack}} {
		name, f := step.name, step.f
		// No signature covers the TTL, which is 1 for a request.
		f.SetTTL(frame.DefaultTTL)
		err := receiver.handleFrame(w, f)
		if err == nil {
			t.Fatalf("%s taken as a ping", name)
		}
		before = before.Add(time.Millisecond)
		earlier := testSignedPingOfType(t, sender, receiver.instance.Identity().IP, errorPingType, before)
		err = receiver.handleFrame(w, earlier)
		if err != nil {
			t.Fatalf("ping dated before the refused %s: %v", name, err)
		}
	}
}

// TestRefusedPingAddsNoRouter checks that a ping to all routers of a type that
// routers do not send as such, here a hello, is refused and leaves its router,
// which the receiver does not know, out of the table.
func TestRefusedPingAddsNoRouter(t *testing.T) {
	t.Parallel()

	sender, receiver := newTestRouter(t), newTestRouter(t)
	err := receiver.handleFrame(testWorker(t), testSignedPing(t, sender, m.RouterAddress))
	if !errors.Is(err, errPingToAllType) {
		t.Fatalf("got %v, want %v", err, errPingToAllType)
	}
	if receiver.instance.State().GetSession(sender.instance.Identity().IP) != nil {
		t.Fatal("router of a refused ping got into the table")
	}
}

// peeringInstance is the instance of a test router for its peering.
type peeringInstance struct {
	*testInstance

	table *m.RoutingTable
}

func (i peeringInstance) RoutingTable() *m.RoutingTable { return i.table }

// testPeeringFrames returns the peering request, response and ack of the router
// from in a handshake with the router to, as the node between them gets them.
// Both routers dial that node. As a dialling router refuses the response of
// another dialling one, the test makes the response and the ack of to, which
// are those of a listening router of v0.6.0.
func testPeeringFrames(t *testing.T, from, to *Router) (request, response, ack frame.Frame) {
	t.Helper()

	fromIP, toIP := from.instance.Identity().IP, to.instance.Identity().IP
	conn := testDial(t, from)
	// answer passes the message of to on to from.
	answer := func(message any) {
		data, err := cbor.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		f, err := to.instance.FrameBuilder().NewFrameV2(toIP, fromIP, frame.RouterPing, nil, data, nil)
		if err != nil {
			t.Fatal(err)
		}
		err = f.Seal(to.instance.State().GetSession(fromIP))
		if err != nil {
			t.Fatal(err)
		}
		writeTestLinkFrame(t, conn, f)
	}
	// next returns the next message of from, which signs all but its refusals.
	next := func() frame.Frame {
		f := readTestLinkFrame(t, conn)
		err := f.Verify(from.instance.Identity().KeyPair)
		if err != nil {
			t.Fatalf("message %q: %v", f.MessageData(), err)
		}
		return f
	}
	// content has the fields of from's messages that the answers need.
	var content struct {
		Challenge    []byte           `cbor:"c"`
		KeyExchanges []state.KeyShare `cbor:"kxs"`
	}

	request = next()
	err := cbor.Unmarshal(request.MessageData(), &content)
	if err != nil {
		t.Fatal(err)
	}
	writeTestLinkFrame(t, conn, readTestLinkFrame(t, testDial(t, to)))
	response = next()
	answer(map[string][]byte{"c": content.Challenge})

	err = cbor.Unmarshal(response.MessageData(), &content)
	if err != nil {
		t.Fatal(err)
	}
	key, keyType, err := state.NewEncryptionSession(toIP, fromIP).InitKeyServer(content.KeyExchanges, m.DefaultEncryptionSuites())
	if err != nil {
		t.Fatal(err)
	}
	answer(map[string]any{"kx": key, "kxt": keyType})
	return request, response, next()
}

// testDial has the router dial, and returns the dialled end of the connection.
func testDial(t *testing.T, from *Router) net.Conn {
	t.Helper()

	inst := from.instance.(*testInstance) //nolint:forcetypeassert // The test router's instance.
	inst.frameBuilder.SetFrameMargins(peering.FrameOffset, peering.FrameOverhead)
	p := peering.New(peeringInstance{inst, from.table}, nil)
	dialler, dialled := peering.NewConnectedPipeStacks()
	const pipe = "pipe"
	p.AddProtocol(pipe, dialler)
	done := make(chan struct{})
	go func() {
		defer close(done)
		// The setup fails if the test closes the connection before the ack.
		_, _ = p.PeerWith(&m.PeeringURL{Protocol: pipe}, netip.IPv4Unspecified())
	}()
	conn, err := dialled.(interface{ Accept() (net.Conn, error) }).Accept() //nolint:forcetypeassert // The pipe's stack.
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = conn.Close()
		<-done
		err := p.Stop()
		if err != nil {
			t.Error(err)
		}
	})
	return conn
}

// testLengthSize is the size of the length, itself counted, that starts a link
// frame, which is not encrypted during the peering handshake.
const testLengthSize = 4

// writeTestLinkFrame writes the frame in a link frame that is not encrypted.
func writeTestLinkFrame(t *testing.T, conn net.Conn, f frame.Frame) {
	t.Helper()

	data, err := f.FrameDataWithMargins(testLengthSize, 0)
	if err != nil {
		t.Fatal(err)
	}
	m.PutUint32(data, uint32(len(data))) //nolint:gosec // A frame of a few hundred bytes.
	_, err = conn.Write(data)
	if err != nil {
		t.Fatal(err)
	}
}

// readTestLinkFrame reads a link frame that is not encrypted, and leaves room
// for the length in front of its frame, which writeTestLinkFrame needs.
func readTestLinkFrame(t *testing.T, conn net.Conn) frame.Frame {
	t.Helper()

	length := make([]byte, testLengthSize)
	_, err := io.ReadFull(conn, length)
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, m.GetUint32(length))
	_, err = io.ReadFull(conn, data[testLengthSize:])
	if err != nil {
		t.Fatal(err)
	}
	f, err := frame.NewFrameBuilder().ParseFrame(data[testLengthSize:], data, testLengthSize)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// TestHandlePingReturnsFrame checks that the frame of a ping of any type goes
// back to the pool once its handler took the ping, as each frame costs a new
// slice otherwise, at a rate that any router can drive, and stays with the
// caller, which returns it, if the handler fails: a second return would panic.
func TestHandlePingReturnsFrame(t *testing.T) {
	t.Parallel()

	for _, handlerErr := range []error{nil, errors.New("refused")} {
		t.Run(fmt.Sprintf("handler returns %v", handlerErr), func(t *testing.T) {
			t.Parallel()

			sender, receiver := newTestRouter(t), newTestRouter(t)
			err := receiver.RegisterPingHandler(testPingHandler{handlerErr})
			if err != nil {
				t.Fatal(err)
			}
			id := sender.instance.Identity()
			data, err := sender.pingMessage(sendPingOpts{
				msgType:  frame.RouterPing,
				pingID:   newPingID(),
				pingType: testPingHandler{}.Type(),
			})
			if err != nil {
				t.Fatal(err)
			}
			f, err := frame.NewFrameBuilder().NewFrameV2(id.IP, receiver.instance.Identity().IP, frame.RouterPing, nil, data, nil)
			if err != nil {
				t.Fatal(err)
			}
			f.SetSequenceTime(time.Now())
			err = f.Sign(id.KeyPair)
			if err != nil {
				t.Fatal(err)
			}

			err = receiver.handlePing(testWorker(t), f)
			if !errors.Is(err, handlerErr) {
				t.Fatalf("got %v, want %v", err, handlerErr)
			}
			if returned := testutil.ReturnedToPool(f); returned != (handlerErr == nil) {
				t.Errorf("frame returned to the pool: %v, want %v", returned, handlerErr == nil)
			}
		})
	}
}

// testPingHandler handles pings of the type "test" by returning err.
type testPingHandler struct{ err error }

func (h testPingHandler) Type() string               { return "test" }
func (h testPingHandler) Clean(*mgr.WorkerCtx) error { return nil }
func (h testPingHandler) Handle(*mgr.WorkerCtx, frame.Frame, *PingHeader, []byte) error {
	return h.err
}

// TestSendToEachReturnsFrames checks that sendToEach sends a copy of the
// frame to each link that it does not skip, in order, also after a send
// failed, and returns every frame to the pool once: the copies whose send
// failed and the frame itself, also without links, so that a frame sent to
// all routers is not lost, and none is returned twice, which panics.
func TestSendToEachReturnsFrames(t *testing.T) {
	t.Parallel()

	links := []peering.Link{
		testLink{peer: netip.MustParseAddr("fd00::1")},
		testLink{peer: netip.MustParseAddr("fd00::2")},
		testLink{peer: netip.MustParseAddr("fd00::3")},
	}
	for _, test := range []struct {
		name    string
		links   []peering.Link
		skip    func(peering.Link) bool
		failing int // 0-based index of the send that fails; -1 for none
		want    []netip.Addr
	}{
		{"no links", nil, nil, -1, nil},
		{"all sent", links, nil, -1, []netip.Addr{links[0].Peer(), links[1].Peer(), links[2].Peer()}},
		{"first fails", links, nil, 0, []netip.Addr{links[0].Peer(), links[1].Peer(), links[2].Peer()}},
		{"one skipped", links, func(l peering.Link) bool { return l.Peer() == links[1].Peer() }, 1, []netip.Addr{links[0].Peer(), links[2].Peer()}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			f, err := frame.NewFrameBuilder().NewFrameV2(netip.MustParseAddr("fd00::9"), m.RouterAddress, frame.RouterPing, nil, []byte("ping"), nil)
			if err != nil {
				t.Fatal(err)
			}
			var got []netip.Addr
			frames := []frame.Frame{f}
			err = sendToEach(f, test.links, test.skip, func(c frame.Frame, peer netip.Addr) error {
				if c == f {
					t.Error("sent the frame itself, not a copy")
				}
				frames = append(frames, c)
				got = append(got, peer)
				if len(got)-1 == test.failing {
					return errors.New("link down")
				}
				// A link returns the frame that it took.
				c.ReturnToPool()
				return nil
			})
			if (err != nil) != (test.failing >= 0) {
				t.Errorf("error %v, want one: %v", err, test.failing >= 0)
			}
			if !slices.Equal(got, test.want) {
				t.Errorf("sent to %v, want %v", got, test.want)
			}
			for i, fr := range frames {
				if !slices.Contains(frames[:i], fr) && !testutil.ReturnedToPool(fr) {
					t.Errorf("frame %d not returned to the pool", i)
				}
			}
		})
	}
}
