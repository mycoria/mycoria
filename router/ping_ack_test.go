package router

import (
	"net/netip"
	"testing"
	"time"

	"github.com/mycoria/mycoria/frame"
	"github.com/mycoria/mycoria/state"
)

// TestAckPing checks that a router that opened traffic and sent nothing back
// sends an ack ping once the ack is due, and only then; that the ack is a
// sealed priority frame that the other router takes without an error, and
// whose opening ends that router's wait for an answer, so that a one-way
// stream keeps its keys; and that it is sent once, and makes neither router
// due another, so that two routers that send nothing do not ack each other.
func TestAckPing(t *testing.T) {
	t.Parallel()

	sender, receiver := newTestRouter(t), newTestRouter(t)
	introduceTestRouters(t, sender, receiver)
	senderIP, receiverIP := sender.instance.Identity().IP, receiver.instance.Identity().IP
	client, server := testKeys(t, senderIP, receiverIP)
	sender.instance.State().GetSession(receiverIP).SetEncryptionSession(client)
	receiver.instance.State().GetSession(senderIP).SetEncryptionSession(server)
	w := testWorker(t)
	var sent []sendPingOpts
	for _, r := range []*Router{sender, receiver} {
		r.AckPing.send = func(opts sendPingOpts) error {
			sent = append(sent, opts)
			return nil
		}
	}

	traffic, err := sender.instance.FrameBuilder().NewFrameV2(senderIP, receiverIP, frame.NetworkTraffic, nil, make([]byte, 44), nil)
	if err != nil {
		t.Fatal(err)
	}
	err = traffic.Seal(sender.instance.State().GetSession(receiverIP))
	if err != nil {
		t.Fatal(err)
	}
	err = traffic.Unseal(receiver.instance.State().GetSession(senderIP))
	if err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(time.Hour)
	if !client.Silent(later) {
		t.Fatal("unanswered traffic starts no wait for an answer")
	}
	receiver.AckPing.sendDue(w, time.Now())
	if len(sent) != 0 {
		t.Fatalf("sent %+v before an ack was due", sent)
	}
	receiver.AckPing.sendDue(w, later)
	if len(sent) != 1 || sent[0].dst != senderIP || sent[0].msgType != frame.RouterCtrl || sent[0].pingType != ackPingType {
		t.Fatalf("sent %+v, want one ack ping to the sender", sent)
	}
	err = sent[0].validate()
	if err != nil {
		t.Fatal(err)
	}

	// Deliver the ack as sendPingMsg seals it.
	data, err := receiver.pingMessage(sent[0])
	if err != nil {
		t.Fatal(err)
	}
	ack, err := receiver.instance.FrameBuilder().NewFrameV2(receiverIP, senderIP, frame.RouterCtrl, nil, data, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = ack.Seal(receiver.instance.State().GetSession(senderIP))
	if err != nil {
		t.Fatal(err)
	}
	err = sender.handleIncomingFrame(w, ack)
	if err != nil {
		t.Fatal(err)
	}
	if client.Silent(later) {
		t.Fatal("an opened ack left the sender waiting for an answer")
	}

	sent = nil
	receiver.AckPing.sendDue(w, later)
	sender.AckPing.sendDue(w, later)
	if len(sent) != 0 {
		t.Fatalf("sent %+v after the ack, want nothing", sent)
	}
}

// TestSilentKeysAreReplaced checks that a packet to a router whose keys
// sealed traffic and opened nothing back for long, as after it lost them in
// a restart, drops the keys and starts a hello, so that the packet goes out
// under new keys; that keys that got an answer stay; and that silent keys
// stay during a peering handshake with the router, which sets up new keys in
// the session that dropping it would burn.
func TestSilentKeysAreReplaced(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name       string
		unanswered time.Time
		handshake  bool
		replaced   bool
	}{
		{"unanswered for an hour", time.Now().Add(-time.Hour), false, true},
		{"answered", time.Time{}, false, false},
		{"unanswered during a handshake", time.Now().Add(-time.Hour), true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			sender, receiver := newTestRouter(t), newTestRouter(t)
			introduceTestRouters(t, sender, receiver)
			senderIP, receiverIP := sender.instance.Identity().IP, receiver.instance.Identity().IP
			client, _ := testKeys(t, senderIP, receiverIP)
			sender.instance.State().GetSession(receiverIP).SetEncryptionSession(client)
			(&state.EncryptionSessionTestHelper{EncryptionSession: client}).SetUnanswered(time.Time{}, tt.unanswered)
			sender.HelloPing.handshakeInProgress = func(netip.Addr) bool { return tt.handshake }
			var hellos []netip.Addr
			sender.HelloPing.send = func(opts sendPingOpts) error {
				hellos = append(hellos, opts.dst)
				return nil
			}

			sender.handleTunPacket(testWorker(t), testUDPPacket(senderIP, receiverIP))
			kept := sender.instance.State().GetSession(receiverIP).Encryption() == client && client.IsSetUp()
			if kept == tt.replaced {
				t.Fatalf("kept the keys %v, want %v", kept, !tt.replaced)
			}
			if hello := len(hellos) == 1 && hellos[0] == receiverIP; hello != tt.replaced {
				t.Fatalf("sent hellos to %v, want a hello %v", hellos, tt.replaced)
			}
		})
	}
}

// testUDPPacket returns an IPv6 packet of an empty UDP datagram from src to
// dst.
func testUDPPacket(src, dst netip.Addr) []byte {
	const udpProtocol = 17
	packet := make([]byte, 48)
	packet[0] = 6 << 4
	packet[5] = 8 // Payload length: the UDP header.
	packet[6] = udpProtocol
	packet[7] = 64 // Hop limit.
	copy(packet[8:24], src.AsSlice())
	copy(packet[24:40], dst.AsSlice())
	packet[41], packet[43], packet[45] = 1, 2, 8 // Ports 1 and 2, length 8.
	return packet
}
