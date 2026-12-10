package router

import (
	"net/netip"
	"testing"
	"time"

	"github.com/mycoria/mycoria/frame"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/state"
	"github.com/mycoria/mycoria/tun"
)

// TestIncomingTrafficHoldsRouter checks that a packet of a connection that
// the policy allowed holds its sender in the router table for a week if this
// router opened the connection, as the local user chose to talk to it, and
// only as long as its keys if the sender opened it.
func TestIncomingTrafficHoldsRouter(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name    string
		inbound bool
		min     time.Duration
		max     time.Duration
	}{
		{"connection opened here", false, 7 * 24 * time.Hour, 8 * 24 * time.Hour},
		{"connection opened there", true, time.Hour - time.Minute, 2 * time.Hour},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			sender, receiver := newTestRouter(t), newTestRouter(t)
			introduceTestRouters(t, sender, receiver)
			senderIP, receiverIP := sender.instance.Identity().IP, receiver.instance.Identity().IP
			client, server := testKeys(t)
			sender.instance.State().GetSession(receiverIP).SetEncryptionSession(client)
			receiver.instance.State().GetSession(senderIP).SetEncryptionSession(server)
			inst, ok := receiver.instance.(*testInstance)
			if !ok {
				t.Fatal("not a test instance")
			}
			inst.tunDevice = &tun.Device{SendFrame: make(chan frame.Frame, 1)}
			receiver.handleTraffic.Store(true)

			entry := &connStateEntry{inbound: test.inbound, notify: make(chan connStatus)}
			entry.status.Store(uint32(connStatusAllowed))
			receiver.setConnState(connStateKey{
				localIP:    receiverIP,
				remoteIP:   senderIP,
				protocol:   17,
				localPort:  53,
				remotePort: 1000,
			}, entry)

			packet := make([]byte, 44)
			packet[6] = 17
			copy(packet[8:24], senderIP.AsSlice())
			copy(packet[24:40], receiverIP.AsSlice())
			m.PutUint16(packet[40:42], 1000)
			m.PutUint16(packet[42:44], 53)
			f, err := sender.instance.FrameBuilder().NewFrameV1(senderIP, receiverIP, frame.NetworkTraffic, nil, packet, nil)
			if err != nil {
				t.Fatal(err)
			}
			err = f.Seal(sender.instance.State().GetSession(receiverIP))
			if err != nil {
				t.Fatal(err)
			}

			now := time.Now()
			err = receiver.handleIncomingTraffic(testWorker(t), f)
			if err != nil {
				t.Fatal(err)
			}
			got := receiver.instance.State().ReplayInfo(senderIP).KeepUntil
			if got.Before(now.Add(test.min)) || got.After(now.Add(test.max)) {
				t.Fatalf("sender held until %v from now, want between %v and %v", got.Sub(now), test.min, test.max)
			}
		})
	}
}

// TestCheckPolicyReportsOpener checks that checkPolicy reports whether this
// router opened a connection, also for the packets that come back on it, as
// that decides how long the traffic holds the other router.
func TestCheckPolicyReportsOpener(t *testing.T) {
	t.Parallel()

	r := newTestRouter(t)
	w := testWorker(t)
	key := func(port uint16) connStateKey {
		return connStateKey{
			localIP:    r.instance.Identity().IP,
			remoteIP:   netip.MustParseAddr("fd00::1"),
			protocol:   17,
			localPort:  port,
			remotePort: 53,
		}
	}

	for _, test := range []struct {
		name      string
		inbound   bool
		wantFirst bool
	}{
		{"opened here", false, true},
		{"opened there", true, false},
	} {
		port := uint16(1000)
		if test.inbound {
			port++
		}
		_, _, first := r.checkPolicy(w, test.inbound, key(port), 10)
		_, _, reply := r.checkPolicy(w, !test.inbound, key(port), 10)
		if first != test.wantFirst || reply != test.wantFirst {
			t.Errorf("%s: opened here %v, then %v on the reply, want %v", test.name, first, reply, test.wantFirst)
		}
	}
}

// testKeys returns a client's and a server's encryption session with the
// same keys.
func testKeys(t *testing.T) (client, server *state.EncryptionSession) {
	t.Helper()

	client = state.NewEncryptionSession()
	kxKey, kxType, err := client.InitKeyClientStart(m.DefaultSuite)
	if err != nil {
		t.Fatal(err)
	}
	server = state.NewEncryptionSession()
	reply, replyType, err := server.InitKeyServer(kxKey, kxType)
	if err != nil {
		t.Fatal(err)
	}
	err = client.InitKeyClientComplete(reply, replyType)
	if err != nil {
		t.Fatal(err)
	}
	return client, server
}
