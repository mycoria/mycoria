package router

import (
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/frame"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/state"
	"github.com/mycoria/mycoria/testutil"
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
			client, server := testKeys(t, senderIP, receiverIP)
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
			f, err := sender.instance.FrameBuilder().NewFrameV2(senderIP, receiverIP, frame.NetworkTraffic, nil, packet, nil)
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

// TestMarkedConnTakesInbound checks that a packet on a connection marked
// unreachable is delivered without an error, as the mark is about the route
// to the other router, while one on a denied connection is answered with
// "access denied"; answering the first would make the other router deny the
// connection for as long as traffic flows.
func TestMarkedConnTakesInbound(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		status  connStatus
		deliver bool
	}{
		{connStatusUnreachable, true},
		{connStatusDenied, false},
	} {
		t.Run(test.status.Name(), func(t *testing.T) {
			t.Parallel()

			sender, receiver := newTestRouter(t), newTestRouter(t)
			introduceTestRouters(t, sender, receiver)
			senderIP, receiverIP := sender.instance.Identity().IP, receiver.instance.Identity().IP
			client, server := testKeys(t, senderIP, receiverIP)
			sender.instance.State().GetSession(receiverIP).SetEncryptionSession(client)
			receiver.instance.State().GetSession(senderIP).SetEncryptionSession(server)
			inst, ok := receiver.instance.(*testInstance)
			if !ok {
				t.Fatal("not a test instance")
			}
			inst.tunDevice = &tun.Device{SendFrame: make(chan frame.Frame, 1)}
			receiver.handleTraffic.Store(true)
			sentErrors := recordErrors(receiver)

			entry := &connStateEntry{notify: make(chan connStatus)}
			entry.status.Store(uint32(test.status))
			entry.unreachableAt.Store(time.Now().Unix())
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
			f, err := sender.instance.FrameBuilder().NewFrameV2(senderIP, receiverIP, frame.NetworkTraffic, nil, packet, nil)
			if err != nil {
				t.Fatal(err)
			}
			err = f.Seal(sender.instance.State().GetSession(receiverIP))
			if err != nil {
				t.Fatal(err)
			}

			err = receiver.handleIncomingTraffic(testWorker(t), f)
			if err != nil {
				t.Fatal(err)
			}
			if delivered := len(inst.tunDevice.SendFrame) == 1; delivered != test.deliver {
				t.Errorf("delivered: %v, want %v", delivered, test.deliver)
			}
			if denied := sentErrors(senderIP, pingCodeErrorAccessDenied) > 0; denied == test.deliver {
				t.Errorf("answered with \"access denied\": %v, want %v", denied, !test.deliver)
			}
		})
	}
}

// testServiceConfigs returns a public service on TCP port 1001, so that the
// inbound connections to it are allowed, as denied ones keep no entry, and
// public ICMPv6, as `mycoria config generate` writes it.
func testServiceConfigs() []config.ServiceConfig {
	return []config.ServiceConfig{
		{Name: "test", URL: "tcp://:1001", Public: true},
		{Name: "icmp", URL: "icmp6:", Public: true},
	}
}

// testConnKey returns the key of a TCP connection of r with the router remote.
func testConnKey(r *Router, remote string, localPort, remotePort uint16) connStateKey {
	return connStateKey{
		localIP:    r.instance.Identity().IP,
		remoteIP:   netip.MustParseAddr(remote),
		protocol:   6,
		localPort:  localPort,
		remotePort: remotePort,
	}
}

// fillOpenableConnStates gives r maxOpenableConnStates entries of inbound
// connections to port 1001, maxConnStatesToOpen from each of the routers
// fd00::1:0 up, from remote ports 0 up, last seen now, so that r keeps no entry
// for a new connection that another router may open.
func fillOpenableConnStates(r *Router) {
	for i := range maxOpenableConnStates {
		entry := &connStateEntry{inbound: true, openable: true}
		entry.lastSeen.Store(time.Now().Unix())
		remote := fmt.Sprintf("fd00::1:%x", i/maxConnStatesToOpen)
		r.setConnState(testConnKey(r, remote, 1001, uint16(i%maxConnStatesToOpen)), entry)
	}
}

// TestConnStatesOfOneRouterBounded checks that a router that opens connections
// from ever new ports gets at most maxConnStatesToOpen entries, and still has
// its packets allowed beyond that, while another router gets entries for its
// own: every packet to a router goes through its entries, so that one with all
// that this router keeps could make each packet costly for this router; and
// that a connection that only local programs open to it gets an entry all the
// same. The steps run in order on one router.
func TestConnStatesOfOneRouterBounded(t *testing.T) {
	t.Parallel()

	r := newTestRouterWithConfig(t, config.MakeTestConfig(config.Store{
		ServiceConfigs: testServiceConfigs(),
	}))
	w := testWorker(t)
	for port := range maxConnStatesToOpen + 100 {
		status, _, _ := r.checkPolicy(w, true, testConnKey(r, "fd00::1", 1001, uint16(port)), 10) //nolint:gosec // The test's ports fit.
		if status != connStatusAllowed {
			t.Fatalf("connection %d is %s, want allowed", port, status.Name())
		}
	}
	remote := netip.MustParseAddr("fd00::1")
	if n := len(r.connStatesByRemote[remote]); n != maxConnStatesToOpen {
		t.Errorf("router has %d entries, want %d", n, maxConnStatesToOpen)
	}

	for name, key := range map[string]connStateKey{
		"another router's connection":    testConnKey(r, "fd00::2", 1001, 1),
		"local connection to the router": testConnKey(r, "fd00::1", 1000, 443),
	} {
		r.checkPolicy(w, key.localPort == 1001, key, 10)
		if _, ok := r.getConnState(key); !ok {
			t.Errorf("%s got no entry", name)
		}
	}
}

// TestCheckPolicyReportsOpener checks that checkPolicy reports whether this
// router opened a connection, also for the packets that come back on it, as
// that decides how long the traffic holds the other router.
func TestCheckPolicyReportsOpener(t *testing.T) {
	t.Parallel()

	r := newTestRouterWithConfig(t, config.MakeTestConfig(config.Store{
		ServiceConfigs: testServiceConfigs(),
	}))
	w := testWorker(t)

	for _, test := range []struct {
		name      string
		inbound   bool
		wantFirst bool
	}{
		{"opened here", false, true},
		{"opened there", true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			port := uint16(1000)
			if test.inbound {
				port++
			}
			_, _, first := r.checkPolicy(w, test.inbound, testConnKey(r, "fd00::1", port, 53), 10)
			_, _, reply := r.checkPolicy(w, !test.inbound, testConnKey(r, "fd00::1", port, 53), 10)
			if first != test.wantFirst || reply != test.wantFirst {
				t.Errorf("%s: opened here %v, then %v on the reply, want %v", test.name, first, reply, test.wantFirst)
			}
		})
	}
}

// testKeys returns the encryption sessions of a client, at clientIP, and a
// server, at serverIP, with matching keys.
func testKeys(t *testing.T, clientIP, serverIP netip.Addr) (client, server *state.EncryptionSession) {
	t.Helper()

	client = state.NewEncryptionSession(clientIP, serverIP)
	offers, err := client.InitKeyClientStart([]string{m.DefaultSuite})
	if err != nil {
		t.Fatal(err)
	}
	server = state.NewEncryptionSession(serverIP, clientIP)
	reply, replyType, err := server.InitKeyServer(offers, []string{m.DefaultSuite})
	if err != nil {
		t.Fatal(err)
	}
	err = client.InitKeyClientComplete(reply, replyType)
	if err != nil {
		t.Fatal(err)
	}
	return client, server
}

// TestConnStatesBounded checks that checkPolicy keeps no entry for a new
// connection that the inbound policy lets another router open while
// maxOpenableConnStates such connections have one, whichever router sent its
// first packet, and still allows its packets in both directions and counts it
// as opened by the other router: so that a router that opens connections with ever new
// ports, which the local system answers, cannot make this router keep an entry
// for each, nor hold it as if this router had opened them; that a connection
// that only this router can open gets an entry all the same, so that its
// replies count as its own and the inbound policy does not deny them; and that
// an entry that expires frees its place. The steps run in order on one router.
func TestConnStatesBounded(t *testing.T) {
	t.Parallel()

	r := newTestRouterWithConfig(t, config.MakeTestConfig(config.Store{
		ServiceConfigs: testServiceConfigs(),
	}))
	w := testWorker(t)
	key := func(remote string, localPort, remotePort uint16) connStateKey {
		return testConnKey(r, remote, localPort, remotePort)
	}
	fillOpenableConnStates(r)

	opened := key("fd00::2", 1001, 1000)
	for _, step := range []struct {
		name    string
		inbound bool
	}{
		{"packet of a new connection to the service", true},
		{"reply from the service", false},
	} {
		status, _, openedHere := r.checkPolicy(w, step.inbound, opened, 10)
		if status != connStatusAllowed || openedHere {
			t.Errorf("%s over the limit is %s, opened here %v; want allowed, opened there",
				step.name, status.Name(), openedHere)
		}
		if _, ok := r.getConnState(opened); ok {
			t.Errorf("%s over the limit got an entry", step.name)
		}
	}

	outbound := key("fd00::2", 1000, 443)
	status, _, _ := r.checkPolicy(w, false, outbound, 10)
	if status != connStatusAllowed {
		t.Errorf("new outbound connection is %s, want allowed", status.Name())
	}
	status, _, openedHere := r.checkPolicy(w, true, outbound, 10)
	if status != connStatusAllowed || !openedHere {
		t.Errorf("reply on an outbound connection is %s, opened here %v; want allowed, opened here",
			status.Name(), openedHere)
	}

	expired, _ := r.getConnState(key("fd00::1:0", 1001, 0))
	expired.lastSeen.Store(0)
	r.cleanConnStates()
	status, _, _ = r.checkPolicy(w, true, opened, 10)
	if _, ok := r.getConnState(opened); status != connStatusAllowed || !ok {
		t.Errorf("connection to the service after an entry expired is %s, entry kept %v; want allowed, kept",
			status.Name(), ok)
	}
}

// TestIsolationAllowsOpenable checks that under isolation a connection that
// the inbound policy lets the other router open on a service's port is allowed
// in both directions, whichever router sent its first packet and whether or
// not it gets an entry, so that a router that fills the entries cannot make
// this router drop its services' replies; that a connection that only local
// programs can open to a router that is not a friend is still prohibited, and
// keeps its entry while the entries of openable connections are full; and that
// ICMPv6, which the policy lets every router send but any local program can
// send too, is allowed to such a router only while an entry of that router's
// own ICMPv6 lasts, and, as a known limit, not while the entries are full;
// and that such a router's ICMPv6 lifts the prohibition that a local
// program's ICMPv6 to it got, so that a local ping does not make this router
// refuse that router's pings. The steps run in order on one router.
func TestIsolationAllowsOpenable(t *testing.T) {
	t.Parallel()

	r := newTestRouterWithConfig(t, config.MakeTestConfig(config.Store{
		Router:         config.Router{Isolate: true},
		ServiceConfigs: testServiceConfigs(),
	}))
	w := testWorker(t)
	key := func(remote string, localPort, remotePort uint16) connStateKey {
		return testConnKey(r, remote, localPort, remotePort)
	}
	check := func(name string, inbound bool, key connStateKey, want connStatus, wantEntry bool) {
		t.Helper()

		status, _, _ := r.checkPolicy(w, inbound, key, 10)
		_, entry := r.getConnState(key)
		if status != want || entry != wantEntry {
			t.Errorf("%s is %s, entry kept %v; want %s, kept %v", name, status.Name(), entry, want.Name(), wantEntry)
		}
	}

	icmp := func(remote string) connStateKey {
		return connStateKey{localIP: r.instance.Identity().IP, remoteIP: netip.MustParseAddr(remote), protocol: 58}
	}

	check("first packet of the service", false, key("fd00::2", 1001, 1000), connStatusAllowed, true)
	check("connection to a router that is not a friend", false, key("fd00::2", 1000, 443), connStatusProhibited, true)
	check("ICMPv6 to a router that is not a friend", false, icmp("fd00::2"), connStatusProhibited, true)
	check("ICMPv6 from the router that ICMPv6 was refused to", true, icmp("fd00::2"), connStatusAllowed, true)
	check("ICMPv6 to that router after", false, icmp("fd00::2"), connStatusAllowed, true)
	check("ICMPv6 from a router that is not a friend", true, icmp("fd00::4"), connStatusAllowed, true)
	check("ICMPv6 reply to a router that is not a friend", false, icmp("fd00::4"), connStatusAllowed, true)

	fillOpenableConnStates(r)
	check("connection to the service over the limit", true, key("fd00::3", 1001, 1000), connStatusAllowed, false)
	check("reply of the service over the limit", false, key("fd00::3", 1001, 1000), connStatusAllowed, false)
	check("connection to a router that is not a friend over the limit", false, key("fd00::3", 1000, 443),
		connStatusProhibited, true)
	check("ICMPv6 from a router that is not a friend over the limit", true, icmp("fd00::5"), connStatusAllowed, false)
	check("ICMPv6 reply to a router that is not a friend over the limit", false, icmp("fd00::5"),
		connStatusProhibited, false)
}

// TestOpenableNeverOpenedHere checks that a connection that the inbound
// policy lets the other router open does not count as opened here, even when
// this router's packet is the first that gets an entry, so that a router whose
// first packet got none cannot get this router to hold it as if it had opened
// the connection. This holds for a protocol without ports too, such as the
// ICMPv6 that `mycoria config generate` lets every router send, as a known
// limit.
func TestOpenableNeverOpenedHere(t *testing.T) {
	t.Parallel()

	r := newTestRouterWithConfig(t, config.MakeTestConfig(config.Store{
		ServiceConfigs: testServiceConfigs(),
	}))
	w := testWorker(t)
	for _, key := range []connStateKey{
		{protocol: 6, localPort: 1001, remotePort: 1000},
		{protocol: 58},
	} {
		key.localIP = r.instance.Identity().IP
		key.remoteIP = netip.MustParseAddr("fd00::1")
		_, _, first := r.checkPolicy(w, false, key, 10)
		_, _, next := r.checkPolicy(w, true, key, 10)
		if first || next {
			t.Errorf("protocol %d: service connection opened here %v, then %v; want opened there",
				key.protocol, first, next)
		}
	}
}

// TestDeniedInboundAddsNoConnState checks that an inbound packet that the
// policy denies adds no entry, so that a router cannot fill the table with
// packets to ports without a service, and that every such packet is denied.
func TestDeniedInboundAddsNoConnState(t *testing.T) {
	t.Parallel()

	r := newTestRouter(t)
	key := connStateKey{localIP: r.instance.Identity().IP, remoteIP: netip.MustParseAddr("fd00::1"), protocol: 6, localPort: 22, remotePort: 1000}
	for range 2 {
		status, _, _ := r.checkPolicy(testWorker(t), true, key, 10)
		if status != connStatusDenied {
			t.Errorf("inbound packet without a service is %s, want denied", status.Name())
		}
	}
	if _, ok := r.getConnState(key); ok {
		t.Error("kept an entry for a denied inbound packet")
	}
}

// TestUnknownSenderGetsNoKeysError checks that a sealed frame from a router
// that this router does not know is answered with a signed "no encryption
// keys" error, which a router without keys for this router can verify, so
// that a router that this router forgot, as after a restart, drops the keys
// that it would otherwise use as long as it sends; and that it is not
// answered while a hello to that router is pending, whose response sets up
// the keys.
func TestUnknownSenderGetsNoKeysError(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name    string
		pending bool
	}{
		{"unknown", false},
		{"unknown with a hello pending", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			sender, receiver := newTestRouter(t), newTestRouter(t)
			senderIP, receiverIP := sender.instance.Identity().IP, receiver.instance.Identity().IP
			err := sender.instance.State().AddRouter(&receiver.instance.Identity().PublicAddress, false)
			if err != nil {
				t.Fatal(err)
			}
			client, _ := testKeys(t, senderIP, receiverIP)
			sender.instance.State().GetSession(receiverIP).SetEncryptionSession(client)
			if test.pending {
				receiver.HelloPing.setActive(senderIP, &helloPingState{
					notify:  make(chan struct{}),
					expires: time.Now().Add(helloTimeout),
				})
			}
			var sent []sendPingOpts
			receiver.ErrorPing.send = func(opts sendPingOpts) error {
				sent = append(sent, opts)
				return nil
			}
			f, err := sender.instance.FrameBuilder().NewFrameV2(senderIP, receiverIP, frame.NetworkTraffic, nil, make([]byte, 44), nil)
			if err != nil {
				t.Fatal(err)
			}
			err = f.Seal(sender.instance.State().GetSession(receiverIP))
			if err != nil {
				t.Fatal(err)
			}

			err = receiver.handleIncomingTraffic(testWorker(t), f)
			if err == nil {
				t.Fatal("accepted a frame from an unknown router")
			}
			if test.pending {
				if len(sent) != 0 {
					t.Fatalf("answered while a hello is pending: %+v", sent)
				}
				return
			}
			if len(sent) != 1 || sent[0].dst != senderIP || sent[0].msgType != frame.RouterPing ||
				errCode(sent[0].pingCode) != pingCodeErrorNoEncryptionKeys {
				t.Fatalf("sent %+v, want one signed \"no encryption keys\" error to the sender", sent)
			}
			err = sender.ErrorPing.Handle(testWorker(t),
				testPingFrame(t, receiverIP, senderIP, sent[0].pingData),
				&PingHeader{PingType: errorPingType, PingCode: sent[0].pingCode}, sent[0].pingData,
			)
			if err != nil {
				t.Fatal(err)
			}
			if sender.instance.State().GetSession(receiverIP).Encryption().IsSetUp() {
				t.Fatal("the sender kept its keys for the router that forgot it")
			}
		})
	}
}

// TestUnknownSenderAddedSinceGetsNoError checks that answerUnknownSender sends
// no "no encryption keys" error to a router that has an entry by the time it
// answers, as when a hello response from the router was handled after its
// frame found no entry, so that the router keeps the keys that the response
// set up.
func TestUnknownSenderAddedSinceGetsNoError(t *testing.T) {
	t.Parallel()

	sender, receiver := newTestRouter(t), newTestRouter(t)
	introduceTestRouters(t, sender, receiver)
	var sent []sendPingOpts
	receiver.ErrorPing.send = func(opts sendPingOpts) error {
		sent = append(sent, opts)
		return nil
	}

	err := receiver.answerUnknownSender(sender.instance.Identity().IP)
	if err != nil {
		t.Fatal(err)
	}
	if len(sent) != 0 {
		t.Fatalf("answered a router that has an entry: %+v", sent)
	}
}

// TestBadPacketReturnsFrameOnce checks that a packet that fails the checks of
// incoming traffic is returned to the frame pool once, by the frame handler,
// so that a router cannot make the frame handler panic with such packets.
func TestBadPacketReturnsFrameOnce(t *testing.T) {
	t.Parallel()

	other := netip.MustParseAddr("fd00::1")
	for _, test := range []struct {
		name string
		// src and dst are the packet's, if not the routers'.
		src, dst  netip.Addr
		denied    bool
		errorFail bool
	}{
		{"src does not match", other, netip.Addr{}, false, false},
		{"dst does not match", netip.Addr{}, other, false, false},
		{"denied and the error fails to send", netip.Addr{}, netip.Addr{}, true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			sender, receiver := newTestRouter(t), newTestRouter(t)
			introduceTestRouters(t, sender, receiver)
			senderIP, receiverIP := sender.instance.Identity().IP, receiver.instance.Identity().IP
			client, server := testKeys(t, senderIP, receiverIP)
			sender.instance.State().GetSession(receiverIP).SetEncryptionSession(client)
			receiver.instance.State().GetSession(senderIP).SetEncryptionSession(server)
			receiver.ErrorPing.send = func(sendPingOpts) error {
				if test.errorFail {
					return errors.New("send failed")
				}
				return nil
			}
			if test.denied {
				entry := &connStateEntry{inbound: true, notify: make(chan connStatus)}
				entry.status.Store(uint32(connStatusDenied))
				receiver.setConnState(connStateKey{
					localIP:    receiverIP,
					remoteIP:   senderIP,
					protocol:   17,
					localPort:  53,
					remotePort: 1000,
				}, entry)
			}

			src, dst := senderIP, receiverIP
			if test.src.IsValid() {
				src = test.src
			}
			if test.dst.IsValid() {
				dst = test.dst
			}
			packet := make([]byte, 44)
			packet[6] = 17
			copy(packet[8:24], src.AsSlice())
			copy(packet[24:40], dst.AsSlice())
			m.PutUint16(packet[40:42], 1000)
			m.PutUint16(packet[42:44], 53)
			f, err := sender.instance.FrameBuilder().NewFrameV2(senderIP, receiverIP, frame.NetworkTraffic, nil, packet, nil)
			if err != nil {
				t.Fatal(err)
			}
			err = f.Seal(sender.instance.State().GetSession(receiverIP))
			if err != nil {
				t.Fatal(err)
			}

			func() {
				defer func() {
					if p := recover(); p != nil {
						t.Fatalf("frame handler panicked: %v", p)
					}
				}()
				receiver.handleFrameOrDrop(testWorker(t), f)
			}()
			defer func() {
				if recover() == nil {
					t.Fatal("frame handler did not return the frame to the pool")
				}
			}()
			f.ReturnToPool()
		})
	}
}

// TestRejectsOnlyValidPackets checks that a router that does not handle
// traffic rejects a packet only once it passed the integrity check, with an
// error that names this router as the destination, as receivers require, and
// returns the frame of the rejected packet to the pool; and that an invalid
// packet gets no error.
func TestRejectsOnlyValidPackets(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name  string
		valid bool
	}{
		{"valid", true},
		{"for another destination", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			sender, receiver := newTestRouter(t), newTestRouter(t)
			introduceTestRouters(t, sender, receiver)
			senderIP, receiverIP := sender.instance.Identity().IP, receiver.instance.Identity().IP
			client, server := testKeys(t, senderIP, receiverIP)
			sender.instance.State().GetSession(receiverIP).SetEncryptionSession(client)
			receiver.instance.State().GetSession(senderIP).SetEncryptionSession(server)
			receiver.handleTraffic.Store(false)
			var sent []sendPingOpts
			receiver.ErrorPing.send = func(opts sendPingOpts) error {
				sent = append(sent, opts)
				return nil
			}

			packetDst := receiverIP
			if !test.valid {
				packetDst = netip.MustParseAddr("fd00::1")
			}
			packet := make([]byte, 44)
			packet[6] = 17
			copy(packet[8:24], senderIP.AsSlice())
			copy(packet[24:40], packetDst.AsSlice())
			m.PutUint16(packet[42:44], 53)
			f, err := sender.instance.FrameBuilder().NewFrameV2(senderIP, receiverIP, frame.NetworkTraffic, nil, packet, nil)
			if err != nil {
				t.Fatal(err)
			}
			err = f.Seal(sender.instance.State().GetSession(receiverIP))
			if err != nil {
				t.Fatal(err)
			}

			err = receiver.handleIncomingTraffic(testWorker(t), f)
			if !test.valid {
				if err == nil || len(sent) != 0 {
					t.Fatalf("invalid packet: err %v, sent %+v, want an error and no error ping", err, sent)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !testutil.ReturnedToPool(f) {
				t.Error("rejected packet's frame not returned to the pool")
			}
			if len(sent) != 1 || sent[0].dst != senderIP || errCode(sent[0].pingCode) != pingCodeErrorRejected {
				t.Fatalf("sent %+v, want one \"rejected\" error to the sender", sent)
			}
			msg := &accessDeniedMsg{}
			err = cbor.Unmarshal(sent[0].pingData, msg)
			if err != nil {
				t.Fatal(err)
			}
			if msg.DstIP != receiverIP || msg.Protocol != 17 || msg.DstPort != 53 {
				t.Fatalf("rejected %+v, want this router's IP and the packet's port", msg)
			}
		})
	}
}

// TestKeysThatDoNotOpenAreReplaced checks that a router drops keys under
// which frames keep failing to open, when they never opened one, as when the
// sender holds keys of another key exchange; and that the sender's next frame
// then gets "no encryption keys", which makes the sender drop its keys too, so
// that the next frame between the routers sets up new ones at both.
func TestKeysThatDoNotOpenAreReplaced(t *testing.T) {
	t.Parallel()

	sender, receiver := newTestRouter(t), newTestRouter(t)
	introduceTestRouters(t, sender, receiver)
	senderIP, receiverIP := sender.instance.Identity().IP, receiver.instance.Identity().IP
	client, _ := testKeys(t, senderIP, receiverIP)
	_, other := testKeys(t, senderIP, receiverIP)
	sender.instance.State().GetSession(receiverIP).SetEncryptionSession(client)
	receiver.instance.State().GetSession(senderIP).SetEncryptionSession(other)
	var sent []sendPingOpts
	receiver.ErrorPing.send = func(opts sendPingOpts) error {
		sent = append(sent, opts)
		return nil
	}
	sendFrame := func() error {
		f, err := sender.instance.FrameBuilder().NewFrameV2(senderIP, receiverIP, frame.NetworkTraffic, nil, make([]byte, 44), nil)
		if err != nil {
			t.Fatal(err)
		}
		err = f.Seal(sender.instance.State().GetSession(receiverIP))
		if err != nil {
			t.Fatal(err)
		}
		return receiver.handleIncomingTraffic(testWorker(t), f)
	}

	// state's keysFailFrames over keysFailTime.
	const failFrames, failTime = 10, 10 * time.Second
	for i := range failFrames {
		if i == failFrames-1 {
			(&state.EncryptionSessionTestHelper{EncryptionSession: other}).BackdateOpenFailures(failTime)
		}
		if sendFrame() == nil {
			t.Fatal("accepted a frame sealed with other keys")
		}
		if dropped := !other.IsSetUp(); dropped != (i == failFrames-1) {
			t.Fatalf("keys dropped %v after %d failed frames", dropped, i+1)
		}
	}
	if receiver.instance.State().GetSession(senderIP).Encryption() == other {
		t.Fatal("the receiver kept keys that do not open")
	}
	if len(sent) != 0 {
		t.Fatalf("answered frames while it had keys: %+v", sent)
	}

	err := sendFrame()
	if err != nil {
		t.Fatal(err)
	}
	if len(sent) != 1 || sent[0].dst != senderIP || errCode(sent[0].pingCode) != pingCodeErrorNoEncryptionKeys {
		t.Fatalf("sent %+v, want one \"no encryption keys\" error to the sender", sent)
	}
	err = sender.ErrorPing.Handle(testWorker(t),
		testPingFrame(t, receiverIP, senderIP, sent[0].pingData),
		&PingHeader{PingType: errorPingType, PingCode: sent[0].pingCode}, sent[0].pingData,
	)
	if err != nil {
		t.Fatal(err)
	}
	if sender.instance.State().GetSession(receiverIP).Encryption().IsSetUp() {
		t.Fatal("the sender kept keys that the receiver cannot open")
	}
}
