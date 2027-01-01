package router

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"

	"github.com/mycoria/mycoria/api/httpapi"
	"github.com/mycoria/mycoria/api/netstack"
	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/frame"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/peering"
	"github.com/mycoria/mycoria/state"
	"github.com/mycoria/mycoria/switchr"
	"github.com/mycoria/mycoria/testutil"
	"github.com/mycoria/mycoria/tun"
)

// newRoutableTestRouter returns a router with an address that settings accept,
// and the settings that makeStore returns for it. It has a tun device without a
// device behind it, unless the settings disable that.
func newRoutableTestRouter(t *testing.T, makeStore func(own netip.Addr) config.Store) *Router {
	t.Helper()

	prefix, err := m.GetCountryPrefix("DE")
	if err != nil {
		t.Fatal(err)
	}
	id, _, err := m.GenerateRoutableAddress(t.Context(), []netip.Prefix{prefix}, nil, 1000)
	if err != nil {
		t.Fatal(err)
	}
	inst := &testInstance{
		config:       config.MakeTestConfig(makeStore(id.IP)),
		identity:     id,
		frameBuilder: frame.NewFrameBuilder(),
	}
	inst.frameBuilder.SetFrameMargins(peering.FrameOffset, peering.FrameOverhead)
	inst.state = state.New(inst, nil)
	if !inst.config.System.DisableTun {
		inst.tunDevice = &tun.Device{
			RecvRaw:   make(chan []byte, 1000),
			SendRaw:   make(chan []byte, 1000),
			SendFrame: make(chan frame.Frame, 1000),
		}
	}
	if len(inst.config.DashboardFor) > 0 {
		inst.dashboard, err = netstack.New(inst, id.IP, nil)
		if err != nil {
			t.Fatal(err)
		}
	}
	r, err := New(inst, Config{})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// startTestRouters starts the server and the clients, each of which peers with
// the server through pipes.
func startTestRouters(t *testing.T, server *Router, clients ...*Router) {
	t.Helper()

	for _, r := range append([]*Router{server}, clients...) {
		inst := r.instance.(*testInstance) //nolint:forcetypeassert // The test router's instance.
		inst.switchr = switchr.New(inst, r.Input())
		inst.peering = peering.New(peeringInstance{inst, r.table}, inst.switchr.Input())
		err := inst.switchr.Start()
		if err != nil {
			t.Fatal(err)
		}
		err = r.Start()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			r.mgr.Cancel()
			inst.switchr.Manager().Cancel()
			_ = inst.peering.Stop()
		})
	}
	// Peering requests are dated a millisecond back, and a router refuses frames
	// dated before its start.
	time.Sleep(5 * time.Millisecond)
	for _, client := range clients {
		url := &m.PeeringURL{Protocol: client.instance.Identity().IP.String()} // One for each pair.
		serverPipe, clientPipe := peering.NewConnectedPipeStacks()
		server.instance.Peering().AddProtocol(url.Protocol, serverPipe)
		client.instance.Peering().AddProtocol(url.Protocol, clientPipe)
		_, err := server.instance.Peering().StartListener(url, netip.IPv4Unspecified())
		if err != nil {
			t.Fatal(err)
		}
		_, err = client.instance.Peering().PeerWith(url, netip.IPv4Unspecified())
		if err != nil {
			t.Fatal(err)
		}
	}
}

// httpClientOf returns an HTTP client for a program on the device of the
// router, whose tun device it takes the other side of; see testutil.HTTPClient.
func httpClientOf(t *testing.T, r *Router, address netip.AddrPort) *http.Client {
	t.Helper()

	device := r.instance.TunDevice()
	return testutil.HTTPClient(t, r.instance.Identity().IP, r.instance.Config().TunMTU(), address,
		func(packet []byte) { device.RecvRaw <- packet },
		func(ctx context.Context) []byte {
			select {
			case f := <-device.SendFrame:
				packet := bytes.Clone(f.MessageData())
				f.ReturnToPool()
				return packet
			case packet := <-device.SendRaw: // An ICMPv6 error.
				return packet
			case <-ctx.Done():
				return nil
			}
		})
}

// TestDashboardForOtherRouters checks that a router in system.dashboard_for
// opens the dashboard of this one, which has no tun device, under its address
// and the names that the config resolves to it: the whole answer gets through,
// also one that takes many packets. A website that points its own name at the
// router gets nothing, and neither does a router that the setting does not name.
// The router that opened the dashboard notes that, for its user to save this one;
// the others do not: neither one that got no answer, nor this one, which only
// answered.
func TestDashboardForOtherRouters(t *testing.T) {
	t.Parallel()

	noSettings := func(netip.Addr) config.Store { return config.Store{} }
	laptop, stranger := newRoutableTestRouter(t, noSettings), newRoutableTestRouter(t, noSettings)
	server := newRoutableTestRouter(t, func(own netip.Addr) config.Store {
		return config.Store{
			FriendConfigs: []config.FriendConfig{{Name: "laptop", IP: laptop.instance.Identity().IP.String()}},
			ResolveConfig: map[string]string{"home.myco": own.String()},
			System:        config.System{DisableTun: true, DashboardFor: []string{"laptop"}},
		}
	})
	serverIP := server.instance.Identity().IP

	api, err := httpapi.New(server.instance, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	page := strings.Repeat("0123456789abcdef", 12_500)
	api.HandleFunc("/table", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, page) })
	ln, err := server.instance.DashboardStack().ListenTCPForRouters(config.RemoteDashboardPort)
	if err != nil {
		t.Fatal(err)
	}
	api.ServeRemote(ln)
	err = api.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer api.Stop() //nolint:errcheck // Logs its errors.
	startTestRouters(t, server, laptop, stranger)

	address := netip.AddrPortFrom(serverIP, config.RemoteDashboardPort)
	client := httpClientOf(t, laptop, address)
	for _, tt := range []struct {
		host string
		want int
	}{
		{address.String(), http.StatusOK},
		{"home.myco:909", http.StatusOK},
		{"evil.example:909", http.StatusForbidden},
		{"router.myco:909", http.StatusForbidden}, // The laptop's own router.
	} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+tt.host+"/table", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set(httpapi.ProgramHeader, "1")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", tt.host, err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || resp.StatusCode != tt.want || (string(body) == page) != (tt.want == http.StatusOK) {
			t.Errorf("%s: got status %d with %d bytes and error %v, want status %d", tt.host, resp.StatusCode, len(body), err, tt.want)
		}
	}

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, httpapi.RemoteURL(serverIP)+"/table", nil)
	if err != nil {
		t.Fatal(err)
	}
	client = httpClientOf(t, stranger, address)
	client.Timeout = time.Second
	resp, err := client.Do(req)
	if err == nil {
		_ = resp.Body.Close()
		t.Errorf("a router that the config does not name got status %d", resp.StatusCode)
	}

	opened := laptop.OpenedDashboards()
	if len(opened) != 1 || opened[0].Router != serverIP || time.Since(opened[0].LastSeen) > time.Minute {
		t.Errorf("the laptop opened the dashboards %v, want that of %s", opened, serverIP)
	}
	for name, r := range map[string]*Router{"server": server, "stranger": stranger} {
		if opened := r.OpenedDashboards(); len(opened) != 0 {
			t.Errorf("the %s opened the dashboards %v, want none", name, opened)
		}
	}
}

// testTCPPacket returns an IPv6 packet from src to dst that opens a TCP
// connection.
func testTCPPacket(src, dst netip.AddrPort) []byte {
	from, to := tcpip.AddrFromSlice(src.Addr().AsSlice()), tcpip.AddrFromSlice(dst.Addr().AsSlice())
	packet := make([]byte, header.IPv6MinimumSize+header.TCPMinimumSize)
	header.IPv6(packet).Encode(&header.IPv6Fields{
		PayloadLength:     header.TCPMinimumSize,
		TransportProtocol: tcp.ProtocolNumber,
		HopLimit:          64,
		SrcAddr:           from,
		DstAddr:           to,
	})
	segment := header.TCP(packet[header.IPv6MinimumSize:])
	segment.Encode(&header.TCPFields{
		SrcPort:    src.Port(),
		DstPort:    dst.Port(),
		SeqNum:     1,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagSyn,
		WindowSize: 1000,
	})
	segment.SetChecksum(^segment.CalculateChecksum(header.PseudoHeaderChecksum(tcp.ProtocolNumber, from, to, header.TCPMinimumSize)))
	return packet
}

// giveTestRoutersKeys introduces the routers to each other and gives them session
// keys, so that receiver takes the traffic of sender.
func giveTestRoutersKeys(t *testing.T, sender, receiver *Router) {
	t.Helper()

	introduceTestRouters(t, sender, receiver)
	senderIP, receiverIP := sender.instance.Identity().IP, receiver.instance.Identity().IP
	client, server := testKeys(t, senderIP, receiverIP)
	sender.instance.State().GetSession(receiverIP).SetEncryptionSession(client)
	receiver.instance.State().GetSession(senderIP).SetEncryptionSession(server)
}

// receiveTestPacket lets receiver handle the packet in a sealed frame of sender,
// after giveTestRoutersKeys.
func receiveTestPacket(t *testing.T, sender, receiver *Router, packet []byte) {
	t.Helper()

	senderIP, receiverIP := sender.instance.Identity().IP, receiver.instance.Identity().IP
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
}

// TestDashboardStackGetsOnlyAllowed checks which packets of other routers get
// to the stack that serves the dashboard: only those to its port that the policy
// lets the other router open. A router that the setting does not name must not
// get there either by answering a connection that a local program opened to it
// from that port, whose packets the policy allows. A router without a tun device
// still rejects the rest, instead of failing on the missing device.
func TestDashboardStackGetsOnlyAllowed(t *testing.T) {
	t.Parallel()

	const (
		toDashboard = "dashboard"
		toDevice    = "tun device"
		denied      = "denied"
		rejected    = "rejected"
	)
	const port = config.RemoteDashboardPort
	for _, tt := range []struct {
		name       string
		off        bool // Whether system.dashboard_for is not set.
		listed     bool // Whether it names the sender.
		tun        bool // Whether this router has a tun device.
		udp        bool
		ping       bool // Whether the packet is ICMPv6.
		service    bool // Whether this router shares a service on the UDP port.
		port       uint16
		openedHere bool // Whether a local program opened the connection, from port.
		want       string
	}{
		{name: "listed", listed: true, port: port, want: toDashboard},
		{name: "listed, with a tun device", listed: true, tun: true, port: port, want: toDashboard},
		{name: "not listed", port: port, want: denied},
		{name: "not listed, with a tun device", tun: true, port: port, want: denied},
		{name: "not listed, on a connection opened here", tun: true, port: port, openedHere: true, want: toDevice},
		{name: "listed, UDP", listed: true, tun: true, udp: true, port: port, want: denied},
		{name: "listed, UDP service on the port", listed: true, tun: true, udp: true, service: true, port: port, want: toDevice},
		{name: "listed, other port", listed: true, tun: true, port: 80, want: denied},
		{name: "listed, other port without a tun device", listed: true, port: 80, want: rejected},
		{name: "listed, ping", listed: true, tun: true, ping: true, want: toDevice},
		{name: "listed, ping without a tun device", listed: true, ping: true, want: rejected},
		{name: "not listed, ping", tun: true, ping: true, want: denied},
		{name: "no dashboard for others", off: true, tun: true, port: port, want: denied},
		{name: "no dashboard for others, without a tun device", off: true, port: port, want: rejected},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			sender := newRoutableTestRouter(t, func(netip.Addr) config.Store { return config.Store{} })
			senderIP := sender.instance.Identity().IP
			receiver := newRoutableTestRouter(t, func(netip.Addr) config.Store {
				system := config.System{DisableTun: !tt.tun, DashboardFor: []string{"fd1f::1"}}
				switch {
				case tt.off:
					system.DashboardFor = nil
				case tt.listed:
					system.DashboardFor = append(system.DashboardFor, senderIP.String())
				}
				store := config.Store{System: system}
				if tt.service {
					store.ServiceConfigs = []config.ServiceConfig{{Name: "x", URL: "udp://:909", Public: true}}
				}
				return store
			})
			giveTestRoutersKeys(t, sender, receiver)
			receiverIP := receiver.instance.Identity().IP
			got := ""
			receiver.ErrorPing.send = func(opts sendPingOpts) error {
				got = map[errCode]string{pingCodeErrorAccessDenied: denied, pingCodeErrorRejected: rejected}[errCode(opts.pingCode)]
				return nil
			}

			packet := testTCPPacket(netip.AddrPortFrom(senderIP, 443), netip.AddrPortFrom(receiverIP, tt.port))
			switch {
			case tt.udp:
				packet[6] = 17
			case tt.ping:
				packet[6] = 58
			}
			if tt.openedHere {
				_, _, openedHere := receiver.checkPolicy(testWorker(t), false, connStateKey{
					localIP: receiverIP, remoteIP: senderIP, protocol: 6, localPort: tt.port, remotePort: 443,
				}, len(packet))
				if !openedHere {
					t.Fatal("the connection does not count as opened here")
				}
			}
			receiveTestPacket(t, sender, receiver, packet)

			// The stack answers a packet soon, with a refusal, as nothing listens in it.
			if stack := receiver.instance.DashboardStack(); stack != nil {
				wait := 100 * time.Millisecond
				if tt.want == toDashboard {
					wait = 10 * time.Second // Also on a busy machine.
				}
				ctx, cancel := context.WithTimeout(t.Context(), wait)
				defer cancel()
				answer := stack.ReadPacket(ctx)
				if answer != nil {
					got += toDashboard
				}
			}
			if tt.tun && len(receiver.instance.TunDevice().SendFrame) > 0 {
				got += toDevice
			}
			if got != tt.want {
				t.Errorf("the packet went to %q, want %q", got, tt.want)
			}
		})
	}
}
