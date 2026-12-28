package router

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"

	"github.com/mycoria/mycoria/api/netstack"
	"github.com/mycoria/mycoria/config"
)

// TestAPIOnlyFromRouterAddress checks that a packet to the API address
// reaches the netstack, which serves the dashboard and the DNS server, only
// from the router's address, which this host sends from: a host that forwards
// IPv6 also passes on packets of other machines, which must not reach them.
func TestAPIOnlyFromRouterAddress(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		src  netip.Addr
	}{
		{"global address", netip.MustParseAddr("2001:db8::1")},
		{"private address", netip.MustParseAddr("fd12:3456::1")},
		{"link-local address", netip.MustParseAddr("fe80::1")},
		{"API address", config.DefaultAPIAddress},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			r := newTestRouter(t)
			inst, ok := r.instance.(*testInstance)
			if !ok {
				t.Fatal("not a test instance")
			}
			var err error
			inst.netStack, err = netstack.New(inst, config.DefaultAPIAddress, nil)
			if err != nil {
				t.Fatal(err)
			}
			conn, err := inst.netStack.ListenUDP(2) // The port testUDPPacket sends to.
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()

			// The netstack queues packets in order, so the packet of the
			// router's address comes first only if the other was dropped.
			w := testWorker(t)
			routerIP := inst.identity.IP
			r.handleTunPacket(w, testAPIPacket(tt.src))
			r.handleTunPacket(w, testAPIPacket(routerIP))

			err = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
			if err != nil {
				t.Fatal(err)
			}
			_, from, err := conn.ReadFrom(make([]byte, 1))
			if err != nil {
				t.Fatalf("read the packet of the router's address: %s", err)
			}
			udpAddr, ok := from.(*net.UDPAddr)
			if !ok {
				t.Fatalf("packet from %v, want a UDP address", from)
			}
			if got := udpAddr.AddrPort().Addr(); got != routerIP {
				t.Fatalf("API got a packet from %s, want only those from %s", got, routerIP)
			}
		})
	}
}

// testAPIPacket returns the packet of testUDPPacket from src to the API
// address, with the UDP checksum, without which the netstack drops it.
func testAPIPacket(src netip.Addr) []byte {
	packet := testUDPPacket(src, config.DefaultAPIAddress)
	udp := header.UDP(packet[header.IPv6MinimumSize:])
	udp.SetChecksum(^udp.CalculateChecksum(header.PseudoHeaderChecksum(
		header.UDPProtocolNumber,
		tcpip.AddrFromSlice(src.AsSlice()),
		tcpip.AddrFromSlice(config.DefaultAPIAddress.AsSlice()),
		header.UDPMinimumSize,
	)))
	return packet
}
