package router

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/mycoria/mycoria/config"
)

// TestOpenedDashboardsBounded checks that the router keeps only the dashboards
// that were seen last, latest first: a website can make the browser open ever new
// addresses, which must neither fill the memory nor push out the dashboard that
// the user has open. The steps run in order on one list.
func TestOpenedDashboardsBounded(t *testing.T) {
	t.Parallel()

	address := func(i uint64) netip.Addr {
		ip := netip.MustParseAddr("fd1f::").As16()
		binary.BigEndian.PutUint64(ip[8:], i)
		return netip.AddrFrom16(ip)
	}
	var r Router // Its zero value has an empty list.
	if opened := r.OpenedDashboards(); len(opened) != 0 {
		t.Fatalf("got %v, want none", opened)
	}
	start := time.Now()
	const last = 100 * maxOpenedDashboards
	for i := range uint64(last + 1) {
		now := start.Add(time.Duration(i) * time.Second)
		r.openedDashboards.record(address(i), now)
		r.openedDashboards.record(address(0), now.Add(-time.Millisecond)) // The user's.
	}

	opened := r.OpenedDashboards()
	if len(opened) != maxOpenedDashboards {
		t.Fatalf("got %d, want %d", len(opened), maxOpenedDashboards)
	}
	// The user's was seen just before the last one.
	want := []netip.Addr{address(last), address(0)}
	for i := uint64(last - 1); len(want) < maxOpenedDashboards; i-- {
		want = append(want, address(i))
	}
	for i, dashboard := range opened {
		if dashboard.Router != want[i] {
			t.Errorf("#%d: got %s, want %s", i, dashboard.Router, want[i])
		}
	}
}

// TestOpenedDashboardsOnlyOpenedHere checks that a router gets into the list only
// by answering a local program at the dashboard's port: not by sending a packet
// from that port to a service of this router, or any router could put itself
// there for the user to save.
func TestOpenedDashboardsOnlyOpenedHere(t *testing.T) {
	t.Parallel()

	const dashboardPort, servicePort, localPort = config.RemoteDashboardPort, 80, 50000
	for _, tt := range []struct {
		name       string
		udp        bool
		from, to   uint16
		openedHere bool // Whether a local program opened the connection.
		want       bool
	}{
		{name: "answer of a dashboard", from: dashboardPort, to: localPort, openedHere: true, want: true},
		{name: "answer from another port", from: 443, to: localPort, openedHere: true},
		{name: "answer over UDP", udp: true, from: dashboardPort, to: localPort, openedHere: true},
		{name: "to a service", from: dashboardPort, to: servicePort},
		{name: "to a UDP service", udp: true, from: dashboardPort, to: servicePort},
		{name: "denied", from: dashboardPort, to: localPort},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			sender := newRoutableTestRouter(t, func(netip.Addr) config.Store { return config.Store{} })
			receiver := newRoutableTestRouter(t, func(netip.Addr) config.Store {
				return config.Store{ServiceConfigs: []config.ServiceConfig{
					{Name: "tcp", URL: "tcp://:80", Public: true},
					{Name: "udp", URL: "udp://:80", Public: true},
				}}
			})
			giveTestRoutersKeys(t, sender, receiver)
			receiver.ErrorPing.send = func(sendPingOpts) error { return nil }
			senderIP, receiverIP := sender.instance.Identity().IP, receiver.instance.Identity().IP

			packet := testTCPPacket(netip.AddrPortFrom(senderIP, tt.from), netip.AddrPortFrom(receiverIP, tt.to))
			if tt.udp {
				packet[6] = 17
			}
			if tt.openedHere {
				_, _, openedHere := receiver.checkPolicy(testWorker(t), false, connStateKey{
					localIP: receiverIP, remoteIP: senderIP, protocol: packet[6], localPort: tt.to, remotePort: tt.from,
				}, len(packet))
				if !openedHere {
					t.Fatal("the connection does not count as opened here")
				}
			}
			receiveTestPacket(t, sender, receiver, packet)

			opened := receiver.OpenedDashboards()
			if tt.want != (len(opened) == 1 && opened[0].Router == senderIP) || (!tt.want && len(opened) != 0) {
				t.Errorf("the opened dashboards are %v, want the sender's: %v", opened, tt.want)
			}
		})
	}
}
