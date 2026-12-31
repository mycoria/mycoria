package testutil

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// HTTPClient returns an HTTP client for a program on the simulated device that
// Device describes. The client dials the address to, whatever host a URL names.
func HTTPClient(t *testing.T, own netip.Addr, mtu int, to netip.AddrPort, send func(packet []byte), receive func(ctx context.Context) []byte) *http.Client {
	t.Helper()

	dial := Device(t, own, mtu, send, receive)
	return &http.Client{
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dial(ctx, to)
		}},
		Timeout: 10 * time.Second,
	}
}

// Device returns a function that opens TCP connections from a simulated device
// with the address own, which reaches others only through send and receive: send
// takes each IPv6 packet of the device, and receive returns the next one to it,
// or nil once its context ends, which it does with the test.
func Device(t *testing.T, own netip.Addr, mtu int, send func(packet []byte), receive func(ctx context.Context) []byte) func(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
	t.Helper()

	// The network stack of the device's system.
	const nic = 1
	system := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	device := channel.New(1000, uint32(mtu), "") //nolint:gosec // At most 65503.
	tErr := system.CreateNIC(nic, device)
	if tErr != nil {
		t.Fatal(tErr)
	}
	tErr = system.AddProtocolAddress(nic, tcpip.ProtocolAddress{
		Protocol:          ipv6.ProtocolNumber,
		AddressWithPrefix: tcpip.AddrFromSlice(own.AsSlice()).WithPrefix(),
	}, stack.AddressProperties{})
	if tErr != nil {
		t.Fatal(tErr)
	}
	system.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: nic})

	go func() {
		for pkt := device.ReadContext(t.Context()); pkt != nil; pkt = device.ReadContext(t.Context()) {
			packet := pkt.ToBuffer()
			send(packet.Flatten())
			packet.Release()
			pkt.DecRef()
		}
	}()
	go func() {
		for packet := receive(t.Context()); packet != nil; packet = receive(t.Context()) {
			device.InjectInbound(ipv6.ProtocolNumber, stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(packet)}))
		}
	}()

	return func(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
		return gonet.DialContextTCP(ctx, system, tcpip.FullAddress{NIC: nic, Addr: tcpip.AddrFromSlice(to.Addr().AsSlice()), Port: to.Port()}, ipv6.ProtocolNumber)
	}
}
