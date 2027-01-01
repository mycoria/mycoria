package netstack

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"github.com/mycoria/mycoria/api/dns"
	"github.com/mycoria/mycoria/api/httpapi"
	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/mgr"
	"github.com/mycoria/mycoria/state"
	"github.com/mycoria/mycoria/tun"
)

// The limits of ListenTCPForRouters.
const (
	// maxWaitingConns is how many connections wait until the listener accepts
	// them; the stack drops more, whose routers then try again.
	maxWaitingConns = 100
	// maxKeptConns is how many accepted connections are in use at a time, by the
	// server or by the stack, see routerListener. All other routers share it, so a
	// program on the device of one of them can keep the others waiting, but not
	// this device, whose connections do not count.
	maxKeptConns = 100
	// maxReceiveBuffer is how many bytes of a connection the stack keeps until
	// they are read. Requests are small.
	maxReceiveBuffer = 64 << 10
	// maxSendBuffer is how many bytes of an answer the stack keeps until the other
	// router acknowledges them: enough for the biggest file of the dashboard.
	maxSendBuffer = 256 << 10
	// closeTimeout is how long the stack keeps a connection at most after the server
	// closed it: longer than the rest of an answer takes over a slow link.
	closeTimeout = 10 * time.Second
)

// NetStack is virtual network stack to attach services to.
type NetStack struct {
	mgr      *mgr.Manager
	instance instance

	nicID     tcpip.NICID
	tunDevice *tun.Device
	address   netip.Addr

	stack   *stack.Stack
	stackIO *channel.Endpoint
}

// instance is an interface subset of inst.Ance.
type instance interface {
	Version() string
	Config() *config.Config
	Identity() *m.Address
	State() *state.State
	DNS() *dns.Server
	API() *httpapi.API
}

// New returns a network stack with the address, connected to the given tun
// device. Input packets must be submitted manually using SubmitPacket(). If
// tunDevice is nil, so must the packets that it sends be taken from it, using
// ReadPacket().
func New(instance instance, address netip.Addr, tunDevice *tun.Device) (*NetStack, error) {
	ns := &NetStack{
		mgr:       mgr.New("netstack"),
		instance:  instance,
		nicID:     1,
		tunDevice: tunDevice,
		address:   address,
	}

	// Create network stack.
	ns.stack = stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol6},
	})
	// Configure network stack.
	sackEnabledOpt := tcpip.TCPSACKEnabled(true) // TCP SACK is disabled by default
	tErr := ns.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &sackEnabledOpt)
	if tErr != nil {
		return nil, fmt.Errorf("failed to enable TCP SACK: %v", tErr)
	}
	// Create API endpoint to communicate with stack.
	ns.stackIO = channel.New(128, uint32(instance.Config().TunMTU()), "")
	// Add API endpoint to stack.
	tErr = ns.stack.CreateNIC(ns.nicID, ns.stackIO)
	if tErr != nil {
		return nil, fmt.Errorf("failed to create NIC: %v", tErr)
	}

	// Add listen address and default route.
	listenAddress := tcpip.ProtocolAddress{
		Protocol:          ipv6.ProtocolNumber,
		AddressWithPrefix: tcpip.AddrFromSlice(ns.address.AsSlice()).WithPrefix(),
	}
	tErr = ns.stack.AddProtocolAddress(ns.nicID, listenAddress, stack.AddressProperties{})
	if tErr != nil {
		return nil, fmt.Errorf("failed to add API listen address to netstack NIC: %v", tErr)
	}
	ns.stack.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: ns.nicID})

	return ns, nil
}

// Manager returns the module's manager.
func (ns *NetStack) Manager() *mgr.Manager {
	return ns.mgr
}

// Start starts the API stack.
func (ns *NetStack) Start() error {
	if ns.tunDevice != nil {
		ns.mgr.Go("response packet handler", ns.handleResponsePackets)
	}

	return nil
}

// Stop stops the API stack.
func (ns *NetStack) Stop() error {
	return nil
}

// ListenTCP returns a new listener on the given port of the stack's address.
func (ns *NetStack) ListenTCP(port uint16) (net.Listener, error) {
	ln, err := gonet.ListenTCP(ns.stack, tcpip.FullAddress{
		NIC:  ns.nicID,
		Addr: tcpip.AddrFromSlice(ns.address.AsSlice()),
		Port: port,
	}, ipv6.ProtocolNumber)
	if err != nil {
		return nil, fmt.Errorf("failed to listen with TCP on netstack: %w", err)
	}

	return ln, nil
}

// ListenTCPForRouters is ListenTCP for connections of other routers. It bounds
// what they can make the router keep: by default, 4096 connections could wait with
// 1 MB each, and as much of the answer to each request would stay for many minutes
// if they do not acknowledge it, also after the server closed the connection. It
// accepts at most maxKeptConns connections at a time, see routerListener. The
// sizes of the buffers apply to every connection of the stack.
func (ns *NetStack) ListenTCPForRouters(port uint16) (net.Listener, error) {
	bufferSize := tcpip.TCPReceiveBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: maxReceiveBuffer, Max: maxReceiveBuffer}
	tErr := ns.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &bufferSize)
	if tErr != nil {
		return nil, fmt.Errorf("failed to set the TCP receive buffer of the netstack: %v", tErr)
	}
	sendBufferSize := tcpip.TCPSendBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: maxSendBuffer, Max: maxSendBuffer}
	tErr = ns.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &sendBufferSize)
	if tErr != nil {
		return nil, fmt.Errorf("failed to set the TCP send buffer of the netstack: %v", tErr)
	}

	// gonet.ListenTCP does the same with a fixed number of waiting connections.
	var wq waiter.Queue
	ep, tErr := ns.stack.NewEndpoint(tcp.ProtocolNumber, ipv6.ProtocolNumber, &wq)
	if tErr != nil {
		return nil, fmt.Errorf("failed to create TCP endpoint on netstack: %v", tErr)
	}
	tErr = ep.Bind(tcpip.FullAddress{
		NIC:  ns.nicID,
		Addr: tcpip.AddrFromSlice(ns.address.AsSlice()),
		Port: port,
	})
	if tErr != nil {
		ep.Close()
		return nil, fmt.Errorf("failed to bind TCP endpoint on netstack: %v", tErr)
	}
	tErr = ep.Listen(maxWaitingConns)
	if tErr != nil {
		ep.Close()
		return nil, fmt.Errorf("failed to listen with TCP on netstack: %v", tErr)
	}
	return gonet.NewTCPListener(ns.stack, &wq, &routerListener{Endpoint: ep, wq: &wq}), nil
}

// routerListener is the endpoint of a listener for other routers. It accepts a
// connection only while fewer than maxKeptConns of those that it accepted before
// are in use. One counts until both sides are done with it. The server has closed
// it: a router that resets each of its connections could else have ever more
// requests served at the same time. And the stack has dropped it: a router that
// asks for file after file and acknowledges none could else make the stack keep
// ever more answers.
type routerListener struct {
	tcpip.Endpoint

	wq   *waiter.Queue // Of the listener, not of a connection.
	kept atomic.Int32
}

// Accept returns the next connection that waits, and its queue. If none waits, or
// if enough of them are in use, it returns ErrWouldBlock, and the listener's
// queue gets an event when it is worth another try. Not safe for concurrent use:
// http.Server accepts in one goroutine.
func (l *routerListener) Accept(peer *tcpip.FullAddress) (tcpip.Endpoint, *waiter.Queue, tcpip.Error) {
	// A closed listener must return its error, or its server would not stop.
	if l.kept.Load() >= maxKeptConns && tcpState(l) == tcp.StateListen {
		return nil, nil, &tcpip.ErrWouldBlock{}
	}
	ep, wq, tErr := l.Endpoint.Accept(peer)
	if tErr != nil {
		return nil, nil, tErr
	}

	l.kept.Add(1)
	conn := &routerConn{Endpoint: ep, dropped: sync.OnceFunc(func() {
		l.kept.Add(-1)
		l.wq.Notify(waiter.ReadableEvents)
	})}
	conn.entry = waiter.NewFunctionEntry(waiter.EventHUp, func(waiter.EventMask) { conn.check() })
	wq.EventRegister(&conn.entry)
	return conn, wq, nil
}

// routerConn is the endpoint of a connection that a routerListener accepted.
type routerConn struct {
	tcpip.Endpoint

	entry   waiter.Entry // Calls check.
	dropped func()       // Makes the listener stop counting the connection.
	closing sync.Once
	// abort drops the connection at the end of closeTimeout; nil until Close.
	abort atomic.Pointer[time.Timer]
}

// check tells the listener if both the server and the stack are done with the
// connection. The stack also calls it earlier, such as when the other router has
// acknowledged everything, so it looks at the state.
func (c *routerConn) check() {
	abort, state := c.abort.Load(), tcpState(c)
	if abort == nil || (state != tcp.StateClose && state != tcp.StateError) {
		return
	}
	abort.Stop() // Not needed, and it keeps the connection in memory.
	c.dropped()
}

// tcpState returns the state of a TCP endpoint.
func tcpState(ep tcpip.Endpoint) tcp.EndpointState {
	return tcp.EndpointState(ep.State()) //nolint:gosec // State returns it as a uint32.
}

// Close closes the connection. The stack goes on to send the rest of the answer,
// but drops it after closeTimeout.
func (c *routerConn) Close() {
	c.closing.Do(func() { c.abort.Store(time.AfterFunc(closeTimeout, c.Abort)) })
	c.Endpoint.Close() // Calls check if the stack dropped the connection before.
}

// ListenUDP returns a new listener on the given port of the stack's address.
func (ns *NetStack) ListenUDP(port uint16) (net.PacketConn, error) {
	var wq waiter.Queue
	ep, err := ns.stack.NewEndpoint(udp.ProtocolNumber, ipv6.ProtocolNumber, &wq)
	if err != nil {
		return nil, fmt.Errorf("failed to create packet endpoint for DNS server: %v", err)
	}
	err = ep.Bind(tcpip.FullAddress{
		NIC:  ns.nicID,
		Addr: tcpip.AddrFromSlice(ns.address.AsSlice()),
		Port: port,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to bind packet endpoint for DNS server: %v", err)
	}
	packetConn := gonet.NewUDPConn(&wq, ep)

	return packetConn, nil
}

// SubmitPacket is the send bridge to the API network stack.
func (ns *NetStack) SubmitPacket(packet []byte) {
	// DEBUG:
	// fmt.Printf("in:\n%s", hex.Dump(packet))

	ns.stackIO.InjectInbound(
		ipv6.ProtocolNumber,
		stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(packet)}),
	)

	// TODO: Can we return the pooled buffer?
}

// ReadPacket returns the next packet that a stack without a tun device sends,
// which the caller owns. It waits for one, and returns nil when ctx ends.
func (ns *NetStack) ReadPacket(ctx context.Context) []byte {
	return ns.readPacket(ctx, 0)
}

// readPacket returns the next packet that the stack sends, after offset unused
// bytes, or nil when ctx ends.
func (ns *NetStack) readPacket(ctx context.Context, offset int) []byte {
	// Get from network stack.
	pktBuf := ns.stackIO.ReadContext(ctx)
	if pktBuf == nil {
		return nil
	}

	// Copy all parts of the packet to one slice.
	pktParts := pktBuf.AsSlices()
	var fullLength int
	for _, part := range pktParts {
		fullLength += len(part)
	}
	pktWithOffset := make([]byte, offset, fullLength+offset)
	for _, part := range pktParts {
		pktWithOffset = append(pktWithOffset, part...)
	}

	// DEBUG:
	// fmt.Printf("out:\n%s", hex.Dump(pktWithOffset[offset:]))

	// Trigger resource release.
	// This will (seemingly) also removed the packet from the queue it was in.
	pktBuf.DecRef()
	return pktWithOffset
}

// WriteNotify is the recv bridge to the API network stack.
func (ns *NetStack) handleResponsePackets(w *mgr.WorkerCtx) error {
	for {
		// *tun.Device.Write() wants a 10 byte offset for packet data.
		// Probably because it wants to use some special network stack features,
		// where it needs to some space in front of the packet.
		pktWithOffset := ns.readPacket(w.Ctx(), ns.tunDevice.SendRawOffset())
		if pktWithOffset == nil {
			return nil
		}

		// Write packet data to tun device.
		select {
		case ns.tunDevice.SendRaw <- pktWithOffset:
			// Packet submitted to tun writer.
		case <-w.Done():
			return w.Ctx().Err()
		}
	}
}
