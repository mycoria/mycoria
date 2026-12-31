package mycoria

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/frame"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/mgr"
	"github.com/mycoria/mycoria/peering"
	"github.com/mycoria/mycoria/router"
	"github.com/mycoria/mycoria/state"
	"github.com/mycoria/mycoria/storage"
	"github.com/mycoria/mycoria/switchr"
	"github.com/mycoria/mycoria/tun"
)

const (
	// benchPort is the UDP port that the traffic goes to.
	benchPort = 5001
	// benchHeaders is the size of a packet's IPv6 and UDP headers. The time of
	// sending and the packet's number follow them, with 8 bytes each.
	benchHeaders = 48
	// benchWindow is how many bytes are on their way, but for one burst, when the
	// sender has no fixed rate, like the window of a TCP connection.
	benchWindow = 1 << 20
	// benchStartTime is how long the routers may take to find each other.
	benchStartTime = 30 * time.Second
)

// BenchmarkThroughput measures how much traffic a chain of routers carries in
// one direction, and how much of it they drop. The routers run in this process
// and connect over TCP on the loopback interface. The benchmark takes the place
// of their TUN devices, so it needs no privileges: it hands packets to the first
// router and counts those that the last one delivers. In between, they go
// through everything that a router does with traffic.
//
// Run it on a computer that does nothing else, and compare medians, as the top
// speed varies between runs. "just bench" runs it five times:
//
//	go test -run '^$' -bench Throughput -count 5 .
//
// A router starts as many workers as there are CPUs, which -cpu does not
// change. On Linux, limit the CPUs with taskset, such as to the two of a small
// server:
//
//	go test -c -o throughput.test .
//	taskset -c 0,1 ./throughput.test -test.run '^$' -test.bench Throughput -test.count 5
//
// How to read the results:
//   - Gbit/s is what arrives while the sender sends, in whole IPv6 packets. With
//     rate=max, the sender keeps benchWindow on the way, as a TCP connection
//     does; it does not slow down when packets get lost, as TCP would. With a
//     fixed rate, it is short of that rate by what is lost, and by more if the
//     routers do not keep up.
//   - %lost is the share of the packets that a router took and none delivered.
//     At a low rate the CPUs are mostly idle, so any loss there is a flaw.
//   - delay-µs is the mean time from the first router to the last one. With
//     rate=max, it would only show the size of the window, so it is left out.
//
// All routers share the CPUs here, while real ones have their own. The costs of
// the TUN device with its reader and writer, of a real network and of traffic in
// the other direction are missing. So the results compare versions of the code on
// one computer; they do not say how fast a real network is.
func BenchmarkThroughput(b *testing.B) {
	// Log only errors, as a line of the log would end up within a result.
	level := slog.SetLogLoggerLevel(slog.LevelError)
	defer slog.SetLogLoggerLevel(level)

	for _, routers := range []int{2, 3} {
		for _, packetSize := range []uint16{config.DefaultTunMTU, 1400} {
			b.Run(fmt.Sprintf("routers=%d/packet=%d", routers, packetSize), func(b *testing.B) {
				flow := startBenchFlow(b, routers, packetSize)
				b.Run("rate=max", func(b *testing.B) { flow.measure(b, 0) })
				b.Run("rate=100M", func(b *testing.B) { flow.measure(b, 100_000_000) })
				b.Run("rate=1000M", func(b *testing.B) { flow.measure(b, 1_000_000_000) })
			})
		}
	}
}

// benchFlow is a flow of UDP packets of one size from a router to another. Only
// receive may run concurrently with the other methods.
type benchFlow struct {
	from   *Instance
	packet []byte
	window uint64    // How many packets are benchWindow.
	burst  int       // How many packets the sender hands over at once.
	start  time.Time // What the times in the packets count from.

	sent    uint64 // How many packets the first router took.
	givenUp uint64 // Up to which packet the sender waits for none any more.

	received atomic.Uint64 // How many packets the last router delivered.
	newest   atomic.Uint64 // The highest number of those packets, from 1.
	delay    atomic.Int64  // The sum of their delays in nanoseconds.
}

// startBenchFlow starts a chain of routers, which stop with the benchmark, and
// returns a flow from the first to the last one, over which traffic flows.
func startBenchFlow(b *testing.B, routers int, packetSize uint16) *benchFlow {
	b.Helper()

	chain := make([]*Instance, routers)
	for i := range chain {
		chain[i] = startBenchRouter(b)
		// Routers announce themselves some seconds after they start, and again
		// only minutes later. Start them apart, so that no announcement gets
		// lost at a router that is busy with another one. The peering needs a
		// moment too: it dates its request a millisecond back, and a router
		// refuses frames dated before its start.
		time.Sleep(100 * time.Millisecond)
	}
	for i, instance := range chain[1:] {
		connectBenchRouters(b, instance, chain[i])
	}

	first, last := chain[0], chain[routers-1]
	flow := &benchFlow{
		from:   first,
		packet: benchPacket(first.identity.IP, last.identity.IP, packetSize),
		window: benchWindow / uint64(packetSize),
		// What Linux hands over at once: a segment of 64 KB, in at most as many
		// packets as the reader of the TUN device takes.
		burst: min(32, 65535/int(packetSize)),
		start: time.Now(),
	}

	var receivers sync.WaitGroup
	b.Cleanup(receivers.Wait) // The context of b ends before this.
	for _, instance := range chain {
		receivers.Go(func() { flow.receive(b.Context(), instance.tunDevice) })
	}

	// Wait for the routes in both directions, as the key exchange needs both,
	// and then for the key exchange, which the first packets start.
	deadline := time.Now().Add(benchStartTime)
	wait := func(what string) {
		if time.Now().After(deadline) {
			b.Fatalf("no %s after %s", what, benchStartTime)
		}
		time.Sleep(10 * time.Millisecond)
	}
	for !hasRoute(first, last) || !hasRoute(last, first) {
		wait("routes between the first and the last router")
	}
	for flow.received.Load() == 0 {
		flow.send(1)
		wait("traffic between the first and the last router")
	}
	flow.settle(flow.sent)
	return flow
}

// startBenchRouter starts the parts of a router that its traffic goes through,
// as New puts them together, on a TUN device without anything behind it.
func startBenchRouter(b *testing.B) *Instance {
	b.Helper()

	prefix, err := m.GetCountryPrefix("DE")
	if err != nil {
		b.Fatal(err)
	}
	// Without easing, the search for an address takes seconds, or minutes on a
	// busy computer.
	identity, _, err := m.GenerateRoutableAddress(b.Context(), []netip.Prefix{prefix}, nil, 1000)
	if err != nil {
		b.Fatal(err)
	}

	instance := &Instance{
		version: "v0.0.0",
		config: config.MakeTestConfig(config.Store{ServiceConfigs: []config.ServiceConfig{
			{Name: "bench", URL: fmt.Sprintf("udp://:%d", benchPort), Public: true},
		}}),
		identity:     identity,
		frameBuilder: frame.NewFrameBuilder(),
		storage:      storage.NewMemStorage(),
		tunDevice: &tun.Device{ // With the queues of tun.Create.
			RecvRaw:   make(chan []byte, 1000),
			SendRaw:   make(chan []byte, 1000),
			SendFrame: make(chan frame.Frame, 1000),
		},
	}
	instance.frameBuilder.SetFrameMargins(peering.FrameOffset, peering.FrameOverhead)
	instance.state = state.New(instance, instance.storage)
	instance.router, err = router.New(instance, router.Config{})
	if err != nil {
		b.Fatal(err)
	}
	instance.switchr = switchr.New(instance, instance.router.Input())
	instance.peering = peering.New(benchPeeringInstance{instance}, instance.switchr.Input())
	instance.peering.AddProtocol("tcp", peering.ProtocolTCP)

	instance.Group = mgr.NewGroup(instance.storage, instance.state, instance.peering, instance.switchr, instance.router)
	err = instance.Start()
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() {
		if !instance.Stop() {
			b.Error("a router did not stop")
		}
	})
	return instance
}

// benchPeeringInstance is an instance for its peering, which would set up the
// interface behind the TUN device.
type benchPeeringInstance struct{ *Instance }

// TunDevice returns nil.
func (benchPeeringInstance) TunDevice() *tun.Device { return nil }

// connectBenchRouters connects the router from to the router to, over TCP on
// the loopback interface, on a port that the system chooses.
func connectBenchRouters(b *testing.B, from, to *Instance) {
	b.Helper()

	loopback := netip.AddrFrom4([4]byte{127, 0, 0, 1})
	listener, err := to.peering.StartListener(&m.PeeringURL{Protocol: "tcp"}, loopback)
	if err != nil {
		b.Fatal(err)
	}
	address, err := netip.ParseAddrPort(listener.ListenAddress().String())
	if err != nil {
		b.Fatal(err)
	}
	_, err = from.peering.PeerWith(&m.PeeringURL{Protocol: "tcp", Port: address.Port()}, loopback)
	if err != nil {
		b.Fatal(err)
	}
}

// hasRoute returns whether the router from knows a route to the router to.
func hasRoute(from, to *Instance) bool {
	_, found := from.RoutingTable().LookupNearestRoute(to.identity.IP)
	return found
}

// benchPacket returns an IPv6 packet of the size with UDP to benchPort. It has
// no UDP checksum, which a router does not look at.
func benchPacket(src, dst netip.Addr, size uint16) []byte {
	packet := make([]byte, size)
	packet[0] = 6 << 4 // IP version.
	m.PutUint16(packet[4:], size-40)
	packet[6] = 17 // UDP.
	packet[7] = 64 // Hop limit.
	copy(packet[8:], src.AsSlice())
	copy(packet[24:], dst.AsSlice())
	m.PutUint16(packet[40:], 40000)
	m.PutUint16(packet[42:], benchPort)
	m.PutUint16(packet[44:], size-40)
	return packet
}

// measure sends packets at the rate in bits per second, or as fast as
// benchWindow allows if it is 0, and reports what arrived.
func (f *benchFlow) measure(b *testing.B, rate int64) {
	b.Helper()

	sent, received, delay := f.sent, f.received.Load(), f.delay.Load()
	interval := time.Duration(0) // From one burst to the next.
	if rate > 0 {
		interval = time.Duration(int64(f.burst*len(f.packet)*8) * int64(time.Second) / rate)
	}
	next := time.Now()
	for b.Loop() {
		if rate > 0 {
			time.Sleep(time.Until(next))
			// Catch up on a sleep that took too long, but on no more than 10 ms,
			// so that no burst gets larger than what a queue holds.
			if late := time.Now().Add(-10 * time.Millisecond); next.Before(late) {
				next = late
			}
			next = next.Add(interval)
		} else {
			f.waitForWindow()
		}
		f.send(f.burst)
	}
	// Without the packets on their way: a queue that filled up as the routers did
	// not keep up drains only after the time that b counts.
	inTime := f.received.Load() - received
	f.settle(received + f.sent - sent)

	sent, received, delay = f.sent-sent, f.received.Load()-received, f.delay.Load()-delay
	if received == 0 {
		b.Fatal("no packet arrived")
	}
	b.ReportMetric(0, "ns/op") // Leaves it out: an operation is a burst.
	b.ReportMetric(float64(inTime)*float64(len(f.packet))*8/b.Elapsed().Seconds()/1e9, "Gbit/s")
	b.ReportMetric(100*float64(sent-received)/float64(sent), "%lost")
	if rate > 0 {
		b.ReportMetric(float64(delay)/float64(received)/1e3, "delay-µs")
	}
}

// send hands n packets to the first router. It blocks while the router's queue
// is full, as the reader of its TUN device does.
func (f *benchFlow) send(n int) {
	for range n {
		data := f.from.frameBuilder.GetPooledSlice(config.DefaultTunMTU)[:len(f.packet)]
		copy(data, f.packet)
		m.PutUint64(data[benchHeaders:], uint64(time.Since(f.start))) //nolint:gosec // Never negative.
		m.PutUint64(data[benchHeaders+8:], f.sent+1)
		f.from.tunDevice.RecvRaw <- data
		f.sent++
	}
}

// receive counts the packets of the flow that the router of the device
// delivers, and drops others, such as ICMP errors, until ctx ends.
func (f *benchFlow) receive(ctx context.Context, device *tun.Device) {
	for {
		select {
		case fr := <-device.SendFrame:
			// Only packets of the flow get here, as nothing else sends any.
			data := fr.MessageData()
			sentAt := time.Duration(m.GetUint64(data[benchHeaders:])) //nolint:gosec // From send.
			f.delay.Add(int64(time.Since(f.start) - sentAt))
			// Workers can overtake each other, so the newest is not the last one.
			f.newest.Store(max(f.newest.Load(), m.GetUint64(data[benchHeaders+8:])))
			f.received.Add(1)
			fr.ReturnToPool()
		case <-device.SendRaw:
		case <-ctx.Done():
			return
		}
	}
}

// waitForWindow waits until fewer packets than the window are on their way. A
// packet that is older than the newest one that arrived is not: it is lost, or
// arrives in a moment. If nothing arrives for as long as TCP waits at least on
// Linux, all packets on their way are lost.
func (f *benchFlow) waitForWindow() {
	arrived, since := f.newest.Load(), time.Now()
	for f.sent-max(arrived, f.givenUp) >= f.window {
		time.Sleep(10 * time.Microsecond)
		newest := f.newest.Load()
		switch {
		case newest != arrived:
			arrived, since = newest, time.Now()
		case time.Since(since) > 200*time.Millisecond:
			f.givenUp = f.sent
		}
	}
}

// settle waits until the last router delivered that many packets in total, or
// none for a second: the missing ones are then lost.
func (f *benchFlow) settle(received uint64) {
	last, since := f.received.Load(), time.Now()
	for last < received && time.Since(since) < time.Second {
		time.Sleep(time.Millisecond)
		if now := f.received.Load(); now != last {
			last, since = now, time.Now()
		}
	}
}
