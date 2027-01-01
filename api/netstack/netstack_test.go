package netstack

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mycoria/mycoria/api/dns"
	"github.com/mycoria/mycoria/api/httpapi"
	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/testutil"
)

// testInstance is an instance that has only a config.
type testInstance struct {
	testutil.Instance
}

func (i *testInstance) DNS() *dns.Server  { return nil }
func (i *testInstance) API() *httpapi.API { return nil }

// TestListenTCPForRoutersBounds checks how much another router can make the
// stack keep while nothing accepts its connections, as when enough others are in
// use: only so many connections, and of each only so many bytes. It could else use
// up the memory of a small router.
func TestListenTCPForRoutersBounds(t *testing.T) {
	t.Parallel()

	const port = 909
	address := netip.MustParseAddr("fd1f::909")
	c := config.MakeTestConfig(config.Store{})
	ns, err := New(&testInstance{testutil.Instance{ConfigStub: c}}, address, nil)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := ns.ListenTCPForRouters(port)
	if err != nil {
		t.Fatal(err)
	}

	// Another router opens too many connections, and sends too much on each.
	var cut atomic.Bool
	dial := testutil.Device(t, netip.MustParseAddr("fd1f::1"), c.TunMTU(), func(packet []byte) {
		if !cut.Load() {
			ns.SubmitPacket(packet)
		}
	}, ns.ReadPacket)
	var opening sync.WaitGroup
	for range 3 * maxWaitingConns {
		opening.Go(func() {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second) // Enough to send a lost packet again.
			defer cancel()
			conn, err := dial(ctx, netip.AddrPortFrom(address, port))
			if err != nil {
				return // The stack has enough.
			}
			_ = conn.SetDeadline(time.Now().Add(time.Second))
			_, _ = conn.Write(make([]byte, 10*maxReceiveBuffer)) // Fails, as nothing reads it.
		})
	}
	opening.Wait()
	time.Sleep(200 * time.Millisecond) // Let what the writes left in buffers arrive.
	waiting := ns.stack.Stats().TCP.CurrentConnected.Value()

	// What the stack has kept is what can be read while no more comes in.
	cut.Store(true)
	time.AfterFunc(500*time.Millisecond, func() { _ = ln.Close() })
	var conns []net.Conn
	for {
		conn, err := ln.Accept()
		if err != nil {
			break // The listener is closed; those that waited came at once.
		}
		conns = append(conns, conn)
	}
	most := int64(0)
	for _, conn := range conns {
		_ = conn.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
		n, _ := io.Copy(io.Discard, conn) // Ends with the deadline.
		most = max(most, n)
	}
	t.Logf("%d connections waited, with up to %d bytes", waiting, most)
	// A few more than the limit can get in at the same moment.
	if waiting == 0 || waiting > 2*maxWaitingConns {
		t.Errorf("%d connections waited, want some, and at most %d", waiting, 2*maxWaitingConns)
	}
	if most == 0 || most > maxReceiveBuffer {
		t.Errorf("a connection had %d bytes waiting, want some, and at most %d", most, maxReceiveBuffer)
	}
}

// openMany runs open for count clients at once, and again if the server still
// has fewer connections than it may. While it accepts slowly, as on a busy
// machine, the stack drops the end of a handshake that it has no room for. The
// request of a browser repairs that, but these clients send none. The server must
// keep each connection until openMany returns, or the count would not stand still.
func openMany(count int, open func(), accepted *atomic.Int32) {
	for started := time.Now(); accepted.Load() < maxKeptConns && time.Since(started) < time.Minute; {
		var opening sync.WaitGroup
		for range count {
			opening.Go(open)
		}
		opening.Wait()
	}
}

// acceptsMore reports whether the server accepts more connections than it may have
// at a time, as it does once it is done with some. It opens others, as maybe none
// waits. It can notice the next connection as much later as a dial takes to give up,
// so its time only tells a stack that is done much too early or too late.
func acceptsMore(dial func() (net.Conn, error), accepted *atomic.Int32) bool {
	for started := time.Now(); time.Since(started) < 2*closeTimeout; time.Sleep(50 * time.Millisecond) {
		conn, err := dial()
		if err == nil {
			_ = conn.Close()
		}
		if accepted.Load() > maxKeptConns {
			return true
		}
	}
	return false
}

// onlyOpening returns a function that reports whether a packet may pass if, of each
// connection, only those packets should arrive that open it, also if they are sent
// again: all have the acknowledgment number of the first one. So do the end and the
// reset of a client whose dial times out just as it gets connected. With one of them,
// the stack is rightly done with the connection as soon as the server is, and the
// server gets another one early. Call the function in one goroutine.
func onlyOpening() func(packet []byte) bool {
	const finFlag, synFlag, resetFlag = 1, 2, 4
	opened := make(map[string]string)
	return func(packet []byte) bool {
		flags := packet[53]
		if flags&(finFlag|resetFlag) != 0 {
			return false
		}
		if flags&synFlag != 0 {
			return true
		}
		from, acknowledged := string(packet[40:42]), string(packet[48:52])
		if opened[from] == "" {
			opened[from] = acknowledged
		}
		return opened[from] == acknowledged
	}
}

// TestListenTCPForRoutersKeeps checks how many connections of other routers are in
// use at a time, and how much of an answer the stack keeps. A connection counts
// until both the server and the stack are done with it: a program that acknowledges
// no answer, or that resets its connections, could else use up the memory of a
// small router. The stack gives up the first kind, so that others get their turn.
// Those that ended do not count, so that many good ones after each other do not
// wait. The server stops when its listener closes, also at the limit, where it
// would otherwise wait until the stack gives up a connection.
//
// A machine can be slow for seconds, such as one that runs many tests at once. So
// the test waits for what must happen with time to spare, and lets a fixed time pass
// only to see that something does not happen. It still fails on a machine that stalls
// for about closeTimeout, as it checks what has to happen before or after that time.
func TestListenTCPForRoutersKeeps(t *testing.T) {
	t.Parallel()

	// serve runs handle for each connection on a new stack, and then closes it. It
	// returns the function that opens one from another device, and gives up after
	// patience, and how many the server accepted. The packets of the device reach the
	// stack if pass lets them.
	const port = 909
	address := netip.MustParseAddr("fd1f::909")
	serve := func(t *testing.T, patience time.Duration, handle func(conn net.Conn), pass func(packet []byte) bool) (dial func() (net.Conn, error), accepted *atomic.Int32) {
		t.Helper()

		c := config.MakeTestConfig(config.Store{})
		ns, err := New(&testInstance{testutil.Instance{ConfigStub: c}}, address, nil)
		if err != nil {
			t.Fatal(err)
		}
		ln, err := ns.ListenTCPForRouters(port)
		if err != nil {
			t.Fatal(err)
		}
		stopped := make(chan struct{})
		t.Cleanup(func() {
			_ = ln.Close()
			select {
			case <-stopped:
			case <-time.After(closeTimeout / 2):
				t.Error("the server still waits for connections after its listener closed")
			}
		})
		accepted = new(atomic.Int32)
		go func() {
			defer close(stopped)
			for {
				conn, err := ln.Accept()
				if err != nil {
					return // The test closed the listener.
				}
				accepted.Add(1)
				go func() {
					handle(conn)
					_ = conn.Close()
				}()
			}
		}()
		open := testutil.Device(t, netip.MustParseAddr("fd1f::1"), c.TunMTU(), func(packet []byte) {
			if pass(packet) {
				ns.SubmitPacket(packet)
			}
		}, ns.ReadPacket)
		return func() (net.Conn, error) {
			ctx, cancel := context.WithTimeout(t.Context(), patience)
			defer cancel()
			return open(ctx, netip.AddrPortFrom(address, port))
		}, accepted
	}
	passAll := func([]byte) bool { return true }
	const resend = 3 * time.Second // Enough to send a lost packet again.

	t.Run("not acknowledged", func(t *testing.T) {
		t.Parallel()

		var (
			lock   sync.Mutex
			most   int // Bytes that the stack took of an answer.
			closed atomic.Int32
			enough = make(chan struct{}) // Closed once the server has all that it may.
		)
		dial, accepted := serve(t, resend, func(conn net.Conn) {
			_ = conn.SetDeadline(time.Now().Add(time.Second))
			n, _ := conn.Write(make([]byte, 2*maxSendBuffer)) // Fails, as the stack does not take all.
			lock.Lock()
			most = max(most, n)
			lock.Unlock()
			// The stack gives up a connection closeTimeout after this, so close none
			// while others still open.
			<-enough
			_ = conn.Close()
			closed.Add(1)
		}, onlyOpening())
		openMany(3*maxKeptConns, func() { _, _ = dial() }, accepted) // Fails if enough wait.
		ended := time.Now()
		close(enough)
		for started := time.Now(); closed.Load() < accepted.Load() && time.Since(started) < closeTimeout/2; {
			time.Sleep(10 * time.Millisecond)
		}
		time.Sleep(500 * time.Millisecond) // Time to accept another one, which it must not.
		if n := accepted.Load(); n != maxKeptConns {
			t.Errorf("the server got %d connections, want %d", n, maxKeptConns)
		}
		lock.Lock()
		if most == 0 || most > maxSendBuffer {
			t.Errorf("the stack took %d bytes of an answer, want some, and at most %d", most, maxSendBuffer)
		}
		lock.Unlock()

		if !acceptsMore(dial, accepted) {
			t.Error("the server got no other connection, want the stack to give up the first ones")
		} else if took := time.Since(ended); took < closeTimeout {
			t.Errorf("the stack gave up the first ones after %s, want it to send them the answer for %s", took, closeTimeout)
		}
		time.Sleep(500 * time.Millisecond) // Time to accept more than it may again.
		if n := accepted.Load(); n > 2*maxKeptConns {
			t.Errorf("the server got %d connections after the first ones were given up, want at most %d", n, 2*maxKeptConns)
		}
	})

	t.Run("reset", func(t *testing.T) {
		t.Parallel()

		// The server still works on each connection when the client resets it.
		done := make(chan struct{})
		dial, accepted := serve(t, resend, func(conn net.Conn) {
			_, _ = conn.Write([]byte("xy"))
			<-done
		}, passAll)
		openMany(2*maxKeptConns, func() {
			conn, err := dial()
			if err != nil {
				return // Enough wait.
			}
			_ = conn.SetDeadline(time.Now().Add(time.Second))
			_, _ = conn.Read(make([]byte, 1)) // Fails for those that wait.
			_ = conn.Close()                  // Resets it, as some of the answer is unread.
		}, accepted)
		time.Sleep(200 * time.Millisecond) // Let the resets arrive.
		if n := accepted.Load(); n != maxKeptConns {
			t.Errorf("the server works on %d connections, want %d", n, maxKeptConns)
		}

		ended := time.Now()
		close(done)
		if !acceptsMore(dial, accepted) {
			t.Error("the server got no other connection after it was done with the first ones")
		} else if took := time.Since(ended); took >= closeTimeout {
			t.Errorf("the server got another connection after %s, want it at once, as the first ones were reset", took)
		}
	})

	t.Run("ended", func(t *testing.T) {
		t.Parallel()

		const answer = 1000
		dial, accepted := serve(t, closeTimeout, func(conn net.Conn) {
			_ = conn.SetDeadline(time.Now().Add(closeTimeout))
			_, _ = conn.Write(make([]byte, answer))
			_, _ = io.Copy(io.Discard, conn) // Ends when the client closes.
		}, passAll)
		started := time.Now()
		for i := range 2 * maxKeptConns {
			conn, err := dial()
			if err != nil {
				t.Fatalf("connection #%d: %v", i, err)
			}
			_, err = io.ReadFull(conn, make([]byte, answer))
			if err != nil {
				t.Fatalf("connection #%d: %v", i, err)
			}
			_ = conn.Close() // Before the server does.
		}
		if n, took := accepted.Load(), time.Since(started); n != 2*maxKeptConns || took > closeTimeout {
			t.Errorf("the server got %d connections in %s, want %d without waiting", n, took, 2*maxKeptConns)
		}
	})
}
