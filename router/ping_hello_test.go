package router

import (
	"context"
	"encoding/hex"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/mycoria/crop"
	"github.com/mycoria/mycoria/api/dns"
	"github.com/mycoria/mycoria/api/httpapi"
	"github.com/mycoria/mycoria/api/netstack"
	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/frame"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/mgr"
	"github.com/mycoria/mycoria/peering"
	"github.com/mycoria/mycoria/state"
	"github.com/mycoria/mycoria/switchr"
	"github.com/mycoria/mycoria/testutil"
	"github.com/mycoria/mycoria/tun"
)

// TestHelloCleanCancelsExpired checks that Clean cancels the key exchange of
// an expired hello that got no response, so that its key does not stay in
// memory and a late response cannot complete it; and that it leaves alone the
// encryption session of a hello that completed, which the router's session
// uses from then on, and in which a new key exchange may be under way.
func TestHelloCleanCancelsExpired(t *testing.T) {
	t.Parallel()

	for _, suite := range m.SuiteNames() {
		t.Run(suite, func(t *testing.T) {
			t.Parallel()

			h := NewHelloPingHandler(nil)
			expired := time.Now().Add(-time.Second)

			// A hello that got no response.
			unanswered := newTestClientSession()
			kxKey, err := unanswered.InitKeyClientStart([]string{suite})
			if err != nil {
				t.Fatal(err)
			}
			reply, replyType, err := newTestServerSession().InitKeyServer(kxKey, []string{suite})
			if err != nil {
				t.Fatal(err)
			}
			unansweredIP := netip.MustParseAddr("fd00::1")
			h.setActive(unansweredIP, &helloPingState{encSession: unanswered, expires: expired})

			// A hello that completed, whose session started a new key exchange.
			completed := newTestClientSession()
			pendingKey, err := completed.InitKeyClientStart([]string{suite})
			if err != nil {
				t.Fatal(err)
			}
			pendingReply, pendingReplyType, err := newTestServerSession().InitKeyServer(pendingKey, []string{suite})
			if err != nil {
				t.Fatal(err)
			}
			completedState := &helloPingState{encSession: completed, expires: expired}
			completedState.done.Store(true)
			h.setActive(netip.MustParseAddr("fd00::2"), completedState)

			err = h.Clean(nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(h.active) != 0 {
				t.Fatalf("%d expired hellos left", len(h.active))
			}
			err = unanswered.InitKeyClientComplete(reply, replyType)
			if err == nil {
				t.Fatal("expired hello completed its key exchange")
			}
			err = completed.InitKeyClientComplete(pendingReply, pendingReplyType)
			if err != nil {
				t.Fatalf("Clean canceled the key exchange of a completed hello's session: %s", err)
			}
		})
	}
}

// newTestClientSession and newTestServerSession return the encryption
// sessions of two routers with each other, for the key exchanges of tests that
// need no routers.
func newTestClientSession() *state.EncryptionSession {
	return state.NewEncryptionSession(netip.MustParseAddr("fd00::a"), netip.MustParseAddr("fd00::b"))
}

func newTestServerSession() *state.EncryptionSession {
	return state.NewEncryptionSession(netip.MustParseAddr("fd00::b"), netip.MustParseAddr("fd00::a"))
}

// startTestHello starts a key exchange of the given suite as a hello client
// does, and returns its session and a server's valid reply to it.
func startTestHello(t *testing.T, suite string) (encSession *state.EncryptionSession, reply []byte, replyType string) {
	t.Helper()

	encSession = newTestClientSession()
	kxKey, err := encSession.InitKeyClientStart([]string{suite})
	if err != nil {
		t.Fatal(err)
	}
	reply, replyType, err = newTestServerSession().InitKeyServer(kxKey, []string{suite})
	if err != nil {
		t.Fatal(err)
	}
	return encSession, reply, replyType
}

// TestHelloSetActiveCancelsReplaced checks that a hello state that replaces
// one that got no response, such as an expired one that Clean did not remove
// yet, cancels its key exchange, so that its key does not stay in memory; and
// that setting a state again, or replacing a completed hello's state, leaves
// its session alone.
func TestHelloSetActiveCancelsReplaced(t *testing.T) {
	t.Parallel()

	for _, suite := range m.SuiteNames() {
		t.Run(suite, func(t *testing.T) {
			t.Parallel()

			h := NewHelloPingHandler(nil)
			ip := netip.MustParseAddr("fd00::1")
			expired := time.Now().Add(-time.Second)

			unanswered, reply, replyType := startTestHello(t, suite)
			unansweredState := &helloPingState{encSession: unanswered, expires: expired}
			h.setActive(ip, unansweredState)
			h.setActive(ip, unansweredState)
			if unansweredState.done.Load() {
				t.Fatal("setting a state again claimed it")
			}
			completed, pendingReply, pendingReplyType := startTestHello(t, suite)
			completedState := &helloPingState{encSession: completed, expires: expired}
			completedState.done.Store(true)
			h.setActive(ip, completedState)
			h.setActive(ip, completedState)
			h.setActive(ip, &helloPingState{encSession: newTestClientSession()})

			err := unanswered.InitKeyClientComplete(reply, replyType)
			if err == nil {
				t.Fatal("replaced hello completed its key exchange")
			}
			err = completed.InitKeyClientComplete(pendingReply, pendingReplyType)
			if err != nil {
				t.Fatalf("replacing a completed hello's state canceled its session's key exchange: %s", err)
			}
		})
	}
}

// TestHelloResponseFailureCancels checks that a hello client whose key
// exchange fails to complete with a response cancels it, so that its key does
// not stay in memory and no later response completes it; and that it wakes
// its waiters and holds off a new hello only for the cooldown, not until the
// hello would have timed out.
func TestHelloResponseFailureCancels(t *testing.T) {
	t.Parallel()

	for _, suite := range m.SuiteNames() {
		t.Run(suite, func(t *testing.T) {
			t.Parallel()

			h := NewHelloPingHandler(nil)
			h.handshakeInProgress = func(netip.Addr) bool { return false }
			src := netip.MustParseAddr("fd00::1")
			encSession, reply, replyType := startTestHello(t, suite)
			notify := make(chan struct{})
			h.setActive(src, &helloPingState{
				pingID:     1,
				encSession: encSession,
				notify:     notify,
				expires:    time.Now().Add(helloTimeout),
			})

			data, err := cbor.Marshal(&HelloPingResponse{KeyExchange: []byte{1, 2, 3}, KeyExchangeType: replyType})
			if err != nil {
				t.Fatal(err)
			}
			f, err := frame.NewFrameBuilder().NewFrameV2(src, netip.MustParseAddr("fd00::2"), frame.RouterPing, nil, data, nil)
			if err != nil {
				t.Fatal(err)
			}
			err = h.handlePingHelloResponse(nil, f, &PingHeader{PingID: 1, FollowUp: true}, data)
			if err == nil {
				t.Fatal("response with an invalid key exchange completed")
			}

			err = encSession.InitKeyClientComplete(reply, replyType)
			if err == nil {
				t.Fatal("failed hello completed its key exchange later")
			}
			select {
			case <-notify:
			default:
				t.Error("failed hello left its waiters waiting")
			}
			h.activeLock.Lock()
			expires := h.active[src].expires
			h.activeLock.Unlock()
			if time.Until(expires) > helloCooldown {
				t.Errorf("failed hello holds off new hellos for %s, want at most %s", time.Until(expires), helloCooldown)
			}
		})
	}
}

// newTestRouter returns a router with a new identity, made by New, without
// links, switch or TUN device. Ping handlers that send need their send
// replaced, as the router has no route to send on.
func newTestRouter(tb testing.TB) *Router {
	tb.Helper()

	return newTestRouterWithConfig(tb, &config.Config{})
}

// newTestRouterWithConfig returns a router with the given config, which has
// a new identity and no tun device, peering or switch.
func newTestRouterWithConfig(tb testing.TB, cfg *config.Config) *Router {
	tb.Helper()

	id, _, err := m.GeneratePrivacyAddress(context.Background())
	if err != nil {
		tb.Fatal(err)
	}
	inst := &testInstance{
		config:       cfg,
		identity:     id,
		frameBuilder: frame.NewFrameBuilder(),
	}
	inst.state = state.New(inst, nil)
	r, err := New(inst, Config{})
	if err != nil {
		tb.Fatal(err)
	}
	// Test routers have no peering, and so no handshakes.
	r.HelloPing.handshakeInProgress = func(netip.Addr) bool { return false }
	return r
}

// introduceTestRouters adds each router to the other's state, as a ping
// would.
func introduceTestRouters(t *testing.T, a, b *Router) {
	t.Helper()

	err := a.instance.State().AddRouter(&b.instance.Identity().PublicAddress, false)
	if err != nil {
		t.Fatal(err)
	}
	err = b.instance.State().AddRouter(&a.instance.Identity().PublicAddress, false)
	if err != nil {
		t.Fatal(err)
	}
}

// testFrameOfSize returns an unsigned ping frame from src to dst that takes
// size bytes, as an appendix fills what its message does not.
func testFrameOfSize(t *testing.T, src, dst netip.Addr, size int) frame.Frame {
	t.Helper()

	b := frame.NewFrameBuilder()
	message := make([]byte, 1000)
	f, err := b.NewFrameV2(src, dst, frame.RouterPing, nil, message, nil)
	if err != nil {
		t.Fatal(err)
	}
	appendix := make([]byte, size-f.Size())
	f.ReturnToPool()
	f, err = b.NewFrameV2(src, dst, frame.RouterPing, nil, message, appendix)
	if err != nil {
		t.Fatal(err)
	}
	if f.Size() != size {
		t.Fatalf("frame takes %d bytes, want %d", f.Size(), size)
	}
	return f
}

// testWorker returns a worker context for calling handlers.
func testWorker(tb testing.TB) *mgr.WorkerCtx {
	tb.Helper()

	var w *mgr.WorkerCtx
	err := mgr.New("test").Do("test", func(wc *mgr.WorkerCtx) error {
		w = wc
		return nil
	})
	if err != nil {
		tb.Fatal(err)
	}
	return w
}

// testPingFrame returns a ping frame from src to dst that carries data.
func testPingFrame(t *testing.T, src, dst netip.Addr, data []byte) frame.Frame {
	t.Helper()

	f, err := frame.NewFrameBuilder().NewFrameV2(src, dst, frame.RouterPing, nil, data, nil)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// testInstance is the instance of a test router.
type testInstance struct {
	config       *config.Config
	identity     *m.Address
	frameBuilder *frame.Builder
	state        *state.State
	tunDevice    *tun.Device
	dashboard    *netstack.NetStack
	netStack     *netstack.NetStack
	peering      *peering.Peering
	switchr      *switchr.Switch
}

var _ instance = &testInstance{}

func (i *testInstance) Version() string                    { return "v0.0.0" }
func (i *testInstance) Config() *config.Config             { return i.config }
func (i *testInstance) Identity() *m.Address               { return i.identity }
func (i *testInstance) FrameBuilder() *frame.Builder       { return i.frameBuilder }
func (i *testInstance) State() *state.State                { return i.state }
func (i *testInstance) NetStack() *netstack.NetStack       { return i.netStack }
func (i *testInstance) DashboardStack() *netstack.NetStack { return i.dashboard }
func (i *testInstance) DNS() *dns.Server                   { return nil }
func (i *testInstance) API() *httpapi.API                  { return nil }
func (i *testInstance) TunDevice() *tun.Device             { return i.tunDevice }
func (i *testInstance) Switch() *switchr.Switch            { return i.switchr }
func (i *testInstance) Peering() *peering.Peering          { return i.peering }

// TestHelloFastResponse checks that a hello whose response arrives before
// Send returns completes, as Send saves the hello's state before it sends the
// request; and, under the race detector, that the response handler changes
// the state only under the lock that its readers take. It runs many hellos,
// so that the race detector sees them overlap with the readers also on a
// runner with few cores.
func TestHelloFastResponse(t *testing.T) {
	t.Parallel()

	client, server := newTestRouter(t), newTestRouter(t)
	introduceTestRouters(t, client, server)
	clientIP, serverIP := client.instance.Identity().IP, server.instance.Identity().IP
	w := testWorker(t)

	// Read the hello state while the hello runs, as the traffic handler and
	// Clean do.
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
				client.HelloPing.pending(serverIP)
				_ = client.HelloPing.Clean(w)
			}
		}
	})

	var responseErr error
	server.HelloPing.send = func(opts sendPingOpts) error {
		responseErr = client.HelloPing.handlePingHelloResponse(
			w, testPingFrame(t, serverIP, clientIP, opts.pingData),
			&PingHeader{PingID: opts.pingID, FollowUp: true}, opts.pingData,
		)
		return nil
	}
	client.HelloPing.send = func(opts sendPingOpts) error {
		return server.HelloPing.handlePingHelloRequest(
			w, testPingFrame(t, clientIP, serverIP, opts.pingData),
			&PingHeader{PingID: opts.pingID}, opts.pingData,
		)
	}
	defer func() {
		close(stop)
		wg.Wait()
	}()
	for range 100 {
		// Start over, as after the client lost its keys and the cooldown
		// ended.
		client.HelloPing.removeActive(serverIP, client.HelloPing.getActive(serverIP))
		err := client.instance.State().SetEncryptionSession(serverIP, nil)
		if err != nil {
			t.Fatal(err)
		}

		notify, err := client.HelloPing.Send(serverIP)
		if err != nil {
			t.Fatal(err)
		}
		if responseErr != nil {
			t.Fatalf("response that arrived before Send returned failed: %s", responseErr)
		}
		select {
		case <-notify:
		default:
			t.Fatal("completed hello left its waiters waiting")
		}
		if !client.instance.State().GetSession(serverIP).Encryption().IsSetUp() {
			t.Fatal("completed hello set up no keys")
		}
	}
}

// TestTrafficWhileHelloPending checks that a router does not answer frames
// that it has no keys for with "no encryption keys" while its hello to their
// sender waits for the response or handles it: the sender already set up the
// keys of the hello and would drop them. Without a hello, or after the
// response, it does answer, but not during a peering handshake, which sets up
// keys too. Either way it returns the frame, which it drops, to the pool.
func TestTrafficWhileHelloPending(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name      string
		pending   bool
		handling  bool
		answered  bool
		handshake bool
	}{
		{name: "hello pending", pending: true},
		{name: "response being handled", pending: true, handling: true},
		{name: "no hello"},
		{name: "hello answered, keys dropped since", answered: true},
		{name: "peering handshake", handshake: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			client, server := newTestRouter(t), newTestRouter(t)
			introduceTestRouters(t, client, server)
			clientIP, serverIP := client.instance.Identity().IP, server.instance.Identity().IP
			w := testWorker(t)
			sentErrors := recordErrors(client)

			// The server answers the hello and sets up its keys; the
			// response is still under way unless the hello is answered.
			var responseErr error
			server.HelloPing.send = func(opts sendPingOpts) error {
				if test.answered {
					responseErr = client.HelloPing.handlePingHelloResponse(
						w, testPingFrame(t, serverIP, clientIP, opts.pingData),
						&PingHeader{PingID: opts.pingID, FollowUp: true}, opts.pingData,
					)
				}
				return nil
			}
			client.HelloPing.send = func(opts sendPingOpts) error {
				return server.HelloPing.handlePingHelloRequest(
					w, testPingFrame(t, clientIP, serverIP, opts.pingData),
					&PingHeader{PingID: opts.pingID}, opts.pingData,
				)
			}
			_, err := client.HelloPing.Send(serverIP)
			if err != nil {
				t.Fatal(err)
			}
			switch {
			case responseErr != nil:
				t.Fatal(responseErr)
			case test.answered:
				// The client lost the keys while the hello's cooldown runs.
				err = client.instance.State().SetEncryptionSession(serverIP, nil)
				if err != nil {
					t.Fatal(err)
				}
			case test.handling:
				// The response handler claimed the hello, but has not set up
				// the keys yet.
				client.HelloPing.getActive(serverIP).done.Store(true)
			case !test.pending:
				client.HelloPing.removeActive(serverIP, client.HelloPing.getActive(serverIP))
			}

			client.HelloPing.handshakeInProgress = func(router netip.Addr) bool {
				return test.handshake && router == serverIP
			}
			wantSilent := test.pending || test.handshake

			// The server sends traffic with its new keys.
			f, err := server.instance.FrameBuilder().NewFrameV2(serverIP, clientIP, frame.NetworkTraffic, nil, make([]byte, 64), nil)
			if err != nil {
				t.Fatal(err)
			}
			err = f.Seal(server.instance.State().GetSession(clientIP))
			if err != nil {
				t.Fatal(err)
			}

			err = client.handleIncomingTraffic(w, f)
			if wantSilent && err != nil {
				t.Fatal(err)
			}
			if err == nil && !testutil.ReturnedToPool(f) {
				t.Error("dropped frame not returned to the pool")
			}
			sentNoKeys := sentErrors(serverIP, pingCodeErrorNoEncryptionKeys) > 0
			if sentNoKeys == wantSilent {
				t.Errorf("answered with \"no encryption keys\": %v, want %v", sentNoKeys, !wantSilent)
			}
		})
	}
}

// TestHelloSendFailureWithdraws checks that a hello whose request fails to send
// cancels its key exchange, so that its key does not stay in memory, and
// withdraws its state, so that the next hello to the router can start at once
// rather than after the hello would have timed out.
func TestHelloSendFailureWithdraws(t *testing.T) {
	t.Parallel()

	client, server := newTestRouter(t), newTestRouter(t)
	introduceTestRouters(t, client, server)
	serverIP := server.instance.Identity().IP

	var (
		sent    *helloPingState
		request HelloPingRequest
	)
	client.HelloPing.send = func(opts sendPingOpts) error {
		sent = client.HelloPing.getActive(serverIP)
		err := cbor.Unmarshal(opts.pingData, &request)
		if err != nil {
			t.Error(err)
		}
		return errors.New("no route")
	}
	_, err := client.HelloPing.Send(serverIP)
	if err == nil {
		t.Fatal("hello whose request failed to send succeeded")
	}
	if sent == nil {
		t.Fatal("hello had no state when its request was sent")
	}
	if client.HelloPing.getActive(serverIP) != nil {
		t.Error("hello whose request failed to send kept its state")
	}
	reply, replyType, err := newTestServerSession().InitKeyServer(request.KeyExchanges, m.DefaultEncryptionSuites())
	if err != nil {
		t.Fatal(err)
	}
	err = sent.encSession.InitKeyClientComplete(reply, replyType)
	if err == nil {
		t.Error("hello whose request failed to send completed its key exchange later")
	}
}

// TestTrafficDuringHelloResponse checks that frames that the server of a hello
// sealed with its new keys, handled while the client handles the response, are
// never answered with "no encryption keys", which would make the server drop
// the keys: neither before the response set up the keys, nor after Unseal
// failed and the response set them up and ended the hello. These moments are
// short, so the test runs many hellos, with frames handled throughout each.
func TestTrafficDuringHelloResponse(t *testing.T) {
	t.Parallel()

	client, server := newTestRouter(t), newTestRouter(t)
	introduceTestRouters(t, client, server)
	clientIP, serverIP := client.instance.Identity().IP, server.instance.Identity().IP
	w := testWorker(t)
	sentErrors := recordErrors(client)

	var responseErr error
	server.HelloPing.send = func(opts sendPingOpts) error {
		frames := make([]frame.Frame, 1000)
		for i := range frames {
			f, err := server.instance.FrameBuilder().NewFrameV2(serverIP, clientIP, frame.NetworkTraffic, nil, make([]byte, 10), nil)
			if err != nil {
				return err
			}
			err = f.Seal(server.instance.State().GetSession(clientIP))
			if err != nil {
				return err
			}
			frames[i] = f
		}

		// Handle the frames while the response is handled. They are too
		// short to be passed on once they open.
		stop := make(chan struct{})
		var wg sync.WaitGroup
		wg.Go(func() {
			for _, f := range frames {
				select {
				case <-stop:
					return
				default:
					_ = client.handleIncomingTraffic(w, f)
				}
			}
		})
		responseErr = client.HelloPing.handlePingHelloResponse(
			w, testPingFrame(t, serverIP, clientIP, opts.pingData),
			&PingHeader{PingID: opts.pingID, FollowUp: true}, opts.pingData,
		)
		close(stop)
		wg.Wait()
		return nil
	}
	client.HelloPing.send = func(opts sendPingOpts) error {
		return server.HelloPing.handlePingHelloRequest(
			w, testPingFrame(t, clientIP, serverIP, opts.pingData),
			&PingHeader{PingID: opts.pingID}, opts.pingData,
		)
	}

	for range 200 {
		// Start over, as after the client lost its keys and the cooldown
		// ended.
		client.HelloPing.removeActive(serverIP, client.HelloPing.getActive(serverIP))
		err := client.instance.State().SetEncryptionSession(serverIP, nil)
		if err != nil {
			t.Fatal(err)
		}

		_, err = client.HelloPing.Send(serverIP)
		if err != nil {
			t.Fatal(err)
		}
		if responseErr != nil {
			t.Fatal(responseErr)
		}
	}

	if sentErrors(serverIP, pingCodeErrorNoEncryptionKeys) > 0 {
		t.Error("answered frames sealed with the hello's new keys with \"no encryption keys\"")
	}
}

// TestHelloTimeout checks that a hello whose response is lost refuses new
// hellos to the router, and so drops traffic to it, for at most 10 seconds.
func TestHelloTimeout(t *testing.T) {
	t.Parallel()

	client, server := newTestRouter(t), newTestRouter(t)
	introduceTestRouters(t, client, server)
	serverIP := server.instance.Identity().IP

	client.HelloPing.send = func(sendPingOpts) error { return nil }
	_, err := client.HelloPing.Send(serverIP)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.HelloPing.Send(serverIP)
	if !errors.Is(err, ErrAlreadyActive) {
		t.Fatalf("second hello while the first waits: got %v, want %v", err, ErrAlreadyActive)
	}
	client.HelloPing.activeLock.Lock()
	wait := time.Until(client.HelloPing.active[serverIP].expires)
	client.HelloPing.activeLock.Unlock()
	if wait > 10*time.Second {
		t.Errorf("lost response refuses new hellos for %s, want at most 10s", wait)
	}
}

// TestHelloResponderPassesFullTable checks that a full router table admits a
// router whose ping answers a hello of this router, so that the local user can
// reach new routers while the table is full, and refuses a router whose ping
// answers none.
func TestHelloResponderPassesFullTable(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name    string
		pending bool
	}{
		{"answers a hello", true},
		{"answers none", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			client := newTestRouterWithConfig(t, &config.Config{
				Router: config.Router{NetworkSize: 1},
			})
			server := newTestRouter(t)
			serverIP := server.instance.Identity().IP
			held := netip.MustParseAddr("fd00::1")
			err := client.instance.State().AddRouter(&m.PublicAddress{IP: held, Type: crop.KeyPairTypeEd25519}, false)
			if err != nil {
				t.Fatal(err)
			}
			client.instance.State().GetSession(held).RecordTraffic(false)
			if test.pending {
				client.HelloPing.setActive(serverIP, &helloPingState{
					notify:  make(chan struct{}),
					expires: time.Now().Add(helloTimeout),
				})
			}

			_, _, err = client.parsePingMsg(testSignedPing(t, server, client.instance.Identity().IP))

			admitted := client.instance.State().GetSession(serverIP) != nil
			if admitted != test.pending {
				t.Fatalf("router admitted: %v, want %v (err: %v)", admitted, test.pending, err)
			}
			if !test.pending && !errors.Is(err, state.ErrTableFull) {
				t.Fatalf("got %v, want %v", err, state.ErrTableFull)
			}
		})
	}
}

// testSignedPing returns a hello response from the router from to dst, signed
// as a router that dst does not know signs it.
func testSignedPing(t *testing.T, from *Router, dst netip.Addr) frame.Frame {
	t.Helper()

	return testSignedPingAt(t, from, dst, time.Now())
}

// testSignedPingAt is testSignedPing with the signed time at.
func testSignedPingAt(t *testing.T, from *Router, dst netip.Addr, at time.Time) frame.Frame {
	t.Helper()

	return testSignedPingOfType(t, from, dst, helloPingType, at)
}

// testSignedPingOfType is testSignedPingAt with the ping type pingType.
func testSignedPingOfType(t *testing.T, from *Router, dst netip.Addr, pingType string, at time.Time) frame.Frame {
	t.Helper()

	id := from.instance.Identity()
	data, err := from.pingMessage(sendPingOpts{
		msgType:  frame.RouterPing,
		pingID:   newPingID(),
		pingType: pingType,
		followUp: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	f, err := frame.NewFrameBuilder().NewFrameV2(id.IP, dst, frame.RouterPing, nil, data, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.SetSequenceTime(at)
	err = f.Sign(id.KeyPair)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// TestSealedHelloRefused checks that a router refuses a hello request and a
// hello response in a sealed frame, which would replace the keys, and the
// suite, that the routers have without a signature of the other router's
// identity: the keys that seal the frame stay in use at both routers, and a
// hello that waits for its response still takes the signed one.
func TestSealedHelloRefused(t *testing.T) {
	t.Parallel()

	client, server := newTestRouter(t), newTestRouter(t)
	introduceTestRouters(t, client, server)
	clientIP, serverIP := client.instance.Identity().IP, server.instance.Identity().IP
	clientKeys, serverKeys := testKeys(t, clientIP, serverIP)
	client.instance.State().GetSession(serverIP).SetEncryptionSession(clientKeys)
	server.instance.State().GetSession(clientIP).SetEncryptionSession(serverKeys)
	w := testWorker(t)
	var hello sendPingOpts
	client.HelloPing.send = func(opts sendPingOpts) error {
		hello = opts
		return nil
	}
	server.HelloPing.send = func(sendPingOpts) error {
		t.Error("sealed hello request answered")
		return nil
	}
	_, err := client.HelloPing.Send(serverIP)
	if err != nil {
		t.Fatal(err)
	}
	var request HelloPingRequest
	err = cbor.Unmarshal(hello.pingData, &request)
	if err != nil {
		t.Fatal(err)
	}
	reply, replyType, err := newTestServerSession().InitKeyServer(request.KeyExchanges, m.DefaultEncryptionSuites())
	if err != nil {
		t.Fatal(err)
	}
	response, err := cbor.Marshal(&HelloPingResponse{KeyExchange: reply, KeyExchangeType: replyType})
	if err != nil {
		t.Fatal(err)
	}

	// deliver passes the hello ping with opts, sent as msgType, from a router
	// to the other one.
	deliver := func(from, to *Router, opts sendPingOpts, msgType frame.MessageType) error {
		opts.msgType = msgType
		f, err := from.pingFrame(opts, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return to.handleFrame(w, f)
	}
	responseOpts := sendPingOpts{dst: clientIP, pingID: hello.pingID, pingType: helloPingType, pingData: response, followUp: true}
	err = deliver(client, server, hello, frame.RouterCtrl)
	if !errors.Is(err, errHelloNotSigned) {
		t.Errorf("sealed request: got %v, want %v", err, errHelloNotSigned)
	}
	err = deliver(server, client, responseOpts, frame.RouterCtrl)
	if !errors.Is(err, errHelloNotSigned) {
		t.Errorf("sealed response: got %v, want %v", err, errHelloNotSigned)
	}

	// An ack ping opens only under the keys from before the hellos.
	for _, dir := range [][2]*Router{{client, server}, {server, client}} {
		ack := sendPingOpts{dst: dir[1].instance.Identity().IP, pingType: ackPingType, pingData: ackPingData}
		err = deliver(dir[0], dir[1], ack, frame.RouterCtrl)
		if err != nil {
			t.Errorf("ping under the keys from before the sealed hellos: %v", err)
		}
	}

	if !client.HelloPing.pending(serverIP) {
		t.Fatal("sealed response ended the hello")
	}
	err = deliver(server, client, responseOpts, frame.RouterPing)
	if err != nil {
		t.Fatalf("signed response after the sealed one: %v", err)
	}
	if client.HelloPing.pending(serverIP) {
		t.Fatal("signed response did not complete the hello")
	}
}

// TestHelloHoldsBothRouters checks that a hello holds the other router on
// both sides for as long as unused keys stay, also on the server, whose keys
// the key exchange sets up in place; without the hold, the server would drop
// the new keys at its next clean.
func TestHelloHoldsBothRouters(t *testing.T) {
	t.Parallel()

	client, server := newTestRouter(t), newTestRouter(t)
	introduceTestRouters(t, client, server)
	clientIP, serverIP := client.instance.Identity().IP, server.instance.Identity().IP
	w := testWorker(t)
	server.HelloPing.send = func(opts sendPingOpts) error {
		return client.HelloPing.handlePingHelloResponse(
			w, testPingFrame(t, serverIP, clientIP, opts.pingData),
			&PingHeader{PingID: opts.pingID, FollowUp: true}, opts.pingData,
		)
	}
	client.HelloPing.send = func(opts sendPingOpts) error {
		return server.HelloPing.handlePingHelloRequest(
			w, testPingFrame(t, clientIP, serverIP, opts.pingData),
			&PingHeader{PingID: opts.pingID}, opts.pingData,
		)
	}

	before := time.Now()
	_, err := client.HelloPing.Send(serverIP)
	if err != nil {
		t.Fatal(err)
	}

	for name, held := range map[string]time.Time{
		"server on the client": client.instance.State().ReplayInfo(serverIP).KeepUntil,
		"client on the server": server.instance.State().ReplayInfo(clientIP).KeepUntil,
	} {
		if held.Before(before.Add(time.Hour)) {
			t.Errorf("%s held until %v from now, want an hour", name, held.Sub(before))
		}
	}
}

// TestCrossingHellosSetUpTheSameKeys checks that two routers that send each
// other a hello at the same time end on the same keys, whichever hello goes
// first: the higher router ignores the lower one's hello while its own is
// pending, and the lower one cancels its own when it serves the higher one's.
// That holds also when the higher router served the lower one's hello before
// its own was pending, whether its hello or its response reaches the lower
// one first. Otherwise each could end on its own hello's keys, and frames
// between them would fail in both directions. The steps of each case run in
// order on one pair of routers.
func TestCrossingHellosSetUpTheSameKeys(t *testing.T) {
	t.Parallel()

	type step int
	const (
		lowSends     step = iota // The lower router sends its hello.
		highSends                // The higher router sends its hello.
		deliverFirst             // The oldest ping in flight arrives.
		deliverLast              // The newest ping in flight arrives.
	)
	for _, tt := range []struct {
		name  string
		steps []step
	}{
		{"lower sends first", []step{lowSends, highSends}},
		{"higher sends first", []step{highSends, lowSends}},
		{"higher serves first, its hello arrives first", []step{lowSends, deliverFirst, highSends, deliverLast}},
		{"higher serves first, its response arrives first", []step{lowSends, deliverFirst, highSends, deliverFirst}},
	} {
		r1, r2 := newTestRouter(t), newTestRouter(t)
		introduceTestRouters(t, r1, r2)
		low, high := r1, r2
		if low.instance.Identity().IP.Compare(high.instance.Identity().IP) > 0 {
			low, high = high, low
		}
		lowIP, highIP := low.instance.Identity().IP, high.instance.Identity().IP
		w := testWorker(t)

		type ping struct {
			to   *Router
			from netip.Addr
			opts sendPingOpts
		}
		var queue []ping
		low.HelloPing.send = func(opts sendPingOpts) error {
			queue = append(queue, ping{high, lowIP, opts})
			return nil
		}
		high.HelloPing.send = func(opts sendPingOpts) error {
			queue = append(queue, ping{low, highIP, opts})
			return nil
		}
		deliver := func(i int) {
			p := queue[i]
			queue = append(queue[:i], queue[i+1:]...)
			err := p.to.HelloPing.Handle(w,
				testPingFrame(t, p.from, p.to.instance.Identity().IP, p.opts.pingData),
				&PingHeader{PingID: p.opts.pingID, FollowUp: p.opts.followUp}, p.opts.pingData,
			)
			// A response to a hello that the lower router cancelled is
			// refused.
			if err != nil && !p.opts.followUp {
				t.Fatalf("%s: %v", tt.name, err)
			}
		}

		for _, s := range tt.steps {
			switch s {
			case lowSends, highSends:
				r, dst := low, highIP
				if s == highSends {
					r, dst = high, lowIP
				}
				_, err := r.HelloPing.Send(dst)
				if err != nil {
					t.Fatal(err)
				}
			case deliverFirst:
				deliver(0)
			case deliverLast:
				deliver(len(queue) - 1)
			}
		}
		for len(queue) > 0 {
			deliver(0)
		}

		for _, dir := range []struct {
			name     string
			from, to *Router
		}{{"low to high", low, high}, {"high to low", high, low}} {
			t.Run(tt.name+"/"+dir.name, func(t *testing.T) {
				t.Parallel()

				fromIP, toIP := dir.from.instance.Identity().IP, dir.to.instance.Identity().IP
				f, err := dir.from.instance.FrameBuilder().NewFrameV2(fromIP, toIP, frame.NetworkTraffic, nil, make([]byte, 44), nil)
				if err != nil {
					t.Fatal(err)
				}
				err = f.Seal(dir.from.instance.State().GetSession(toIP))
				if err != nil {
					t.Fatal(err)
				}
				err = f.Unseal(dir.to.instance.State().GetSession(fromIP))
				if err != nil {
					t.Fatalf("%s: frame from %s did not open: %v", tt.name, fromIP, err)
				}
			})
		}
	}
}

// TestHelloIgnoredWhileOwnCompletes checks that the lower router ignores the
// higher one's hello while the response to its own hello to it is handled:
// the higher router served its own, so that both end on the keys of its own,
// while serving the higher one's here would set up other keys at each.
func TestHelloIgnoredWhileOwnCompletes(t *testing.T) {
	t.Parallel()

	r1, r2 := newTestRouter(t), newTestRouter(t)
	introduceTestRouters(t, r1, r2)
	low, high := r1, r2
	if low.instance.Identity().IP.Compare(high.instance.Identity().IP) > 0 {
		low, high = high, low
	}
	lowIP, highIP := low.instance.Identity().IP, high.instance.Identity().IP

	var sent []sendPingOpts
	low.HelloPing.send = func(opts sendPingOpts) error {
		sent = append(sent, opts)
		return nil
	}
	_, err := low.HelloPing.Send(highIP)
	if err != nil {
		t.Fatal(err)
	}
	// The response to the lower router's hello is being handled.
	low.HelloPing.getActive(highIP).done.Store(true)

	var hello sendPingOpts
	high.HelloPing.send = func(opts sendPingOpts) error {
		hello = opts
		return nil
	}
	_, err = high.HelloPing.Send(lowIP)
	if err != nil {
		t.Fatal(err)
	}
	err = low.HelloPing.Handle(testWorker(t),
		testPingFrame(t, highIP, lowIP, hello.pingData),
		&PingHeader{PingID: hello.pingID}, hello.pingData,
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(sent) != 1 {
		t.Fatal("the lower router answered the higher one's hello while its own completed")
	}
}

// The names of the suites that the tests use besides m.LegacySuite.
const (
	liteV1  = "LiteV1"
	solidV1 = "SolidV1"
)

// TestHelloNegotiatesSuite checks that a hello sets up encryption with the
// first suite of the answering router's preference that the sender offers,
// so that the answering router's preference holds; and that a hello between
// routers that share no suite sets up no keys at either.
func TestHelloNegotiatesSuite(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name           string
		client, server []string
		want           string
	}{
		{"server's preference", []string{m.LegacySuite, liteV1, solidV1}, []string{liteV1, solidV1}, liteV1},
		{"only common suite", []string{m.LegacySuite, liteV1}, []string{solidV1, liteV1}, liteV1},
		{"no common suite", []string{m.LegacySuite}, []string{solidV1, liteV1}, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			client := newTestRouterWithConfig(t, config.MakeTestConfig(config.Store{Router: config.Router{EncryptionSuites: tt.client}}))
			server := newTestRouterWithConfig(t, config.MakeTestConfig(config.Store{Router: config.Router{EncryptionSuites: tt.server}}))
			introduceTestRouters(t, client, server)
			clientIP, serverIP := client.instance.Identity().IP, server.instance.Identity().IP
			w := testWorker(t)
			server.HelloPing.send = func(opts sendPingOpts) error {
				return client.HelloPing.handlePingHelloResponse(
					w, testPingFrame(t, serverIP, clientIP, opts.pingData),
					&PingHeader{PingID: opts.pingID, FollowUp: true}, opts.pingData,
				)
			}
			client.HelloPing.send = func(opts sendPingOpts) error {
				return server.HelloPing.handlePingHelloRequest(
					w, testPingFrame(t, clientIP, serverIP, opts.pingData),
					&PingHeader{PingID: opts.pingID}, opts.pingData,
				)
			}

			_, err := client.HelloPing.Send(serverIP)
			clientEnc := client.instance.State().GetSession(serverIP).Encryption()
			serverEnc := server.instance.State().GetSession(clientIP).Encryption()
			if tt.want == "" {
				if !errors.Is(err, state.ErrNoCommonSuite) {
					t.Fatalf("hello without a common suite: got %v, want %v", err, state.ErrNoCommonSuite)
				}
				if clientEnc.IsSetUp() || serverEnc.IsSetUp() {
					t.Fatal("hello without a common suite set up keys")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if clientEnc.Suite() != tt.want || serverEnc.Suite() != tt.want {
				t.Fatalf("suites %q (client) and %q (server), want %s", clientEnc.Suite(), serverEnc.Suite(), tt.want)
			}
		})
	}
}

// TestPingFromRefusedIdentity checks that a router refuses a signed ping from
// a router it does not know whose identity is of a suite that its config does
// not accept, so that such a router does not get into its table through a
// ping; that it refuses it before verifying the address, also one that does
// not verify, so that a ping of a refused type costs no verification; and
// that the refusal of an unknown key pair type, which the sender chooses,
// does not name it, so that the sender cannot put text of its choice into
// the router's logs.
func TestPingFromRefusedIdentity(t *testing.T) {
	t.Parallel()

	unknown := crop.KeyPairType(strings.Repeat("A", 1000))
	for _, test := range []struct {
		name     string
		breakKey bool
		kpType   crop.KeyPairType
	}{
		{name: "address verifies"},
		{name: "address does not verify", breakKey: true},
		{name: "unknown key pair type", kpType: unknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			sender := newTestRouter(t)
			inst := sender.instance.(*testInstance) //nolint:forcetypeassert // The test router's instance.
			id := *inst.identity
			if test.breakKey {
				id.PublicKey = slices.Clone(id.PublicKey)
				id.PublicKey[0] ^= 1
			}
			if test.kpType != "" {
				id.Type = test.kpType
			}
			inst.identity = &id
			receiver := newTestRouterWithConfig(t, config.MakeTestConfig(config.Store{Router: config.Router{IdentitySuites: []string{solidV1}}}))
			senderIP := sender.instance.Identity().IP
			_, _, err := receiver.parsePingMsg(testSignedPing(t, sender, receiver.instance.Identity().IP))
			if !errors.Is(err, state.ErrIdentityNotAccepted) {
				t.Fatalf("got %v, want %v", err, state.ErrIdentityNotAccepted)
			}
			if strings.Contains(err.Error(), string(unknown)) {
				t.Fatal("refusal names an unknown key pair type")
			}
			if receiver.instance.State().GetSession(senderIP) != nil {
				t.Fatal("refused router got into the table")
			}
		})
	}
}

// TestHelloPingRequestKnownAnswer pins the encoding of a hello request, with
// its offer of a key exchange per suite in the sender's order of preference,
// so that a change of the format, which routers must agree on, fails here.
func TestHelloPingRequestKnownAnswer(t *testing.T) {
	t.Parallel()

	const want = "a2636b787382a2617467536f6c69645631616b420102a2617469436c61737369635631616b4103636d7475190578"
	request := HelloPingRequest{
		KeyExchanges: []state.KeyShare{{Type: solidV1, Key: []byte{1, 2}}, {Type: m.LegacySuite, Key: []byte{3}}},
		MTU:          1400,
	}
	got, err := cbor.Marshal(&request)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(got) != want {
		t.Fatalf("encoded %x, want %s", got, want)
	}
	data, _ := hex.DecodeString(want)
	var decoded HelloPingRequest
	err = cbor.Unmarshal(data, &decoded)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(decoded, request) {
		t.Fatalf("decoded %+v, want %+v", decoded, request)
	}
}

// TestHelloDuringPeeringHandshake checks that a router ignores a hello from a
// router that a peering handshake with it is in progress with, and drops the
// response to its own hello to such a router, leaving the router's session
// and the handshake's key exchange in it alone: the one that a handshake's
// server completed at step 2, from which it derives the link's keys, and the
// one that a handshake's client started at step 1; that a dropped response
// wakes the hello's waiters and cancels the hello's own key exchange; and that
// it serves and completes hellos otherwise.
func TestHelloDuringPeeringHandshake(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name            string
		serverHandshake bool
		clientHandshake bool
	}{
		{name: "no handshake"},
		{name: "server in handshake", serverHandshake: true},
		{name: "client in handshake", clientHandshake: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			client, server := newTestRouter(t), newTestRouter(t)
			introduceTestRouters(t, client, server)
			clientIP, serverIP := client.instance.Identity().IP, server.instance.Identity().IP
			w := testWorker(t)
			client.HelloPing.handshakeInProgress = func(router netip.Addr) bool { return tt.clientHandshake && router == serverIP }
			server.HelloPing.handshakeInProgress = func(router netip.Addr) bool { return tt.serverHandshake && router == clientIP }
			clientSession := client.instance.State().GetSession(serverIP).Encryption()
			serverSession := server.instance.State().GetSession(clientIP).Encryption()

			// The handshake's key exchanges, as far as they are at step 2.
			var handshakeOffers []state.KeyShare
			if tt.clientHandshake {
				offers, err := clientSession.InitKeyClientStart([]string{m.DefaultSuite})
				if err != nil {
					t.Fatal(err)
				}
				handshakeOffers = offers
			}
			if tt.serverHandshake {
				offers, err := newTestClientSession().InitKeyClientStart([]string{m.DefaultSuite})
				if err != nil {
					t.Fatal(err)
				}
				_, _, err = serverSession.InitKeyServer(offers, []string{m.DefaultSuite})
				if err != nil {
					t.Fatal(err)
				}
			}

			var response []byte
			server.HelloPing.send = func(opts sendPingOpts) error {
				response = opts.pingData
				return client.HelloPing.handlePingHelloResponse(
					w, testPingFrame(t, serverIP, clientIP, opts.pingData),
					&PingHeader{PingID: opts.pingID, FollowUp: true}, opts.pingData,
				)
			}
			client.HelloPing.send = func(opts sendPingOpts) error {
				return server.HelloPing.handlePingHelloRequest(
					w, testPingFrame(t, clientIP, serverIP, opts.pingData),
					&PingHeader{PingID: opts.pingID}, opts.pingData,
				)
			}
			notify, err := client.HelloPing.Send(serverIP)
			if err != nil {
				t.Fatal(err)
			}
			if server.instance.State().GetSession(clientIP).Encryption() != serverSession {
				t.Fatal("server replaced its session")
			}

			switch {
			case tt.serverHandshake:
				if response != nil {
					t.Fatal("server served a hello during its handshake")
				}
				_, err := serverSession.DeriveSessionFromKX("test")
				if err != nil {
					t.Fatalf("handshake's key exchange gone at the server: %v", err)
				}

			case tt.clientHandshake:
				if client.instance.State().GetSession(serverIP).Encryption() != clientSession {
					t.Fatal("client set up a hello's session during its handshake")
				}
				select {
				case <-notify:
				default:
					t.Fatal("dropped response left the hello's waiters waiting")
				}
				var hello HelloPingResponse
				err := cbor.Unmarshal(response, &hello)
				if err != nil {
					t.Fatal(err)
				}
				if client.HelloPing.getActive(serverIP).encSession.InitKeyClientComplete(hello.KeyExchange, hello.KeyExchangeType) == nil {
					t.Fatal("dropped hello's key exchange not cancelled")
				}
				reply, replyType, err := newTestServerSession().InitKeyServer(handshakeOffers, []string{m.DefaultSuite})
				if err != nil {
					t.Fatal(err)
				}
				err = clientSession.InitKeyClientComplete(reply, replyType)
				if err != nil {
					t.Fatalf("handshake's key exchange gone at the client: %v", err)
				}

			default:
				if !serverSession.IsSetUp() || !client.instance.State().GetSession(serverIP).Encryption().IsSetUp() {
					t.Fatal("hello set up no keys")
				}
			}
		})
	}
}
