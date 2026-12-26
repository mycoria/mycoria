package router

import (
	"bytes"
	"io"
	"log"
	"log/slog"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"golang.org/x/time/rate"

	"github.com/mycoria/crop"
	"github.com/mycoria/mycoria/m"
)

// recordErrors makes r record the error pings that it sends instead of
// sending them, and returns a function that counts those sent to a router with
// a code.
func recordErrors(r *Router) func(to netip.Addr, code errCode) int {
	var (
		lock sync.Mutex
		sent []sendPingOpts
	)
	r.ErrorPing.send = func(opts sendPingOpts) error {
		lock.Lock()
		defer lock.Unlock()

		sent = append(sent, opts)
		return nil
	}
	return func(to netip.Addr, code errCode) int {
		lock.Lock()
		defer lock.Unlock()

		n := 0
		for _, opts := range sent {
			if opts.dst == to && errCode(opts.pingCode) == code {
				n++
			}
		}
		return n
	}
}

// testConn adds a connection from r to dst on the given port with the given
// status, last seen now, and returns its entry and key.
func testConn(r *Router, dst netip.Addr, port uint16, status connStatus) (*connStateEntry, connStateKey) {
	key := connStateKey{
		localIP:    r.instance.Identity().IP,
		remoteIP:   dst,
		protocol:   6,
		localPort:  port,
		remotePort: 443,
	}
	entry := &connStateEntry{notify: make(chan connStatus)}
	entry.status.Store(uint32(status))
	entry.lastSeen.Store(time.Now().Unix())
	r.setConnState(key, entry)
	return entry, key
}

// TestErrorBudgetsByStanding checks that the error pings to routers in the
// router table and those to other sources come out of separate budgets, so
// that frames with made-up sources cannot keep errors from the routers in the
// table, and that each budget refuses errors once it is used up, so that
// answering frames costs a bounded amount whatever they claim; and that no
// error goes to the router address, for which pings go to every peer.
func TestErrorBudgetsByStanding(t *testing.T) {
	t.Parallel()

	r := newTestRouter(t)
	h := r.ErrorPing
	if h.toKnown.Burst() != errorsToKnownPerSecond || h.toUnknown.Burst() != errorsToUnknownPerSecond {
		t.Fatal("budgets differ from their constants")
	}
	// Budgets that never refill, so that timing cannot change the result.
	h.toKnown = rate.NewLimiter(0, 2)
	h.toUnknown = rate.NewLimiter(0, 1)
	sentErrors := recordErrors(r)
	known, unknown := netip.MustParseAddr("fd12::1"), netip.MustParseAddr("fd12::2")
	err := r.instance.State().AddRouter(&m.PublicAddress{IP: known, Type: crop.KeyPairTypeEd25519}, false)
	if err != nil {
		t.Fatal(err)
	}

	for _, to := range []netip.Addr{m.RouterAddress, unknown, unknown, known, known, known} {
		err := h.SendUnreachable(to, netip.MustParseAddr("fd12::3"))
		if err != nil {
			t.Fatal(err)
		}
	}
	if n := sentErrors(m.RouterAddress, pingCodeErrorUnreachable); n != 0 {
		t.Errorf("sent %d errors to the router address, want 0", n)
	}
	if n := sentErrors(unknown, pingCodeErrorUnreachable); n != 1 {
		t.Errorf("sent %d errors to a source not in the table, want 1", n)
	}
	if n := sentErrors(known, pingCodeErrorUnreachable); n != 2 {
		t.Errorf("sent %d errors to a router in the table, want 2", n)
	}
}

// TestErrorLimitPerRouter checks that a router sends one router no more than
// errorsPerRouterBurst errors of one code in a row, whatever the budgets
// allow, so that frames that all claim one source can neither reflect the
// budget at it nor use it up for the errors owed to others: errors that the
// limit refuses take nothing from the budget. The limit is per code, so that
// frames that cause one error cannot use up another that the router needs.
// With maxErrorLimits limits tracked, a new router still gets its errors, and
// Clean drops the limits that are full again.
func TestErrorLimitPerRouter(t *testing.T) {
	t.Parallel()

	r := newTestRouter(t)
	h := r.ErrorPing
	// A budget that never refills, so that timing cannot change the result.
	h.toUnknown = rate.NewLimiter(0, 6)
	sentErrors := recordErrors(r)
	victim, other := netip.MustParseAddr("fd12::1"), netip.MustParseAddr("fd12::2")
	for _, to := range []netip.Addr{victim, victim, victim, victim, victim, other, other} {
		err := h.SendNoEncryptionKeys(to)
		if err != nil {
			t.Fatal(err)
		}
	}
	if n := sentErrors(victim, pingCodeErrorNoEncryptionKeys); n != errorsPerRouterBurst {
		t.Errorf("sent %d errors to one router in a row, want %d", n, errorsPerRouterBurst)
	}
	if n := sentErrors(other, pingCodeErrorNoEncryptionKeys); n != 2 {
		t.Errorf("sent %d errors to another router, want 2 of the 3 left in the budget", n)
	}
	err := h.SendUnreachable(victim, other)
	if err != nil {
		t.Fatal(err)
	}
	if n := sentErrors(victim, pingCodeErrorUnreachable); n != 1 {
		t.Errorf("sent %d errors of another code to the router whose limit is used up, want 1", n)
	}

	used := routerError{to: victim, code: pingCodeErrorNoEncryptionKeys}
	idle := routerError{to: netip.MustParseAddr("fd12::3"), code: pingCodeErrorNoEncryptionKeys}
	h.toRouterLock.Lock()
	h.toRouter[idle] = rate.NewLimiter(errorsPerRouterPerSecond, errorsPerRouterBurst)
	h.toRouterLock.Unlock()
	err = h.Clean(testWorker(t))
	if err != nil {
		t.Fatal(err)
	}
	h.toRouterLock.Lock()
	_, usedKept := h.toRouter[used]
	_, idleKept := h.toRouter[idle]
	h.toRouterLock.Unlock()
	if !usedKept || idleKept {
		t.Errorf("Clean kept the limit that is used up %v, and the one that is full %v; want only the first", usedKept, idleKept)
	}

	h.toRouterLock.Lock()
	for i := 0; len(h.toRouter) < maxErrorLimits; i++ {
		to := netip.AddrFrom16([16]byte{0: 0xfd, 1: 0x13, 14: byte(i >> 8), 15: byte(i)})
		h.toRouter[routerError{to: to, code: pingCodeErrorUnreachable}] = rate.NewLimiter(errorsPerRouterPerSecond, errorsPerRouterBurst)
	}
	h.toRouterLock.Unlock()
	if !h.routerAllows(netip.MustParseAddr("fd12::4"), pingCodeErrorUnreachable) {
		t.Error("refused a new router while tracking the most limits")
	}
	h.toRouterLock.Lock()
	defer h.toRouterLock.Unlock()
	if len(h.toRouter) > maxErrorLimits {
		t.Errorf("tracks %d limits, want at most %d", len(h.toRouter), maxErrorLimits)
	}
}

// TestUnreachableErrorsMarkEveryDestination checks that a router takes every
// "unreachable" error from a router in its table, also many in a row about
// different destinations, so that a router on the path can mark all the
// destinations that a partition cuts off.
func TestUnreachableErrorsMarkEveryDestination(t *testing.T) {
	t.Parallel()

	r := newTestRouter(t)
	reporter := netip.MustParseAddr("fd00::1")
	hdr := &PingHeader{PingType: errorPingType, PingCode: uint8(pingCodeErrorUnreachable)}
	dsts := []netip.Addr{netip.MustParseAddr("fd00::2"), netip.MustParseAddr("fd00::3")}
	conns := make([]*connStateEntry, 0, len(dsts))
	for _, dst := range dsts {
		addTestRoute(t, r, dst, reporter)
		entry, _ := testConn(r, dst, 1000, connStatusAllowed)
		conns = append(conns, entry)
		data, err := cbor.Marshal(&unreachableMsg{Unreachable: dst})
		if err != nil {
			t.Fatal(err)
		}
		err = r.ErrorPing.Handle(testWorker(t), testPingFrame(t, reporter, r.instance.Identity().IP, data), hdr, data)
		if err != nil {
			t.Fatal(err)
		}
	}

	for i, entry := range conns {
		if got := connStatus(entry.status.Load()); got != connStatusUnreachable {
			t.Errorf("connection to destination %d is %s, want unreachable", i+1, got.Name())
		}
	}
}

// addTestRoute adds a route from r to dst through hops, the first of which is
// r's next hop, as an announcement from dst that the hops forwarded would.
func addTestRoute(t *testing.T, r *Router, dst netip.Addr, hops ...netip.Addr) {
	t.Helper()

	path := m.SwitchPath{Hops: []m.SwitchHop{{Router: r.instance.Identity().IP}}}
	for _, hop := range hops {
		path.Hops = append(path.Hops, m.SwitchHop{Router: hop})
	}
	path.Hops = append(path.Hops, m.SwitchHop{Router: dst})
	added, err := r.table.AddRoute(m.RoutingTableEntry{
		DstIP:   dst,
		NextHop: hops[0],
		Path:    path,
		Source:  m.RouteSourceGossip,
		Expires: time.Now().Add(time.Hour),
	})
	if err != nil || !added {
		t.Fatalf("add route to %s: added %v, err %v", dst, added, err)
	}
}

// TestUnreachableErrorOnlyFromRoute checks that a router takes an
// "unreachable" error about a destination only from a router on its route to
// it, its next hop or a hop further on, as only those see its frames to the
// destination: so that no other router can cut it off from the destination
// with errors that it sends again and again. Without a route, no router may
// send the error; with only a route to the nearest router, as when the
// destination itself is not in the table, the hops of that route may.
func TestUnreachableErrorOnlyFromRoute(t *testing.T) {
	t.Parallel()

	var (
		dst     = netip.MustParseAddr("fd00::10")
		nearDst = netip.MustParseAddr("fd00::11")
		next    = netip.MustParseAddr("fd00::1")
		further = netip.MustParseAddr("fd00::2")
		other   = netip.MustParseAddr("fd00::3")
	)
	for _, test := range []struct {
		name     string
		route    bool
		reporter netip.Addr
		about    netip.Addr
		taken    bool
	}{
		{"next hop", true, next, dst, true},
		{"hop further on the route", true, further, dst, true},
		{"router off the route", true, other, dst, false},
		{"no route", false, next, dst, false},
		{"hop on the route to the nearest router", true, further, nearDst, true},
		{"router off the route to the nearest router", true, other, nearDst, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			r := newTestRouter(t)
			if test.route {
				addTestRoute(t, r, dst, next, further)
			}
			entry, _ := testConn(r, test.about, 1000, connStatusAllowed)
			data, err := cbor.Marshal(&unreachableMsg{Unreachable: test.about})
			if err != nil {
				t.Fatal(err)
			}
			hdr := &PingHeader{PingType: errorPingType, PingCode: uint8(pingCodeErrorUnreachable)}

			err = r.ErrorPing.Handle(testWorker(t), testPingFrame(t, test.reporter, r.instance.Identity().IP, data), hdr, data)
			taken := connStatus(entry.status.Load()) == connStatusUnreachable
			if taken != test.taken || (err == nil) != test.taken {
				t.Errorf("took the error: %v (err: %v), want %v", taken, err, test.taken)
			}
		})
	}
}

// TestGenericErrorLoggedAtDebug checks that a generic error ping, which no
// router sends and any router can send as fast as it likes with a text of up
// to a frame, logs nothing at the default level, so that a flood of them does
// not fill the log. It changes the default logger, which a manager takes when
// it is made, and with it the output of the log package, so it does not run
// in parallel, and it restores both.
func TestGenericErrorLoggedAtDebug(t *testing.T) {
	// Setting a logger that is not the default one redirects the log
	// package, which restoring the default one does not undo.
	defer func(old *slog.Logger, w io.Writer, flags int) {
		slog.SetDefault(old)
		log.SetOutput(w)
		log.SetFlags(flags)
	}(slog.Default(), log.Writer(), log.Flags())
	var logged bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))

	h := &ErrorPingHandler{}
	src, dst := netip.MustParseAddr("fd00::1"), netip.MustParseAddr("fd00::2")
	data := []byte("error text")
	hdr := &PingHeader{PingType: errorPingType, PingCode: uint8(pingCodeErrorGeneric)}
	err := h.Handle(testWorker(t), testPingFrame(t, src, dst, data), hdr, data)
	if err != nil {
		t.Fatal(err)
	}
	if logged.Len() > 0 {
		t.Errorf("generic error logged at the default level:\n%s", logged.String())
	}
}

// TestNoKeysErrorIgnoredDuringSetup checks that a "no encryption keys" error
// drops the keys for its sender, except while a hello to it is pending or in
// its cooldown, so that a delayed error about the old keys cannot drop the
// keys that the hello sets up, and except during a peering handshake with it,
// so that a frame in this router's name that makes the sender send the error
// cannot fail the handshake.
func TestNoKeysErrorIgnoredDuringSetup(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name string
		// hello is how long ago the hello ended, or 0 if it is pending; nil
		// is no hello.
		hello     *time.Duration
		handshake bool // whether a peering handshake is in progress
		keep      bool
	}{
		{"no hello", nil, false, false},
		{"hello pending", new(time.Duration), false, true},
		{"hello in its cooldown", new(helloCooldown - time.Second), false, true},
		{"hello cooldown over", new(helloCooldown + time.Second), false, false},
		{"peering handshake", nil, true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			a, b := newTestRouter(t), newTestRouter(t)
			introduceTestRouters(t, a, b)
			aIP, bIP := a.instance.Identity().IP, b.instance.Identity().IP
			client, _ := testKeys(t, aIP, bIP)
			a.instance.State().GetSession(bIP).SetEncryptionSession(client)
			a.HelloPing.handshakeInProgress = func(router netip.Addr) bool {
				return test.handshake && router == bIP
			}
			if test.hello != nil {
				helloState := &helloPingState{notify: make(chan struct{}), expires: time.Now().Add(helloTimeout)}
				a.HelloPing.setActive(bIP, helloState)
				if *test.hello > 0 {
					a.HelloPing.finish(bIP, helloState)
					helloState.expires = helloState.expires.Add(-*test.hello)
				}
			}

			data := []byte{0xf6} // CBOR null
			err := a.ErrorPing.Handle(testWorker(t), testPingFrame(t, bIP, aIP, data),
				&PingHeader{PingType: errorPingType, PingCode: uint8(pingCodeErrorNoEncryptionKeys)}, data,
			)
			if err != nil {
				t.Fatal(err)
			}
			if kept := a.instance.State().GetSession(bIP).Encryption().IsSetUp(); kept != test.keep {
				t.Errorf("kept the keys: %v, want %v", kept, test.keep)
			}
		})
	}
}

// TestDeniedErrorOnlyFromDestination checks that an "access denied" or
// "rejected" error marks this router's connections to a destination only if
// the destination itself sends it, so that another router cannot cut this
// router off from it.
func TestDeniedErrorOnlyFromDestination(t *testing.T) {
	t.Parallel()

	for _, code := range []errCode{pingCodeErrorAccessDenied, pingCodeErrorRejected} {
		r := newTestRouter(t)
		dst := netip.MustParseAddr("fd00::1")
		other := netip.MustParseAddr("fd00::2")
		entry, _ := testConn(r, dst, 1000, connStatusAllowed)
		data, err := cbor.Marshal(&accessDeniedMsg{DstIP: dst, Protocol: 6, DstPort: 443})
		if err != nil {
			t.Fatal(err)
		}
		hdr := &PingHeader{PingType: errorPingType, PingCode: uint8(code)}

		err = r.ErrorPing.Handle(testWorker(t), testPingFrame(t, other, r.instance.Identity().IP, data), hdr, data)
		if err == nil || connStatus(entry.status.Load()) != connStatusAllowed {
			t.Errorf("%s: took the error about a destination from another router (err: %v)", code, err)
		}
		err = r.ErrorPing.Handle(testWorker(t), testPingFrame(t, dst, r.instance.Identity().IP, data), hdr, data)
		if err != nil || connStatus(entry.status.Load()) == connStatusAllowed {
			t.Errorf("%s: did not take the error from the destination (err: %v)", code, err)
		}
	}
}
