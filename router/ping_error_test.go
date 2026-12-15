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

// TestNoKeysErrorIgnoredDuringHello checks that a "no encryption keys" error
// drops the keys for its sender, except while a hello to it is pending or in
// its cooldown, so that a delayed error about the old keys cannot drop the
// keys that the hello sets up.
func TestNoKeysErrorIgnoredDuringHello(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name string
		// hello is how long ago the hello ended, or 0 if it is pending; nil
		// is no hello.
		hello *time.Duration
		keep  bool
	}{
		{"no hello", nil, false},
		{"hello pending", new(time.Duration), true},
		{"hello in its cooldown", new(helloCooldown - time.Second), true},
		{"hello cooldown over", new(helloCooldown + time.Second), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			a, b := newTestRouter(t), newTestRouter(t)
			introduceTestRouters(t, a, b)
			aIP, bIP := a.instance.Identity().IP, b.instance.Identity().IP
			client, _ := testKeys(t, aIP, bIP)
			a.instance.State().GetSession(bIP).SetEncryptionSession(client)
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
