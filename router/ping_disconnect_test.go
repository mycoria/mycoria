package router

import (
	"errors"
	"maps"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/mycoria/crop"
	"github.com/mycoria/mycoria/frame"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/mgr"
	"github.com/mycoria/mycoria/peering"
	"github.com/mycoria/mycoria/testutil"
)

// TestDisconnectForwardLimit checks that a router removes the routes that a
// router's disconnect ping is about for each one, but forwards them at most
// once per disconnectForwardInterval, to each peer but the one that delivered
// it, so that a router that sends them again and again cannot make every
// router forward each; that a ping that says that the router goes offline is
// forwarded also right after one that names a lost link; that it forwards none
// that removes no route; and that it leaves every frame of them to the caller.
// The steps run in order on one receiving router.
func TestDisconnectForwardLimit(t *testing.T) {
	t.Parallel()

	r := newTestRouter(t)
	origin := newTestIdentity(t, crop.KeyPairTypeEd25519)
	err := r.instance.State().AddRouter(&origin.PublicAddress, false)
	if err != nil {
		t.Fatal(err)
	}
	a := testLink{peer: newTestIdentity(t, crop.KeyPairTypeEd25519).IP}
	b := testLink{peer: newTestIdentity(t, crop.KeyPairTypeEd25519).IP}
	r.DisconnectPing.links = func() []peering.Link { return []peering.Link{a, b} }
	var sent []netip.Addr
	r.DisconnectPing.send = func(f frame.Frame, peer netip.Addr) error {
		sent = append(sent, peer)
		// A link returns the frame that it took.
		f.ReturnToPool()
		return nil
	}
	// A destination that the table routes, reached through the router.
	dst := netip.MustParseAddr("fd00::2")
	lost, offline := DisconnectPingMsg{Disconnected: []netip.Addr{dst}}, DisconnectPingMsg{GoingDown: true}

	for _, step := range []struct {
		name     string
		msg      DisconnectPingMsg
		route    bool
		wantSent []netip.Addr
	}{
		{"lost link that no route uses", lost, false, nil},
		{"lost link", lost, true, []netip.Addr{b.peer}},
		{"lost link within the interval", lost, true, nil},
		{"offline right after", offline, true, []netip.Addr{b.peer}},
		{"offline within the interval", offline, true, nil},
		{"offline without a route", offline, false, nil},
	} {
		if step.route {
			addTestRoute(t, r, dst, a.peer, origin.IP)
		}
		sent = nil
		f, err := handleTestDisconnect(t, r, origin.IP, a, &step.msg)
		if err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		if rte, _ := r.table.LookupNearestRoute(dst); rte != nil && rte.DstIP == dst {
			t.Errorf("%s: kept the route through the router", step.name)
		}
		if !slices.Equal(sent, step.wantSent) {
			t.Errorf("%s: forwarded to %v, want %v", step.name, sent, step.wantSent)
		}
		if testutil.ReturnedToPool(f) {
			t.Errorf("%s: frame not left to the caller", step.name)
		}
	}
}

// handleTestDisconnect has r handle a disconnect ping of the origin that
// comes over the link, and returns its frame and the handler's error.
func handleTestDisconnect(t *testing.T, r *Router, origin netip.Addr, link peering.Link, msg *DisconnectPingMsg) (frame.Frame, error) {
	t.Helper()

	data, err := cbor.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	f, err := r.instance.FrameBuilder().NewFrameV2(origin, m.RouterAddress, frame.RouterPing, nil, data, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.SetRecvLink(link)
	return f, r.DisconnectPing.Handle(testWorker(t), f, &PingHeader{}, data)
}

// TestDisconnectRemovesRoutes checks that a disconnect ping that names lost
// links removes only the routes over those links, in either direction, and
// one that says that the router goes offline every route through the router,
// so that a lost link does not cut off what the router still reaches; and
// that a ping that names no link, or too many, is refused and removes nothing.
func TestDisconnectRemovesRoutes(t *testing.T) {
	t.Parallel()

	origin := netip.MustParseAddr("fd00::1")
	x, y := netip.MustParseAddr("fd00::a"), netip.MustParseAddr("fd00::b")
	peer := testLink{peer: netip.MustParseAddr("fd00::c")}
	const (
		toOrigin  = "to the origin"
		toOriginX = "to the origin over x"
		toX       = "to x over the origin"
		beyondX   = "beyond x"
		beyondY   = "beyond y"
		pastX     = "past x elsewhere"
	)
	// The routes by what is behind the origin's links to x and y.
	routes := map[string][]netip.Addr{
		toOrigin:  {peer.peer, origin},
		toOriginX: {peer.peer, x, origin},
		toX:       {peer.peer, origin, x},
		beyondX:   {peer.peer, origin, x, netip.MustParseAddr("fd00::d")},
		beyondY:   {peer.peer, origin, y, netip.MustParseAddr("fd00::e")},
		pastX:     {peer.peer, x, netip.MustParseAddr("fd00::f")},
	}
	tooMany := make([]netip.Addr, maxDisconnected+1)
	for i := range tooMany {
		tooMany[i] = x
	}

	for _, test := range []struct {
		name    string
		msg     DisconnectPingMsg
		refused bool
		kept    []string
	}{
		{
			name: "lost x",
			msg:  DisconnectPingMsg{Disconnected: []netip.Addr{x}},
			kept: []string{beyondY, pastX, toOrigin},
		},
		{
			name: "lost x and y",
			msg:  DisconnectPingMsg{Disconnected: []netip.Addr{x, y}},
			kept: []string{pastX, toOrigin},
		},
		{
			name: "lost another",
			msg:  DisconnectPingMsg{Disconnected: []netip.Addr{netip.MustParseAddr("fd00::1234")}},
			kept: slices.Sorted(maps.Keys(routes)),
		},
		{
			name: "as many as allowed",
			msg:  DisconnectPingMsg{Disconnected: tooMany[1:]},
			kept: []string{beyondY, pastX, toOrigin},
		},
		{name: "offline", msg: DisconnectPingMsg{GoingDown: true}, kept: []string{pastX}},
		{name: "no link", refused: true, kept: slices.Sorted(maps.Keys(routes))},
		{
			name:    "too many",
			msg:     DisconnectPingMsg{Disconnected: tooMany},
			refused: true,
			kept:    slices.Sorted(maps.Keys(routes)),
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			r := newTestRouter(t)
			r.DisconnectPing.links = func() []peering.Link { return nil }
			for _, path := range routes {
				addTestRoute(t, r, path[len(path)-1], path[:len(path)-1]...)
			}

			f, err := handleTestDisconnect(t, r, origin, peer, &test.msg)
			if refused := err != nil; refused != test.refused {
				t.Fatalf("refused: %v (%v), want %v", refused, err, test.refused)
			}
			if testutil.ReturnedToPool(f) {
				t.Error("frame not left to the caller")
			}
			var kept []string
			for name, path := range routes {
				dst := path[len(path)-1]
				for _, rte := range r.table.LookupPossiblePaths(dst, 10, m.AddrDistance{}, false, nil) {
					hops := make([]netip.Addr, 0, len(path))
					for _, hop := range rte.Path.Hops[1:] {
						hops = append(hops, hop.Router)
					}
					if slices.Equal(hops, path) {
						kept = append(kept, name)
					}
				}
			}
			slices.Sort(kept)
			if !slices.Equal(kept, test.kept) {
				t.Errorf("kept the routes %q, want %q", kept, test.kept)
			}
		})
	}
}

// TestDisconnectPingSize checks that a router takes the largest disconnect
// ping that a router sends, of a router with a post-quantum identity that lost
// maxDisconnected links, and refuses one over maxDisconnectPingSize before it
// removes a route or marks the router as offline: a ping can carry data that
// its fields do not show, and every router that takes it would forward all of
// it on each of its links.
func TestDisconnectPingSize(t *testing.T) {
	t.Parallel()

	origin := newTestIdentity(t, crop.KeyPairTypeMLDSA87ECDSAP521)
	dst, peer := netip.MustParseAddr("fd00::2"), testLink{peer: netip.MustParseAddr("fd00::c")}
	disconnected := make([]netip.Addr, maxDisconnected)
	for i := range disconnected {
		disconnected[i] = dst
	}
	for _, test := range []struct {
		name    string
		msg     any
		refused bool
	}{
		{"largest that a router sends", DisconnectPingMsg{Disconnected: disconnected}, false},
		{"with more data", map[string]any{"off": true, "x": make([]byte, maxDisconnectPingSize)}, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			r := newTestRouter(t)
			r.DisconnectPing.links = func() []peering.Link { return nil }
			err := r.instance.State().AddRouter(&origin.PublicAddress, false)
			if err != nil {
				t.Fatal(err)
			}
			addTestRoute(t, r, dst, peer.peer, origin.IP)
			body, err := cbor.Marshal(test.msg)
			if err != nil {
				t.Fatal(err)
			}
			sender := newTestRouter(t)
			sender.instance.(*testInstance).identity = origin //nolint:forcetypeassert // Set by newTestRouter.
			data, err := sender.pingMessage(sendPingOpts{
				msgType:  frame.RouterPing,
				pingType: disconnectPingType,
				pingData: body,
			})
			if err != nil {
				t.Fatal(err)
			}
			f, err := r.instance.FrameBuilder().NewFrameV2(origin.IP, m.RouterAddress, frame.RouterPing, nil, data, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer f.ReturnToPool()
			f.SetRecvLink(peer)

			err = r.DisconnectPing.Handle(testWorker(t), f, &PingHeader{}, body)
			if refused := err != nil; refused != test.refused {
				t.Errorf("ping of %d bytes refused: %v (%v), want %v", len(data), refused, err, test.refused)
			}
			rte, _ := r.table.LookupNearestRoute(dst)
			if kept := rte != nil && rte.DstIP == dst; kept != test.refused {
				t.Errorf("kept the route: %v, want %v", kept, test.refused)
			}
		})
	}
}

// TestDisconnectPingsSpread checks that the disconnect pings that a router
// sends reach the frame handlers of its peer and of a router behind that one:
// that each removes the routes over a lost link that a ping names, and keeps
// the others through the router until it says that it goes offline. The pings
// are for all routers, not for the one that gets them, so that a router that
// only took the frames for its own address would route them on as traffic. The
// peer gets them with a TTL that is about to run out and a large appendix,
// neither of which is signed, so that a router that hands on a ping first
// could set them, and forwards them all the same, but without the appendix,
// which every router beyond would send on otherwise.
func TestDisconnectPingsSpread(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		w := testWorker(t)
		origin, near, far := newTestRouter(t), newTestRouter(t), newTestRouter(t)
		ip := func(r *Router) netip.Addr { return r.instance.Identity().IP }
		// The routers are linked in a row.
		for r, peers := range map[*Router][]*Router{origin: {near}, near: {origin, far}, far: {near}} {
			var links []peering.Link
			byIP := map[netip.Addr]*Router{}
			for _, peer := range peers {
				links = append(links, testLink{peer: ip(peer)})
				byIP[ip(peer)] = peer
			}
			r.DisconnectPing.links = func() []peering.Link { return links }
			r.DisconnectPing.send = func(f frame.Frame, peer netip.Addr) error {
				// The switch refuses a frame whose TTL runs out.
				f.ReduceTTL(1)
				if f.TTL() == 0 {
					return errors.New("TTL expired")
				}
				if n := len(f.AppendixData()); n != 0 {
					t.Errorf("ping sent with an appendix of %d bytes", n)
				}
				if r == origin {
					f.SetTTL(1)
					large, err := f.CloneWithAppendix(make([]byte, 200_000))
					if err != nil {
						return err
					}
					f.ReturnToPool()
					f = large
				}
				f.SetRecvLink(testLink{peer: ip(r)})
				byIP[peer].handleFrameOrDrop(w, f)
				return nil
			}
		}

		lost, behindLost, behindOrigin := testPeer(1), testPeer(2), testPeer(3)
		addTestRoute(t, near, behindLost, ip(origin), lost)
		addTestRoute(t, near, behindOrigin, ip(origin))
		addTestRoute(t, far, behindLost, ip(near), ip(origin), lost)
		addTestRoute(t, far, behindOrigin, ip(near), ip(origin))
		check := func(when string, want ...netip.Addr) {
			t.Helper()
			for name, r := range map[string]*Router{"peer": near, "router behind it": far} {
				var got []netip.Addr
				for _, dst := range []netip.Addr{behindLost, behindOrigin} {
					if rte, _ := r.table.LookupNearestRoute(dst); rte != nil && rte.DstIP == dst {
						got = append(got, dst)
					}
				}
				if !slices.Equal(got, want) {
					t.Errorf("%s: the %s has routes to %v, want %v", when, name, got, want)
				}
			}
		}

		// Pings dated before the routers started are refused.
		time.Sleep(time.Second)
		check("before the pings", behindLost, behindOrigin)
		err := origin.DisconnectPing.Send(false, []netip.Addr{lost})
		if err != nil {
			t.Fatal(err)
		}
		check("after the lost link", behindOrigin)
		time.Sleep(time.Second)
		err = origin.DisconnectPing.Send(true, nil)
		if err != nil {
			t.Fatal(err)
		}
		check("after going offline")
	})
}

// TestDisconnectWorker checks that a router reports a lost link once it has
// been down for linkLossDelay, and not one that came back before, whose routes
// still work; that it reports the links that it lost by then in one ping, and
// no more than a ping may name, as other routers would refuse it; that it never
// says that the router goes offline, which would cost every route through it;
// and that its
// reports are more than disconnectForwardInterval apart, as other routers
// would not forward a closer one. The steps run in order against one worker,
// on the clock of the test's bubble.
func TestDisconnectWorker(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		r := newTestRouter(t)
		p := peering.New(nil, nil)             // only for its events
		r.instance.(*testInstance).peering = p //nolint:forcetypeassert // Set by newTestRouter.
		r.DisconnectPing.links = func() []peering.Link { return []peering.Link{testLink{}} }
		start := time.Now()
		got := map[time.Duration][]byte{}
		offline := 0
		r.DisconnectPing.send = func(f frame.Frame, _ netip.Addr) error {
			defer f.ReturnToPool()
			_, offset, err := parsePingHeader(f)
			if err != nil {
				return err
			}
			var msg DisconnectPingMsg
			err = cbor.Unmarshal(f.MessageData()[offset:], &msg)
			if err != nil {
				return err
			}
			if msg.GoingDown {
				// The worker only logs an error, so count the ping.
				offline++
			}
			var peers []byte
			for _, peer := range msg.Disconnected {
				peers = append(peers, testPeerNumber(peer))
			}
			slices.Sort(peers)
			got[time.Since(start).Truncate(time.Second)] = peers
			return nil
		}
		workers := mgr.New("test")
		workers.Go("disconnect", r.disconnectWorker)

		for _, step := range []struct {
			at    time.Duration
			peer  byte
			state peering.EventState
		}{
			{1 * time.Second, 1, peering.EventStateDown},
			{1 * time.Second, 2, peering.EventStateDown},
			{1 * time.Second, 3, peering.EventStateDown},
			{3 * time.Second, 2, peering.EventStateUp},
			{5 * time.Second, 4, peering.EventStateDown},
			{10 * time.Second, 3, peering.EventStateUp},
			{12 * time.Second, 3, peering.EventStateDown},
			{60 * time.Second, 5, peering.EventStateDown},
		} {
			time.Sleep(step.at - time.Since(start) + time.Millisecond)
			p.PeeringEvents.Submit(&peering.EventPeering{Peer: testPeer(step.peer), State: step.state})
			synctest.Wait()
		}
		// One lost link more than a ping may name, at 120 s.
		time.Sleep(120*time.Second - time.Since(start) + time.Millisecond)
		for i := range maxDisconnected + 1 {
			p.PeeringEvents.Submit(&peering.EventPeering{Peer: testPeer(byte(i)), State: peering.EventStateDown})
			synctest.Wait()
		}
		time.Sleep(5 * time.Minute)
		workers.Cancel()
		synctest.Wait()

		if offline != 0 {
			t.Errorf("worker told %d times that the router goes offline, which only Stop does", offline)
		}
		if n := len(got[136*time.Second]); n != maxDisconnected {
			t.Errorf("a ping names %d lost links, want %d", n, maxDisconnected)
		}
		delete(got, 136*time.Second)

		// The worker looks once a second, and so reports in the second after
		// a link has been down for linkLossDelay.
		want := map[time.Duration][]byte{
			17 * time.Second: {1},
			32 * time.Second: {3, 4},
			76 * time.Second: {5},
		}
		if !maps.EqualFunc(got, want, slices.Equal) {
			t.Errorf("reported %v, want %v", got, want)
		}
	})
}
