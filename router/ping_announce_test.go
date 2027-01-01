package router

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/mycoria/crop"
	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/frame"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/mgr"
	"github.com/mycoria/mycoria/peering"
	"github.com/mycoria/mycoria/state"
	"github.com/mycoria/mycoria/testutil"
)

// TODO: Unit test announce ping. Requires quite some setup to do.

// func TestAnnouncePing(t *testing.T) {

// }

// FakePeer delivers the frame to the next router directly.
// type FakePeer struct {
// }

// func getTestRouter(t *testing.T) *Router {
// 	t.Helper()

// 	id, _, err := m.GeneratePrivacyAddress(context.Background())
// 	if err != nil {
// 		t.Fatal(err)
// 	}
// 	instance := &testInstance{
// 		VersionStub:      "v0.0.0",
// 		ConfigStub:       &config.Config{},
// 		IdentityStub:     id,
// 		FrameBuilderStub: frame.NewFrameBuilder(),
// 	}
// 	stateMgr := state.New(instance, nil)
// 	instance.StateStub = stateMgr
// 	router, err := New(instance, Config{})
// 	if err != nil {
// 		t.Fatal(err)
// 	}
// 	instance.RouterStub = router

// 	return router
// }

// type testInstance testutil.Instance

// var _ instance = &testInstance{}

// // Version returns the version.
// func (stub *testInstance) Version() string {
// 	return stub.VersionStub
// }

// // Config returns the config.
// func (stub *testInstance) Config() *config.Config {
// 	return stub.ConfigStub
// }

// // Identity returns the identity.
// func (stub *testInstance) Identity() *m.Address {
// 	return stub.IdentityStub
// }

// // State returns the state manager.
// func (stub *testInstance) State() *state.State {
// 	return stub.StateStub
// }

// // TunDevice returns the tun device.
// func (stub *testInstance) TunDevice() *tun.Device {
// 	return stub.TunDeviceStub.(*tun.Device)
// }

// // API returns the api.
// func (stub *testInstance) API() *api.API {
// 	return stub.APIStub.(*api.API)
// }

// // FrameBuilder returns the frame builder.
// func (stub *testInstance) FrameBuilder() *frame.Builder {
// 	return stub.FrameBuilderStub.(*frame.Builder)
// }

// // Peering returns the peering manager.
// func (stub *testInstance) Peering() *peering.Peering {
// 	return stub.PeeringStub.(*peering.Peering)
// }

// // Switch returns the switch.
// func (stub *testInstance) Switch() *switchr.Switch {
// 	return stub.SwitchStub.(*switchr.Switch)
// }

// // Router returns the router.
// func (stub *testInstance) Router() *Router {
// 	return stub.RouterStub.(*Router)
// }

// // RoutingTable returns the routing table.
// func (stub *testInstance) RoutingTable() *m.RoutingTable {
// 	return stub.RouterStub.(*Router).Table()
// }

// identityType is a suite and the key pair type of its identities.
type identityType struct {
	suite  string
	kpType crop.KeyPairType
}

// identityTypes returns the suites that routers support, sorted by name, with
// the key pair types of their identities, so that the tests that run every
// identity key pair type also run those of a suite that is added.
func identityTypes(t *testing.T) []identityType {
	t.Helper()

	names := m.SuiteNames()
	types := make([]identityType, 0, len(names))
	for _, name := range names {
		suite, ok := m.GetSuite(name)
		if !ok {
			t.Fatalf("suite %s unknown", name)
		}
		types = append(types, identityType{suite: name, kpType: suite.KeyPairType()})
	}
	return types
}

// newTestIdentity returns a new identity with a key of the key pair type
// kpType, and an address in BaseNetPrefix, which takes one key and a few
// hundred digests to find, so that it is generated fast for every type.
func newTestIdentity(t *testing.T, kpType crop.KeyPairType) *m.Address {
	t.Helper()

	id, _, err := m.GenerateRoutableAddressOfType(t.Context(), kpType, []netip.Prefix{m.BaseNetPrefix}, nil, 0xFFFF)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// testAnnouncement returns an announcement from origin with a hop attachment
// of each of the forwarders, the first one added first, signed as forwarding
// routers sign them, and its ping body. Each part names the router it is
// sent to: the message the first forwarder, or the receiver without
// forwarders, and each attachment the next forwarder, or the receiver.
func testAnnouncement(t *testing.T, receiver *Router, origin *m.Address, forwarders []*m.Address) (frame.Frame, []byte) {
	t.Helper()

	to := receiver.instance.Identity().IP
	if len(forwarders) > 0 {
		to = forwarders[0].IP
	}
	f, body := testOrigin(t, receiver, origin, &AnnouncePingMsg{To: to})
	defer f.ReturnToPool()
	return testForwarded(t, receiver, f, forwarders), body
}

// testOrigin returns the announcement msg from origin, signed as origin
// sends it, and its ping body. A frame holds its date in whole milliseconds,
// rounded down, so that one dated now would be dated before the start of a
// receiver that started in the same millisecond, which refuses it. The
// announcement is dated one millisecond ahead, and so after that start.
func testOrigin(t *testing.T, receiver *Router, origin *m.Address, msg *AnnouncePingMsg) (frame.Frame, []byte) {
	t.Helper()

	return testOriginAt(t, receiver, origin, msg, time.Now().Add(state.DefaultPrecision))
}

// testOriginAt is testOrigin with the announcement dated date.
func testOriginAt(t *testing.T, receiver *Router, origin *m.Address, msg *AnnouncePingMsg, date time.Time) (frame.Frame, []byte) {
	t.Helper()

	body, err := cbor.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	f, err := receiver.instance.FrameBuilder().NewFrameV2(origin.IP, m.RouterAddress, frame.RouterHopPing, nil, body, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.SetSequenceTime(date)
	err = f.Sign(origin.KeyPair)
	if err != nil {
		t.Fatal(err)
	}
	return f, body
}

// testForwarded returns a copy of the announcement f with a hop attachment of
// each of the forwarders, the first one added first, signed as forwarding
// routers sign them, each naming the next forwarder, or the receiver.
func testForwarded(t *testing.T, receiver *Router, f frame.Frame, forwarders []*m.Address) frame.Frame {
	t.Helper()

	return testHops(t, receiver, f, testPath(receiver, forwarders...))
}

// testPath returns a hop attachment of each of the forwarders, the first one
// added first, each naming the next forwarder, or the receiver.
func testPath(receiver *Router, forwarders ...*m.Address) []testHop {
	hops := make([]testHop, len(forwarders))
	for i, id := range forwarders {
		hops[i] = testHop{id: id, to: receiver.instance.Identity().IP}
		if i+1 < len(forwarders) {
			hops[i].to = forwarders[i+1].IP
		}
	}
	return hops
}

// testHop is a hop attachment of the router id that names to, or no router if
// to is the zero address, with the delay, signed by signer, or by id if
// signer is nil.
type testHop struct {
	id     *m.Address
	to     netip.Addr
	delay  uint16
	signer *m.Address
}

// testHops returns a copy of the announcement f with the hop attachments
// hops, the first one added first, signed as forwarding routers sign them.
func testHops(t *testing.T, receiver *Router, f frame.Frame, hops []testHop) frame.Frame {
	t.Helper()

	signingContext := receiver.AnnouncePing.signingContext(f)
	var apx []byte
	for _, hop := range hops {
		data, err := cbor.Marshal(AnnouncePingAttachment{Router: hop.id.PublicAddress, Delay: hop.delay, NextAttachment: apx, To: hop.to})
		if err != nil {
			t.Fatal(err)
		}
		signer := hop.signer
		if signer == nil {
			signer = hop.id
		}
		sig, err := signer.SignWithContext(data, signingContext)
		if err != nil {
			t.Fatal(err)
		}
		apx = slices.Concat(data, sig)
	}
	forwarded, err := f.CloneWithAppendix(apx)
	if err != nil {
		t.Fatal(err)
	}
	return forwarded
}

// parseAnnouncePing returns the hops of the announcement f, with the ping
// data pingData, which the peer delivered, decoded and verified as Handle
// does, but without taking the copy.
func (h *AnnouncePingHandler) parseAnnouncePing(f frame.Frame, pingData []byte, peer netip.Addr) ([]m.SwitchHop, error) {
	_, attachments, err := h.decodeAnnouncePing(f, pingData, peer)
	if err != nil {
		return nil, err
	}
	return h.verifyAnnounceHops(f, attachments)
}

// deliveringPeer returns the peer that delivers an announcement from origin
// with a hop attachment of each of the forwarders: the last forwarder, or
// the origin if there is none.
func deliveringPeer(origin *m.Address, forwarders []*m.Address) netip.Addr {
	if len(forwarders) == 0 {
		return origin.IP
	}
	return forwarders[len(forwarders)-1].IP
}

// TestAnnouncementHops checks that a router takes an announcement with a hop
// attachment of each of maxAnnounceHops routers, and adds those routers to
// its table, and refuses one with more before it checks any of their
// signatures, adding none of them, so that an announcement makes a router
// check at most maxAnnounceHops attachment signatures: with hops of every
// identity key pair type in turn, so that routers of every suite forward
// announcements, and from an origin and with hops of the type with the
// largest keys and signatures, whose announcements must fit a frame.
func TestAnnouncementHops(t *testing.T) {
	t.Parallel()

	types := identityTypes(t)
	every := make([]crop.KeyPairType, 0, len(types))
	for _, it := range types {
		every = append(every, it.kpType)
	}
	classic, solid := crop.KeyPairTypeEd25519, crop.KeyPairTypeMLDSA87ECDSAP521
	for _, tt := range []struct {
		name   string
		origin crop.KeyPairType
		hops   []crop.KeyPairType // in turn
	}{
		{name: "ClassicV1", origin: classic, hops: []crop.KeyPairType{classic}},
		{name: "every type", origin: classic, hops: every},
		{name: "largest", origin: solid, hops: []crop.KeyPairType{solid}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			receiver := newTestRouter(t)
			origin := newTestIdentity(t, tt.origin)
			forwarders := make([]*m.Address, maxAnnounceHops+1)
			for i := range forwarders {
				forwarders[i] = newTestIdentity(t, tt.hops[i%len(tt.hops)])
			}
			for _, n := range []int{0, 1, maxAnnounceHops, maxAnnounceHops + 1} {
				f, body := testAnnouncement(t, receiver, origin, forwarders[:n])
				hops, err := receiver.AnnouncePing.parseAnnouncePing(f, body, deliveringPeer(origin, forwarders[:n]))
				f.ReturnToPool()
				switch {
				case n > maxAnnounceHops && err == nil:
					t.Errorf("%d hops: taken", n)
				case n <= maxAnnounceHops && err != nil:
					t.Errorf("%d hops: %v", n, err)
				case n <= maxAnnounceHops && len(hops) != n:
					t.Errorf("%d hops: parsed %d", n, len(hops))
				}
				if n > maxAnnounceHops {
					// The other hops' routers came with the shorter announcements.
					if receiver.instance.State().GetSession(forwarders[n-1].IP) != nil {
						t.Errorf("%d hops: router of the outermost hop added", n)
					}
					continue
				}
				for _, id := range forwarders[:n] {
					if receiver.instance.State().GetSession(id.IP) == nil {
						t.Errorf("%d hops: router of a hop not added", n)
					}
				}
			}
		})
	}
}

// TestAnnouncementWithBadHopSignature checks that an announcement is refused
// when a hop attachment does not come from the hop's router: for a router
// that the receiver does not know, a signature that fails, or an address
// whose IP does not derive from its key, leaves the router out of the table,
// as any node can make up such an attachment; for a router in the table, the
// attachment verifies with the key in the table, so that an attachment that
// claims the router's IP with another key, and is signed with that key, is
// refused too; for hop routers of every identity key pair type.
func TestAnnouncementWithBadHopSignature(t *testing.T) {
	t.Parallel()

	for _, it := range identityTypes(t) {
		for _, tt := range []struct {
			name    string
			known   bool
			otherID bool
		}{
			{name: "unknown router"},
			{name: "unknown router's IP with another key", otherID: true},
			{name: "known router", known: true},
			{name: "known router's IP with another key", known: true, otherID: true},
		} {
			t.Run(it.suite+" "+tt.name, func(t *testing.T) {
				t.Parallel()

				testBadHopSignature(t, it.kpType, tt.known, tt.otherID)
			})
		}
	}
}

// testBadHopSignature checks that an announcement with a hop attachment
// whose signature does not come from the hop's router, of the key pair type
// kpType, is refused; see TestAnnouncementWithBadHopSignature.
func testBadHopSignature(t *testing.T, kpType crop.KeyPairType, known, otherID bool) {
	t.Helper()

	receiver := newTestRouter(t)
	origin, hop := newTestIdentity(t, crop.KeyPairTypeEd25519), newTestIdentity(t, kpType)
	if known {
		err := receiver.instance.State().AddRouter(&hop.PublicAddress, false)
		if err != nil {
			t.Fatal(err)
		}
	}
	signer := hop
	if otherID {
		other := newTestIdentity(t, kpType)
		signer = &m.Address{PublicAddress: other.PublicAddress, KeyPair: other.KeyPair}
		signer.IP = hop.IP
	}
	f, body := testAnnouncement(t, receiver, origin, []*m.Address{signer})
	defer f.ReturnToPool()
	if !otherID {
		apx := f.AppendixData()
		apx[len(apx)-1] ^= 1
	}

	_, err := receiver.AnnouncePing.parseAnnouncePing(f, body, signer.IP)
	if err == nil {
		t.Fatal("announcement taken")
	}
	if !known && receiver.instance.State().GetSession(hop.IP) != nil {
		t.Fatal("router of a hop with a bad signature got into the table")
	}
}

// TestAnnouncementWithRefusedHopIdentity checks that an announcement with a
// hop of a router whose identity's key pair type the receiver does not
// accept is refused for its type, before its signature is checked, which a
// bad signature shows, so that a node cannot make a router verify signatures
// of key pair types that it refuses, which cost much more than Ed25519's;
// and that the refusal of an unknown key pair type, which the node chooses,
// does not name it, so that the node cannot put text of its choice into the
// router's logs.
func TestAnnouncementWithRefusedHopIdentity(t *testing.T) {
	t.Parallel()

	unknown := crop.KeyPairType(strings.Repeat("A", 1000))
	for _, test := range []struct {
		name   string
		kpType crop.KeyPairType
	}{
		{name: "refused suite"},
		{name: "unknown key pair type", kpType: unknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			receiver := newTestRouterWithConfig(t, &config.Config{Router: config.Router{IdentitySuites: []string{"ClassicV1"}}})
			origin, hop := newTestIdentity(t, crop.KeyPairTypeEd25519), newTestIdentity(t, crop.KeyPairTypeMLDSA87ECDSAP521)
			if test.kpType != "" {
				hop.Type = test.kpType
			}
			f, body := testAnnouncement(t, receiver, origin, []*m.Address{hop})
			defer f.ReturnToPool()
			apx := f.AppendixData()
			apx[len(apx)-1] ^= 1

			_, err := receiver.AnnouncePing.parseAnnouncePing(f, body, hop.IP)
			if !errors.Is(err, state.ErrIdentityNotAccepted) {
				t.Fatalf("got %v, want %v", err, state.ErrIdentityNotAccepted)
			}
			if strings.Contains(err.Error(), string(unknown)) {
				t.Fatal("refusal names an unknown key pair type")
			}
			if receiver.instance.State().GetSession(hop.IP) != nil {
				t.Fatal("router of a refused identity got into the table")
			}
		})
	}
}

// TestAnnouncementChecksBeforeVerifying checks that an announcement whose
// outermost hop attachment is not of the peer that delivers it, or that has
// an attachment of the receiver, is refused before any attachment's
// signature is checked, which shows as no hop router added to the table, so
// that such an announcement costs no verification.
func TestAnnouncementChecksBeforeVerifying(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name string
		peer int // the forwarder that delivers it, the outermost being 2, or the origin if -1
		loop bool
	}{
		{name: "delivered by an inner hop's router", peer: 1},
		{name: "delivered by the origin", peer: -1},
		{name: "attachment of the receiver", peer: 2, loop: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			receiver := newTestRouter(t)
			origin := newTestIdentity(t, crop.KeyPairTypeEd25519)
			forwarders := []*m.Address{
				newTestIdentity(t, crop.KeyPairTypeEd25519),
				newTestIdentity(t, crop.KeyPairTypeEd25519),
				newTestIdentity(t, crop.KeyPairTypeEd25519),
			}
			if test.loop {
				forwarders[0] = receiver.instance.Identity()
			}
			peer := origin.IP
			if test.peer >= 0 {
				peer = forwarders[test.peer].IP
			}
			f, body := testAnnouncement(t, receiver, origin, forwarders)
			defer f.ReturnToPool()

			_, err := receiver.AnnouncePing.parseAnnouncePing(f, body, peer)
			switch {
			case err == nil:
				t.Fatal("announcement taken")
			case test.loop && !errors.Is(err, errAnnouncementIsLooping):
				t.Fatalf("got %v, want %v", err, errAnnouncementIsLooping)
			}
			for _, id := range forwarders {
				if id != receiver.instance.Identity() && receiver.instance.State().GetSession(id.IP) != nil {
					t.Fatal("router of a hop added: its signature was checked")
				}
			}
		})
	}
}

// testLink is a link to a peer, with a switch label, on which a frame is
// received or an announcement sent.
type testLink struct {
	peering.Link

	peer  netip.Addr
	label m.SwitchLabel
}

func (l testLink) Peer() netip.Addr           { return l.peer }
func (l testLink) SwitchLabel() m.SwitchLabel { return l.label }
func (l testLink) Latency() uint16            { return 1 }
func (l testLink) Lite() bool                 { return false }

// TestAnnouncementReplayFromPeer checks that a router handles the copy of
// each path of an announcement once, and at most announceCopiesPerPeer of them
// from a peer, so that a peer cannot make it verify, sign and forward the
// origin's latest announcement again by replaying it or by changing or
// repeating its own hop, nor more than a few times with paths of its own
// making, while the
// copies of other paths, which the peer or other peers deliver, are still
// handled, and a better path that the peer delivers after another becomes a
// route. A path is taken after its decoding checks and before its hops are
// verified, so that a copy that fails those checks takes no slot, and a peer
// cannot make the router verify a path again with a forged copy first. The
// handler leaves the frame of every copy to its caller, which returns it to
// the pool: a second return would panic. The steps run in order on one receiving router.
func TestAnnouncementReplayFromPeer(t *testing.T) {
	t.Parallel()

	if announceCopiesPerPeer < 3 {
		t.Fatal("the steps take three paths from the peer before those up to its limit")
	}

	receiver := newTestRouterWithConfig(t, &config.Config{Router: config.Router{Stub: true}})
	// The origin has a routing address, so that the receiver keeps routes to
	// it.
	origin, _, err := m.GenerateRoutableAddressOfType(t.Context(), crop.KeyPairTypeEd25519, []netip.Prefix{m.RoutingAddressPrefix}, nil, 0xFFFF)
	if err != nil {
		t.Fatal(err)
	}
	a, b := newTestIdentity(t, crop.KeyPairTypeEd25519), newTestIdentity(t, crop.KeyPairTypeEd25519)
	// Routers before a, which make other paths through it.
	before := make([]*m.Address, announceCopiesPerPeer)
	for i := range before {
		before[i] = newTestIdentity(t, crop.KeyPairTypeEd25519)
	}
	// The message names no peer, as v0.6.0's do, as the test delivers it
	// through two, and expires, so that its paths become routes.
	announcement, body := testOrigin(t, receiver, origin, &AnnouncePingMsg{Expires: time.Now().Add(time.Hour)})
	defer announcement.ReturnToPool()
	err = receiver.instance.State().AddRouter(&origin.PublicAddress, false)
	if err != nil {
		t.Fatal(err)
	}
	err = announcement.Unseal(receiver.instance.State().GetSession(origin.IP))
	if err != nil {
		t.Fatal(err)
	}

	type step struct {
		name    string
		hops    []testHop // the last one's router delivers it
		handled bool
		best    int // the routers on the best route to the origin after it, if not 0
	}
	delayed := testPath(receiver, a)
	delayed[0].delay = 7
	forged := testPath(receiver, before[1], a)
	forged[0].signer = before[2]
	broken := testPath(receiver, before[0], a)
	broken[0].to = b.IP
	steps := []step{
		{"the peer's copy of a path with a broken chain", broken, false, 0},
		{"copy of a longer path from a peer", testPath(receiver, before[0], a), true, 4},
		{"replay of that copy", testPath(receiver, before[0], a), false, 0},
		{"copy of a shorter path from the peer", testPath(receiver, a), true, 3},
		{"replay from the peer", testPath(receiver, a), false, 0},
		{"the peer's copy of a path that repeats its hop", testPath(receiver, a, a), false, 0},
		{"the peer's copy of a path through the origin", testPath(receiver, origin, a), false, 0},
		{"the peer's copy of that path with another delay", delayed, false, 0},
		{"copy from another peer", testPath(receiver, b), true, 0},
		{"replay from the other peer", testPath(receiver, b), false, 0},
		{"the peer's copy of a path with a forged hop", forged, false, 0},
		{"the peer's copy of that path with the hop signed", testPath(receiver, before[1], a), false, 0},
	}
	// Further paths from the peer, which delivered three, up to its limit and
	// one over it.
	for i := 2; i < len(before); i++ {
		steps = append(steps, step{
			fmt.Sprintf("path %d of the peer, which takes %d", i+2, announceCopiesPerPeer),
			testPath(receiver, before[i], a),
			i+2 <= announceCopiesPerPeer,
			0,
		})
	}
	for _, step := range steps {
		f := testHops(t, receiver, announcement, step.hops)
		f.SetRecvLink(testLink{peer: step.hops[len(step.hops)-1].id.IP, label: 1})
		err := receiver.AnnouncePing.Handle(testWorker(t), f, &PingHeader{}, body)
		if handled := err == nil; handled != step.handled {
			t.Errorf("%s: handled %v (%v), want %v", step.name, handled, err, step.handled)
		}
		if testutil.ReturnedToPool(f) {
			t.Errorf("%s: frame not left to the caller", step.name)
		}
		if step.best != 0 {
			rte, _ := receiver.table.LookupNearest(origin.IP)
			if rte == nil || rte.DstIP != origin.IP || rte.NextHop != a.IP || len(rte.Path.Hops) != step.best {
				t.Errorf("%s: best route %+v, want %d routers through the peer", step.name, rte, step.best)
			}
		}
	}
}

// TestAnnounceOnceToEachLink checks that an announcement cycle sends each
// link's peer one announcement, to all routers, with that link's return
// label, naming the peer, and all of them dated the same, so that the routers beyond the peers
// take the copies through each peer as copies of one announcement, and none
// can make them refuse the others as delayed; that a receiver takes the
// cycle's announcements of both links, through both peers; and that a link
// whose frame fails to send does not keep the other from its own, and its
// frame goes back to the pool.
func TestAnnounceOnceToEachLink(t *testing.T) {
	t.Parallel()

	sender := newTestRouter(t)
	receiver := newTestRouterWithConfig(t, &config.Config{Router: config.Router{Stub: true}})
	peers := []*m.Address{newTestIdentity(t, crop.KeyPairTypeEd25519), newTestIdentity(t, crop.KeyPairTypeEd25519)}
	links := []peering.Link{
		testLink{peer: peers[0].IP, label: 11},
		testLink{peer: peers[1].IP, label: 22},
	}
	type sent struct {
		f    frame.Frame
		peer netip.Addr
	}
	var sends []sent
	var taken []frame.Frame
	sender.AnnouncePing.send = func(f frame.Frame, peer netip.Addr) error {
		// Keep a copy, as the frame goes back to the pool: a link returns
		// the frame that it took, and the caller one that failed.
		sends = append(sends, sent{f.Clone(), peer})
		taken = append(taken, f)
		if len(sends) == 1 {
			return errors.New("link down")
		}
		f.ReturnToPool()
		return nil
	}
	// A cycle dated ahead of the clock, so that no frame dated as it is built
	// can pass for one of the cycle.
	cycle := time.Now().Add(time.Minute)
	sender.AnnouncePing.Send(testWorker(t), links, true, cycle)

	if len(sends) != len(links) {
		t.Fatalf("sent %d announcements, want one to each of %d links", len(sends), len(links))
	}
	for i, f := range taken {
		// A frame that the pool handed out again, for a later announcement or
		// for the copy of one, went back before.
		reused := slices.Contains(taken[:i], f) || slices.ContainsFunc(sends, func(s sent) bool { return s.f == f })
		if !reused && !testutil.ReturnedToPool(f) {
			t.Errorf("announcement frame %d not returned to the pool", i)
		}
	}
	cycleTime := cycle.Round(state.DefaultPrecision).Add(-state.DefaultPrecision)
	for i, s := range sends {
		link := links[i]
		if s.peer != link.Peer() || s.f.DstIP() != m.RouterAddress {
			t.Errorf("announcement %d went to %s, addressed to %s; want %s, addressed to %s",
				i, s.peer, s.f.DstIP(), link.Peer(), m.RouterAddress)
		}
		if !s.f.SequenceTime().Equal(cycleTime) {
			t.Errorf("announcement %d dated %v, want the cycle's %v", i, s.f.SequenceTime(), cycleTime)
		}
		hdr, data, err := receiver.parsePingMsg(s.f)
		if err != nil {
			t.Fatalf("announcement %d refused: %v", i, err)
		}
		var msg AnnouncePingMsg
		err = cbor.Unmarshal(data, &msg)
		if err != nil {
			t.Fatal(err)
		}
		// The message carries Expires in whole seconds.
		if msg.Expires.Unix() != cycle.Add(announceInterval*2+10*time.Second).Unix() {
			t.Errorf("announcement %d expires %v, not from the cycle's time", i, msg.Expires)
		}
		if msg.ReturnLabel != link.SwitchLabel() || !msg.Stub || msg.To != link.Peer() {
			t.Errorf("announcement %d has return label %d, stub %v, to %s; want %d, stub, to %s",
				i, msg.ReturnLabel, msg.Stub, msg.To, link.SwitchLabel(), link.Peer())
		}
		forwarded := testForwarded(t, receiver, s.f, peers[i:i+1])
		forwarded.SetRecvLink(link)
		err = receiver.AnnouncePing.Handle(testWorker(t), forwarded, hdr, data)
		if err != nil {
			t.Errorf("announcement %d through %s not handled: %v", i, link.Peer(), err)
		}
		s.f.ReturnToPool()
	}
}

// TestParseAnnounceAttachment checks that a hop attachment is split where its
// CBOR ends, so that signatures of every length are found whole, and that an
// attachment without a signature or without valid CBOR is refused.
func TestParseAnnounceAttachment(t *testing.T) {
	t.Parallel()

	addr := newTestIdentity(t, crop.KeyPairTypeEd25519)
	data, err := cbor.Marshal(AnnouncePingAttachment{Router: addr.PublicAddress, Delay: 5})
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name    string
		apx     []byte
		sigSize int // 0: refused
	}{
		{name: "Ed25519 signature", apx: slices.Concat(data, make([]byte, 64)), sigSize: 64},
		{name: "LiteV1 signature", apx: slices.Concat(data, make([]byte, 3373)), sigSize: 3373},
		{name: "one byte", apx: slices.Concat(data, []byte{0}), sigSize: 1},
		{name: "no signature", apx: data},
		{name: "cut CBOR", apx: data[:len(data)-1]},
		{name: "not CBOR", apx: []byte{0xff, 0x00, 0x01}},
		{name: "empty", apx: nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			attached, signed, sig, err := parseAnnounceAttachment(tt.apx)
			switch {
			case tt.sigSize == 0 && err == nil:
				t.Fatal("taken")
			case tt.sigSize == 0:
			case err != nil:
				t.Fatal(err)
			case attached.Router.IP != addr.IP || attached.Delay != 5:
				t.Fatal("attachment changed")
			case !bytes.Equal(signed, data) || len(sig) != tt.sigSize:
				t.Fatalf("split into %d and %d bytes, want %d and %d", len(signed), len(sig), len(data), tt.sigSize)
			}
		})
	}
}

// TestAnnounceSigningContext checks the signing context of hop attachments
// against a known answer, so that it cannot change unnoticed, as routers
// would then refuse each other's attachments; that it covers every byte of a
// frame signature, also of the post-quantum ones, which are longer than a
// signing context may be, so that an attachment cannot be moved to another
// announcement; and that it fits a signing context.
func TestAnnounceSigningContext(t *testing.T) {
	t.Parallel()

	src := netip.MustParseAddr("fd00::1")
	signedAt := time.UnixMilli(1_700_000_000_000)
	frameSig := bytes.Repeat([]byte{0x22}, 64)

	t.Run("known answer", func(t *testing.T) {
		t.Parallel()

		const want = "1d6f781de9655cf09955bbda1d78d433fe9efe18a6e7b90e6de01db4300d6dce"
		if got := hex.EncodeToString(announceSigningContext(src, signedAt, frameSig)); got != want {
			t.Fatalf("got %s, want %s", got, want)
		}
	})
	t.Run("whole frame signature", func(t *testing.T) {
		t.Parallel()

		long := bytes.Repeat([]byte{0x22}, 3373)
		changed := slices.Clone(long)
		changed[len(changed)-1] ^= 1
		if bytes.Equal(announceSigningContext(src, signedAt, long), announceSigningContext(src, signedAt, changed)) {
			t.Fatal("context ignores the end of the frame signature")
		}
	})
	t.Run("fits", func(t *testing.T) {
		t.Parallel()

		if n := len(announceSigningContext(src, signedAt, frameSig)); n > 255 {
			t.Fatalf("context of %d bytes", n)
		}
	})
}

// TestAnnounceChain checks that a router takes an announcement only if each
// of its parts that names the router it was sent to names the next router on
// the path to this router: the outermost attachment this router, each other
// attachment the router of the attachment outside it, and the message the
// router of the innermost attachment, or this router without attachments;
// that it refuses it otherwise with errAnnounceChainBroken, also when the
// signatures are bad, as it checks the chain before it verifies any; and that
// it takes parts that name no router, as routers of v0.6.0 send them. So a
// forwarder cannot remove the hops before it to pass an announcement off as a
// shorter route.
func TestAnnounceChain(t *testing.T) {
	t.Parallel()

	origin := newTestIdentity(t, crop.KeyPairTypeEd25519)
	h1, h2, h3 := newTestIdentity(t, crop.KeyPairTypeEd25519), newTestIdentity(t, crop.KeyPairTypeEd25519), newTestIdentity(t, crop.KeyPairTypeEd25519)
	x := newTestIdentity(t, crop.KeyPairTypeEd25519)

	// who names the router that a part names.
	type who int
	const (
		none who = iota
		self     // the receiver
		toH1
		toH2
		toH3
		toX
		ipv4
		ipv4Mapped
		zonedSelf
	)
	addr := func(w who, me netip.Addr) netip.Addr {
		switch w {
		case none:
			return netip.Addr{}
		case toH1:
			return h1.IP
		case toH2:
			return h2.IP
		case toH3:
			return h3.IP
		case toX:
			return x.IP
		case ipv4:
			return netip.MustParseAddr("192.0.2.1")
		case ipv4Mapped:
			return netip.MustParseAddr("::ffff:192.0.2.1")
		case zonedSelf:
			return me.WithZone("eth0")
		case self:
			return me
		}
		panic("unknown router")
	}
	type hop struct {
		id     *m.Address
		to     who
		signer *m.Address
	}
	for _, test := range []struct {
		name   string
		msgTo  who
		hops   []hop // the first added first
		broken bool
	}{
		{"no hops", self, nil, false},
		{"one hop", toH1, []hop{{h1, self, nil}}, false},
		{"three hops", toH1, []hop{{h1, toH2, nil}, {h2, toH3, nil}, {h3, self, nil}}, false},
		{"parts naming no router", none, []hop{{h1, none, nil}, {h2, none, nil}}, false},
		{"old and new parts mixed", toH1, []hop{{h1, none, nil}, {h2, self, nil}}, false},
		{"no hops, naming another router", toX, nil, true},
		{"all hops removed", toH1, []hop{{h3, self, nil}}, true},
		{"middle hop removed", toH1, []hop{{h1, toH2, nil}, {h3, self, nil}}, true},
		{"outermost naming another router", toH1, []hop{{h1, toX, nil}}, true},
		{"IPv4 address", ipv4, nil, true},
		{"IPv4-mapped address", ipv4Mapped, nil, true},
		{"zoned address", zonedSelf, nil, true},
		{"broken, with a bad signature", toX, []hop{{h1, self, x}}, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			receiver := newTestRouter(t)
			self := receiver.instance.Identity().IP
			f, body := testOrigin(t, receiver, origin, &AnnouncePingMsg{To: addr(test.msgTo, self)})
			hops := make([]testHop, len(test.hops))
			for i, h := range test.hops {
				hops[i] = testHop{id: h.id, to: addr(h.to, self), signer: h.signer}
			}
			forwarded := testHops(t, receiver, f, hops)
			f.ReturnToPool()
			defer forwarded.ReturnToPool()
			peer := origin.IP
			if len(hops) > 0 {
				peer = hops[len(hops)-1].id.IP
			}

			_, err := receiver.AnnouncePing.parseAnnouncePing(forwarded, body, peer)
			if test.broken != errors.Is(err, errAnnounceChainBroken) || (!test.broken && err != nil) {
				t.Fatalf("got %v; want a broken chain: %v", err, test.broken)
			}
		})
	}
}

// TestAnnounceToDecoding pins how the router that a part of an announcement
// names decodes, so that ending the transition, which refuses parts that name
// no router, refuses the right ones: an empty, null or undefined value names
// none, as does an empty first one of two, which wins; the key matches
// without regard to case; four bytes are an IPv4 address; and a value of
// another size or type fails the whole message. Only the part's signer can
// make these, as the signatures cover them.
func TestAnnounceToDecoding(t *testing.T) {
	t.Parallel()

	const fd1, fd2 = "50fd000000000000000000000000000001", "50fd000000000000000000000000000002"
	for _, test := range []struct {
		name    string
		cbor    string
		want    string // "" for no router
		decodes bool
	}{
		{"empty", "a1617440", "", true},
		{"null", "a16174f6", "", true},
		{"undefined", "a16174f7", "", true},
		{"four bytes", "a161744401020304", "1.2.3.4", true},
		{"empty, then set", "a2617440" + "6174" + fd1, "", true},
		{"set twice", "a26174" + fd1 + "6174" + fd2, "fd00::1", true},
		{"key in capitals", "a16154" + fd1, "fd00::1", true},
		{"three bytes", "a1617443010203", "", false},
		{"text", "a161746178", "", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			data, err := hex.DecodeString(test.cbor)
			if err != nil {
				t.Fatal(err)
			}
			var msg AnnouncePingMsg
			err = cbor.Unmarshal(data, &msg)
			if (err == nil) != test.decodes {
				t.Fatalf("decoded: %v (%v), want %v", err == nil, err, test.decodes)
			}
			if test.decodes && (msg.To.IsValid() != (test.want != "") || test.want != "" && msg.To != netip.MustParseAddr(test.want)) {
				t.Errorf("names %v, want %q", msg.To, test.want)
			}
		})
	}
}

// v060AnnouncePingMsg and v060AnnouncePingAttachment are the CBOR formats of
// the announcement in v0.6.0, which has no To.
type (
	v060AnnouncePingMsg struct {
		Info        *m.RouterInfo `cbor:"i,omitempty"`
		ReturnLabel m.SwitchLabel `cbor:"b,omitempty"`
		Stub        bool          `cbor:"s,omitempty"`
		Expires     time.Time     `cbor:"e,omitempty"`
	}
	v060AnnouncePingAttachment struct {
		Router         m.PublicAddress `cbor:"r"`
		Delay          uint16          `cbor:"d,omitempty"`
		ForwardLabel   m.SwitchLabel   `cbor:"f,omitempty"`
		ReturnLabel    m.SwitchLabel   `cbor:"b,omitempty"`
		NextAttachment []byte          `cbor:"n,omitempty"`
	}
)

// TestAnnounceFormats pins the encoding of the announcement message and of
// its hop attachment, with and without the router that they name, and that
// without it they encode as v0.6.0 encodes them, so that routers of both
// releases sign and verify the same bytes.
func TestAnnounceFormats(t *testing.T) {
	t.Parallel()

	to := netip.MustParseAddr("fd00::1")
	for _, test := range []struct {
		name string
		v    any
		v060 any // nil if v0.6.0 has no such value
		want string
	}{
		{"message", &AnnouncePingMsg{ReturnLabel: 7}, &v060AnnouncePingMsg{ReturnLabel: 7}, "a26162076165f6"},
		{"message naming a router", &AnnouncePingMsg{ReturnLabel: 7, To: to}, nil, "a36162076165f6617450fd000000000000000000000000000001"},
		{
			"attachment",
			&AnnouncePingAttachment{Delay: 5, ForwardLabel: 1, ReturnLabel: 2, NextAttachment: []byte{9}},
			&v060AnnouncePingAttachment{Delay: 5, ForwardLabel: 1, ReturnLabel: 2, NextAttachment: []byte{9}},
			"a56172a0616405616601616202616e4109",
		},
		{
			"attachment naming a router",
			&AnnouncePingAttachment{Delay: 5, ForwardLabel: 1, ReturnLabel: 2, NextAttachment: []byte{9}, To: to},
			nil,
			"a66172a0616405616601616202616e4109617450fd000000000000000000000000000001",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			got, err := cbor.Marshal(test.v)
			if err != nil {
				t.Fatal(err)
			}
			if hex.EncodeToString(got) != test.want {
				t.Errorf("encodes as %x, want %s", got, test.want)
			}
			if test.v060 == nil {
				return
			}
			old, err := cbor.Marshal(test.v060)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, old) {
				t.Errorf("encodes as %x, v0.6.0 as %x", got, old)
			}
		})
	}
}

// TestAnnounceDecodesAsV060 checks that a router of v0.6.0 takes an
// announcement whose parts name the router they were sent to: the message
// decodes with its format, and a hop attachment splits into the same signed
// bytes and signature, which verifies, so that routers of v0.6.0 take the
// routes of the announcements of newer routers, and forward them.
func TestAnnounceDecodesAsV060(t *testing.T) {
	t.Parallel()

	receiver := newTestRouter(t)
	origin, hop := newTestIdentity(t, crop.KeyPairTypeEd25519), newTestIdentity(t, crop.KeyPairTypeEd25519)
	f, body := testAnnouncement(t, receiver, origin, []*m.Address{hop})
	defer f.ReturnToPool()

	var msg v060AnnouncePingMsg
	err := cbor.Unmarshal(body, &msg)
	if err != nil {
		t.Fatalf("message: %v", err)
	}
	apx := f.AppendixData()
	var attached v060AnnouncePingAttachment
	sig, err := cbor.UnmarshalFirst(apx, &attached)
	if err != nil {
		t.Fatalf("attachment: %v", err)
	}
	_, signed, newSig, err := parseAnnounceAttachment(apx)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sig, newSig) || !bytes.Equal(apx[:len(apx)-len(sig)], signed) {
		t.Fatal("v0.6.0 splits the attachment otherwise")
	}
	if attached.Router.IP != hop.IP {
		t.Fatalf("attachment of %s, want %s", attached.Router.IP, hop.IP)
	}
	key, err := attached.Router.VerifiedKey()
	if err != nil {
		t.Fatal(err)
	}
	err = m.VerifyWithContext(key, apx[:len(apx)-len(sig)], sig, receiver.AnnouncePing.signingContext(f))
	if err != nil {
		t.Fatalf("signature: %v", err)
	}
}

// TestForwardNamesEachLink checks that a router that forwards an
// announcement names in each copy's attachment the peer of the link that it
// sends the copy on, so that each peer takes its own copy, and a peer that
// gets the copy of another refuses it as a broken chain. The cases run in
// order on the frames that the forwarder sent, which the test returns to the
// pool at its end.
func TestForwardNamesEachLink(t *testing.T) {
	t.Parallel()

	forwarder, b, c := newTestRouter(t), newTestRouter(t), newTestRouter(t)
	bIP, cIP := b.instance.Identity().IP, c.instance.Identity().IP
	origin, peer := newTestIdentity(t, crop.KeyPairTypeEd25519), newTestIdentity(t, crop.KeyPairTypeEd25519)
	err := forwarder.instance.State().AddRouter(&origin.PublicAddress, false)
	if err != nil {
		t.Fatal(err)
	}
	// The announcement as the peer delivers it, which the frame handler
	// opened.
	announcement, body := testAnnouncement(t, forwarder, origin, []*m.Address{peer})
	err = announcement.Unseal(forwarder.instance.State().GetSession(origin.IP))
	if err != nil {
		t.Fatal(err)
	}
	links := []peering.Link{testLink{peer: peer.IP, label: 1}, testLink{peer: bIP, label: 2}, testLink{peer: cIP, label: 3}}
	forwarder.AnnouncePing.links = func() []peering.Link { return links }
	sent := map[netip.Addr]frame.Frame{}
	forwarder.AnnouncePing.send = func(f frame.Frame, peer netip.Addr) error {
		sent[peer] = f
		return nil
	}
	defer func() {
		for _, f := range sent {
			f.ReturnToPool()
		}
	}()
	announcement.SetRecvLink(links[0])

	err = forwarder.AnnouncePing.Handle(testWorker(t), announcement, &PingHeader{}, body)
	if err != nil {
		t.Fatal(err)
	}
	if len(sent) != 2 || sent[bIP] == nil || sent[cIP] == nil {
		t.Fatalf("forwarded to %v, want the two other peers", slices.Collect(maps.Keys(sent)))
	}
	for _, test := range []struct {
		name     string
		receiver *Router
		f        frame.Frame
		broken   bool
	}{
		{"b takes its copy", b, sent[bIP], false},
		{"c takes its copy", c, sent[cIP], false},
		{"b refuses the copy of c", b, sent[cIP], true},
	} {
		_, err := test.receiver.AnnouncePing.parseAnnouncePing(test.f, body, forwarder.instance.Identity().IP)
		if test.broken != errors.Is(err, errAnnounceChainBroken) || (!test.broken && err != nil) {
			t.Errorf("%s: got %v; want a broken chain: %v", test.name, err, test.broken)
		}
	}
}

// TestForwardAnnouncementsForFriends checks that a router that relays only for
// friends forwards the announcement of a friend to every peer, and that of
// another router to friends only, so that no router learns a route through it
// on which it refuses the frames; and that one that relays for all forwards
// both to every peer.
func TestForwardAnnouncementsForFriends(t *testing.T) {
	t.Parallel()

	// A friend's address must be routable: in fd00::/9, but outside the special
	// addresses in fd00::/12.
	origin, _, err := m.GenerateRoutableAddressOfType(t.Context(), crop.KeyPairTypeEd25519, []netip.Prefix{netip.MustParsePrefix("fd10::/12")}, nil, 0xFFFF)
	if err != nil {
		t.Fatal(err)
	}
	friendPeer, strangerPeer := netip.MustParseAddr("fd1e::a"), netip.MustParseAddr("fd1e::c")
	for _, test := range []struct {
		name         string
		relay        string
		originFriend bool
		want         []netip.Addr
	}{
		{"friend's", config.RelayFriends, true, []netip.Addr{friendPeer, strangerPeer}},
		{"stranger's", config.RelayFriends, false, []netip.Addr{friendPeer}},
		{"stranger's, relaying for all", config.RelayAll, false, []netip.Addr{friendPeer, strangerPeer}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			friends := []config.FriendConfig{{Name: "peer", IP: friendPeer.String()}}
			if test.originFriend {
				friends = append(friends, config.FriendConfig{Name: "origin", IP: origin.IP.String()})
			}
			forwarder := newTestRouterWithConfig(t, config.MakeTestConfig(config.Store{
				Router:        config.Router{Relay: test.relay},
				FriendConfigs: friends,
			}))
			err := forwarder.instance.State().AddRouter(&origin.PublicAddress, false)
			if err != nil {
				t.Fatal(err)
			}
			links := []peering.Link{
				testLink{peer: origin.IP, label: 1},
				testLink{peer: friendPeer, label: 2},
				testLink{peer: strangerPeer, label: 3},
			}
			forwarder.AnnouncePing.links = func() []peering.Link { return links }
			var sent []netip.Addr
			forwarder.AnnouncePing.send = func(f frame.Frame, peer netip.Addr) error {
				sent = append(sent, peer)
				// A link returns the frame that it took.
				f.ReturnToPool()
				return nil
			}
			announcement, body := testAnnouncement(t, forwarder, origin, nil)
			defer announcement.ReturnToPool()
			err = announcement.Unseal(forwarder.instance.State().GetSession(origin.IP))
			if err != nil {
				t.Fatal(err)
			}
			announcement.SetRecvLink(links[0])

			err = forwarder.AnnouncePing.Handle(testWorker(t), announcement, &PingHeader{}, body)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(sent, test.want) {
				t.Errorf("forwarded to %v, want %v", sent, test.want)
			}
		})
	}
}

// TestAnnounceStubForFriends checks that a router that relays only for friends
// announces itself as a stub to a peer that is none, and not to a friend: a
// friend whose only peer it is could send it no frame for another router
// otherwise. A router that is a dead end, by its links or by router.stub,
// announces itself as a stub to both, and one that relays for all to neither.
func TestAnnounceStubForFriends(t *testing.T) {
	t.Parallel()

	friend, stranger := netip.MustParseAddr("fd1e::a"), netip.MustParseAddr("fd1e::c")
	for name, test := range map[string]struct {
		router           config.Router
		deadEnd          bool
		friend, stranger bool // Whether it is announced as a stub to them.
	}{
		"relays for friends":               {config.Router{Relay: config.RelayFriends}, false, false, true},
		"isolated":                         {config.Router{Isolate: true}, false, false, true},
		"relays for all":                   {config.Router{}, false, false, false},
		"set to be a stub":                 {config.Router{Stub: true}, false, true, true},
		"relays for friends as a dead end": {config.Router{Relay: config.RelayFriends}, true, true, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r := newTestRouterWithConfig(t, config.MakeTestConfig(config.Store{
				Router:        test.router,
				FriendConfigs: []config.FriendConfig{{Name: "friend", IP: friend.String()}},
			}))
			receiver := newTestRouter(t)
			err := receiver.instance.State().AddRouter(&r.instance.Identity().PublicAddress, false)
			if err != nil {
				t.Fatal(err)
			}
			got := make(map[netip.Addr]bool)
			r.AnnouncePing.send = func(f frame.Frame, peer netip.Addr) error {
				// A link returns the frame that it took.
				defer f.ReturnToPool()

				_, data, err := receiver.parsePingMsg(f)
				if err != nil {
					t.Errorf("announcement to %s refused: %v", peer, err)
					return nil
				}
				var msg AnnouncePingMsg
				err = cbor.Unmarshal(data, &msg)
				if err != nil {
					t.Error(err)
				}
				got[peer] = msg.Stub
				return nil
			}
			links := []peering.Link{testLink{peer: friend, label: 1}, testLink{peer: stranger, label: 2}}
			r.AnnouncePing.Send(testWorker(t), links, test.deadEnd, time.Now())
			if want := (map[netip.Addr]bool{friend: test.friend, stranger: test.stranger}); !maps.Equal(got, want) {
				t.Errorf("announced as a stub: %v, want %v", got, want)
			}
		})
	}
}

// TestForwardAnnouncementAfterHeldBackOne checks that a router forwards the
// next announcement of a router also right after it forwarded one that a peer
// held back: a router announces itself on a new link alone, so that its peer
// there has an announcement that no other router got, and could otherwise keep
// each regular one from spreading by handing that on just before it. One dated
// too soon after the last is not forwarded. The steps run in order on one
// forwarding router.
func TestForwardAnnouncementAfterHeldBackOne(t *testing.T) {
	t.Parallel()

	forwarder := newTestRouter(t)
	origin, _, err := m.GenerateRoutableAddressOfType(t.Context(), crop.KeyPairTypeEd25519, []netip.Prefix{m.RoutingAddressPrefix}, nil, 0xFFFF)
	if err != nil {
		t.Fatal(err)
	}
	err = forwarder.instance.State().AddRouter(&origin.PublicAddress, false)
	if err != nil {
		t.Fatal(err)
	}
	holder, next := newTestIdentity(t, crop.KeyPairTypeEd25519), newTestIdentity(t, crop.KeyPairTypeEd25519)
	fromOrigin, fromHolder := testLink{peer: origin.IP, label: 1}, testLink{peer: holder.IP, label: 2}
	forwarder.AnnouncePing.links = func() []peering.Link {
		return []peering.Link{fromOrigin, fromHolder, testLink{peer: next.IP, label: 3}}
	}
	var sent []netip.Addr
	forwarder.AnnouncePing.send = func(f frame.Frame, peer netip.Addr) error {
		sent = append(sent, peer)
		// A link returns the frame that it took.
		f.ReturnToPool()
		return nil
	}

	held := time.Now()
	for _, step := range []struct {
		name      string
		date      time.Time
		hops      []testHop
		link      peering.Link
		forwarded bool
	}{
		{"held back", held, testPath(forwarder, holder), fromHolder, true},
		{"next", held.Add(announceSpacing), nil, fromOrigin, true},
		{"too soon after", held.Add(announceSpacing + time.Second), nil, fromOrigin, false},
	} {
		announcement, body := testOriginAt(t, forwarder, origin, &AnnouncePingMsg{Expires: time.Now().Add(time.Hour)}, step.date)
		f := testHops(t, forwarder, announcement, step.hops)
		announcement.ReturnToPool()
		err := f.Unseal(forwarder.instance.State().GetSession(origin.IP))
		if err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		f.SetRecvLink(step.link)
		sent = nil
		err = forwarder.AnnouncePing.Handle(testWorker(t), f, &PingHeader{}, body)
		if err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		if forwarded := slices.Contains(sent, next.IP); forwarded != step.forwarded {
			t.Errorf("%s: forwarded %v, want %v", step.name, forwarded, step.forwarded)
		}
	}
}

// testPeer returns the address of the n-th peer of a test, and testPeerNumber
// the number of such a peer.
func testPeer(n byte) netip.Addr { return netip.AddrFrom16([16]byte{0xfd, 15: n}) }

func testPeerNumber(peer netip.Addr) byte { return peer.As16()[15] }

// TestAnnounceWorker checks that a router announces itself on all its links
// announceDelay after it started and every announceInterval, dated the same;
// on a link that comes up in between at once, and on that one only; that it
// announces itself at least announceSpacing apart, and so more than
// announceForwardInterval, within which other routers would not forward it;
// and that a router without a link announces itself as soon as it has one. The
// steps run in order against one worker, on the clock of the test's bubble.
func TestAnnounceWorker(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		r := newTestRouter(t)
		p := peering.New(nil, nil)             // only for its events
		r.instance.(*testInstance).peering = p //nolint:forcetypeassert // Set by newTestRouter.
		var links []peering.Link
		r.AnnouncePing.links = func() []peering.Link { return slices.Clone(links) }
		start := time.Now()
		got := map[time.Duration][]byte{}
		dates := map[time.Time]struct{}{}
		r.AnnouncePing.send = func(f frame.Frame, peer netip.Addr) error {
			defer f.ReturnToPool()
			at := time.Since(start).Truncate(time.Second)
			got[at] = append(got[at], testPeerNumber(peer))
			dates[f.SequenceTime()] = struct{}{}
			return nil
		}
		workers := mgr.New("test")
		workers.Go("announce", r.announceWorker)

		for _, step := range []struct {
			at   time.Duration
			peer byte
			up   bool
		}{
			{20 * time.Second, 1, true},
			{20 * time.Second, 2, true},
			{25 * time.Second, 3, true},
			{26 * time.Second, 4, true},
			{27 * time.Second, 4, false},
			{100 * time.Second, 5, true},
			{319 * time.Second, 6, true},
		} {
			time.Sleep(step.at - time.Since(start) + time.Millisecond)
			synctest.Wait() // for the worker's last look at the links
			link := testLink{peer: testPeer(step.peer)}
			event := peering.EventPeering{Peer: link.peer, State: peering.EventStateUp}
			if step.up {
				links = append(links, link)
			} else {
				event.State = peering.EventStateDown
				links = slices.DeleteFunc(links, func(l peering.Link) bool { return l == peering.Link(link) })
			}
			p.PeeringEvents.Submit(&event)
			synctest.Wait()
		}
		time.Sleep(5 * time.Minute)
		workers.Cancel()
		synctest.Wait()

		// The worker looks once a second, announceOffset into it. The first
		// cycle waits for a link, and the second one, due 300 s later, for
		// announceSpacing after the link that came up right before.
		want := map[time.Duration][]byte{
			20 * time.Second:  {1, 2},
			35 * time.Second:  {3},
			100 * time.Second: {5},
			319 * time.Second: {6},
			334 * time.Second: {1, 2, 3, 5, 6},
		}
		if !maps.EqualFunc(got, want, slices.Equal) {
			t.Errorf("announced %v, want %v", got, want)
		}
		if len(dates) != len(want) {
			t.Errorf("announcements have %d dates, want one for each of %d cycles", len(dates), len(want))
		}
	})
}

// TestAnnouncementsApartFromReports checks that a router dates no
// announcement close to a report of lost links, also after an interruption
// that sets both off for the same second, when some links come back at once,
// some a little later and some not: a router that gets the later-dated of the
// two first refuses the other, so that it would miss the new link or keep the
// routes over the lost one. Both workers start together, as in a router.
func TestAnnouncementsApartFromReports(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		r := newTestRouter(t)
		p := peering.New(nil, nil)             // only for its events
		r.instance.(*testInstance).peering = p //nolint:forcetypeassert // Set by newTestRouter.
		links := func() []peering.Link {
			return []peering.Link{testLink{peer: testPeer(1)}, testLink{peer: testPeer(2)}}
		}
		// Each worker writes one of the lists, and the test reads them once
		// both ended.
		var announced, reported []time.Time
		record := func(dates *[]time.Time) func(frame.Frame, netip.Addr) error {
			return func(f frame.Frame, _ netip.Addr) error {
				*dates = append(*dates, f.SequenceTime())
				f.ReturnToPool()
				return nil
			}
		}
		r.AnnouncePing.links, r.AnnouncePing.send = links, record(&announced)
		r.DisconnectPing.links, r.DisconnectPing.send = links, record(&reported)
		workers := mgr.New("test")
		workers.Go("announce", r.announceWorker)
		workers.Go("disconnect", r.disconnectWorker)

		submit := func(peer byte, state peering.EventState) {
			p.PeeringEvents.Submit(&peering.EventPeering{Peer: testPeer(peer), State: state})
		}
		time.Sleep(20*time.Second + 300*time.Millisecond)
		for peer := range byte(3) {
			submit(peer+1, peering.EventStateDown)
		}
		time.Sleep(100 * time.Millisecond)
		submit(1, peering.EventStateUp)
		time.Sleep(5 * time.Second)
		submit(2, peering.EventStateUp)
		time.Sleep(time.Minute)
		workers.Cancel()
		synctest.Wait()

		// A cycle at the start, and one announcement for each link that came
		// back, the second within the second of the report.
		if len(announced) != 4 || len(reported) != 2 {
			t.Fatalf("sent %d announcements and %d reports, want 4 and 2", len(announced), len(reported))
		}
		for _, a := range announced {
			if apart := a.Sub(reported[0]).Abs(); apart < 400*time.Millisecond {
				t.Errorf("announcement dated %v from a report", apart)
			}
		}
		if apart := announced[3].Sub(reported[0]).Abs(); apart > time.Second {
			t.Errorf("last announcement dated %v from the report, want them in the same second", apart)
		}
	})
}
