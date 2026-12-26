package router

import (
	"bytes"
	"encoding/hex"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/mycoria/crop"
	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/frame"
	"github.com/mycoria/mycoria/m"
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
// routers sign them, and its ping body.
func testAnnouncement(t *testing.T, receiver *Router, origin *m.Address, forwarders []*m.Address) (frame.Frame, []byte) {
	t.Helper()

	body, err := cbor.Marshal(&AnnouncePingMsg{})
	if err != nil {
		t.Fatal(err)
	}
	f, err := receiver.instance.FrameBuilder().NewFrameV2(origin.IP, m.RouterAddress, frame.RouterHopPing, nil, body, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.SetSequenceTime(time.Now())
	err = f.Sign(origin.KeyPair)
	if err != nil {
		t.Fatal(err)
	}
	announcement := testForwarded(t, receiver, f, forwarders)
	f.ReturnToPool()
	return announcement, body
}

// testForwarded returns a copy of the announcement f with a hop attachment of
// each of the forwarders, the first one added first, signed as forwarding
// routers sign them.
func testForwarded(t *testing.T, receiver *Router, f frame.Frame, forwarders []*m.Address) frame.Frame {
	t.Helper()

	signingContext := receiver.AnnouncePing.signingContext(f)
	var apx []byte
	for _, id := range forwarders {
		data, err := cbor.Marshal(AnnouncePingAttachment{Router: id.PublicAddress, NextAttachment: apx})
		if err != nil {
			t.Fatal(err)
		}
		sig, err := id.SignWithContext(data, signingContext)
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
				_, hops, err := receiver.AnnouncePing.parseAnnouncePing(f, body, deliveringPeer(origin, forwarders[:n]))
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

	_, _, err := receiver.AnnouncePing.parseAnnouncePing(f, body, signer.IP)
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

			_, _, err := receiver.AnnouncePing.parseAnnouncePing(f, body, hop.IP)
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

			_, _, err := receiver.AnnouncePing.parseAnnouncePing(f, body, peer)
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

// TestAnnouncementReplayFromPeer checks that a router handles an
// announcement once per peer that delivers it, so that a peer cannot make it
// verify, sign and forward the origin's latest announcement again by
// replaying it, while the copies that other peers deliver are still handled.
// The handler leaves the frame of every copy to its caller, which returns it to
// the pool: a second return would panic. The steps run in order on one receiving router.
func TestAnnouncementReplayFromPeer(t *testing.T) {
	t.Parallel()

	receiver := newTestRouterWithConfig(t, &config.Config{Router: config.Router{Stub: true}})
	origin := newTestIdentity(t, crop.KeyPairTypeEd25519)
	a, b := newTestIdentity(t, crop.KeyPairTypeEd25519), newTestIdentity(t, crop.KeyPairTypeEd25519)
	announcement, body := testAnnouncement(t, receiver, origin, nil)
	defer announcement.ReturnToPool()
	err := receiver.instance.State().AddRouter(&origin.PublicAddress, false)
	if err != nil {
		t.Fatal(err)
	}
	err = announcement.Unseal(receiver.instance.State().GetSession(origin.IP))
	if err != nil {
		t.Fatal(err)
	}

	for _, step := range []struct {
		name    string
		via     *m.Address
		handled bool
	}{
		{"copy from a peer", a, true},
		{"replay from the peer", a, false},
		{"copy from another peer", b, true},
		{"replay from the other peer", b, false},
	} {
		f := testForwarded(t, receiver, announcement, []*m.Address{step.via})
		f.SetRecvLink(testLink{peer: step.via.IP, label: 1})
		err := receiver.AnnouncePing.Handle(testWorker(t), f, &PingHeader{}, body)
		if handled := err == nil; handled != step.handled {
			t.Errorf("%s: handled %v (%v), want %v", step.name, handled, err, step.handled)
		}
		if testutil.ReturnedToPool(f) {
			t.Errorf("%s: frame not left to the caller", step.name)
		}
	}
}

// TestAnnounceOnceToEachLink checks that an announcement cycle sends each
// link's peer one announcement, to all routers, with that link's return
// label, and all of them dated the same, so that the routers beyond the peers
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
		if msg.ReturnLabel != link.SwitchLabel() || !msg.Stub {
			t.Errorf("announcement %d has return label %d, stub %v; want %d, stub", i, msg.ReturnLabel, msg.Stub, link.SwitchLabel())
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
