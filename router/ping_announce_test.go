package router

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/mycoria/mycoria/frame"
	"github.com/mycoria/mycoria/m"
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
	err = f.Sign(origin.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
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
	announcement, err := f.CloneWithAppendix(apx)
	if err != nil {
		t.Fatal(err)
	}
	f.ReturnToPool()
	return announcement, body
}

// TestAnnouncementHops checks that a router takes an announcement with a hop
// attachment of each of maxAnnounceHops routers, and adds those routers to
// its table, and refuses one with more, so that an announcement makes a
// router check at most maxAnnounceHops attachment signatures.
func TestAnnouncementHops(t *testing.T) {
	t.Parallel()

	newID := func() *m.Address {
		id, _, err := m.GeneratePrivacyAddress(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	receiver := newTestRouter(t)
	origin := newID()
	forwarders := make([]*m.Address, maxAnnounceHops+1)
	for i := range forwarders {
		forwarders[i] = newID()
	}
	for _, n := range []int{0, 1, maxAnnounceHops, maxAnnounceHops + 1} {
		f, body := testAnnouncement(t, receiver, origin, forwarders[:n])
		_, hops, err := receiver.AnnouncePing.parseAnnouncePing(f, body)
		switch {
		case n > maxAnnounceHops && err == nil:
			t.Errorf("%d hops: taken", n)
		case n <= maxAnnounceHops && err != nil:
			t.Errorf("%d hops: %v", n, err)
		case n <= maxAnnounceHops && len(hops) != n:
			t.Errorf("%d hops: parsed %d", n, len(hops))
		}
		for _, id := range forwarders[:min(n, maxAnnounceHops)] {
			if receiver.instance.State().GetSession(id.IP) == nil {
				t.Errorf("%d hops: router of a hop not added", n)
			}
		}
		f.ReturnToPool()
	}
}

// TestAnnouncementWithBadHopSignature checks that an announcement is refused
// when a hop attachment does not come from the hop's router: for a router
// that the receiver does not know, a signature that fails, or an address
// whose IP does not derive from its key, leaves the router out of the table,
// as any node can make up such an attachment; for a router in the table, the
// attachment verifies with the key in the table, so that an attachment that
// claims the router's IP with another key, and is signed with that key, is
// refused too.
func TestAnnouncementWithBadHopSignature(t *testing.T) {
	t.Parallel()

	newID := func() *m.Address {
		id, _, err := m.GeneratePrivacyAddress(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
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
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			receiver := newTestRouter(t)
			origin, hop := newID(), newID()
			if tt.known {
				err := receiver.instance.State().AddRouter(&hop.PublicAddress, false)
				if err != nil {
					t.Fatal(err)
				}
			}
			signer := hop
			if tt.otherID {
				other := newID()
				signer = &m.Address{PublicAddress: other.PublicAddress, PrivateKey: other.PrivateKey}
				signer.IP = hop.IP
			}
			f, body := testAnnouncement(t, receiver, origin, []*m.Address{signer})
			defer f.ReturnToPool()
			if !tt.otherID {
				apx := f.AppendixData()
				apx[len(apx)-1] ^= 1
			}

			_, _, err := receiver.AnnouncePing.parseAnnouncePing(f, body)
			if err == nil {
				t.Fatal("announcement taken")
			}
			if !tt.known && receiver.instance.State().GetSession(hop.IP) != nil {
				t.Fatal("router of a hop with a bad signature got into the table")
			}
		})
	}
}
