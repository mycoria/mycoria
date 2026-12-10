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
// attachment of each of maxAnnounceHops routers, and refuses one with more,
// so that an announcement makes a router check at most maxAnnounceHops
// attachment signatures.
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
		f.ReturnToPool()
	}
}
