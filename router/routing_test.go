package router

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/frame"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/testutil"
)

// TestRouteFrameRefusesLargeFrames checks that RouteFrame refuses a frame
// larger than frame.MaxForwardedFrameSize before it looks for a route, so
// that a peer cannot fill a link's send queue with frames that take the
// largest pooled slices, and that this router sends no frame that the next
// hop would drop; and that it takes a frame of that size.
func TestRouteFrameRefusesLargeFrames(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name    string
		size    int
		refused bool
	}{
		{"largest forwarded", frame.MaxForwardedFrameSize, false},
		{"one byte larger", frame.MaxForwardedFrameSize + 1, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			r := newTestRouter(t)
			src := r.instance.Identity().IP
			dst := m.RoutingAddressPrefix.Addr().Next()
			f := testFrameOfSize(t, src, dst, test.size)
			defer f.ReturnToPool()

			err := r.RouteFrame(f)
			if got := errors.Is(err, frame.ErrTooLargeToForward); got != test.refused {
				t.Fatalf("refused as too large: %v (%v), want %v", got, err, test.refused)
			}
			if !test.refused && !errors.Is(err, ErrTableEmpty) {
				t.Fatalf("got %v, want %v from the empty table", err, ErrTableEmpty)
			}
		})
	}
}

// TestWouldLoopAnswered checks that a router answers a frame for another
// router that it would route back to the peer that delivered it with an
// "unreachable" error to its sender, and returns the frame to the pool, so
// that frames that any peer can send in a loop do not each cost a new slice.
func TestWouldLoopAnswered(t *testing.T) {
	t.Parallel()

	r := newTestRouter(t)
	sentErrors := recordErrors(r)
	// fd00::/112 is internal, so that the error goes to a source outside.
	src, peer, dst := netip.MustParseAddr("fd00::1:1"), netip.MustParseAddr("fd00::2"), netip.MustParseAddr("fd00::3")
	addTestRoute(t, r, dst, peer)
	f, err := r.instance.FrameBuilder().NewFrameV2(src, dst, frame.NetworkTraffic, nil, []byte("data"), nil)
	if err != nil {
		t.Fatal(err)
	}
	f.SetRecvLink(testLink{peer: peer})

	err = r.handleUnsolicitedFrame(f)
	if err != nil {
		t.Fatal(err)
	}
	if sentErrors(src, pingCodeErrorUnreachable) != 1 {
		t.Error("sent no \"unreachable\" error to the sender")
	}
	if !testutil.ReturnedToPool(f) {
		t.Error("frame not returned to the pool")
	}
}

// TestRelayForFriends checks that a router that relays only for friends
// refuses a frame between two other routers, whatever its type, answers its
// sender with an "unreachable" error and returns the frame to the pool; and
// that it routes a frame that a friend sends or receives, as does a router that
// relays for all with any frame. A routed frame fails here, as the routing
// table is empty.
func TestRelayForFriends(t *testing.T) {
	t.Parallel()

	friend := netip.MustParseAddr("fd1e::a")
	strangerA, strangerB := netip.MustParseAddr("fd1e::c"), netip.MustParseAddr("fd1e::d")
	for _, test := range []struct {
		name     string
		relay    string
		msgType  frame.MessageType
		src, dst netip.Addr
		refused  bool
	}{
		{"traffic between strangers", config.RelayFriends, frame.NetworkTraffic, strangerA, strangerB, true},
		{"ping between strangers", config.RelayFriends, frame.RouterPing, strangerA, strangerB, true},
		{"traffic from a friend", config.RelayFriends, frame.NetworkTraffic, friend, strangerA, false},
		{"traffic to a friend", config.RelayFriends, frame.NetworkTraffic, strangerA, friend, false},
		{"traffic between strangers, relaying for all", config.RelayAll, frame.NetworkTraffic, strangerA, strangerB, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			r := newTestRouterWithConfig(t, config.MakeTestConfig(config.Store{
				Router:        config.Router{Relay: test.relay},
				FriendConfigs: []config.FriendConfig{{Name: "friend", IP: friend.String()}},
			}))
			sentErrors := recordErrors(r)
			f, err := r.instance.FrameBuilder().NewFrameV2(test.src, test.dst, test.msgType, nil, []byte("data"), nil)
			if err != nil {
				t.Fatal(err)
			}
			f.SetRecvLink(testLink{peer: strangerA})

			err = r.handleFrame(testWorker(t), f)
			if !test.refused {
				if !errors.Is(err, ErrTableEmpty) {
					t.Errorf("got %v, want %v from the empty table", err, ErrTableEmpty)
				}
				f.ReturnToPool()
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if sentErrors(test.src, pingCodeErrorUnreachable) != 1 {
				t.Error("sent no \"unreachable\" error to the sender")
			}
			if !testutil.ReturnedToPool(f) {
				t.Error("frame not returned to the pool")
			}
		})
	}
}
