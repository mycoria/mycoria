package router

import (
	"maps"
	"net/netip"
	"slices"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"github.com/mycoria/mycoria/frame"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/peering"
	"github.com/mycoria/mycoria/testutil"
)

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
