package tun

import (
	"net/netip"
	"testing"

	"github.com/mycoria/mycoria/config"
)

// TestRouteNextHop guards that the route to the API address does not name that
// address as its own next hop, and that the other routes keep the API address
// as theirs.
func TestRouteNextHop(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		prefix   string
		expected netip.Addr
	}{
		{"fd00::b909/128", netip.IPv6Unspecified()},
		{"fd00::b909/64", config.DefaultAPIAddress},
		{"2001:4860:4860::8888/128", config.DefaultAPIAddress},
	} {
		t.Run(test.prefix, func(t *testing.T) {
			t.Parallel()

			if got := routeNextHop(netip.MustParsePrefix(test.prefix)); got != test.expected {
				t.Errorf("got next hop %s, expected %s", got, test.expected)
			}
		})
	}
}
