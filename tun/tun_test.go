package tun

import (
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"testing"

	"github.com/mycoria/mycoria/config"
)

// TestRouteAPIAddress guards that the route to the API address wins against
// every route of a local network that covers the address, such as fd00::/64
// from a home router: otherwise, the packets for the dashboard and the
// resolver leave through the wrong interface. It also guards that every failure
// is reported, also that another interface has the route already: otherwise,
// the dashboard and the resolver are unreachable without a warning.
func TestRouteAPIAddress(t *testing.T) {
	t.Parallel()

	errOther := errors.New("no such device")
	for _, test := range []struct {
		name     string
		addErr   error
		expected error
	}{
		{"added", nil, nil},
		{"another interface has it", fmt.Errorf("add route: %w", fs.ErrExist), fs.ErrExist},
		{"fails", errOther, errOther},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			var routes []netip.Prefix
			err := routeAPIAddress(func(prefix netip.Prefix, highPrio bool) error {
				routes = append(routes, prefix)
				if !highPrio {
					t.Error("route has low priority: another route to the same address wins")
				}
				return test.addErr
			})
			if !errors.Is(err, test.expected) {
				t.Errorf("got error %v, expected %v", err, test.expected)
			}

			// Only a route to the single address is more specific than any
			// route of a network.
			if len(routes) != 1 || !routes[0].IsSingleIP() || routes[0].Addr() != config.DefaultAPIAddress {
				t.Errorf("added routes %v, expected only one to %s", routes, config.DefaultAPIAddress)
			}
		})
	}
}
