package tun

import (
	"testing"

	"github.com/vishvananda/netlink"
)

// TestHasRoute guards that a route that exists already counts as the
// interface's own only if packets take it: a route of another interface, such
// as the one of a second router, makes the dashboard unreachable, and must not
// pass for the one that a persistent TUN device has kept.
func TestHasRoute(t *testing.T) {
	t.Parallel()

	const own, other = 5, 7
	for _, test := range []struct {
		name     string
		existing []netlink.Route
		expected bool
	}{
		{"none", nil, false},
		{"own", []netlink.Route{{LinkIndex: own, Priority: 1}}, true},
		{"other interface", []netlink.Route{{LinkIndex: other, Priority: 1}}, false},
		{"own after another one", []netlink.Route{{LinkIndex: other, Priority: 1024}, {LinkIndex: own, Priority: 1}}, true},
		{"own with lower priority", []netlink.Route{{LinkIndex: other, Priority: 1}, {LinkIndex: own, Priority: 1024}}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := hasRoute(test.existing, &netlink.Route{LinkIndex: own, Priority: 1}); got != test.expected {
				t.Errorf("got %v, expected %v", got, test.expected)
			}
		})
	}
}
