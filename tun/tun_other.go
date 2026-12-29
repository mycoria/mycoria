//go:build !darwin

package tun

import "strings"

// DefaultTunName is the default interface name for the tunnel interface.
const DefaultTunName = "mycoria"

// readOffset is the space that the TUN library needs in front of each packet
// that it reads. Only on macOS, it needs some.
const readOffset = 0

// checkTunName returns nil: outside macOS, the TUN library refuses a name
// that the system does not take.
func checkTunName(string) error {
	return nil
}

// isNoRoute reports whether err, of a connection attempt, says that the
// system has no route to the destination.
func isNoRoute(err error) bool {
	return strings.Contains(err.Error(), "unreachable")
}
