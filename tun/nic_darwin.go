package tun

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// DefaultTunName is the default interface name for the tunnel interface.
// macOS names the interface: for utun, it picks a free number.
const DefaultTunName = "utun"

// readOffset is the space that the TUN library needs in front of each packet
// that it reads, for the address family that macOS puts there. The library
// slices with a negative index, and so panics, if it gets less.
const readOffset = 4

// checkTunName returns an error if name is not utun or utun and a number,
// the only names of a TUN device that macOS takes. The TUN library checks
// less: it takes utun5a as utun5, and a number that does not fit as another.
func checkTunName(name string) error {
	number, ok := strings.CutPrefix(name, "utun")
	if ok && number != "" {
		_, err := strconv.ParseUint(number, 10, 31)
		ok = err == nil
	}
	if !ok {
		return fmt.Errorf("macOS cannot name the device %q: set system.tun_name to utun and a number, such as utun5, "+
			"or leave it out for a free number", name)
	}
	return nil
}

// isNoRoute reports whether err, of a connection attempt, says that the
// system has no route to the destination.
func isNoRoute(err error) bool {
	return errors.Is(err, unix.EHOSTUNREACH) || errors.Is(err, unix.ENETUNREACH)
}

// PrepTUN prepares the creation of the TUN device.
func (d *Device) PrepTUN() {}

// InitInterface initializes the interface: it takes over the name that macOS
// gave it and sets its address, to whose prefix macOS then adds the route.
func (d *Device) InitInterface(prefix netip.Prefix) error {
	name, err := d.tun.Name()
	if err != nil {
		return fmt.Errorf("get interface name: %w", err)
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return fmt.Errorf("get interface %s: %w", name, err)
	}
	d.linkName = name
	d.linkIndex = iface.Index

	err = setAddress(name, prefix)
	if err != nil {
		return fmt.Errorf("set primary address: %w", err)
	}
	return nil
}

// StartInterface starts the interface and brings it online. macOS does so
// when it creates the interface.
func (d *Device) StartInterface() error {
	return nil
}

// AddRoute adds a route to the interface. If there is a route to the prefix
// already, the error is an fs.ErrExist. macOS has no route metrics, so it
// ignores highPrio.
func (d *Device) AddRoute(prefix netip.Prefix, highPrio bool) error {
	data, err := addRouteMessage(prefix, d.linkName, d.linkIndex).Marshal()
	if err != nil {
		return fmt.Errorf("encode route message: %w", err)
	}

	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err != nil {
		return os.NewSyscallError("socket", err)
	}
	defer unix.Close(fd) //nolint:errcheck // The write has reported the result.
	_, err = unix.Write(fd, data)
	return os.NewSyscallError("write", err)
}

// addRouteMessage returns the message to a route socket that adds a route to
// the prefix through the interface with the name and index. A prefix of one
// address gets a netmask too, and not the flag RTF_HOST: macOS replaces an
// existing host route to an interface rather than returning EEXIST, so that a
// second router would take over the route of the first one unnoticed.
func addRouteMessage(prefix netip.Prefix, name string, index int) *route.RouteMessage {
	return &route.RouteMessage{
		Version: unix.RTM_VERSION,
		Type:    unix.RTM_ADD,
		Flags:   unix.RTF_UP | unix.RTF_STATIC,
		Seq:     1,
		Addrs: []route.Addr{
			unix.RTAX_DST: &route.Inet6Addr{IP: prefix.Masked().Addr().As16()},
			// The kernel finds the interface by the index in the gateway.
			unix.RTAX_GATEWAY: &route.LinkAddr{Index: index, Name: name},
			unix.RTAX_NETMASK: &route.Inet6Addr{IP: netmask(prefix)},
		},
	}
}

// Values from the headers netinet6/in6_var.h and netinet6/nd6.h of macOS,
// which golang.org/x/sys/unix lacks.
const (
	siocAIfAddrIn6      = 0x8080691a // SIOCAIFADDR_IN6: _IOW('i', 26, struct in6_aliasreq)
	in6IffNoDAD         = 0x0020     // IN6_IFF_NODAD
	nd6InfiniteLifetime = 0xFFFFFFFF // ND6_INFINITE_LIFETIME
)

// in6AliasReq is struct in6_aliasreq from netinet6/in6_var.h, the argument of
// SIOCAIFADDR_IN6.
type in6AliasReq struct {
	name              [unix.IFNAMSIZ]byte
	addr              unix.RawSockaddrInet6
	_                 unix.RawSockaddrInet6 // ifra_dstaddr: the kernel takes one with a /128 only.
	prefixMask        unix.RawSockaddrInet6
	flags             int32
	_                 [2]int64 // ia6t_expire and ia6t_preferred: the kernel sets them.
	validLifetime     uint32
	preferredLifetime uint32
}

// newIn6AliasReq returns the request that gives the interface name the
// address of prefix, with the prefix's length, for good. It turns off the
// search for a duplicate of the address: nobody else is on the interface, and
// macOS would not use the address until the search ends.
func newIn6AliasReq(name string, prefix netip.Prefix) *in6AliasReq {
	req := &in6AliasReq{
		addr:              rawSockaddr(prefix.Addr().As16()),
		prefixMask:        rawSockaddr(netmask(prefix)),
		flags:             in6IffNoDAD,
		validLifetime:     nd6InfiniteLifetime,
		preferredLifetime: nd6InfiniteLifetime,
	}
	copy(req.name[:], name)
	return req
}

// setAddress gives the interface name the address of prefix, with the
// prefix's length.
func setAddress(name string, prefix netip.Prefix) error {
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM, 0)
	if err != nil {
		return os.NewSyscallError("socket", err)
	}
	defer unix.Close(fd) //nolint:errcheck // It only serves the ioctl.

	// golang.org/x/sys/unix has no function for this ioctl and exports none
	// that takes any request. TestIn6AliasReq checks the layout of req.
	req := newIn6AliasReq(name, prefix)
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), siocAIfAddrIn6, uintptr(unsafe.Pointer(req))) //nolint:gosec,staticcheck // See above.
	if errno != 0 {
		return os.NewSyscallError("ioctl", errno)
	}
	return nil
}

// rawSockaddr returns the socket address of an IPv6 address.
func rawSockaddr(addr [16]byte) unix.RawSockaddrInet6 {
	return unix.RawSockaddrInet6{
		Len:    unix.SizeofSockaddrInet6,
		Family: unix.AF_INET6,
		Addr:   addr,
	}
}

// netmask returns the netmask of an IPv6 prefix.
func netmask(prefix netip.Prefix) [16]byte {
	return [16]byte(net.CIDRMask(prefix.Bits(), 128))
}
