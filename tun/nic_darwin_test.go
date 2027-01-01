package tun

import (
	"net"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"

	"github.com/mycoria/mycoria/config"
)

// TestCheckTunName checks that only the names that macOS takes pass, so that
// a config from another system gets an error that names the setting, and that
// no name silently gives the device another number than it says.
func TestCheckTunName(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		ok   bool
	}{
		{name: DefaultTunName, ok: true},
		{name: "utun0", ok: true},
		{name: "utun123", ok: true},
		{name: "mycoria"},
		{name: "Utun5"},
		{name: "tun5"},
		{name: "utun5a"},
		{name: "utunx"},
		{name: "utun-1"},
		{name: "utun+1"},
		// The TUN library cuts this one to 32 bits, which gives a free number.
		{name: "utun4294967295"},
		{name: "utun99999999999999999999"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := checkTunName(tt.name)
			switch {
			case tt.ok && err != nil:
				t.Errorf("refused %q: %v", tt.name, err)
			case !tt.ok && err == nil:
				t.Errorf("accepted %q", tt.name)
			case !tt.ok && !strings.Contains(err.Error(), "system.tun_name"):
				t.Errorf("the error for %q does not name the setting: %v", tt.name, err)
			}
		})
	}
}

// TestCreateChecksTunName checks that Create refuses a name that macOS does
// not take before it asks the TUN library, which takes utun5a as utun5.
func TestCreateChecksTunName(t *testing.T) {
	t.Parallel()

	c := &config.Config{}
	c.System.TunName = "utun5a"
	d, err := Create(&tunInstance{config: c})
	if err == nil {
		_ = d.Close()
		t.Fatal("created a device named utun5a")
	}
	if !strings.Contains(err.Error(), "system.tun_name") {
		t.Errorf("the error does not name the setting: %v", err)
	}
}

// TestIsNoRoute checks that the errors of a connection attempt without a
// route count as one, in the form that package net returns them, so that the
// Chromium workaround starts on macOS, whose "no route to host" differs from
// Linux's "network is unreachable", and that other errors do not.
func TestIsNoRoute(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		errno unix.Errno
		want  bool
	}{
		{errno: unix.EHOSTUNREACH, want: true},
		{errno: unix.ENETUNREACH, want: true},
		{errno: unix.EPERM},
		{errno: unix.ECONNREFUSED},
	} {
		t.Run(unix.ErrnoName(tt.errno), func(t *testing.T) {
			t.Parallel()

			err := &net.OpError{Op: "dial", Net: "udp6", Err: os.NewSyscallError("connect", tt.errno)}
			if got := isNoRoute(err); got != tt.want {
				t.Errorf("isNoRoute(%v) is %v, want %v", err, got, tt.want)
			}
		})
	}
}

// TestIn6AliasReq checks that the request to set an address has the layout
// of struct in6_aliasreq, as the C compiler lays it out from the header
// netinet6/in6_var.h: the kernel reads it by these offsets, and the size is
// also part of the number of the ioctl. It also checks what the request says.
func TestIn6AliasReq(t *testing.T) {
	t.Parallel()

	prefix := netip.MustParsePrefix("fd12:3456::1/8")
	req := newIn6AliasReq("utun5", prefix)

	for _, tt := range []struct {
		name      string
		got, want uintptr
	}{
		{"size", unsafe.Sizeof(*req), 128},
		{"size in SIOCAIFADDR_IN6", siocAIfAddrIn6 >> 16 & 0x1fff, 128},
		{"offset of ifra_name", unsafe.Offsetof(req.name), 0},
		{"offset of ifra_addr", unsafe.Offsetof(req.addr), 16},
		{"offset of ifra_prefixmask", unsafe.Offsetof(req.prefixMask), 72},
		{"offset of ifra_flags", unsafe.Offsetof(req.flags), 100},
		{"offset of ia6t_vltime", unsafe.Offsetof(req.validLifetime), 120},
		{"offset of ia6t_pltime", unsafe.Offsetof(req.preferredLifetime), 124},
	} {
		if tt.got != tt.want {
			t.Errorf("%s is %d, want %d", tt.name, tt.got, tt.want)
		}
	}

	if got := unix.ByteSliceToString(req.name[:]); got != "utun5" {
		t.Errorf("name is %q, want utun5", got)
	}
	// The address keeps the bits after the prefix.
	if got := netip.AddrFrom16(req.addr.Addr); got != prefix.Addr() {
		t.Errorf("address is %s, want %s", got, prefix.Addr())
	}
	if got, want := netip.AddrFrom16(req.prefixMask.Addr), netip.MustParseAddr("ff00::"); got != want {
		t.Errorf("netmask is %s, want %s", got, want)
	}
	for name, addr := range map[string]unix.RawSockaddrInet6{"address": req.addr, "netmask": req.prefixMask} {
		if addr.Len != unix.SizeofSockaddrInet6 || addr.Family != unix.AF_INET6 {
			t.Errorf("%s has length %d and family %d, want %d and %d",
				name, addr.Len, addr.Family, unix.SizeofSockaddrInet6, unix.AF_INET6)
		}
	}
	if req.flags != in6IffNoDAD {
		t.Errorf("flags are %#x, want %#x", req.flags, in6IffNoDAD)
	}
	// A lifetime of 0 would make the address invalid at once.
	if req.validLifetime != nd6InfiniteLifetime || req.preferredLifetime != nd6InfiniteLifetime {
		t.Errorf("lifetimes are %#x and %#x, want both infinite", req.validLifetime, req.preferredLifetime)
	}
}

// TestAddRouteMessage checks what the route message says once it is encoded:
// that it adds a route through the interface to the prefix, without the bits
// after it, and with its netmask. A wrong one would send other traffic into
// the tunnel. A single address must not become a host route: macOS replaces
// an existing one, so AddRoute would not report that the route exists.
func TestAddRouteMessage(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct{ prefix, dst, mask string }{
		{"fd00::b909/128", "fd00::b909", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"},
		{"fd12:3456::1/8", "fd00::", "ff00::"},
	} {
		t.Run(tt.prefix, func(t *testing.T) {
			t.Parallel()

			data, err := addRouteMessage(netip.MustParsePrefix(tt.prefix), "utun5", 21).Marshal()
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := route.ParseRIB(route.RIBTypeRoute, data)
			if err != nil {
				t.Fatal(err)
			}
			if len(parsed) != 1 {
				t.Fatalf("got %d messages, want 1", len(parsed))
			}
			msg, ok := parsed[0].(*route.RouteMessage)
			if !ok {
				t.Fatalf("got a %T, want a route message", parsed[0])
			}
			if wantFlags := unix.RTF_UP | unix.RTF_STATIC; msg.Type != unix.RTM_ADD || msg.Flags != wantFlags {
				t.Errorf("type %d and flags %#x, want %d and %#x", msg.Type, msg.Flags, unix.RTM_ADD, wantFlags)
			}

			// ParseRIB returns an entry for every kind of address, nil if the
			// message has none of it.
			want := map[int]route.Addr{
				unix.RTAX_DST:     &route.Inet6Addr{IP: netip.MustParseAddr(tt.dst).As16()},
				unix.RTAX_GATEWAY: &route.LinkAddr{Index: 21, Name: "utun5"},
				unix.RTAX_NETMASK: &route.Inet6Addr{IP: netip.MustParseAddr(tt.mask).As16()},
			}
			for i, got := range msg.Addrs {
				if !reflect.DeepEqual(got, want[i]) {
					t.Errorf("address %d is %+v, want %+v", i, got, want[i])
				}
			}
		})
	}
}
