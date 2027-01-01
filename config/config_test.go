package config

import (
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/mycoria/crop"
	"github.com/mycoria/mycoria/m"
)

// The names of the suites that the tests use.
const (
	classicV1 = "ClassicV1"
	liteV1    = "LiteV1"
	solidV1   = "SolidV1"
)

// The URLs of two websites on one port, and of a ping service.
const (
	siteA   = "http://a.myco"
	siteB   = "http://b.myco"
	pingURL = "icmp6:"
)

// TestSuiteSettings checks that router.encryption_suites and
// router.identity_suites take any supported suites, in the order given, and
// default to every suite, the post-quantum ones preferred; and that a config
// with a suite that routers do not support, a suite listed twice or an empty
// list fails to load, so that a typo fails at startup instead of every key
// exchange.
func TestSuiteSettings(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		encryption []string
		identity   []string
		want       []string
		accepts    []crop.KeyPairType
		refuses    []crop.KeyPairType
		fails      bool
	}{
		{
			name:    "defaults",
			want:    []string{solidV1, liteV1, classicV1},
			accepts: []crop.KeyPairType{crop.KeyPairTypeEd25519, crop.LiteV1.KeyPairType(), crop.SolidV1.KeyPairType()},
			refuses: []crop.KeyPairType{"", "Ed448"},
		},
		{
			name:       "set",
			encryption: []string{liteV1, solidV1},
			identity:   []string{solidV1},
			want:       []string{liteV1, solidV1},
			accepts:    []crop.KeyPairType{crop.SolidV1.KeyPairType()},
			refuses:    []crop.KeyPairType{crop.KeyPairTypeEd25519, crop.LiteV1.KeyPairType()},
		},
		{name: "unsupported encryption suite", encryption: []string{"solidv1"}, fails: true},
		{name: "unsupported identity suite", identity: []string{"ECDH-X25519/BLAKE3"}, fails: true},
		{name: "encryption suite twice", encryption: []string{liteV1, solidV1, liteV1}, fails: true},
		{name: "identity suite twice", identity: []string{solidV1, solidV1}, fails: true},
		{name: "no encryption suite", encryption: []string{}, fails: true},
		{name: "no identity suite", identity: []string{}, fails: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			c, err := Store{Router: Router{EncryptionSuites: tt.encryption, IdentitySuites: tt.identity}}.parse(true)
			if tt.fails {
				if err == nil {
					t.Fatal("config loaded")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := c.EncryptionSuites(); !slices.Equal(got, tt.want) {
				t.Fatalf("encryption suites %v, want %v", got, tt.want)
			}
			for _, keyType := range tt.accepts {
				if !c.AcceptsIdentity(keyType) {
					t.Errorf("refuses identities of %q", keyType)
				}
			}
			for _, keyType := range tt.refuses {
				if c.AcceptsIdentity(keyType) {
					t.Errorf("accepts identities of %q", keyType)
				}
			}
		})
	}
}

// TestEncryptionSuitesCopied checks that the caller of EncryptionSuites gets a
// slice of its own, so that changing it changes no setting.
func TestEncryptionSuitesCopied(t *testing.T) {
	t.Parallel()

	c, err := Store{Router: Router{EncryptionSuites: []string{liteV1}}}.parse(true)
	if err != nil {
		t.Fatal(err)
	}
	c.EncryptionSuites()[0] = classicV1
	if got := c.EncryptionSuites(); got[0] != liteV1 {
		t.Fatalf("encryption suites %v after the caller changed them", got)
	}
}

// TestNetworkSize checks that router.network_size sets how many routers the
// router keeps state of, that it defaults to DefaultNetworkSize, and that a
// negative one is refused at startup.
func TestNetworkSize(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name string
		set  int
		want int
	}{
		{"unset", 0, DefaultNetworkSize},
		{"set", 500, 500},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			c := MakeTestConfig(Store{Router: Router{NetworkSize: test.set}})
			if got := c.NetworkSize(); got != test.want {
				t.Errorf("router.network_size %d: got %d, want %d", test.set, got, test.want)
			}
		})
	}

	_, err := Store{Router: Router{NetworkSize: -1}}.parse(true)
	if err == nil {
		t.Error("negative router.network_size accepted")
	}
}

// TestRelaySetting checks for whom a router relays: for everyone unless
// router.relay says "friends", or the router is isolated and router.relay is
// not set; that a router that relays only for friends does so if either end is
// one, and never between two routers that are not, and announces itself as a
// stub to those, but not to friends, which could not reach others through it
// otherwise; and that a misspelt value is refused at startup, so that it does
// not leave a router relaying for everyone.
func TestRelaySetting(t *testing.T) {
	t.Parallel()

	friendA, friendB := netip.MustParseAddr("fd1e::a"), netip.MustParseAddr("fd1e::b")
	strangerA, strangerB := netip.MustParseAddr("fd1e::c"), netip.MustParseAddr("fd1e::d")
	for _, test := range []struct {
		relay       string
		isolate     bool
		friendsOnly bool
	}{
		{"", false, false},
		{"", true, true},
		{RelayAll, false, false},
		{RelayAll, true, false},
		{RelayFriends, false, true},
		{RelayFriends, true, true},
	} {
		t.Run(fmt.Sprintf("relay %q isolate %v", test.relay, test.isolate), func(t *testing.T) {
			t.Parallel()

			c := MakeTestConfig(Store{
				Router: Router{Relay: test.relay, Isolate: test.isolate},
				FriendConfigs: []FriendConfig{
					{Name: "a", IP: friendA.String()},
					{Name: "b", IP: friendB.String()},
				},
			})
			if got := c.RelaysForFriendsOnly(); got != test.friendsOnly {
				t.Errorf("relays for friends only: %v, want %v", got, test.friendsOnly)
			}
			if got := c.AnnouncesAsStubTo(strangerA); got != test.friendsOnly {
				t.Errorf("announces as stub to a stranger: %v, want %v", got, test.friendsOnly)
			}
			if c.AnnouncesAsStubTo(friendA) {
				t.Error("announces as stub to a friend")
			}
			for _, pair := range []struct {
				name string
				a, b netip.Addr
				want bool
			}{
				{"friend to friend", friendA, friendB, true},
				{"friend to stranger", friendA, strangerA, true},
				{"stranger to friend", strangerA, friendA, true},
				{"stranger to stranger", strangerA, strangerB, !test.friendsOnly},
			} {
				if got := c.RelaysBetween(pair.a, pair.b); got != pair.want {
					t.Errorf("relays %s: %v, want %v", pair.name, got, pair.want)
				}
			}
		})
	}

	c := MakeTestConfig(Store{
		Router:        Router{Stub: true},
		FriendConfigs: []FriendConfig{{Name: "a", IP: friendA.String()}},
	})
	if !c.AnnouncesAsStubTo(friendA) || !c.AnnouncesAsStubTo(strangerA) {
		t.Error("router with router.stub does not announce itself as a stub to every peer")
	}
	for _, relay := range []string{"Friends", "friend", "none"} {
		_, err := Store{Router: Router{Relay: relay}}.parse(true)
		if err == nil || !strings.Contains(err.Error(), "router.relay") {
			t.Errorf("router.relay %q: got error %v, want one about router.relay", relay, err)
		}
	}
}

// TestTunMTUBounds checks that the config refuses a tun MTU below IPv6's
// minimum, which a tun device of IPv6 packets cannot use, or above
// MaxTunMTU, whose largest packets no frame holds, and takes one between
// them; and that no MTU set means DefaultTunMTU.
func TestTunMTUBounds(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		mtu  int
		want int
	}{
		{name: "unset", mtu: 0, want: DefaultTunMTU},
		{name: "minimum", mtu: MinTunMTU, want: MinTunMTU},
		{name: "maximum", mtu: MaxTunMTU, want: MaxTunMTU},
		{name: "below the minimum", mtu: MinTunMTU - 1},
		{name: "above the maximum", mtu: MaxTunMTU + 1},
		{name: "negative", mtu: -1},
		{name: "largest int", mtu: math.MaxInt},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			c, err := Store{System: System{TunMTU: tt.mtu}}.parse(true)
			switch {
			case tt.want == 0 && err == nil:
				t.Errorf("MTU %d: taken", tt.mtu)
			case tt.want != 0 && err != nil:
				t.Errorf("MTU %d: %v", tt.mtu, err)
			case tt.want != 0 && c.TunMTU() != tt.want:
				t.Errorf("MTU %d: got %d, want %d", tt.mtu, c.TunMTU(), tt.want)
			}
		})
	}
}

// TestRouterSuiteSetting checks that a config with a router.suite that
// routers do not support fails to load, so that a typo fails at startup with
// the list of suites instead of as a missing identity file.
func TestRouterSuiteSetting(t *testing.T) {
	t.Parallel()

	for _, suite := range []string{"solidv1", "X25519"} {
		t.Run(suite, func(t *testing.T) {
			t.Parallel()

			_, err := Store{Router: Router{Suite: suite}}.parse(true)
			if err == nil || !strings.Contains(err.Error(), "router.suite") {
				t.Fatalf("got error %v, want one about router.suite", err)
			}
		})
	}
	_, err := Store{Router: Router{Suite: solidV1}}.parse(true)
	if err != nil {
		t.Fatal(err)
	}
}

// TestServicesSharingPort checks that services can share a protocol and port
// if, and only if, their access settings are the same, in any order: incoming
// traffic does not show which service it is for, so a service would otherwise
// be open to those whom only another one allows. Services that load are open
// to those whom their own settings allow, and to no one else.
func TestServicesSharingPort(t *testing.T) {
	t.Parallel()

	const (
		laptop   = "fd1f:2cd5:6feb:7aa7:d674:1b3c:c82c:dfc"
		phone    = "fd1f:2cd5:6feb:7aa7:d674:1b3c:c82c:dfd"
		stranger = "fd1f:2cd5:6feb:7aa7:d674:1b3c:c82c:dfe"

		friend = "my-laptop" // The name of laptop as a friend.
	)
	laptopOnly := []FriendConfig{{Name: friend, IP: laptop}}

	for _, tc := range []struct {
		name     string
		friends  []FriendConfig
		services []ServiceConfig
		refused  bool
	}{
		{
			name: "public",
			services: []ServiceConfig{
				{URL: siteA, Public: true, Advertise: true},
				{URL: siteB, Public: true},
				{URL: "http://c.myco", Public: true},
			},
		},
		{
			name: "public, sharing only TCP",
			services: []ServiceConfig{
				{URL: siteA, Public: true},
				{URL: "tcp://b.myco:80", Public: true},
			},
		},
		{
			name: "public ping",
			services: []ServiceConfig{
				{URL: pingURL, Public: true},
				{URL: "ping6://b.myco", Public: true},
			},
		},
		{
			name:    "friends",
			friends: laptopOnly,
			services: []ServiceConfig{
				{URL: siteA, Friends: true},
				{URL: siteB, Friends: true},
			},
		},
		{
			name:    "for, in another order, by name and twice",
			friends: laptopOnly,
			services: []ServiceConfig{
				{URL: siteA, For: []string{friend, phone}},
				{URL: siteB, For: []string{phone, laptop, phone}},
			},
		},
		{
			name: "different access on different ports",
			services: []ServiceConfig{
				{URL: siteA, Public: true},
				{URL: "http://b.myco:8080", For: []string{laptop}},
			},
		},
		{
			name: "different access on different protocols",
			services: []ServiceConfig{
				{URL: "tcp://a.myco:80", Public: true},
				{URL: "udp://b.myco:80", For: []string{laptop}},
			},
		},
		{
			name: "public and for",
			services: []ServiceConfig{
				{URL: siteA, Public: true},
				{URL: siteB, For: []string{laptop}},
			},
			refused: true,
		},
		{
			name: "public and friends, without any friends",
			services: []ServiceConfig{
				{URL: siteA, Public: true},
				{URL: siteB, Friends: true},
			},
			refused: true,
		},
		{
			name:    "friends and for with the same friends",
			friends: laptopOnly,
			services: []ServiceConfig{
				{URL: siteA, Friends: true},
				{URL: siteB, For: []string{friend}},
			},
			refused: true,
		},
		{
			name:    "friends, one also with for",
			friends: laptopOnly,
			services: []ServiceConfig{
				{URL: siteA, Friends: true},
				{URL: siteB, Friends: true, For: []string{phone}},
			},
			refused: true,
		},
		{
			name:    "for, one also with friends",
			friends: laptopOnly,
			services: []ServiceConfig{
				{URL: siteA, For: []string{phone}},
				{URL: siteB, Friends: true, For: []string{phone}},
			},
			refused: true,
		},
		{
			name: "different for",
			services: []ServiceConfig{
				{URL: siteA, For: []string{laptop}},
				{URL: siteB, For: []string{laptop, phone}},
			},
			refused: true,
		},
		{
			name: "different access, sharing only TCP",
			services: []ServiceConfig{
				{URL: siteA, Public: true},
				{URL: "tcp://b.myco:80", For: []string{laptop}},
			},
			refused: true,
		},
		{
			name: "sharing TCP with one and UDP with another",
			services: []ServiceConfig{
				{URL: "tcp://a.myco:80", Public: true},
				{URL: "udp://b.myco:80", For: []string{laptop}},
				{URL: "http://c.myco", Public: true},
			},
			refused: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			for i := range tc.services {
				tc.services[i].Name = string(rune('a' + i))
			}
			// Every order of up to three services: each rotation, and its reverse.
			for i := range tc.services {
				order := slices.Concat(tc.services[i:], tc.services[:i])
				reversed := slices.Clone(order)
				slices.Reverse(reversed)
				for _, services := range [][]ServiceConfig{order, reversed} {
					c, err := Store{FriendConfigs: tc.friends, ServiceConfigs: services}.parse(true)
					if tc.refused {
						if err == nil || !strings.Contains(err.Error(), "shares a protocol and port with service") {
							t.Fatalf("got error %v, want one about the shared port", err)
						}
						continue
					}
					if err != nil {
						t.Fatal(err)
					}
					for _, src := range []string{laptop, phone, stranger} {
						checkServiceAccess(t, c, netip.MustParseAddr(src))
					}
				}
			}
		})
	}
}

// checkServiceAccess checks that each service is open to src, on every
// protocol of its URL, if the service's own settings allow src, and closed if
// they do not.
func checkServiceAccess(t *testing.T, c *Config, src netip.Addr) {
	t.Helper()

	_, isFriend := c.FriendsByIP[src]
	for _, service := range c.Services {
		want := service.Public || service.Friends && isFriend || slices.Contains(service.For, src)
		policyKeys, _, err := getInfoFromURL(service.URL)
		if err != nil {
			t.Fatal(err)
		}
		for _, policyKey := range policyKeys {
			var (
				protocol uint8
				port     uint16
			)
			_, err := fmt.Sscanf(policyKey, "%d-%d", &protocol, &port)
			if err != nil {
				t.Fatal(err)
			}
			if got := c.CheckInboundTrafficPolicy(protocol, port, src); got != want {
				t.Errorf("service %s, %s from %s: allowed %v, want %v", service.Name, policyKey, src, got, want)
			}
		}
	}
}

// TestSharedPortError checks that the error for services that share a port with
// different access settings names both of them, also by number, as their names
// may be the same.
func TestSharedPortError(t *testing.T) {
	t.Parallel()

	_, err := Store{ServiceConfigs: []ServiceConfig{
		{Name: "ssh", URL: "tcp://:22", Friends: true},
		{Name: "website", URL: siteA, Public: true},
		{Name: "website", URL: siteB, Friends: true},
	}}.parse(true)
	want := `service website (#3): shares a protocol and port with service website (#2), so both must have the same "public", "friends" and "for"`
	if err == nil || err.Error() != want {
		t.Fatalf("got error %v, want %s", err, want)
	}
}

// TestSharedPortAnnounced checks that a router announces every advertised
// service on a shared port with its own name, domain and URL, so that others
// find each website of one web server, and leaves out the one that is not
// advertised.
func TestSharedPortAnnounced(t *testing.T) {
	t.Parallel()

	c, err := Store{ServiceConfigs: []ServiceConfig{
		{Name: "a", URL: siteA, Public: true, Advertise: true},
		{Name: "unlisted", URL: "http://unlisted.myco", Public: true},
		{Name: "b", URL: siteB, Public: true, Advertise: true},
	}}.parse(true)
	if err != nil {
		t.Fatal(err)
	}
	want := []m.RouterService{
		{Name: "a", Domain: "a.myco", URL: siteA},
		{Name: "b", Domain: "b.myco", URL: siteB},
	}
	if got := c.GetRouterInfo().PublicServices; !slices.Equal(got, want) {
		t.Errorf("announces %v, want %v", got, want)
	}
}

// TestServiceURLProtocols checks that a service URL allows the protocols that
// its scheme names, on its port, so that a service opens what it says to
// other routers, and a udp service does not open TCP instead.
func TestServiceURLProtocols(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		url  string
		want []string
	}{
		{"tcp://:22", []string{"6-22"}},
		{"udp://:53", []string{"17-53"}},
		{"http://", []string{"6-80", "17-80"}},
		{"https://:8443", []string{"6-8443", "17-8443"}},
		{pingURL, []string{"58-0"}},
	} {
		t.Run(tc.url, func(t *testing.T) {
			t.Parallel()

			got, _, err := getInfoFromURL(tc.url)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("policy keys %v, want %v", got, tc.want)
			}
		})
	}
}

// TestDashboardNeedsLogin checks that the dashboard asks for a login if the
// config says so, and also with system.api_listen unless the config says no:
// others may reach that address, and would get in without anyone having decided
// that.
func TestDashboardNeedsLogin(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name   string
		system System
		want   bool
	}{
		{"default", System{}, false},
		{"on", System{DashboardLogin: new(true)}, true},
		{"off", System{DashboardLogin: new(false)}, false},
		{"own address", System{APIListen: "127.0.0.1:8080"}, true},
		{"own address, on", System{APIListen: "[::]:80", DashboardLogin: new(true)}, true},
		{"own address, off", System{APIListen: "[::]:80", DashboardLogin: new(false)}, false},
	} {
		got := MakeTestConfig(Store{System: tt.system}).DashboardNeedsLogin()
		if got != tt.want {
			t.Errorf("%s: got %v, want %v", tt.name, got, tt.want)
		}
	}
}

// TestDashboardFor checks that system.dashboard_for opens only the dashboard's
// port and ping, only for the routers that it names, and nothing if it is not
// set; and that a config is refused whose entry names no router, or whose service
// uses the same port, as the service's policy would else open the dashboard to
// others.
func TestDashboardFor(t *testing.T) {
	t.Parallel()

	const name, laptop, phone, other = "laptop", "fd1f::1", "fd1f::2", "fd1f::3"
	friends := []FriendConfig{{Name: name, IP: laptop}, {Name: "other", IP: other}}

	c := MakeTestConfig(Store{System: System{DashboardFor: []string{name, phone}}, FriendConfigs: friends})
	off := MakeTestConfig(Store{FriendConfigs: friends})
	for _, tt := range []struct {
		name     string
		protocol uint8
		port     uint16
		src      string
		want     bool
	}{
		{"friend's name", 6, RemoteDashboardPort, laptop, true},
		{"address", 6, RemoteDashboardPort, phone, true},
		{"friend that is not named", 6, RemoteDashboardPort, other, false},
		{"stranger", 6, RemoteDashboardPort, "fd1f::4", false},
		{"UDP", 17, RemoteDashboardPort, laptop, false},
		{"ping of a friend", 58, 0, laptop, true},
		{"ping of an address", 58, 0, phone, true},
		{"ping of a friend that is not named", 58, 0, other, false},
		{"ping of a stranger", 58, 0, "fd1f::4", false},
		{"other port", 6, 80, laptop, false},
	} {
		src := netip.MustParseAddr(tt.src)
		if got := c.CheckInboundTrafficPolicy(tt.protocol, tt.port, src); got != tt.want {
			t.Errorf("%s: allowed %v, want %v", tt.name, got, tt.want)
		}
		if off.CheckInboundTrafficPolicy(tt.protocol, tt.port, src) {
			t.Errorf("%s: allowed without system.dashboard_for", tt.name)
		}
	}

	const onThePort = "tcp://:909"
	listen := Router{Listen: []string{"tcp:47369"}}
	for _, tt := range []struct {
		name  string
		store Store
		hint  string // Of the error; empty if the config is valid.
	}{
		{"unknown name", Store{System: System{DashboardFor: []string{name, "phone"}}}, "#2 is neither friend name nor IP"},
		{"empty entry", Store{System: System{DashboardFor: []string{""}}}, "neither friend name nor IP"},
		{"address outside of Mycoria", Store{System: System{DashboardFor: []string{"2001:db8::1"}}}, "not a valid mycoria address"},
		{"IPv4 address", Store{System: System{DashboardFor: []string{"192.0.2.1"}}}, "not a valid mycoria address"},
		{"public service on the port", Store{
			System:         System{DashboardFor: []string{name}},
			ServiceConfigs: []ServiceConfig{{Name: "x", URL: onThePort, Public: true}},
		}, "system.dashboard_for needs TCP port 909"},
		{"service on the port for the same routers", Store{
			System:         System{DashboardFor: []string{name}},
			ServiceConfigs: []ServiceConfig{{Name: "x", URL: onThePort, For: []string{name}}},
		}, "system.dashboard_for needs TCP port 909"},
		{"service on the port without the setting", Store{
			ServiceConfigs: []ServiceConfig{{Name: "x", URL: onThePort, Public: true}},
		}, ""},
		{"service on another port", Store{
			System:         System{DashboardFor: []string{name}},
			ServiceConfigs: []ServiceConfig{{Name: "x", URL: "http://x.myco", Public: true}},
		}, ""},
	} {
		tt.store.Router, tt.store.FriendConfigs = listen, friends
		_, err := tt.store.Parse()
		if (err == nil) != (tt.hint == "") || (err != nil && !strings.Contains(err.Error(), tt.hint)) {
			t.Errorf("%s: got error %v, want one with %q", tt.name, err, tt.hint)
		}
	}
}

// TestDashboardForPing checks that the routers in system.dashboard_for may ping
// with every kind of ping service, and that the setting takes nothing from those
// that the service allows, nor lets others in.
func TestDashboardForPing(t *testing.T) {
	t.Parallel()

	const laptop, friend, named, stranger = "fd1f::1", "fd1f::2", "fd1f::3", "fd1f::4"
	for _, tt := range []struct {
		name    string
		service *ServiceConfig // Who may use the ping service; nil if there is none.
		allowed []string       // Besides the laptop.
	}{
		{"no service", nil, nil},
		{"public", &ServiceConfig{Public: true}, []string{friend, named, stranger}},
		{"friends", &ServiceConfig{Friends: true}, []string{friend}},
		{"one router", &ServiceConfig{For: []string{named}}, []string{named}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			store := Store{
				System:        System{DashboardFor: []string{laptop}},
				FriendConfigs: []FriendConfig{{Name: "friend", IP: friend}},
			}
			if tt.service != nil {
				service := *tt.service
				service.Name, service.URL = "ping", pingURL
				store.ServiceConfigs = []ServiceConfig{service}
			}
			c := MakeTestConfig(store)
			for _, src := range []string{laptop, friend, named, stranger} {
				want := src == laptop || slices.Contains(tt.allowed, src)
				if got := c.CheckInboundTrafficPolicy(58, 0, netip.MustParseAddr(src)); got != want {
					t.Errorf("ping of %s: allowed %v, want %v", src, got, want)
				}
			}
		})
	}
}
