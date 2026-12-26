package config

import (
	"math"
	"slices"
	"strings"
	"testing"

	"github.com/mycoria/crop"
)

// The names of the suites that the tests use.
const (
	classicV1 = "ClassicV1"
	liteV1    = "LiteV1"
	solidV1   = "SolidV1"
)

// TestSuiteSettings checks that router.encryptionSuites and
// router.identitySuites take any supported suites, in the order given, and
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

// TestNetworkSize checks that router.networkSize sets how many routers the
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
				t.Errorf("router.networkSize %d: got %d, want %d", test.set, got, test.want)
			}
		})
	}

	_, err := Store{Router: Router{NetworkSize: -1}}.parse(true)
	if err == nil {
		t.Error("negative router.networkSize accepted")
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
		{"icmp6:", []string{"58-0"}},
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
