package m

import (
	"slices"
	"testing"

	"github.com/mycoria/crop"
)

// The names of the suites, as configs and routers know them.
const (
	classicV1 = "ClassicV1"
	liteV1    = "LiteV1"
	solidV1   = "SolidV1"
)

// TestSuites pins the names of the suites that routers support, which configs
// select them by and routers send each other: a name that changed, or that
// stood for other algorithms, would break both. A suite that routers do not
// support has no name, and the default is SolidV1.
func TestSuites(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		want crop.Suite
		ok   bool
	}{
		{name: classicV1, want: crop.ClassicV1, ok: true},
		{name: liteV1, want: crop.LiteV1, ok: true},
		{name: solidV1, want: crop.SolidV1, ok: true},
		{name: "solidv1"},
		{name: "Default"},
		{name: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, ok := GetSuite(tt.name)
			if ok != tt.ok || got != tt.want {
				t.Fatalf("GetSuite(%q) = %v, %t", tt.name, got, ok)
			}
		})
	}

	if got := SuiteNames(); !slices.Equal(got, []string{classicV1, liteV1, solidV1}) {
		t.Fatalf("SuiteNames() = %v", got)
	}
	if DefaultSuite != solidV1 || LegacySuite != classicV1 {
		t.Fatalf("DefaultSuite is %q and LegacySuite %q", DefaultSuite, LegacySuite)
	}
}

// TestOfferSuite checks that a router offers the legacy suite to a peer whose
// identity is of that suite, or unknown, and the selected suite to every other
// peer.
func TestOfferSuite(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		identity crop.KeyPairType
		want     string
	}{
		{name: "Ed25519 identity", identity: crop.KeyPairTypeEd25519, want: classicV1},
		{name: "LiteV1 identity", identity: crop.LiteV1.KeyPairType(), want: liteV1},
		{name: "SolidV1 identity", identity: crop.SolidV1.KeyPairType(), want: liteV1},
		{name: "unknown identity", identity: "", want: classicV1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := OfferSuite(tt.identity, liteV1); got != tt.want {
				t.Fatalf("OfferSuite(%q, LiteV1) = %q, want %q", tt.identity, got, tt.want)
			}
		})
	}
}

// TestSuitesAllowed checks that crop allows the algorithms of every suite that
// routers support, which crop's default allow list does only for its
// post-quantum suites, so that routers can also use LegacySuite.
func TestSuitesAllowed(t *testing.T) {
	t.Parallel()

	for _, name := range SuiteNames() {
		suite, _ := GetSuite(name)
		_, err := crop.NewKeyExchange(suite.KeyExchangeType())
		if err != nil {
			t.Errorf("%s: key exchange: %v", name, err)
		}
		_, err = crop.NewKeyMaker(suite.KeyMakerType(), crop.NewSecret(64))
		if err != nil {
			t.Errorf("%s: key maker: %v", name, err)
		}
		_, err = crop.NewKeyPair(suite.KeyPairType())
		if err != nil {
			t.Errorf("%s: key pair: %v", name, err)
		}
		_, err = crop.NewChallenge(suite.ChallengeType(), "test", "a", "b")
		if err != nil {
			t.Errorf("%s: challenge: %v", name, err)
		}
	}
}
