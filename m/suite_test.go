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
// select them by and routers send each other, and the algorithms that routers
// use of each: a name that changed, or that stood for other algorithms, such as
// after an update of crop, would break both. A suite that routers do not
// support has no name, and the default is SolidV1.
func TestSuites(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		want crop.Suite
		// algorithms are the suite's key exchange, key maker, key pair and
		// cipher types.
		algorithms [4]string
		ok         bool
	}{
		{name: classicV1, want: crop.ClassicV1, algorithms: [4]string{"X25519", "BLAKE3", "Ed25519", "ChaCha20-Poly1305"}, ok: true},
		{name: liteV1, want: crop.LiteV1, algorithms: [4]string{"MLKEM768-X25519", "HKDF-SHA512", "MLDSA65-Ed25519-SHA512", "ChaCha20-Poly1305"}, ok: true},
		{name: solidV1, want: crop.SolidV1, algorithms: [4]string{"MLKEM1024-P384", "HKDF-SHA512", "MLDSA87-ECDSA-P521-SHA512", "AES-256-GCM"}, ok: true},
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
			algorithms := [4]string{
				got.KeyExchangeType().String(),
				got.KeyMakerType().String(),
				got.KeyPairType().String(),
				got.CipherType().String(),
			}
			if algorithms != tt.algorithms {
				t.Errorf("GetSuite(%q) has the algorithms %q, want %q", tt.name, algorithms, tt.algorithms)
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

// TestDefaultEncryptionSuites checks that routers prefer SolidV1, then
// LiteV1, then ClassicV1 by default, so that two routers with default configs
// set up post-quantum encryption, and that each call returns a slice of its
// own, so that a caller that changes it changes no other router's list.
func TestDefaultEncryptionSuites(t *testing.T) {
	t.Parallel()

	got := DefaultEncryptionSuites()
	if !slices.Equal(got, []string{solidV1, liteV1, classicV1}) {
		t.Fatalf("DefaultEncryptionSuites() = %v", got)
	}
	got[0] = classicV1
	if DefaultEncryptionSuites()[0] != solidV1 {
		t.Fatal("DefaultEncryptionSuites returns a shared slice")
	}
}

// TestSuiteOfKeyPairType checks that an identity's key pair type tells its
// suite, which router.identity_suites filters by, and that a type of no suite
// tells none, so that it is never accepted.
func TestSuiteOfKeyPairType(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name    string
		keyType crop.KeyPairType
		want    string
	}{
		{"ClassicV1", crop.KeyPairTypeEd25519, classicV1},
		{"LiteV1", crop.LiteV1.KeyPairType(), liteV1},
		{"SolidV1", crop.SolidV1.KeyPairType(), solidV1},
		{"no type", "", ""},
		{"type of no suite", "Ed448", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, ok := SuiteOfKeyPairType(tt.keyType)
			if got != tt.want || ok != (tt.want != "") {
				t.Errorf("SuiteOfKeyPairType(%q) = %q, %v, want %q", tt.keyType, got, ok, tt.want)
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
		_, err = suite.NewKeyedChallenge(crop.NewSecret(32), crop.ChallengeContext{Purpose: "test", LocalID: "a", Order: crop.ProveFirst})
		if err != nil {
			t.Errorf("%s: challenge: %v", name, err)
		}
	}
}
