package m

import (
	"fmt"
	"maps"
	"slices"

	"github.com/mycoria/crop"
)

const (
	// DefaultSuite is the name of the suite that routers prefer for
	// encryption unless their config lists others.
	DefaultSuite = "SolidV1"

	// LegacySuite is the name of the suite of the routers' identities from
	// before suites, which are its key pairs.
	LegacySuite = "ClassicV1"
)

// suites holds the crop suites that routers support, by the name that the
// config selects them by: the name of the crop variable. Routers send it to
// each other as the suite's key exchange type. It stands for the suite's key
// exchange, key maker, key pair and cipher types, so those must be the same in
// every release of crop, which TestSuites checks. Routers use no other
// algorithm of a suite. crop's suites are package variables, which nothing may
// assign to.
var suites = map[string]crop.Suite{
	LegacySuite: crop.ClassicV1,
	"LiteV1":    crop.LiteV1,
	"SolidV1":   crop.SolidV1,
}

func init() {
	// Allow every suite's algorithms: crop's allow list starts with those of
	// its post-quantum suites only, and LegacySuite's are crop's too.
	// crop.AddAllowedSuites adds to the process-wide list, and fails only
	// for a suite that crop does not know. With ClassicV1 allowed, crop
	// loads its keys and runs its key exchanges anywhere in the process:
	// the config's identity and encryption suites decide what a router
	// accepts, not crop.
	err := crop.AddAllowedSuites(slices.Collect(maps.Values(suites))...)
	if err != nil {
		panic(fmt.Sprintf("allow the suites in crop: %v", err))
	}
}

// GetSuite returns the crop suite of the given name, and whether routers
// support it.
func GetSuite(name string) (suite crop.Suite, ok bool) {
	suite, ok = suites[name]
	return suite, ok
}

// SuiteNames returns the names of the suites that routers support, sorted.
func SuiteNames() []string {
	return slices.Sorted(maps.Keys(suites))
}

// DefaultEncryptionSuites returns the suites with which a router sets up
// encryption unless its config lists others, by preference: the post-quantum
// suites first, the stronger before the lighter, then LegacySuite.
func DefaultEncryptionSuites() []string {
	return []string{DefaultSuite, "LiteV1", LegacySuite}
}

// SuiteOfKeyPairType returns the name of the suite whose key pair type is t,
// and whether routers support one. Each suite has a key pair type of its own,
// so an identity's key pair type tells its suite.
func SuiteOfKeyPairType(t crop.KeyPairType) (name string, ok bool) {
	// crop.Suite.KeyPairType is the suite's identity key pair type, compared
	// exactly, as crop matches type names without regard to case.
	for name, suite := range suites {
		if suite.KeyPairType() == t {
			return name, true
		}
	}
	return "", false
}
