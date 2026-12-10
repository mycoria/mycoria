package m

import (
	"fmt"
	"maps"
	"slices"

	"github.com/mycoria/crop"
)

const (
	// DefaultSuite is the name of the suite that a router offers to set up
	// encryption unless its config selects another.
	DefaultSuite = "SolidV1"

	// LegacySuite is the name of the suite of the routers' identities from
	// before suites, which are its key pairs.
	LegacySuite = "ClassicV1"
)

// suites holds the crop suites that routers support, by the name that the
// config selects them by: the name of the crop variable. Routers send it to
// each other as the suite's key exchange type. A suite's algorithms never
// change, as a new set of algorithms is a new suite, so its name stands for
// them.
var suites = map[string]crop.Suite{
	LegacySuite: crop.ClassicV1,
	"LiteV1":    crop.LiteV1,
	"SolidV1":   crop.SolidV1,
}

func init() {
	// Allow every suite's algorithms: crop's allow list starts with those of
	// its post-quantum suites only, and LegacySuite's are crop's too.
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

// OfferSuite returns the name of the suite that a router offers to a peer to
// set up encryption, from the key type of the peer's identity, or "" if the
// router does not know it. Each suite has a key pair type of its own, so an
// identity tells its suite: a peer with an identity of LegacySuite, or whose
// identity the router does not know, gets LegacySuite. Every other peer gets
// the selected suite, which routers accept whatever suite their identity is
// of. The offer follows the identity only because routers do not negotiate
// the suite yet.
// TODO(suites): let routers negotiate the suite instead — waits on the suite
// policy, which lets a request offer every allowed suite.
// TODO(identities): decide whether a peer of unknown identity still gets
// LegacySuite once routers have identities of other suites — waits on
// post-quantum identities.
func OfferSuite(peerIdentity crop.KeyPairType, selectedSuite string) string {
	if peerIdentity == "" || peerIdentity == suites[LegacySuite].KeyPairType() {
		return LegacySuite
	}
	return selectedSuite
}
