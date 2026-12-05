package m

import (
	"maps"
	"slices"

	"github.com/mycoria/crop"
)

const (
	// DefaultSuite is the name of the suite that a router offers to set up
	// encryption unless its config selects another.
	DefaultSuite = "SolidV1"

	// LegacySuite is the name of the suite of the routers from before suites:
	// their identities are its key pairs, and they set up encryption only
	// with Mycoria's own key exchange of its algorithms.
	LegacySuite = "ClassicV1"
)

// suites holds the crop suites that routers support, by the name that the
// config selects them by: the name of the crop variable. Routers send it to
// each other as the key exchange type of every suite but LegacySuite, whose
// key exchange type is the one that routers from before suites know. A
// suite's algorithms never change, as a new set of algorithms is a new suite,
// so its name stands for them.
var suites = map[string]crop.Suite{
	LegacySuite: crop.ClassicV1,
	"LiteV1":    crop.LiteV1,
	"SolidV1":   crop.SolidV1,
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
// identity the router does not know, gets LegacySuite, as it may run a release
// from before suites, which knows no other and does not reply to another
// suite's offer. Every other peer gets
// the selected suite, which routers since then accept, whatever suite their
// identity is of.
// TODO(identities): decide whether a peer of unknown identity still gets
// LegacySuite once routers have identities of other suites — waits on
// post-quantum identities.
func OfferSuite(peerIdentity crop.KeyPairType, selectedSuite string) string {
	if peerIdentity == "" || peerIdentity == suites[LegacySuite].KeyPairType() {
		return LegacySuite
	}
	return selectedSuite
}
