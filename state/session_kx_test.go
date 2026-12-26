package state

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mycoria/crop"
	"github.com/mycoria/mycoria/m"
)

// The names of the suites that the tests use.
const (
	classicV1 = "ClassicV1"
	liteV1    = "LiteV1"
	solidV1   = "SolidV1"
)

// linkFrames is the purpose of the ciphers of link frames, which the peering
// handshake derives.
const linkFrames = "link frames"

// runKeyExchange runs a key exchange in which the client offers the given
// suite and the server accepts every suite, in which change, if not nil,
// changes the offer that the server gets, and returns the server's error, or
// the client's.
func runKeyExchange(t *testing.T, client, server *EncryptionSession, suite string, change func(offer KeyShare) KeyShare) error {
	t.Helper()

	offers, err := client.InitKeyClientStart([]string{suite})
	if err != nil {
		t.Fatal(err)
	}
	if change != nil {
		offers[0] = change(offers[0])
	}
	kxKey, kxType, err := server.InitKeyServer(offers, m.DefaultEncryptionSuites())
	if err != nil {
		return err
	}
	return client.InitKeyClientComplete(kxKey, kxType)
}

// The addresses of the two routers between which the tests set up sessions.
var (
	testRouterA = netip.MustParseAddr("fd00::a")
	testRouterB = netip.MustParseAddr("fd00::b")
)

// sessionOfA returns a new encryption session of router A with router B.
func sessionOfA() *EncryptionSession { return NewEncryptionSession(testRouterA, testRouterB) }

// sessionOfB returns a new encryption session of router B with router A.
func sessionOfB() *EncryptionSession { return NewEncryptionSession(testRouterB, testRouterA) }

// newSessionPair returns new encryption sessions of router A, the client, and
// of router B, the server.
func newSessionPair() (client, server *EncryptionSession) {
	return sessionOfA(), sessionOfB()
}

// testAdditionalData is the additional data of the tests' messages.
var testAdditionalData = []byte("header")

// sealTestMessage seals testData with the session's cipher of the class.
func sealTestMessage(t *testing.T, s *EncryptionSession, prio bool) []byte {
	t.Helper()

	c, _, _, err := s.Out(prio)
	if err != nil {
		t.Fatal(err)
	}
	sealed, _, err := c.Seal(nil, testData, testAdditionalData)
	if err != nil {
		t.Fatal(err)
	}
	return sealed
}

// checkSessionCiphers checks that the client's ciphers match the server's:
// in both classes, each opens what the other sealed, and neither opens what
// it sealed itself, as each direction has its own keys.
func checkSessionCiphers(t *testing.T, client, server *EncryptionSession) {
	t.Helper()

	for _, prio := range []bool{true, false} {
		for _, dir := range []struct {
			name     string
			from, to *EncryptionSession
		}{
			{"client to server", client, server},
			{"server to client", server, client},
		} {
			sealed := sealTestMessage(t, dir.from, prio)
			_, err := dir.from.Open(prio, nil, sealed, testAdditionalData)
			if err == nil {
				t.Fatalf("%s (prio %v): the sender opened its own message", dir.name, prio)
			}
			plaintext, err := dir.to.Open(prio, nil, sealed, testAdditionalData)
			if err != nil {
				t.Fatalf("%s (prio %v): %s", dir.name, prio, err)
			}
			if !bytes.Equal(plaintext, testData) {
				t.Fatalf("%s (prio %v): opened %q, want %q", dir.name, prio, plaintext, testData)
			}
		}
	}
}

// TestKeyExchangeSuites checks that a client and a server set up encryption
// with every suite that routers support, with matching keys per direction;
// that every suite goes by its name as its key exchange type; and that a
// client completes a key exchange once, so that a later reply cannot change
// its keys.
func TestKeyExchangeSuites(t *testing.T) {
	t.Parallel()

	for _, suite := range m.SuiteNames() {
		t.Run(suite, func(t *testing.T) {
			t.Parallel()

			client, server := newSessionPair()
			offers, err := client.InitKeyClientStart([]string{suite})
			if err != nil {
				t.Fatal(err)
			}
			if len(offers) != 1 || offers[0].Type != suite {
				t.Fatalf("suite %s offered as %+v, want its name as the key exchange type", suite, offers)
			}
			reply, replyType, err := server.InitKeyServer(offers, m.DefaultEncryptionSuites())
			if err != nil {
				t.Fatal(err)
			}
			if replyType != suite {
				t.Fatalf("server replied with key exchange type %q to %q", replyType, suite)
			}
			err = client.InitKeyClientComplete(reply, replyType)
			if err != nil {
				t.Fatal(err)
			}

			if client.Suite() != suite || server.Suite() != suite {
				t.Fatalf("suites %q (client) and %q (server), want %q", client.Suite(), server.Suite(), suite)
			}
			checkSessionCiphers(t, client, server)
			if client.kx != nil {
				t.Fatal("client kept its key exchange")
			}
			err = client.InitKeyClientComplete(reply, replyType)
			if err == nil {
				t.Fatal("client completed the key exchange twice")
			}
		})
	}
}

// TestKeyExchangeRefused checks that a server refuses a key exchange of a type
// that routers do not support, such as the type of routers from before suites,
// and an invalid or mismatched exchange key, and that it then sets up no
// encryption.
func TestKeyExchangeRefused(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		change func(suite string, offer KeyShare) KeyShare
	}{
		{name: "unknown type", change: func(_ string, offer KeyShare) KeyShare {
			return KeyShare{Type: "ECDH-X448/BLAKE3", Key: offer.Key}
		}},
		{name: "no type", change: func(_ string, offer KeyShare) KeyShare {
			return KeyShare{Key: offer.Key}
		}},
		{name: "type from before suites", change: func(_ string, offer KeyShare) KeyShare {
			return KeyShare{Type: "ECDH-X25519/BLAKE3", Key: offer.Key}
		}},
		{name: "truncated key", change: func(_ string, offer KeyShare) KeyShare {
			return KeyShare{Type: offer.Type, Key: offer.Key[:len(offer.Key)-1]}
		}},
		{name: "no key", change: func(_ string, offer KeyShare) KeyShare {
			return KeyShare{Type: offer.Type}
		}},
		{name: "key of another suite", change: func(suite string, offer KeyShare) KeyShare {
			other := solidV1
			if suite == other {
				other = liteV1
			}
			return KeyShare{Type: other, Key: offer.Key}
		}},
	}
	for _, suite := range m.SuiteNames() {
		for _, tt := range tests {
			t.Run(suite+"/"+tt.name, func(t *testing.T) {
				t.Parallel()

				client, server := newSessionPair()
				err := runKeyExchange(t, client, server, suite, func(offer KeyShare) KeyShare {
					return tt.change(suite, offer)
				})
				if err == nil {
					t.Fatal("key exchange succeeded")
				}
				if server.IsSetUp() || server.Suite() != "" {
					t.Fatal("server set up encryption after a refused key exchange")
				}
			})
		}
	}
}

// TestKeyExchangeReply checks that a client completes only a key exchange it
// started, and only with a reply of the suite it offered, so that a reply
// cannot make it use another; a reply of another suite leaves the key exchange
// to the genuine reply.
func TestKeyExchangeReply(t *testing.T) {
	t.Parallel()

	t.Run("not started", func(t *testing.T) {
		t.Parallel()

		client := sessionOfA()
		for _, suite := range m.SuiteNames() {
			err := client.InitKeyClientComplete(make([]byte, 32), suite)
			if err == nil {
				t.Fatalf("client completed a key exchange of %s it did not start", suite)
			}
		}
		if client.IsSetUp() {
			t.Fatal("client set up encryption")
		}
	})

	for _, suite := range m.SuiteNames() {
		t.Run(suite, func(t *testing.T) {
			t.Parallel()

			client, server := newSessionPair()
			offers, err := client.InitKeyClientStart([]string{suite})
			if err != nil {
				t.Fatal(err)
			}
			reply, replyType, err := server.InitKeyServer(offers, m.DefaultEncryptionSuites())
			if err != nil {
				t.Fatal(err)
			}
			for _, other := range []string{"ECDH-X448/BLAKE3", m.LegacySuite, liteV1, solidV1} {
				if other == replyType {
					continue
				}
				err = client.InitKeyClientComplete(reply, other)
				if err == nil {
					t.Fatalf("client completed an offer of %s with a reply of %q", suite, other)
				}
			}
			if client.IsSetUp() {
				t.Fatal("client set up encryption with a reply of another suite")
			}
			err = client.InitKeyClientComplete(reply, replyType)
			if err != nil {
				t.Fatal(err)
			}
			checkSessionCiphers(t, client, server)
		})
	}
}

// TestDeriveSessionFromKX checks that sessions derived after a key exchange of
// every suite match between the sides, and differ from the key exchange's
// session and between purposes; and that a purpose cannot be derived twice,
// nor the key exchange's own, as their ciphers would reuse nonces, and that
// nothing can be derived after InitCleanup.
func TestDeriveSessionFromKX(t *testing.T) {
	t.Parallel()

	for _, suite := range m.SuiteNames() {
		t.Run(suite, func(t *testing.T) {
			t.Parallel()

			client, server := newSessionPair()
			err := runKeyExchange(t, client, server, suite, nil)
			if err != nil {
				t.Fatal(err)
			}

			sessions := map[string][2]*EncryptionSession{framesPurpose: {client, server}}
			for _, purpose := range []string{linkFrames, "other purpose"} {
				dc, err := client.DeriveSessionFromKX(purpose)
				if err != nil {
					t.Fatal(err)
				}
				ds, err := server.DeriveSessionFromKX(purpose)
				if err != nil {
					t.Fatal(err)
				}
				checkSessionCiphers(t, dc, ds)
				if dc.Suite() != suite {
					t.Fatalf("derived session has suite %q, want %q", dc.Suite(), suite)
				}
				sessions[purpose] = [2]*EncryptionSession{dc, ds}
			}
			for sealPurpose, sealers := range sessions {
				sealed := sealTestMessage(t, sealers[0], false)
				for openPurpose, openers := range sessions {
					if openPurpose == sealPurpose {
						continue
					}
					_, err := openers[1].Open(false, nil, sealed, testAdditionalData)
					if err == nil {
						t.Fatalf("a session for %q opened a message of one for %q", openPurpose, sealPurpose)
					}
				}
			}

			for _, purpose := range []string{linkFrames, framesPurpose} {
				_, err = client.DeriveSessionFromKX(purpose)
				if !errors.Is(err, crop.ErrCannotReuse) {
					t.Fatalf("derived a session for %q again: got %v, want %v", purpose, err, crop.ErrCannotReuse)
				}
			}

			client.InitCleanup()
			_, err = client.DeriveSessionFromKX("late purpose")
			if err == nil {
				t.Fatal("derived a session after InitCleanup")
			}
			if !client.IsSetUp() {
				t.Fatal("InitCleanup removed the session keys")
			}
		})
	}
}

// TestSessionKnownAnswers pins the messages that the session ciphers of each
// suite seal, for each purpose that routers use and each class, from a fixed
// key maker between two fixed routers, so that a change of the key contexts or
// parties, which would break the encryption between releases, fails.
func TestSessionKnownAnswers(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		suite   string
		purpose string
		prio    bool
		want    string
	}{
		{"ClassicV1 priority frames", m.LegacySuite, framesPurpose, true, "000000017efa7f6d9d168ae622ac562a134a5b99cc32010dffa76170c08cd429690cd79958cf13f84f60ca14e8951672c85c7a5ef8eec39358a95b07f3b25cc9bb"},
		{"ClassicV1 regular frames", m.LegacySuite, framesPurpose, false, "00000001f5305d87bbb001c2b06604f177d617a339dcd945d4a9d044ff8962d7986dfa978c4af7f610e90bc74fede59b9f686a53cafcf18f88c19ee8eea3e6700a"},
		{"ClassicV1 link frames", m.LegacySuite, linkFrames, false, "00000001acb804d96f0b136d04d7e1ca10edc091f746d188c1b70c823663c57edbb90b6bf7b85a49d1bc5f36da54bca49d8c0b151e18ee45562a5f0e9a71d1b916"},
		{"LiteV1 priority frames", liteV1, framesPurpose, true, "0000000165fb930088b04bcbe023f917c4718c2f054f00733e32f6533f4176cfc37b154711e460ae184714a539f889c37b419cdbf1718029456a897f4c2ad0246c"},
		{"LiteV1 regular frames", liteV1, framesPurpose, false, "00000001d35fde02c3e5c80e6ab94bb1daabf2147ae2c3b5b382e352b04f48aec165b632bd5f28b9a61ed96fb602276f29d4207b647aa4421a05771a57a02aefb1"},
		{"LiteV1 link frames", liteV1, linkFrames, false, "00000001bd45797aa9d30c89a2d6630f8ba2bf8c0d7d2a7b494fc3d7dd44d5b7471189d59c7bb33856e4794b73a7365302274e99fd36f6b34ae226bef100a959c7"},
		{"SolidV1 priority frames", solidV1, framesPurpose, true, "00000001aa607bf746b1336290baf5354450971de333da4ce3f425bfa57ffab158edd77d6b125db3ba90b071f4ce39277044ed4e896640bda29297798b4ad9288ce0dfcae40000000000000001"},
		{"SolidV1 regular frames", solidV1, framesPurpose, false, "000000017cec25b0ce0a9be034b3d1ecca689d37c781d6efaba4a85da6222d693ffd3fef2b7c2c1030453527d23ac63e907a56de152031d2b437e53b560dd999e49afaa02b0000000000000001"},
		{"SolidV1 link frames", solidV1, linkFrames, false, "0000000193d83b1af367b5a7b25f6b57501b76558099bdd1b80f21c3cb367b738373b3a816167f30f2dd10cabd99ab953c72656ffa62c8aed1541bca81e94c3383a17a769c0000000000000001"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			suite, _ := m.GetSuite(tc.suite)
			keyMaker, err := crop.NewKeyMaker(suite.KeyMakerType(), bytes.Repeat([]byte{0x42}, 32))
			if err != nil {
				t.Fatal(err)
			}
			s, err := NewEncryptionSessionWithKeys(testRouterA, testRouterB, tc.suite, tc.purpose, keyMaker)
			if err != nil {
				t.Fatal(err)
			}
			sealed := sealTestMessage(t, s, tc.prio)
			if got := hex.EncodeToString(sealed); got != tc.want {
				t.Errorf("%s, %s, prio %v: sealed %s, want %s", tc.suite, tc.purpose, tc.prio, got, tc.want)
			}
		})
	}
}

// testOffers returns the offers that the tests of the keys' ID make it for.
func testOffers() []KeyShare {
	return []KeyShare{{Type: solidV1, Key: []byte{1, 2, 3}}, {Type: m.LegacySuite, Key: []byte{4, 5}}}
}

// TestKeysIDKnownAnswers pins the ID of the keys that a key maker of each suite
// makes: a router names its keys with it to routers of other releases, which
// would take another ID for that of other keys.
func TestKeysIDKnownAnswers(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ suite, want string }{
		{m.LegacySuite, "0f31afe467571f30e56f050e24b6fbe2"},
		{liteV1, "044a3470e3e48043570f38a9aa4dedb2"},
		{solidV1, "940e30fed9ff5ef3b28857d82d007b14"},
	} {
		t.Run(tc.suite, func(t *testing.T) {
			t.Parallel()

			suite, _ := m.GetSuite(tc.suite)
			keyMaker, err := crop.NewKeyMaker(suite.KeyMakerType(), bytes.Repeat([]byte{0x42}, 32))
			if err != nil {
				t.Fatal(err)
			}
			s, err := NewEncryptionSessionWithKeys(testRouterA, testRouterB, tc.suite, framesPurpose, keyMaker)
			if err != nil {
				t.Fatal(err)
			}
			got := testKeysID(t, s, testOffers())
			if hex.EncodeToString(got) != tc.want {
				t.Errorf("got %x, want %s", got, tc.want)
			}
		})
	}
}

// testKeysID returns the ID of the session's keys for the offers.
func testKeysID(t *testing.T, s *EncryptionSession, offers []KeyShare) []byte {
	t.Helper()

	id, err := s.KeysID(offers)
	if err != nil {
		t.Fatal(err)
	}
	if len(id) != keysIDSize {
		t.Fatalf("ID %x has %d bytes, want %d", id, len(id), keysIDSize)
	}
	return id
}

// TestKeysID checks that both sides of a key exchange make the same ID of their
// keys for the same offers, before and after the keys opened frames, so that the
// server knows which keys the client has; and that every other ID differs from
// it: for other offers, however little they differ, for the keys of another
// exchange, and without keys, where each one is random. A relay could otherwise
// tell from two of them whether two routers have keys, or replaced them.
func TestKeysID(t *testing.T) {
	t.Parallel()

	client, server := newSessionPair()
	seen := make(map[string]string)
	differs := func(name string, id []byte) {
		if other, ok := seen[string(id)]; ok {
			t.Errorf("%s: same ID as %s", name, other)
		}
		seen[string(id)] = name
	}

	differs("no keys", testKeysID(t, client, testOffers()))
	differs("no keys, again", testKeysID(t, client, testOffers()))
	for _, exchange := range []string{"first keys", "second keys"} {
		err := runKeyExchange(t, client, server, m.DefaultSuite, nil)
		if err != nil {
			t.Fatal(err)
		}
		id := testKeysID(t, client, testOffers())
		differs(exchange, id)
		checkSessionCiphers(t, client, server)
		for _, s := range []*EncryptionSession{client, server} {
			if got := testKeysID(t, s, testOffers()); !bytes.Equal(got, id) {
				t.Errorf("%s: ID %x after frames, want %x", exchange, got, id)
			}
		}
	}

	offers := testOffers()
	for _, tc := range []struct {
		name   string
		offers []KeyShare
	}{
		{"no offers", nil},
		{"one offer less", offers[:1]},
		{"other order", []KeyShare{offers[1], offers[0]}},
		{"other suite", []KeyShare{{Type: liteV1, Key: offers[0].Key}, offers[1]}},
		{"other key", []KeyShare{{Type: solidV1, Key: []byte{1, 2, 4}}, offers[1]}},
		{"byte moved to the suite", []KeyShare{{Type: solidV1 + "\x01", Key: []byte{2, 3}}, offers[1]}},
	} {
		differs(tc.name, testKeysID(t, client, tc.offers))
	}

	client.Burn()
	differs("burned", testKeysID(t, client, testOffers()))
}

// TestKeysIDSecretBurned checks that the secret of the keys' ID is cleared with
// the keys, however the session gives them up, so that nobody who reads the
// router's memory later can tell which IDs were of its keys; and that a session
// whose ID cannot be made reports that, so that the client gives up the
// handshake, as it would show a relay that it has keys by leaving the ID out.
func TestKeysIDSecretBurned(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		// giveUp has the server give up the keys that it returns, of its
		// session or the unconfirmed ones.
		giveUp func(t *testing.T, client, server *EncryptionSession) *keyState
	}{
		{"burned session", func(_ *testing.T, _, server *EncryptionSession) *keyState {
			keys := server.prio.keys
			server.Burn()
			return keys
		}},
		{"unconfirmed keys of a burned session", func(_ *testing.T, _, server *EncryptionSession) *keyState {
			keys := server.unconfirmed.prio.keys
			server.Burn()
			return keys
		}},
		{"keys replaced", func(t *testing.T, _, server *EncryptionSession) *keyState {
			t.Helper()
			keys := server.prio.keys
			err := server.InitKeyServerInstall()
			if err != nil {
				t.Fatal(err)
			}
			return keys
		}},
		{"unconfirmed keys replaced", func(t *testing.T, client, server *EncryptionSession) *keyState {
			t.Helper()
			keys := server.unconfirmed.prio.keys
			server.InitCleanup()
			offers, err := client.InitKeyClientStart([]string{m.DefaultSuite})
			if err != nil {
				t.Fatal(err)
			}
			_, _, err = server.InitKeyServerDeferred(offers, m.DefaultEncryptionSuites(), nil)
			if err != nil {
				t.Fatal(err)
			}
			return keys
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			client, server, _, _ := deferredTestExchange(t, m.DefaultSuite, true)
			keys := tc.giveUp(t, client, server)
			_, err := keys.id(testOffers())
			if !errors.Is(err, crop.ErrBurned) {
				t.Errorf("ID of keys given up: got error %v, want %v", err, crop.ErrBurned)
			}
			for _, id := range [][]byte{nil, {}} {
				if keys.hasID(id, testOffers()) {
					t.Errorf("ID %#v matches keys given up", id)
				}
			}
		})
	}

	client, server := newSessionPair()
	err := runKeyExchange(t, client, server, m.DefaultSuite, nil)
	if err != nil {
		t.Fatal(err)
	}
	client.prio.keys.idKeys.Burn()
	id, err := client.KeysID(testOffers())
	if err == nil {
		t.Errorf("ID that cannot be made: got %x, want an error", id)
	}
}

// TestKeyExchangeSwitchSuites checks that a session that a router shares
// between key exchanges with a peer, as server or as client, sets up matching
// keys when a key exchange of another suite follows: it derives its keys from
// the latest key exchange only, never from what an earlier one of another
// suite left.
func TestKeyExchangeSwitchSuites(t *testing.T) {
	t.Parallel()

	for _, first := range m.SuiteNames() {
		for _, second := range m.SuiteNames() {
			if first == second {
				continue
			}
			for _, role := range []string{"server", "client"} {
				t.Run(first+"/then/"+second+"/as "+role, func(t *testing.T) {
					t.Parallel()

					shared := sessionOfA()
					err := runKeyExchange(t, sessionOfB(), shared, first, nil)
					if err != nil {
						t.Fatal(err)
					}
					peer := sessionOfB()
					if role == "client" {
						err = runKeyExchange(t, shared, peer, second, nil)
						if err != nil {
							t.Fatal(err)
						}
						checkSessionCiphers(t, shared, peer)
					} else {
						err = runKeyExchange(t, peer, shared, second, nil)
						if err != nil {
							t.Fatal(err)
						}
						checkSessionCiphers(t, peer, shared)
					}
					if shared.Suite() != second {
						t.Fatalf("session has suite %q, want %q", shared.Suite(), second)
					}
				})
			}
		}
	}
}

// TestCrossedKeyExchange checks that a key exchange that a client started
// completes with keys that match its server's, when a server key exchange with
// another client, of any suite, and its InitCleanup come in between, as when a
// router serves a hello of the router that it dials: the started key exchange
// keeps its own key, which the server key exchange does not touch, unlike a
// deferred one; see TestInitKeyServerDeferred.
func TestCrossedKeyExchange(t *testing.T) {
	t.Parallel()

	for _, started := range m.SuiteNames() {
		for _, crossing := range m.SuiteNames() {
			t.Run(started+"/crossed by/"+crossing, func(t *testing.T) {
				t.Parallel()

				client := sessionOfA()
				offers, err := client.InitKeyClientStart([]string{started})
				if err != nil {
					t.Fatal(err)
				}
				err = runKeyExchange(t, sessionOfB(), client, crossing, nil)
				if err != nil {
					t.Fatal(err)
				}
				client.InitCleanup()

				server := sessionOfB()
				reply, replyType, err := server.InitKeyServer(offers, m.DefaultEncryptionSuites())
				if err != nil {
					t.Fatal(err)
				}
				err = client.InitKeyClientComplete(reply, replyType)
				if err != nil {
					t.Fatal(err)
				}
				checkSessionCiphers(t, client, server)
				if client.Suite() != started {
					t.Fatalf("session has suite %q, want %q", client.Suite(), started)
				}
			})
		}
	}
}

// TestInitCleanupServer checks that InitCleanup after a server key exchange,
// as a hello's, leaves no key exchange material from which more sessions could
// be derived, and keeps the session keys.
func TestInitCleanupServer(t *testing.T) {
	t.Parallel()

	for _, suite := range m.SuiteNames() {
		t.Run(suite, func(t *testing.T) {
			t.Parallel()

			client, server := newSessionPair()
			err := runKeyExchange(t, client, server, suite, nil)
			if err != nil {
				t.Fatal(err)
			}
			server.InitCleanup()
			switch {
			case server.kxKeyMaker != nil:
				t.Fatal("InitCleanup left key exchange material")
			case !server.IsSetUp():
				t.Fatal("InitCleanup removed the session keys")
			}
			_, err = server.DeriveSessionFromKX("late purpose")
			if err == nil {
				t.Fatal("derived a session after InitCleanup")
			}
			checkSessionCiphers(t, client, server)
		})
	}
}

// TestInitKeyServerDeferred checks that a server's deferred key exchange keeps
// the ciphers that the session has, and that no link session is derived from it,
// until InitKeyServerInstall makes the ciphers from it; and that install fails
// once InitCleanup dropped the exchange, once a hello's key exchange replaced
// it, and without one, leaving the ciphers that both routers have, so that a
// handshake that the client gave up leaves the routers on matching keys. It also
// checks that it drops an exchange that the server started as client itself.
func TestInitKeyServerDeferred(t *testing.T) {
	t.Parallel()

	// deferred returns a client and a server with matching keys, and a second
	// key exchange that the server completed deferred, with its reply.
	deferred := func(t *testing.T) (client, server *EncryptionSession, reply []byte, replyType string) {
		t.Helper()

		client, server = newSessionPair()
		err := runKeyExchange(t, client, server, m.DefaultSuite, nil)
		if err != nil {
			t.Fatal(err)
		}
		client.InitCleanup()
		server.InitCleanup()
		offers, err := client.InitKeyClientStart([]string{m.DefaultSuite})
		if err != nil {
			t.Fatal(err)
		}
		prio, regular := server.prio, server.regular
		reply, replyType, err = server.InitKeyServerDeferred(offers, m.DefaultEncryptionSuites(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if server.prio != prio || server.regular != regular {
			t.Fatal("deferred key exchange replaced the ciphers")
		}
		return client, server, reply, replyType
	}

	t.Run("install", func(t *testing.T) {
		t.Parallel()

		client, server, reply, replyType := deferred(t)
		_, err := server.DeriveSessionFromKX(linkFrames)
		if err == nil {
			t.Fatal("derived a session from a deferred key exchange")
		}
		prio := server.prio
		err = server.InitKeyServerInstall()
		if err != nil {
			t.Fatal(err)
		}
		if server.prio == prio {
			t.Fatal("install kept the old ciphers")
		}
		err = client.InitKeyClientComplete(reply, replyType)
		if err != nil {
			t.Fatal(err)
		}
		checkSessionCiphers(t, client, server)
	})

	t.Run("cleanup before install", func(t *testing.T) {
		t.Parallel()

		client, server, _, _ := deferred(t)
		server.InitCleanup()
		err := server.InitKeyServerInstall()
		if err == nil {
			t.Fatal("installed a key exchange that InitCleanup dropped")
		}
		client.InitKeyClientCancel()
		checkSessionCiphers(t, client, server)
	})

	t.Run("replaced by a hello", func(t *testing.T) {
		t.Parallel()

		_, server, _, _ := deferred(t)
		hello := sessionOfA()
		err := runKeyExchange(t, hello, server, m.DefaultSuite, nil)
		if err != nil {
			t.Fatal(err)
		}
		err = server.InitKeyServerInstall()
		if err == nil {
			t.Fatal("installed a key exchange that a hello replaced")
		}
		checkSessionCiphers(t, hello, server)
	})

	t.Run("own exchange as client", func(t *testing.T) {
		t.Parallel()

		client, server := newSessionPair()
		own, err := server.InitKeyClientStart([]string{m.DefaultSuite})
		if err != nil {
			t.Fatal(err)
		}
		reply, replyType, err := client.InitKeyServer(own, m.DefaultEncryptionSuites())
		if err != nil {
			t.Fatal(err)
		}
		offers, err := client.InitKeyClientStart([]string{m.DefaultSuite})
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = server.InitKeyServerDeferred(offers, m.DefaultEncryptionSuites(), nil)
		if err != nil {
			t.Fatal(err)
		}
		err = server.InitKeyClientComplete(reply, replyType)
		if err == nil {
			t.Fatal("completed an exchange as client that a deferred one as server crossed")
		}
	})

	t.Run("none deferred", func(t *testing.T) {
		t.Parallel()

		client, server := newSessionPair()
		err := runKeyExchange(t, client, server, m.DefaultSuite, nil)
		if err != nil {
			t.Fatal(err)
		}
		err = server.InitKeyServerInstall()
		if err == nil {
			t.Fatal("installed without a deferred key exchange")
		}
		checkSessionCiphers(t, client, server)
	})
}

// deferredTestExchange returns a client and a server, with matching keys if
// introduced is true, and a second key exchange of the suite that the server
// completed deferred, with its reply.
func deferredTestExchange(t *testing.T, suite string, introduced bool) (client, server *EncryptionSession, reply []byte, replyType string) {
	t.Helper()

	client, server = newSessionPair()
	if introduced {
		err := runKeyExchange(t, client, server, m.DefaultSuite, nil)
		if err != nil {
			t.Fatal(err)
		}
		client.InitCleanup()
		server.InitCleanup()
		checkSessionCiphers(t, client, server)
	}
	offers, err := client.InitKeyClientStart([]string{suite})
	if err != nil {
		t.Fatal(err)
	}
	reply, replyType, err = server.InitKeyServerDeferred(offers, m.DefaultEncryptionSuites(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return client, server, reply, replyType
}

// TestInitKeyServerDeferredKeysID checks that the ID of the keys that a client
// sends with its offers makes the ciphers of the deferred exchange before them
// the server's, and that nothing else that a client can send does: a client that
// completed that exchange has no other keys, and one that did not has those of
// the server's session. The server answers all of them alike, so that neither a
// client nor a relay learns which keys the server has.
func TestInitKeyServerDeferredKeysID(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		// id returns the ID that the client sends with the offers. kept are
		// the server's keys, and unconfirmed those of the deferred exchange.
		id       func(kept, unconfirmed func([]KeyShare) []byte, offers []KeyShare) []byte
		switches bool
	}{
		{"unconfirmed keys", func(_, unconfirmed func([]KeyShare) []byte, offers []KeyShare) []byte { return unconfirmed(offers) }, true},
		{"unconfirmed keys, other offers", func(_, unconfirmed func([]KeyShare) []byte, _ []KeyShare) []byte { return unconfirmed(testOffers()) }, false},
		{"session's keys", func(kept, _ func([]KeyShare) []byte, offers []KeyShare) []byte { return kept(offers) }, false},
		{"none, as of v0.6.0", func(_, _ func([]KeyShare) []byte, _ []KeyShare) []byte { return nil }, false},
		{"empty", func(_, _ func([]KeyShare) []byte, _ []KeyShare) []byte { return []byte{} }, false},
		{"unknown", func(_, _ func([]KeyShare) []byte, _ []KeyShare) []byte { return bytes.Repeat([]byte{1}, keysIDSize) }, false},
		{"cut short", func(_, unconfirmed func([]KeyShare) []byte, offers []KeyShare) []byte {
			return unconfirmed(offers)[:keysIDSize-1]
		}, false},
		{"too long", func(_, unconfirmed func([]KeyShare) []byte, offers []KeyShare) []byte {
			return append(unconfirmed(offers), 0)
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			client, server, reply, replyType := deferredTestExchange(t, m.DefaultSuite, true)
			idOf := func(keys *keyState) func([]KeyShare) []byte {
				return func(offers []KeyShare) []byte {
					id, err := keys.id(offers)
					if err != nil {
						t.Fatal(err)
					}
					return id
				}
			}
			kept, unconfirmed := server.prio.keys, server.unconfirmed.prio.keys
			if tc.switches {
				err := client.InitKeyClientComplete(reply, replyType)
				if err != nil {
					t.Fatal(err)
				}
			}
			server.InitCleanup()
			offers, err := client.InitKeyClientStart([]string{m.DefaultSuite})
			if err != nil {
				t.Fatal(err)
			}
			id := tc.id(idOf(kept), idOf(unconfirmed), offers)
			answer, answerType, err := server.InitKeyServerDeferred(offers, m.DefaultEncryptionSuites(), id)
			if err != nil {
				t.Fatal(err)
			}
			if len(answer) != len(reply) || answerType != replyType {
				t.Errorf("server answered with %d bytes of %s, want %d of %s", len(answer), answerType, len(reply), replyType)
			}
			if switched := server.prio.keys == unconfirmed; switched != tc.switches {
				t.Errorf("server switched to the unconfirmed keys: %v, want %v", switched, tc.switches)
			}
			// The client gives up the last exchange: the two still share keys.
			client.InitKeyClientCancel()
			checkSessionCiphers(t, client, server)
		})
	}

	// A server without keys has only the unconfirmed ones to switch to.
	t.Run("server without keys", func(t *testing.T) {
		t.Parallel()

		client, server, reply, replyType := deferredTestExchange(t, m.DefaultSuite, false)
		err := client.InitKeyClientComplete(reply, replyType)
		if err != nil {
			t.Fatal(err)
		}
		server.InitCleanup()
		offers, err := client.InitKeyClientStart([]string{m.DefaultSuite})
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = server.InitKeyServerDeferred(offers, m.DefaultEncryptionSuites(), testKeysID(t, client, offers))
		if err != nil {
			t.Fatal(err)
		}
		checkSessionCiphers(t, client, server)
	})
}

// openInPlace opens the message in place, as frames do, and checks its
// plaintext. A cipher that fails to open a message in place clears it.
func openInPlace(s *EncryptionSession, prio bool, sealed []byte) error {
	n := len(sealed)
	plaintext, err := s.Open(prio, sealed[crop.SessionSeqSize:crop.SessionSeqSize:n], sealed, testAdditionalData)
	if err != nil {
		return err
	}
	if !bytes.Equal(plaintext, testData) || &plaintext[0] != &sealed[crop.SessionSeqSize] {
		return fmt.Errorf("opened %q, not in place", plaintext)
	}
	return nil
}

// TestFrameConfirmsDeferredKeys checks that a server switches to the keys of a
// deferred key exchange with the first frame from the client that opens under
// them, for each class and suite, also when the handshake failed at the server
// before the client's ack, and when the server had no keys before: the client
// has given up its keys from before by then. The switch burns the old keys,
// keeps the replay check of the new ones, and leaves InitKeyServerInstall and
// the link's session to a handshake that goes on.
func TestFrameConfirmsDeferredKeys(t *testing.T) {
	t.Parallel()

	for _, suite := range m.DefaultEncryptionSuites() {
		for _, prio := range []bool{true, false} {
			for _, introduced := range []bool{true, false} {
				for _, failed := range []bool{true, false} {
					t.Run(fmt.Sprintf("%s prio %v introduced %v failed %v", suite, prio, introduced, failed), func(t *testing.T) {
						t.Parallel()

						client, server, reply, replyType := deferredTestExchange(t, suite, introduced)
						if server.IsSetUp() != introduced {
							t.Fatal("deferred key exchange set up the keys")
						}
						old := server.prio
						err := client.InitKeyClientComplete(reply, replyType)
						if err != nil {
							t.Fatal(err)
						}
						if failed {
							server.InitCleanup()
						}

						sealed := sealTestMessage(t, client, prio)
						replay := bytes.Clone(sealed)
						err = openInPlace(server, prio, sealed)
						if err != nil {
							t.Fatalf("frame under the new keys: %v", err)
						}
						if server.prio == old || server.unconfirmed != nil || server.Suite() != suite {
							t.Fatal("server did not switch to the new keys")
						}
						if introduced {
							_, _, err = old.cipher.Seal(nil, testData, nil)
							if !errors.Is(err, crop.ErrBurned) {
								t.Errorf("old cipher still seals: %v", err)
							}
						}
						err = openInPlace(server, prio, replay)
						if err == nil {
							t.Error("the frame that confirmed the keys opened again")
						}
						checkSessionCiphers(t, client, server)

						err = server.InitKeyServerInstall()
						if (err != nil) != failed {
							t.Fatalf("install after the switch: %v", err)
						}
						if failed {
							return
						}
						clientLink, err := client.DeriveSessionFromKX(linkFrames)
						if err != nil {
							t.Fatal(err)
						}
						serverLink, err := server.DeriveSessionFromKX(linkFrames)
						if err != nil {
							t.Fatal(err)
						}
						checkSessionCiphers(t, clientLink, serverLink)
						checkSessionCiphers(t, client, server)
					})
				}
			}
		}
	}
}

// TestDeferredKeysUnconfirmed checks what does not switch a server to the keys
// of a deferred key exchange: frames under the keys from before, which it
// still opens, as those of a client that gave up the exchange; and forged
// ones, which it refuses as without the exchange, so that no one but the
// client can make it give up its keys. A key exchange that completes later,
// and Burn, drop the unconfirmed keys, and so does a frame under the old ones
// later than unconfirmedKeysTime after the exchange.
func TestDeferredKeysUnconfirmed(t *testing.T) {
	t.Parallel()

	t.Run("client gave up", func(t *testing.T) {
		t.Parallel()

		synctest.Test(t, func(t *testing.T) {
			client, server, _, _ := deferredTestExchange(t, m.DefaultSuite, true)
			client.InitKeyClientCancel()
			server.InitCleanup()
			old, unconfirmed := server.prio, server.unconfirmed
			for _, prio := range []bool{true, false} {
				err := openInPlace(server, prio, sealTestMessage(t, client, prio))
				if err != nil {
					t.Fatalf("frame under the old keys: %v", err)
				}
			}
			time.Sleep(unconfirmedKeysTime)
			checkSessionCiphers(t, client, server)
			if server.prio != old || server.unconfirmed == nil {
				t.Fatal("frames under the old keys changed the keys")
			}
			time.Sleep(time.Nanosecond)
			checkSessionCiphers(t, client, server)
			if server.prio != old || server.unconfirmed != nil {
				t.Error("unconfirmed keys kept after unconfirmedKeysTime")
			}
			_, _, err := unconfirmed.regular.cipher.Seal(nil, testData, nil)
			if !errors.Is(err, crop.ErrBurned) {
				t.Errorf("dropped cipher still seals: %v", err)
			}
		})
	})

	t.Run("forged frame", func(t *testing.T) {
		t.Parallel()

		for _, introduced := range []bool{true, false} {
			client, server, reply, replyType := deferredTestExchange(t, m.DefaultSuite, introduced)
			err := client.InitKeyClientComplete(reply, replyType)
			if err != nil {
				t.Fatal(err)
			}
			old, unconfirmed := server.prio, server.unconfirmed
			forged := sealTestMessage(t, client, false)
			forged[len(forged)-1] ^= 1
			err = openInPlace(server, false, forged)
			if err == nil || errors.Is(err, ErrEncryptionNotSetUp) == introduced {
				t.Errorf("introduced %v: forged frame: got %v", introduced, err)
			}
			if server.prio != old || server.unconfirmed != unconfirmed {
				t.Errorf("introduced %v: forged frame changed the keys", introduced)
			}
			err = openInPlace(server, false, sealTestMessage(t, client, false))
			if err != nil {
				t.Errorf("introduced %v: frame after a forged one: %v", introduced, err)
			}
		}
	})

	for name, drop := range map[string]func(t *testing.T, server *EncryptionSession){
		"later key exchange": func(t *testing.T, server *EncryptionSession) {
			t.Helper()
			err := runKeyExchange(t, sessionOfA(), server, m.DefaultSuite, nil)
			if err != nil {
				t.Fatal(err)
			}
		},
		"later deferred key exchange": func(t *testing.T, server *EncryptionSession) {
			t.Helper()
			offers, err := sessionOfA().InitKeyClientStart([]string{m.DefaultSuite})
			if err != nil {
				t.Fatal(err)
			}
			_, _, err = server.InitKeyServerDeferred(offers, m.DefaultEncryptionSuites(), nil)
			if err != nil {
				t.Fatal(err)
			}
		},
		"burn": func(_ *testing.T, server *EncryptionSession) { server.Burn() },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			client, server, reply, replyType := deferredTestExchange(t, m.DefaultSuite, true)
			err := client.InitKeyClientComplete(reply, replyType)
			if err != nil {
				t.Fatal(err)
			}
			unconfirmed := server.unconfirmed
			drop(t, server)
			if server.unconfirmed == unconfirmed {
				t.Error("unconfirmed keys kept")
			}
			_, _, err = unconfirmed.prio.cipher.Seal(nil, testData, nil)
			if !errors.Is(err, crop.ErrBurned) {
				t.Errorf("dropped cipher still seals: %v", err)
			}
			err = openInPlace(server, false, sealTestMessage(t, client, false))
			if err == nil {
				t.Error("frame under dropped keys opened")
			}
		})
	}
}

// TestDeferredKeysConcurrent checks, also under the race detector, that every
// frame of a client opens when the server's workers open them at the same time
// as the client's ack arrives, whichever of them switches the keys.
func TestDeferredKeysConcurrent(t *testing.T) {
	t.Parallel()

	client, server, reply, replyType := deferredTestExchange(t, m.DefaultSuite, true)
	err := client.InitKeyClientComplete(reply, replyType)
	if err != nil {
		t.Fatal(err)
	}
	// Fewer frames than may arrive out of order.
	sealed := make([][]byte, 50)
	for i := range sealed {
		sealed[i] = sealTestMessage(t, client, false)
	}
	var workers sync.WaitGroup
	for i := range sealed {
		workers.Go(func() {
			err := openInPlace(server, false, sealed[i])
			if err != nil {
				t.Errorf("frame %d: %v", i, err)
			}
		})
	}
	workers.Go(func() {
		err := server.InitKeyServerInstall()
		if err != nil {
			t.Error(err)
		}
	})
	workers.Wait()
	checkSessionCiphers(t, client, server)
}

// TestInitKeyClientCancel checks that a canceled key exchange holds no key and
// does not complete with the server's reply, and that the client can start a
// new one.
func TestInitKeyClientCancel(t *testing.T) {
	t.Parallel()

	for _, suite := range m.SuiteNames() {
		t.Run(suite, func(t *testing.T) {
			t.Parallel()

			client := sessionOfA()
			offers, err := client.InitKeyClientStart([]string{suite})
			if err != nil {
				t.Fatal(err)
			}
			reply, replyType, err := sessionOfB().InitKeyServer(offers, m.DefaultEncryptionSuites())
			if err != nil {
				t.Fatal(err)
			}
			client.InitKeyClientCancel()
			if client.kx != nil {
				t.Fatal("canceled key exchange kept its key")
			}
			err = client.InitKeyClientComplete(reply, replyType)
			if err == nil {
				t.Fatal("canceled key exchange completed")
			}
			if client.IsSetUp() {
				t.Fatal("canceled key exchange set up keys")
			}

			err = runKeyExchange(t, client, sessionOfB(), suite, nil)
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestInitKeyClientCompleteDropsClientKey checks that a completed key
// exchange keeps no started key exchange, so that its key is not kept and a
// later reply cannot complete it again.
func TestInitKeyClientCompleteDropsClientKey(t *testing.T) {
	t.Parallel()

	for _, suite := range m.SuiteNames() {
		t.Run(suite, func(t *testing.T) {
			t.Parallel()

			client := sessionOfA()
			err := runKeyExchange(t, client, sessionOfB(), suite, nil)
			if err != nil {
				t.Fatal(err)
			}
			if client.kx != nil {
				t.Fatal("completed key exchange kept the started one")
			}
		})
	}
}

// TestBurnedSessionIsUnusable checks that a burned encryption session neither
// seals nor opens, does not complete the key exchange that it started, and
// starts no new one, so that the keys of a session that a router dropped are
// not used, nor set up again in it.
func TestBurnedSessionIsUnusable(t *testing.T) {
	t.Parallel()

	client, server := newSessionPair()
	err := runKeyExchange(t, client, server, m.DefaultSuite, nil)
	if err != nil {
		t.Fatal(err)
	}
	sealed := sealTestMessage(t, client, false)
	pending, err := client.InitKeyClientStart([]string{m.DefaultSuite})
	if err != nil {
		t.Fatal(err)
	}
	reply, replyType, err := sessionOfB().InitKeyServer(pending, m.DefaultEncryptionSuites())
	if err != nil {
		t.Fatal(err)
	}

	client.Burn()
	server.Burn()

	if client.IsSetUp() || server.IsSetUp() {
		t.Fatal("burned session is set up")
	}
	cipher, _, _, err := client.Out(false)
	if cipher != nil || !errors.Is(err, ErrEncryptionNotSetUp) {
		t.Fatalf("out: got %v, want %v", err, ErrEncryptionNotSetUp)
	}
	_, err = server.Open(false, nil, sealed, testAdditionalData)
	if !errors.Is(err, ErrEncryptionNotSetUp) {
		t.Fatalf("open: got %v, want %v", err, ErrEncryptionNotSetUp)
	}
	err = client.InitKeyClientComplete(reply, replyType)
	if err == nil {
		t.Fatal("burned session completed its key exchange")
	}
	_, err = client.InitKeyClientStart([]string{m.DefaultSuite})
	if !errors.Is(err, errSessionBurned) {
		t.Fatalf("client start: got %v, want %v", err, errSessionBurned)
	}
	offers, err := sessionOfA().InitKeyClientStart([]string{m.DefaultSuite})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = server.InitKeyServer(offers, m.DefaultEncryptionSuites())
	if !errors.Is(err, errSessionBurned) {
		t.Fatalf("server: got %v, want %v", err, errSessionBurned)
	}
	if client.IsSetUp() || server.IsSetUp() {
		t.Fatal("burned session set up again")
	}
}

// TestKeysFailed checks when a session reports keys under which frames fail to
// open: only keys that never opened a frame, once keysFailFrames failed over
// at least keysFailTime. A few failures, as of frames sealed before a crossing
// key exchange completed, do not make the router replace its keys, and
// injected frames cannot make it give up keys that opened a frame.
func TestKeysFailed(t *testing.T) {
	t.Parallel()

	second := func(n int) time.Duration { return time.Duration(n) * time.Second }
	tests := []struct {
		name    string
		opened  bool
		at      []time.Duration
		reports []int // indexes of the failures that report
	}{
		{"too few", false, []time.Duration{0, 10, 20, 30, 40, 50, 60, 70, 80}, nil},
		{"too fast", false, []time.Duration{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, nil},
		{"enough", false, []time.Duration{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10}, []int{10}},
		{"just enough", false, []time.Duration{0, 1, 2, 3, 4, 5, 6, 7, 8, 10}, []int{9}},
		{"every failure after enough", false, []time.Duration{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}, []int{10, 11}},
		{"opened before", true, []time.Duration{0, 10, 20, 30, 40, 50, 60, 70, 80, 90, 100}, nil},
	}
	start := time.Now()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			k := &keyState{}
			k.opened.Store(tt.opened)
			var reports []int
			for i, at := range tt.at {
				if k.failed(start.Add(second(int(at)))) {
					reports = append(reports, i)
				}
			}
			if !slices.Equal(reports, tt.reports) {
				t.Errorf("%s: reported at failures %v, want %v", tt.name, reports, tt.reports)
			}
		})
	}
}

// TestOpenReportsKeysThatDoNotOpen checks that Open fails with
// ErrKeysDoNotOpen, which still matches the cipher's error, once enough
// frames failed to open under keys that never opened one, as under the keys
// of a key exchange that the sender's did not complete with; and never under
// keys that opened a frame.
func TestOpenReportsKeysThatDoNotOpen(t *testing.T) {
	t.Parallel()

	sender, receiver := newSessionPair()
	err := runKeyExchange(t, sender, receiver, m.DefaultSuite, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, other := newSessionPair()
	err = runKeyExchange(t, sessionOfA(), other, m.DefaultSuite, nil)
	if err != nil {
		t.Fatal(err)
	}

	_, err = receiver.Open(false, nil, sealTestMessage(t, sender, false), testAdditionalData)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name     string
		receiver *EncryptionSession
		want     bool
	}{
		{"keys that never opened", other, true},
		{"keys that opened", receiver, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var reported bool
			for i := range keysFailFrames {
				if i == keysFailFrames-1 {
					(&EncryptionSessionTestHelper{EncryptionSession: tt.receiver}).BackdateOpenFailures(keysFailTime)
				}
				sealed := sealTestMessage(t, sender, false)
				sealed[len(sealed)-1] ^= 1
				_, err := tt.receiver.Open(false, nil, sealed, testAdditionalData)
				if !errors.Is(err, crop.ErrDecryptionFailed) {
					t.Fatalf("%s: got %v, want %v", tt.name, err, crop.ErrDecryptionFailed)
				}
				reported = reported || errors.Is(err, ErrKeysDoNotOpen)
			}
			if reported != tt.want {
				t.Errorf("%s: reported %v, want %v", tt.name, reported, tt.want)
			}
		})
	}
}

// TestClocksAllocateNothing checks that starting and clearing the ack and
// silence clocks allocates nothing, as two-way traffic does both for about
// every frame. It does not run in parallel, as testing.AllocsPerRun counts
// the allocations of the whole process and sets GOMAXPROCS.
func TestClocksAllocateNothing(t *testing.T) {
	var clock atomic.Int64
	allocs := testing.AllocsPerRun(100, func() {
		startClock(&clock)
		clock.Store(0)
	})
	if allocs != 0 {
		t.Fatalf("starting and clearing a clock allocates %v times", allocs)
	}
}

// TestAckDueAndSilent checks that keys that opened a regular frame, such as
// of traffic, and sealed none since are due an ack after ackAfter, so that a
// router that only receives tells the sender that its frames open; that keys
// that sealed regular frames and opened none back are silent after
// silentAfter, so that the sender sets up new keys with a router that lost
// them, also when its errors do not come; that a sealed priority frame, as an
// ack, answers the opened frames but starts no wait for an answer, and an
// opened one answers the sealed frames but is due no ack, so that two routers
// that send nothing do not ack each other; and that a session without keys
// is neither. The steps run in order on one pair of sessions.
func TestAckDueAndSilent(t *testing.T) {
	t.Parallel()

	client, server := newSessionPair()
	for _, s := range []*EncryptionSession{nil, client} {
		if s.AckDue(time.Now().Add(time.Hour)) || s.Silent(time.Now().Add(time.Hour)) {
			t.Fatal("a session without keys is due an ack or silent")
		}
	}
	err := runKeyExchange(t, client, server, m.DefaultSuite, nil)
	if err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	sealed := sealTestMessage(t, client, false)
	if client.Silent(start.Add(silentAfter-time.Second)) || !client.Silent(time.Now().Add(silentAfter)) {
		t.Fatal("keys that sealed traffic are not silent after silentAfter alone")
	}
	_, err = server.Open(false, nil, sealed, testAdditionalData)
	if err != nil {
		t.Fatal(err)
	}
	if server.AckDue(start.Add(ackAfter-time.Second)) || !server.AckDue(time.Now().Add(ackAfter)) {
		t.Fatal("keys that opened traffic are not due an ack after ackAfter alone")
	}

	ack := sealTestMessage(t, server, true)
	later := time.Now().Add(silentAfter)
	if server.AckDue(later) || server.Silent(later) {
		t.Fatal("a sealed ack left an ack due or started a wait for an answer")
	}
	_, err = client.Open(true, nil, ack, testAdditionalData)
	if err != nil {
		t.Fatal(err)
	}
	if client.Silent(later) || client.AckDue(later) {
		t.Fatal("an opened ack left the keys silent or made an ack due")
	}
}

// TestOpenAcked checks that a session takes the router as soon unable to
// open the frames of a class once the highest ack the router sent on a
// message that opened lags more than ackLagLimit behind the highest sequence
// number sealed in it, and not before, also when a late frame brings an older
// ack; and that the sealer records the highest number also when frames are
// sealed concurrently, so that a router gets new keys before it misses a
// whole key period and one that keeps up never loses them. A message that
// does not open records no ack.
func TestOpenAcked(t *testing.T) {
	t.Parallel()

	client, server := newSessionPair()
	err := runKeyExchange(t, client, server, m.DefaultSuite, nil)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 50 {
				sealer, _, _, err := client.Out(false)
				if err == nil {
					_, _, err = sealer.Seal(nil, testData, testAdditionalData)
				}
				if err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	if got := client.class(false).sealed.Load(); got != 400 {
		t.Fatalf("highest sealed %d, want 400", got)
	}

	for _, tt := range []struct {
		name string
		prio bool
		acks []uint64
		want bool
	}{
		{"lag at the limit", false, []uint64{10}, false},
		{"lag beyond the limit", false, []uint64{9}, true},
		{"nothing opened", false, []uint64{0}, true},
		{"ack ahead", false, []uint64{ackLagLimit + 20}, false},
		{"older ack after a recent one", false, []uint64{10, 9}, false},
		{"other class", true, []uint64{0}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			client, server := newSessionPair()
			err := runKeyExchange(t, client, server, m.DefaultSuite, nil)
			if err != nil {
				t.Fatal(err)
			}
			(&EncryptionSessionTestHelper{EncryptionSession: client}).SetHighestSealed(false, ackLagLimit+10)
			sealer, _, _, err := server.Out(tt.prio)
			if err != nil {
				t.Fatal(err)
			}
			var got bool
			for _, ack := range tt.acks {
				sealed, _, err := sealer.Seal(nil, testData, testAdditionalData)
				if err != nil {
					t.Fatal(err)
				}
				// A forged message records no ack, which would hide the lag.
				_, behind, err := client.OpenAcked(tt.prio, nil, sealed[:len(sealed)-1], testAdditionalData, ^uint64(0), 100)
				if err == nil || behind {
					t.Fatalf("%s: forged message opened: %v, behind %v", tt.name, err, behind)
				}
				_, got, err = client.OpenAcked(tt.prio, nil, sealed, testAdditionalData, ack, 100)
				if err != nil {
					t.Fatal(err)
				}
			}
			if got != tt.want {
				t.Errorf("%s: got %v, want %v", tt.name, got, tt.want)
			}
		})
	}
	_, behind, err := sessionOfA().OpenAcked(false, nil, []byte("sealed"), nil, 0, 100)
	if !errors.Is(err, ErrEncryptionNotSetUp) || behind {
		t.Errorf("a session without keys: %v, behind %v", err, behind)
	}
}

// TestChooseOffer checks which offer a server takes: that of the first suite
// of its own preference that is offered, whatever the client's order, so that
// each router's preference holds where it answers; offers of suites that it
// does not know are skipped, as a newer router may send them; and offers that
// hold a suite twice or more than maxOffers, which no client sends, and offers
// of none of its suites are refused, the latter with ErrNoCommonSuite.
func TestChooseOffer(t *testing.T) {
	t.Parallel()

	share := func(suite string) KeyShare { return KeyShare{Type: suite, Key: []byte("key of " + suite)} }
	// manyOffers returns n offers: suites unknown to routers, then LiteV1.
	manyOffers := func(n int) []KeyShare {
		offers := make([]KeyShare, n)
		for i := range n - 1 {
			offers[i] = share(fmt.Sprintf("FutureV%d", i))
		}
		offers[n-1] = share(liteV1)
		return offers
	}
	tests := []struct {
		name       string
		offers     []KeyShare
		preference []string
		want       string
		noCommon   bool
	}{
		{"server's preference", []KeyShare{share(classicV1), share(liteV1), share(solidV1)}, []string{liteV1, solidV1}, liteV1, false},
		{"not the client's order", []KeyShare{share(classicV1), share(solidV1)}, []string{solidV1, classicV1}, solidV1, false},
		{"unknown suite skipped", []KeyShare{share("FutureV9"), share(liteV1)}, []string{solidV1, liteV1}, liteV1, false},
		{"no common suite", []KeyShare{share(classicV1)}, []string{solidV1, liteV1}, "", true},
		{"no offer", nil, []string{solidV1}, "", true},
		{"suite twice", []KeyShare{share(liteV1), share(liteV1)}, []string{liteV1}, "", false},
		{"unknown suite twice", []KeyShare{share("FutureV9"), share("FutureV9"), share(liteV1)}, []string{liteV1}, "", false},
		{"most offers", manyOffers(maxOffers), []string{liteV1}, liteV1, false},
		{"too many offers", manyOffers(maxOffers + 1), []string{liteV1}, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := chooseOffer(tt.offers, tt.preference)
			switch {
			case tt.want != "":
				if err != nil || got.Type != tt.want || string(got.Key) != "key of "+tt.want {
					t.Errorf("%s: chose %+v, %v, want the offer of %s", tt.name, got, err, tt.want)
				}
			case tt.noCommon:
				if !errors.Is(err, ErrNoCommonSuite) {
					t.Errorf("%s: got %+v, %v, want %v", tt.name, got, err, ErrNoCommonSuite)
				}
			default:
				if err == nil || errors.Is(err, ErrNoCommonSuite) {
					t.Errorf("%s: got %+v, %v, want a refusal", tt.name, got, err)
				}
			}
		})
	}
}

// TestKeyExchangeNegotiation checks that a client that offers several suites
// and a server set up encryption with the server's first preference among
// them, with matching keys, and that the client then keeps none of its offers,
// so that no later reply completes one; and that a server that shares no
// suite with the client sets up nothing.
func TestKeyExchangeNegotiation(t *testing.T) {
	t.Parallel()

	client, server := newSessionPair()
	offers, err := client.InitKeyClientStart([]string{classicV1, liteV1, solidV1})
	if err != nil {
		t.Fatal(err)
	}
	if len(offers) != 3 || offers[0].Type != classicV1 || offers[1].Type != liteV1 || offers[2].Type != solidV1 {
		t.Fatalf("offers %+v, want one per suite in the order given", offers)
	}

	other := sessionOfB()
	_, _, err = other.InitKeyServer(offers[:1], []string{solidV1, liteV1})
	if !errors.Is(err, ErrNoCommonSuite) || other.IsSetUp() {
		t.Fatalf("server without a common suite: got %v, set up %v", err, other.IsSetUp())
	}

	reply, replyType, err := server.InitKeyServer(offers, []string{liteV1, solidV1})
	if err != nil {
		t.Fatal(err)
	}
	if replyType != liteV1 {
		t.Fatalf("server chose %s, want its first preference that is offered, %s", replyType, liteV1)
	}
	err = client.InitKeyClientComplete(reply, replyType)
	if err != nil {
		t.Fatal(err)
	}
	if client.Suite() != liteV1 || server.Suite() != liteV1 {
		t.Fatalf("suites %q (client) and %q (server), want %s", client.Suite(), server.Suite(), liteV1)
	}
	checkSessionCiphers(t, client, server)
	if client.kx != nil {
		t.Fatal("client kept offers after it completed one")
	}
}

// TestInitKeyClientStartRefusesSuites checks that a client offers nothing,
// and keeps the offers it made before, for a list of suites that is empty,
// holds a suite twice or a suite that routers do not support, so that an
// offer never holds what a server refuses.
func TestInitKeyClientStartRefusesSuites(t *testing.T) {
	t.Parallel()

	client := sessionOfA()
	_, err := client.InitKeyClientStart([]string{liteV1})
	if err != nil {
		t.Fatal(err)
	}
	before := client.kx[liteV1]
	for _, suites := range [][]string{nil, {solidV1, solidV1}, {solidV1, "solidv1"}} {
		offers, err := client.InitKeyClientStart(suites)
		if err == nil || offers != nil {
			t.Errorf("offered %+v for %q", offers, suites)
		}
	}
	if len(client.kx) != 1 || client.kx[liteV1] != before {
		t.Fatal("a refused offer changed the pending one")
	}
}
