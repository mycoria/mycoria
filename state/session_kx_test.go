package state

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"encoding/hex"
	"net/netip"
	"testing"

	"github.com/mycoria/crop"
	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/m"
)

// The names of the suites that the tests use besides the legacy one.
const (
	liteV1  = "LiteV1"
	solidV1 = "SolidV1"
)

// runKeyExchange runs a key exchange of the given suite, in which change, if
// not nil, changes what the server gets, and returns the server's error, or
// the client's.
func runKeyExchange(t *testing.T, client, server *EncryptionSession, suite string, change func(kxKey []byte, kxType string) ([]byte, string)) error {
	t.Helper()

	kxKey, kxType, err := client.InitKeyClientStart(suite)
	if err != nil {
		t.Fatal(err)
	}
	if change != nil {
		kxKey, kxType = change(kxKey, kxType)
	}
	kxKey, kxType, err = server.InitKeyServer(kxKey, kxType)
	if err != nil {
		return err
	}
	return client.InitKeyClientComplete(kxKey, kxType)
}

// checkSessionKeys checks that the client's keys match the server's, one per
// direction.
func checkSessionKeys(t *testing.T, client, server *EncryptionSession) {
	t.Helper()

	switch {
	case len(client.outKey) == 0 || len(client.inKey) == 0:
		t.Fatal("client has no keys")
	case !bytes.Equal(client.outKey, server.inKey):
		t.Fatal("client's out key differs from server's in key")
	case !bytes.Equal(client.inKey, server.outKey):
		t.Fatal("client's in key differs from server's out key")
	case bytes.Equal(client.inKey, client.outKey):
		t.Fatal("both directions use the same key")
	}
}

// TestKeyExchangeSuites checks that a client and a server set up encryption
// with every suite that routers support, with matching keys per direction;
// that the legacy suite goes by the key exchange type that routers from before
// suites send and accept, so that they still connect, and every other suite by
// its name; and that a client completes a key exchange once, so that a later
// reply cannot change its keys.
func TestKeyExchangeSuites(t *testing.T) {
	t.Parallel()

	for _, suite := range m.SuiteNames() {
		t.Run(suite, func(t *testing.T) {
			t.Parallel()

			client, server := NewEncryptionSession(), NewEncryptionSession()
			kxKey, kxType, err := client.InitKeyClientStart(suite)
			if err != nil {
				t.Fatal(err)
			}
			wantType := suite
			if suite == m.LegacySuite {
				wantType = "ECDH-X25519/BLAKE3"
			}
			if kxType != wantType {
				t.Fatalf("suite %s has key exchange type %q, want %q", suite, kxType, wantType)
			}
			reply, replyType, err := server.InitKeyServer(kxKey, kxType)
			if err != nil {
				t.Fatal(err)
			}
			if replyType != kxType {
				t.Fatalf("server replied with key exchange type %q to %q", replyType, kxType)
			}
			err = client.InitKeyClientComplete(reply, replyType)
			if err != nil {
				t.Fatal(err)
			}

			if client.Suite() != suite || server.Suite() != suite {
				t.Fatalf("suites %q (client) and %q (server), want %q", client.Suite(), server.Suite(), suite)
			}
			checkSessionKeys(t, client, server)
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
// that routers do not support, the legacy suite under its name rather than its
// key exchange type, which would give it two, and an invalid or mismatched
// exchange key, and that it then sets up no encryption.
func TestKeyExchangeRefused(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		change func(suite string, kxKey []byte, kxType string) ([]byte, string)
	}{
		{name: "unknown type", change: func(_ string, kxKey []byte, _ string) ([]byte, string) {
			return kxKey, "ECDH-X448/BLAKE3"
		}},
		{name: "no type", change: func(_ string, kxKey []byte, _ string) ([]byte, string) {
			return kxKey, ""
		}},
		{name: "legacy suite by name", change: func(_ string, kxKey []byte, _ string) ([]byte, string) {
			return kxKey, m.LegacySuite
		}},
		{name: "truncated key", change: func(_ string, kxKey []byte, kxType string) ([]byte, string) {
			return kxKey[:len(kxKey)-1], kxType
		}},
		{name: "no key", change: func(_ string, _ []byte, kxType string) ([]byte, string) {
			return nil, kxType
		}},
		{name: "key of another suite", change: func(suite string, kxKey []byte, _ string) ([]byte, string) {
			other := solidV1
			if suite == other {
				other = liteV1
			}
			return kxKey, kxTypeOf(other)
		}},
	}
	for _, suite := range m.SuiteNames() {
		for _, tt := range tests {
			t.Run(suite+"/"+tt.name, func(t *testing.T) {
				t.Parallel()

				client, server := NewEncryptionSession(), NewEncryptionSession()
				err := runKeyExchange(t, client, server, suite, func(kxKey []byte, kxType string) ([]byte, string) {
					return tt.change(suite, kxKey, kxType)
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

		client := NewEncryptionSession()
		for _, suite := range m.SuiteNames() {
			err := client.InitKeyClientComplete(make([]byte, 32), kxTypeOf(suite))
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

			client, server := NewEncryptionSession(), NewEncryptionSession()
			kxKey, kxType, err := client.InitKeyClientStart(suite)
			if err != nil {
				t.Fatal(err)
			}
			reply, replyType, err := server.InitKeyServer(kxKey, kxType)
			if err != nil {
				t.Fatal(err)
			}
			for _, other := range []string{"ECDH-X448/BLAKE3", m.LegacySuite, legacyKXType, liteV1, solidV1} {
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
			checkSessionKeys(t, client, server)
		})
	}
}

// TestInitKeyClientStartUnknownSuite checks that a client starts no key
// exchange of a suite that routers do not support.
func TestInitKeyClientStartUnknownSuite(t *testing.T) {
	t.Parallel()

	for _, suite := range []string{"", "solidv1", legacyKXType} {
		_, _, err := NewEncryptionSession().InitKeyClientStart(suite)
		if err == nil {
			t.Fatalf("client started a key exchange of suite %q", suite)
		}
	}
}

// TestDeriveSessionFromKX checks that sessions derived after a key exchange of
// every suite match between the sides, and differ from the setup keys and
// between purposes, and that no keys can be derived after InitCleanup.
func TestDeriveSessionFromKX(t *testing.T) {
	t.Parallel()

	for _, suite := range m.SuiteNames() {
		t.Run(suite, func(t *testing.T) {
			t.Parallel()

			client, server := NewEncryptionSession(), NewEncryptionSession()
			err := runKeyExchange(t, client, server, suite, nil)
			if err != nil {
				t.Fatal(err)
			}

			derived := make(map[string]*EncryptionSession)
			for _, purpose := range []string{"link layer crypt", "other purpose"} {
				dc, err := client.DeriveSessionFromKX(true, purpose)
				if err != nil {
					t.Fatal(err)
				}
				ds, err := server.DeriveSessionFromKX(false, purpose)
				if err != nil {
					t.Fatal(err)
				}
				checkSessionKeys(t, dc, ds)
				if bytes.Equal(dc.outKey, client.outKey) || bytes.Equal(dc.inKey, client.inKey) {
					t.Fatalf("derived session for %q has the setup keys", purpose)
				}
				if dc.Suite() != suite {
					t.Fatalf("derived session has suite %q, want %q", dc.Suite(), suite)
				}
				derived[purpose] = dc
			}
			if bytes.Equal(derived["link layer crypt"].outKey, derived["other purpose"].outKey) {
				t.Fatal("derived sessions for different purposes have the same keys")
			}

			client.InitCleanup()
			_, err = client.DeriveSessionFromKX(true, "late purpose")
			if err == nil {
				t.Fatal("derived a session after InitCleanup")
			}
			if !client.IsSetUp() {
				t.Fatal("InitCleanup removed the session keys")
			}
		})
	}
}

// TestSessionKeyDerivation pins the session keys derived from the key maker of
// a key exchange of LiteV1 or SolidV1, from a fixed key maker, so that a
// change of the key contexts or parties, which would break the encryption
// between releases, fails.
func TestSessionKeyDerivation(t *testing.T) {
	t.Parallel()

	suite, _ := m.GetSuite(solidV1)
	keyMaker, err := crop.NewKeyMaker(suite.KeyMakerType(), bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	s := NewEncryptionSession()
	s.kxKeyMaker = keyMaker
	err = s.initFinalize(false, kxSetupContext)
	if err != nil {
		t.Fatal(err)
	}

	const (
		wantServer = "c4aac83f23bd2aaae67bb522e16617ee95d5abaae1fa1f9fcf2d88317e3ab951"
		wantClient = "54d765a1bfe23ed0406641183407ee06bf9de56f4f4f2cd59162654ebc82525b"
	)
	if got := hex.EncodeToString(s.outKey); got != wantServer {
		t.Errorf("server key %s, want %s", got, wantServer)
	}
	if got := hex.EncodeToString(s.inKey); got != wantClient {
		t.Errorf("client key %s, want %s", got, wantClient)
	}
}

// TestLegacyKeyDerivation pins the session keys of the legacy suite's key
// exchange, from fixed X25519 keys, as routers from before suites derive them:
// BLAKE3's key derivation of the shared secret under "mycoria key exch -
// initial setup", whose first 32 bytes encrypt the server's frames and the
// last 32 the client's. A change would break the encryption with them.
func TestLegacyKeyDerivation(t *testing.T) {
	t.Parallel()

	clientKey, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{0x11}, 32))
	if err != nil {
		t.Fatal(err)
	}
	serverKey, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{0x22}, 32))
	if err != nil {
		t.Fatal(err)
	}
	s := NewEncryptionSession()
	s.setLegacyKeys(clientKey, serverKey.PublicKey())
	err = s.initFinalize(true, kxSetupContext)
	if err != nil {
		t.Fatal(err)
	}

	const (
		wantServer = "b1204a4aabfd796d7f460a043c8222a1d6263952e3c3e1f50babb3e24aa7ccf2"
		wantClient = "09e309617d86e616af59e1f5d323933c4bcd482cde1595d6c9ec394b115e6400"
	)
	if got := hex.EncodeToString(s.inKey); got != wantServer {
		t.Errorf("server key %s, want %s", got, wantServer)
	}
	if got := hex.EncodeToString(s.outKey); got != wantClient {
		t.Errorf("client key %s, want %s", got, wantClient)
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

					shared := NewEncryptionSession()
					err := runKeyExchange(t, NewEncryptionSession(), shared, first, nil)
					if err != nil {
						t.Fatal(err)
					}
					peer := NewEncryptionSession()
					if role == "client" {
						err = runKeyExchange(t, shared, peer, second, nil)
						if err != nil {
							t.Fatal(err)
						}
						checkSessionKeys(t, shared, peer)
					} else {
						err = runKeyExchange(t, peer, shared, second, nil)
						if err != nil {
							t.Fatal(err)
						}
						checkSessionKeys(t, peer, shared)
					}
					if shared.Suite() != second {
						t.Fatalf("session has suite %q, want %q", shared.Suite(), second)
					}
				})
			}
		}
	}
}

// TestStateOfferSuite checks that a router offers a stored router the suite
// that its identity calls for: the legacy suite to one with an Ed25519
// identity, which may run a release from before suites, and the selected suite
// to one with an identity of another suite; and that it offers the legacy
// suite to a router it has not stored, as that may run such a release too.
func TestStateOfferSuite(t *testing.T) {
	t.Parallel()

	legacy, _, err := m.GeneratePrivacyAddress(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	other := &m.PublicAddress{IP: netip.MustParseAddr("fd00::1"), Type: crop.SolidV1.KeyPairType()}
	s := New(&instanceStub{
		IdentityStub: legacy,
		ConfigStub:   &config.Config{Router: config.Router{Suite: liteV1}},
	}, nil)
	for _, addr := range []*m.PublicAddress{&legacy.PublicAddress, other} {
		err = s.AddRouter(addr, false)
		if err != nil {
			t.Fatal(err)
		}
	}

	tests := []struct {
		name string
		ip   netip.Addr
		want string
	}{
		{name: "Ed25519 identity", ip: legacy.IP, want: m.LegacySuite},
		{name: "identity of another suite", ip: other.IP, want: liteV1},
		{name: "unknown router", ip: netip.MustParseAddr("fd00::2"), want: m.LegacySuite},
	}
	for _, tt := range tests {
		if got := s.OfferSuite(tt.ip); got != tt.want {
			t.Errorf("%s: offers %q, want %q", tt.name, got, tt.want)
		}
	}
}

// TestCrossedKeyExchange checks that a key exchange that a client started
// completes with keys that match its server's, when a server key exchange with
// another client, of any suite, and its InitCleanup come in between, as when
// two routers start a key exchange with each other at the same time: the
// started key exchange keeps its own key, which the server key exchange does
// not touch.
func TestCrossedKeyExchange(t *testing.T) {
	t.Parallel()

	for _, started := range m.SuiteNames() {
		for _, crossing := range m.SuiteNames() {
			t.Run(started+"/crossed by/"+crossing, func(t *testing.T) {
				t.Parallel()

				client := NewEncryptionSession()
				kxKey, kxType, err := client.InitKeyClientStart(started)
				if err != nil {
					t.Fatal(err)
				}
				err = runKeyExchange(t, NewEncryptionSession(), client, crossing, nil)
				if err != nil {
					t.Fatal(err)
				}
				client.InitCleanup()

				server := NewEncryptionSession()
				reply, replyType, err := server.InitKeyServer(kxKey, kxType)
				if err != nil {
					t.Fatal(err)
				}
				err = client.InitKeyClientComplete(reply, replyType)
				if err != nil {
					t.Fatal(err)
				}
				checkSessionKeys(t, client, server)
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

			client, server := NewEncryptionSession(), NewEncryptionSession()
			err := runKeyExchange(t, client, server, suite, nil)
			if err != nil {
				t.Fatal(err)
			}
			server.InitCleanup()
			switch {
			case server.kxKeyMaker != nil || server.kxRouterPrivate != nil || server.kxRemotePublic != nil:
				t.Fatal("InitCleanup left key exchange material")
			case !server.IsSetUp():
				t.Fatal("InitCleanup removed the session keys")
			}
			_, err = server.DeriveSessionFromKX(false, "late purpose")
			if err == nil {
				t.Fatal("derived a session after InitCleanup")
			}
			checkSessionKeys(t, client, server)
		})
	}
}

// TestInitKeyClientCancel checks that a canceled key exchange holds no key and
// does not complete with the server's reply, and that the client can start a
// new one.
func TestInitKeyClientCancel(t *testing.T) {
	t.Parallel()

	for _, suite := range m.SuiteNames() {
		t.Run(suite, func(t *testing.T) {
			t.Parallel()

			client := NewEncryptionSession()
			kxKey, kxType, err := client.InitKeyClientStart(suite)
			if err != nil {
				t.Fatal(err)
			}
			reply, replyType, err := NewEncryptionSession().InitKeyServer(kxKey, kxType)
			if err != nil {
				t.Fatal(err)
			}
			client.InitKeyClientCancel()
			if client.kx != nil || client.kxClientPrivate != nil {
				t.Fatal("canceled key exchange kept its key")
			}
			err = client.InitKeyClientComplete(reply, replyType)
			if err == nil {
				t.Fatal("canceled key exchange completed")
			}
			if client.IsSetUp() {
				t.Fatal("canceled key exchange set up keys")
			}

			err = runKeyExchange(t, client, NewEncryptionSession(), suite, nil)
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

			client := NewEncryptionSession()
			err := runKeyExchange(t, client, NewEncryptionSession(), suite, nil)
			if err != nil {
				t.Fatal(err)
			}
			if client.kx != nil || client.kxClientPrivate != nil || client.kxSuite != "" {
				t.Fatal("completed key exchange kept the started one")
			}
		})
	}
}
