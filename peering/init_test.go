package peering

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/mycoria/crop"
	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/frame"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/state"
	"github.com/mycoria/mycoria/tun"
)

// The names of the suites that the tests use besides m.LegacySuite.
const (
	liteV1  = "LiteV1"
	solidV1 = "SolidV1"
)

// The universe that the tests' routers join.
const (
	testUniverse       = "test"
	testUniverseSecret = "password"
)

var testData = []byte("The quick brown fox jumps over the lazy dog. ")

// TestPeeringInit checks that two routers peer, and that the link encryption
// they set up works both ways. The dialing router offers its suites, and the
// other picks the first of its own preference that is offered: not the
// dialing router's first or last offer, not the first of the default
// preference and not the suite of their Ed25519 identities. The messages go
// in turn both ways on one pair of link sessions.
func TestPeeringInit(t *testing.T) {
	t.Parallel()

	cA := config.MakeTestConfig(config.Store{
		Router: config.Router{
			Universe:         testUniverse,
			UniverseSecret:   testUniverseSecret,
			EncryptionSuites: []string{m.LegacySuite, liteV1, solidV1},
		},
	})
	cB := config.MakeTestConfig(config.Store{
		Router: config.Router{
			Universe:         testUniverse,
			UniverseSecret:   testUniverseSecret,
			EncryptionSuites: []string{liteV1, solidV1, m.LegacySuite},
		},
	})

	instA := getTestInstance(t, cA)
	instB := getTestInstance(t, cB)
	peeringA := New(instA, nil)
	peeringB := New(instB, nil)

	// Initialize connection.
	stateA, msgFromA, err := peeringA.createPeeringRequest(true)
	if err != nil {
		t.Fatal(err)
	}
	stateB, msgFromB, err := peeringB.createPeeringRequest(false)
	if err != nil {
		t.Fatal(err)
	}

	for {
		newMsgFromA, err := stateA.handle(msgFromB)
		if err != nil {
			t.Fatal(err)
		}
		newMsgFromB, err := stateB.handle(msgFromA)
		if err != nil {
			t.Fatal(err)
		}

		msgFromB = newMsgFromB
		msgFromA = newMsgFromA

		if msgFromA == nil && msgFromB == nil {
			break
		}
	}

	// Derive encryption session for link layer.
	linkEncA, err := stateA.finalize()
	if err != nil {
		t.Fatal(err)
	}
	linkEncB, err := stateB.finalize()
	if err != nil {
		t.Fatal(err)
	}
	for _, linkEnc := range []*state.EncryptionSession{linkEncA, linkEncB} {
		if got := linkEnc.Suite(); got != liteV1 {
			t.Fatalf("link encryption uses suite %q, want %s", got, liteV1)
		}
	}

	// Send some messages as test.
	for i := 1; i <= 10; i++ {
		for _, dir := range []struct{ from, to *state.EncryptionSession }{
			{linkEncA, linkEncB},
			{linkEncB, linkEncA},
		} {
			data, err := sealTestLinkFrame(t, dir.from, testData).Unseal(dir.to)
			if err != nil {
				t.Fatalf("%d: %s", i, err)
			}
			if !bytes.Equal(data, testData) {
				t.Fatal("link data does not match")
			}
		}
	}
}

// introducedTestInstances returns the instances of two routers that know each
// other and have matching end-to-end keys, as a hello sets them up.
func introducedTestInstances(t *testing.T) (iA, iB instance) {
	t.Helper()

	iA = getTestInstance(t, config.MakeTestConfig(config.Store{}))
	iB = getTestInstance(t, config.MakeTestConfig(config.Store{}))
	routerA, routerB := iA.Identity().IP, iB.Identity().IP
	err := iA.State().AddRouter(&iB.Identity().PublicAddress, false)
	if err != nil {
		t.Fatal(err)
	}
	err = iB.State().AddRouter(&iA.Identity().PublicAddress, false)
	if err != nil {
		t.Fatal(err)
	}
	client, server := testKeyExchange(t, routerA, routerB, m.DefaultSuite)
	client.InitCleanup()
	server.InitCleanup()
	iA.State().GetSession(routerB).SetEncryptionSession(client)
	iB.State().GetSession(routerA).SetEncryptionSession(server)
	return iA, iB
}

// TestRefusalReason checks that the reason of an error reply is read and
// cleaned as this router logs it: without control and other unprintable
// characters, which could rewrite the log in a terminal, nor backslashes,
// which the colour log handler turns into escapes, and cut to
// maxRefusalReason bytes of valid UTF-8 after that, or "(unprintable)" if
// nothing is left, so that the refusal still reads as one; and that other
// messages, and an error reply without a reason, give none.
func TestRefusalReason(t *testing.T) {
	t.Parallel()

	marshal := func(v any) []byte {
		data, err := cbor.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	// The cut falls inside the last character, which takes two bytes.
	long := strings.Repeat("a", maxRefusalReason-1) + "\u00e9"
	for _, test := range []struct {
		name string
		data []byte
		want string
	}{
		{"error reply", marshal(peeringErr{Err: "already linked"}), "already linked"},
		{"long reason", marshal(peeringErr{Err: long}), strings.Repeat("a", maxRefusalReason-1)},
		{"control characters", marshal(peeringErr{Err: "\x1b[1A\x1b[2Kfake \\x1b\r\nline\u202e"}), "[1A[2Kfake x1bline"},
		{"long reason with control characters", marshal(peeringErr{Err: strings.Repeat("\x1b", 300) + long}), strings.Repeat("a", maxRefusalReason-1)},
		{"only control characters", marshal(peeringErr{Err: "\x1b\n\\"}), "(unprintable)"},
		{"no reason", marshal(peeringErr{}), ""},
		{"peering response", marshal(peeringResponse{Challenge: []byte("challenge")}), ""},
		{"not CBOR", []byte{0xff, 0x00}, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := refusalReason(test.data); got != test.want {
				t.Errorf("got %q, want %q", got, test.want)
			}
		})
	}
}

func getTestInstance(t *testing.T, c *config.Config) instance {
	t.Helper()

	return getTestInstanceOfType(t, c, m.AddressKeyToolID)
}

// getTestInstanceOfType returns a test instance whose identity is of the key
// pair type kpType.
func getTestInstanceOfType(t *testing.T, c *config.Config, kpType crop.KeyPairType) instance {
	t.Helper()

	id, _, err := m.GeneratePrivacyAddressOfType(context.Background(), kpType)
	if err != nil {
		t.Fatal(err)
	}
	instance := &testInstance{
		VersionStub:      "v0.0.0",
		ConfigStub:       c,
		IdentityStub:     id,
		FrameBuilderStub: frame.NewFrameBuilder(),
		RoutingTableStub: m.NewRoutingTable(m.RoutingTableConfig{}),
	}
	stateMgr := state.New(instance, nil)
	instance.StateStub = stateMgr

	// Set margins.
	instance.FrameBuilderStub.SetFrameMargins(FrameOffset, FrameOverhead)

	// Requests are dated up to a millisecond and a half back; wait, so that
	// those of the test are not older than the router's start, before which
	// the replay table refuses signed frames.
	time.Sleep(2 * time.Millisecond)

	return instance
}

type testInstance struct {
	VersionStub      string
	ConfigStub       *config.Config
	IdentityStub     *m.Address
	StateStub        *state.State
	TunDeviceStub    *tun.Device
	FrameBuilderStub *frame.Builder
	RoutingTableStub *m.RoutingTable
}

var _ instance = &testInstance{}

// Version returns the version.
func (stub *testInstance) Version() string {
	return stub.VersionStub
}

// Config returns the config.
func (stub *testInstance) Config() *config.Config {
	return stub.ConfigStub
}

// Identity returns the identity.
func (stub *testInstance) Identity() *m.Address {
	return stub.IdentityStub
}

// State returns the state manager.
func (stub *testInstance) State() *state.State {
	return stub.StateStub
}

// TunDevice returns the tun device.
func (stub *testInstance) TunDevice() *tun.Device {
	return stub.TunDeviceStub
}

// FrameBuilder returns the frame builder.
func (stub *testInstance) FrameBuilder() *frame.Builder {
	return stub.FrameBuilderStub
}

// RoutingTable returns the routing table.
func (stub *testInstance) RoutingTable() *m.RoutingTable {
	return stub.RoutingTableStub
}

// TestPeeringRefusesIdentitySuite checks that a router whose config accepts
// identities of some suites only refuses to peer with a router whose identity
// is of another suite, so that such a router does not get into its table or
// a link; and that the refused router does not get in through the handshake
// either way round.
func TestPeeringRefusesIdentitySuite(t *testing.T) {
	t.Parallel()

	for _, refusingDials := range []bool{true, false} {
		refusing := New(getTestInstance(t, config.MakeTestConfig(config.Store{
			Router: config.Router{Universe: testUniverse, UniverseSecret: testUniverseSecret, IdentitySuites: []string{solidV1}},
		})), nil)
		other := New(getTestInstance(t, config.MakeTestConfig(config.Store{
			Router: config.Router{Universe: testUniverse, UniverseSecret: testUniverseSecret},
		})), nil)

		stateR, msgFromR, err := refusing.createPeeringRequest(refusingDials)
		if err != nil {
			t.Fatal(err)
		}
		stateO, msgFromO, err := other.createPeeringRequest(!refusingDials)
		if err != nil {
			t.Fatal(err)
		}
		var refused error
		for refused == nil && (msgFromR != nil || msgFromO != nil) {
			var newMsgFromR, newMsgFromO frame.Frame
			newMsgFromR, refused = stateR.handle(msgFromO)
			if refused != nil {
				break
			}
			newMsgFromO, err = stateO.handle(msgFromR)
			if err != nil {
				t.Fatalf("refusing dials %v: other router failed first: %v", refusingDials, err)
			}
			msgFromR, msgFromO = newMsgFromR, newMsgFromO
		}
		if !errors.Is(refused, state.ErrIdentityNotAccepted) {
			t.Fatalf("refusing dials %v: got %v, want %v", refusingDials, refused, state.ErrIdentityNotAccepted)
		}
		if refusing.instance.State().GetSession(other.instance.Identity().IP) != nil {
			t.Fatalf("refusing dials %v: refused router got into the table", refusingDials)
		}
	}
}

// TestPeeringRequestFromRefusedIdentity checks that a peering request from a
// router whose identity is of a suite that the config does not accept is
// refused before its address is verified, also an address that does not
// verify, so that a request of a refused type costs no verification; and
// that the refusal of an unknown key pair type, which the sender chooses,
// does not name it, so that the sender cannot put text of its choice into
// the router's logs and its refusal.
func TestPeeringRequestFromRefusedIdentity(t *testing.T) {
	t.Parallel()

	unknown := crop.KeyPairType(strings.Repeat("A", 1000))
	for _, test := range []struct {
		name   string
		kpType crop.KeyPairType
	}{
		{name: "address does not verify"},
		{name: "unknown key pair type", kpType: unknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			sender := New(getTestInstance(t, config.MakeTestConfig(config.Store{
				Router: config.Router{Universe: testUniverse, UniverseSecret: testUniverseSecret},
			})), nil)
			inst := sender.instance.(*testInstance) //nolint:forcetypeassert // The test instance.
			id := *inst.IdentityStub
			id.PublicKey = slices.Clone(id.PublicKey)
			id.PublicKey[0] ^= 1
			if test.kpType != "" {
				id.Type = test.kpType
			}
			inst.IdentityStub = &id
			receiver := New(getTestInstance(t, config.MakeTestConfig(config.Store{
				Router: config.Router{Universe: testUniverse, UniverseSecret: testUniverseSecret, IdentitySuites: []string{solidV1}},
			})), nil)

			_, request, err := sender.createPeeringRequest(true)
			if err != nil {
				t.Fatal(err)
			}
			stateR, _, err := receiver.createPeeringRequest(false)
			if err != nil {
				t.Fatal(err)
			}
			_, err = stateR.handle(request)
			if !errors.Is(err, state.ErrIdentityNotAccepted) {
				t.Fatalf("got %v, want %v", err, state.ErrIdentityNotAccepted)
			}
			if strings.Contains(err.Error(), string(unknown)) {
				t.Fatal("refusal names an unknown key pair type")
			}
			if receiver.instance.State().GetSession(id.IP) != nil {
				t.Fatal("refused router got into the table")
			}
		})
	}
}

// TestPeeringResponseKnownAnswer pins the encoding of a peering response, with
// the dialing router's offer of a key exchange per suite in its order of
// preference, so that a change of the format, which routers must agree on,
// fails here.
func TestPeeringResponseKnownAnswer(t *testing.T) {
	t.Parallel()

	const want = "a261634109636b787382a2617467536f6c69645631616b420102a2617469436c61737369635631616b4103"
	response := peeringResponse{
		Challenge:    []byte{9},
		KeyExchanges: []state.KeyShare{{Type: solidV1, Key: []byte{1, 2}}, {Type: m.LegacySuite, Key: []byte{3}}},
	}
	got, err := cbor.Marshal(&response)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(got) != want {
		t.Fatalf("encoded %x, want %s", got, want)
	}
	data, _ := hex.DecodeString(want)
	var decoded peeringResponse
	err = cbor.Unmarshal(data, &decoded)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(decoded, response) {
		t.Fatalf("decoded %+v, want %+v", decoded, response)
	}
}

// TestPeeringRequestWithBadSignature checks that a peering request with a
// valid address but a signature that fails is refused, from a router that the
// receiver knows, whose session it leaves alone, such as its TUN MTU, and from
// one that it does not, which it leaves out of the table, as any node can make
// up such a request from the router's public address.
func TestPeeringRequestWithBadSignature(t *testing.T) {
	t.Parallel()

	for _, known := range []bool{true, false} {
		t.Run(fmt.Sprintf("known %v", known), func(t *testing.T) {
			t.Parallel()

			newPeering := func() *Peering {
				return New(getTestInstance(t, config.MakeTestConfig(config.Store{
					Router: config.Router{Universe: testUniverse, UniverseSecret: testUniverseSecret},
				})), nil)
			}
			sender, receiver := newPeering(), newPeering()
			if known {
				err := receiver.instance.State().AddRouter(&sender.instance.Identity().PublicAddress, false)
				if err != nil {
					t.Fatal(err)
				}
			}
			_, request, err := sender.createPeeringRequest(true)
			if err != nil {
				t.Fatal(err)
			}
			stateR, _, err := receiver.createPeeringRequest(false)
			if err != nil {
				t.Fatal(err)
			}
			request.Signature()[0] ^= 1

			_, err = stateR.handle(request)
			if err == nil {
				t.Fatal("peering request with a bad signature taken")
			}
			session := receiver.instance.State().GetSession(sender.instance.Identity().IP)
			switch {
			case !known && session != nil:
				t.Fatal("router of a request with a bad signature got into the table")
			case known && session == nil:
				t.Fatal("known router left the table")
			case known && session.TunMTU() != 0:
				t.Fatalf("request with a bad signature set the TUN MTU to %d", session.TunMTU())
			}
		})
	}
}

// TestPeeringSetsTunMTUAtStep2 checks that a router's session gets the TUN MTU
// of its peering request only with the response at step 2, which the router
// signs for this handshake: anyone can replay a request that the router sent
// before, which would otherwise set the MTU that the router had then.
func TestPeeringSetsTunMTUAtStep2(t *testing.T) {
	t.Parallel()

	iA, iB := getTestInstance(t, config.MakeTestConfig(config.Store{})), getTestInstance(t, config.MakeTestConfig(config.Store{}))
	a, requestA, err := New(iA, nil).createPeeringRequest(true)
	if err != nil {
		t.Fatal(err)
	}
	b, requestB, err := New(iB, nil).createPeeringRequest(false)
	if err != nil {
		t.Fatal(err)
	}
	responseA, err := a.handle(requestB)
	if err != nil {
		t.Fatal(err)
	}
	_, err = b.handle(requestA)
	if err != nil {
		t.Fatal(err)
	}
	session := iB.State().GetSession(iA.Identity().IP)
	if got := session.TunMTU(); got != 0 {
		t.Fatalf("request set the TUN MTU to %d", got)
	}
	_, err = b.handle(responseA)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := session.TunMTU(), iA.Config().TunMTU(); got != want {
		t.Fatalf("TUN MTU %d after the response, want %d", got, want)
	}
}

// TestPeeringRequestHoldsRouter checks that a router whose peering request
// passed is held in a full router table for the rest of the setup, so that a
// newcomer, which may evict a router that only the replay hold of a signed
// frame keeps, does not evict it and so fail the handshake.
func TestPeeringRequestHoldsRouter(t *testing.T) {
	t.Parallel()

	sender := New(getTestInstance(t, config.MakeTestConfig(config.Store{})), nil)
	receiver := New(getTestInstance(t, config.MakeTestConfig(config.Store{
		Router: config.Router{NetworkSize: 1},
	})), nil)
	_, request, err := sender.createPeeringRequest(true)
	if err != nil {
		t.Fatal(err)
	}
	stateR, _, err := receiver.createPeeringRequest(false)
	if err != nil {
		t.Fatal(err)
	}
	_, err = stateR.handle(request)
	if err != nil {
		t.Fatal(err)
	}

	newcomer, _, err := m.GeneratePrivacyAddress(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	err = receiver.instance.State().AddRouter(&newcomer.PublicAddress, false)
	if !errors.Is(err, state.ErrTableFull) {
		t.Fatalf("newcomer: got %v, want %v", err, state.ErrTableFull)
	}
	if receiver.instance.State().GetSession(sender.instance.Identity().IP) == nil {
		t.Fatal("evicted the router of the setup in progress")
	}
}

// TestPeeringRequestRecordsNoTime checks that step 1 of the handshake takes a
// peering request without recording its signed time as the router's latest,
// for a router that the receiver knows and for a new one: anyone can relay a
// router's request that it sent elsewhere, which would otherwise make the
// receiver refuse the router's frames dated before it, as those that are on
// their way. The response at step 2, which the router signs for this
// handshake, records its time.
func TestPeeringRequestRecordsNoTime(t *testing.T) {
	t.Parallel()

	for _, known := range []bool{true, false} {
		t.Run(fmt.Sprintf("known %v", known), func(t *testing.T) {
			t.Parallel()

			sender := New(getTestInstance(t, config.MakeTestConfig(config.Store{})), nil)
			receiver := New(getTestInstance(t, config.MakeTestConfig(config.Store{})), nil)
			senderIP := sender.instance.Identity().IP
			if known {
				err := receiver.instance.State().AddRouter(&sender.instance.Identity().PublicAddress, false)
				if err != nil {
					t.Fatal(err)
				}
			}
			_, request, err := sender.createPeeringRequest(true)
			if err != nil {
				t.Fatal(err)
			}
			stateR, _, err := receiver.createPeeringRequest(false)
			if err != nil {
				t.Fatal(err)
			}
			// handle turns the request into the response.
			requestTime := request.SequenceTime()
			_, err = stateR.handle(request)
			if err != nil {
				t.Fatal(err)
			}

			if latest := receiver.instance.State().ReplayInfo(senderIP).Latest; !latest.Before(requestTime) {
				t.Errorf("step 1 recorded %v as the router's latest time, request dated %v", latest, requestTime)
			}
		})
	}
}

// TestHandshakeRecordsTime checks that the server records the signed time of
// the client's response and of its ack as the router's latest, so that it
// refuses a replay of either. The steps run in order on one handshake.
func TestHandshakeRecordsTime(t *testing.T) {
	t.Parallel()

	iClient, iServer := introducedTestInstances(t)
	client, requestClient, err := New(iClient, nil).createPeeringRequest(true)
	if err != nil {
		t.Fatal(err)
	}
	server, requestServer, err := New(iServer, nil).createPeeringRequest(false)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.handle(requestServer)
	if err != nil {
		t.Fatal(err)
	}
	responseServer, err := server.handle(requestClient)
	if err != nil {
		t.Fatal(err)
	}
	checkRecorded := func(name string, signed time.Time) {
		t.Helper()
		if latest := iServer.State().ReplayInfo(iClient.Identity().IP).Latest; !latest.Equal(signed) {
			t.Errorf("latest time of the client after its %s is %v, want %v", name, latest, signed)
		}
	}

	signed := response.SequenceTime()
	_, err = server.handle(response)
	if err != nil {
		t.Fatal(err)
	}
	checkRecorded("response", signed)

	ack, err := client.handle(responseServer)
	if err != nil {
		t.Fatal(err)
	}
	signed = ack.SequenceTime()
	_, err = server.handle(ack)
	if err != nil {
		t.Fatal(err)
	}
	checkRecorded("ack", signed)
}

// TestForeignPeeringFramesRecordNoTime checks that steps 2 and 3 of the
// handshake refuse a frame that the other router signed for another router,
// without recording its signed time as the router's latest: anyone who dials
// both routers can relay one, which would otherwise make this router refuse
// the other's frames dated before it, as those on their way.
func TestForeignPeeringFramesRecordNoTime(t *testing.T) {
	t.Parallel()

	for _, step := range []int{2, 3} {
		t.Run(fmt.Sprintf("step %d", step), func(t *testing.T) {
			t.Parallel()

			iA, iB := introducedTestInstances(t)
			third := getTestInstance(t, config.MakeTestConfig(config.Store{}))
			a, _, err := New(iA, nil).createPeeringRequest(true)
			if err != nil {
				t.Fatal(err)
			}
			b, requestB, err := New(iB, nil).createPeeringRequest(false)
			if err != nil {
				t.Fatal(err)
			}
			responseA, err := a.handle(requestB)
			if err != nil {
				t.Fatal(err)
			}
			_, requestA, err := New(iA, nil).createPeeringRequest(true)
			if err != nil {
				t.Fatal(err)
			}
			_, err = b.handle(requestA)
			if err != nil {
				t.Fatal(err)
			}
			if step == 3 {
				_, err = b.handle(responseA)
				if err != nil {
					t.Fatal(err)
				}
			}

			// A answers a request of the third router, which hands on the
			// response. Frames to each router are dated on their own, so wait
			// for a later date.
			time.Sleep(5 * time.Millisecond)
			other, _, err := New(iA, nil).createPeeringRequest(false)
			if err != nil {
				t.Fatal(err)
			}
			_, request, err := New(third, nil).createPeeringRequest(false)
			if err != nil {
				t.Fatal(err)
			}
			foreign, err := other.handle(request)
			if err != nil {
				t.Fatal(err)
			}
			foreignTime := foreign.SequenceTime()
			_, err = b.handle(foreign)
			if err == nil {
				t.Fatal("took a frame for another router")
			}
			if latest := iB.State().ReplayInfo(iA.Identity().IP).Latest; !latest.Before(foreignTime) {
				t.Errorf("recorded %v as the router's latest time from a frame for another router, dated %v", latest, foreignTime)
			}
		})
	}
}

// TestResponseOfSameSideChangesNothing checks that a router refuses the response
// of a router that is on the same side of the handshake, both servers or both
// clients, without recording its signed time as the router's latest or
// reserving the router, although the response echoes this router's challenge: a
// node that dialled both routers, or that both dialled, can relay one, which
// would otherwise make this router refuse the other's frames on their way.
func TestResponseOfSameSideChangesNothing(t *testing.T) {
	t.Parallel()

	for name, client := range map[string]bool{"servers": false, "clients": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			iA, iB := introducedTestInstances(t)
			a, requestA, err := New(iA, nil).createPeeringRequest(client)
			if err != nil {
				t.Fatal(err)
			}
			b, requestB, err := New(iB, nil).createPeeringRequest(client)
			if err != nil {
				t.Fatal(err)
			}
			_, err = b.handle(requestA)
			if err != nil {
				t.Fatal(err)
			}
			responseA, err := a.handle(requestB)
			if err != nil {
				t.Fatal(err)
			}
			signed := responseA.SequenceTime()
			_, err = b.handle(responseA)
			if err == nil {
				t.Fatal("took the response of a router on the same side")
			}
			if latest := iB.State().ReplayInfo(iA.Identity().IP).Latest; !latest.Before(signed) {
				t.Errorf("recorded %v as the router's latest time from a refused response dated %v", latest, signed)
			}
			if b.reserved.IsValid() {
				t.Error("reserved the router for a refused response")
			}
		})
	}
}

// TestClientRecordsNoTimeOfResponseAsAck checks that the client of a handshake
// refuses a response that the server signed for it in another handshake when it
// waits for the server's ack, without recording its signed time as the router's
// latest: anyone who dials the server and relays a request of the client gets
// one, which would otherwise make the client refuse the ack on its way.
func TestClientRecordsNoTimeOfResponseAsAck(t *testing.T) {
	t.Parallel()

	iClient, iServer := introducedTestInstances(t)
	client, requestClient, err := New(iClient, nil).createPeeringRequest(true)
	if err != nil {
		t.Fatal(err)
	}
	server, requestServer, err := New(iServer, nil).createPeeringRequest(false)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.handle(requestServer)
	if err != nil {
		t.Fatal(err)
	}
	response, err := server.handle(requestClient)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.handle(response)
	if err != nil {
		t.Fatal(err)
	}

	other, _, err := New(iServer, nil).createPeeringRequest(false)
	if err != nil {
		t.Fatal(err)
	}
	_, relayed, err := New(iClient, nil).createPeeringRequest(false)
	if err != nil {
		t.Fatal(err)
	}
	passedOff, err := other.handle(relayed)
	if err != nil {
		t.Fatal(err)
	}
	signed := passedOff.SequenceTime()
	_, err = client.handle(passedOff)
	if err == nil {
		t.Fatal("client took a response as the server's ack")
	}
	if latest := iClient.State().ReplayInfo(iServer.Identity().IP).Latest; !latest.Before(signed) {
		t.Errorf("recorded %v as the router's latest time from a response dated %v", latest, signed)
	}
}

// TestOldPeeringRequestAddsNoRouter checks that a peering request from a
// router that the receiver does not know, dated more than the allowed skew
// before or after its clock, is refused for its time and leaves the router out
// of the table, so that a replay of an old request of the router, which any
// node that kept one can send, does not add it.
func TestOldPeeringRequestAddsNoRouter(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name   string
		offset time.Duration
		want   error
	}{
		{"old", -16 * time.Minute, state.ErrTooOldFrame},
		{"ahead", 16 * time.Minute, state.ErrTooNewFrame},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			newPeering := func() *Peering {
				return New(getTestInstance(t, config.MakeTestConfig(config.Store{
					Router: config.Router{Universe: testUniverse, UniverseSecret: testUniverseSecret},
				})), nil)
			}
			sender, receiver := newPeering(), newPeering()
			_, request, err := sender.createPeeringRequest(true)
			if err != nil {
				t.Fatal(err)
			}
			stateR, _, err := receiver.createPeeringRequest(false)
			if err != nil {
				t.Fatal(err)
			}
			// Make the request again, signed at another time.
			old, err := frame.NewFrameBuilder().NewFrameV2(
				request.SrcIP(), request.DstIP(), request.MessageType(), nil, bytes.Clone(request.MessageData()), nil,
			)
			if err != nil {
				t.Fatal(err)
			}
			old.SetTTL(1)
			old.SetSequenceTime(time.Now().Add(test.offset))
			err = old.Sign(sender.instance.Identity().KeyPair)
			if err != nil {
				t.Fatal(err)
			}

			_, err = stateR.handle(old)
			if !errors.Is(err, test.want) {
				t.Fatalf("got %v, want %v", err, test.want)
			}
			if receiver.instance.State().GetSession(sender.instance.Identity().IP) != nil {
				t.Fatal("router of a request outside the time window got into the table")
			}
		})
	}
}

// TestPeeringWithPostQuantumIdentities checks that routers with identities of
// the ClassicV1 and the LiteV1 key pair type peer with each other, whichever
// dials, and take each other into their tables with the key pair type of the
// other's identity, so that routers with post-quantum identities can peer
// with every router.
func TestPeeringWithPostQuantumIdentities(t *testing.T) {
	t.Parallel()

	classic, lite := m.AddressKeyToolID, crop.KeyPairTypeMLDSA65Ed25519
	for _, tt := range []struct {
		name   string
		dialer crop.KeyPairType
		other  crop.KeyPairType
	}{
		{name: "LiteV1 dials ClassicV1", dialer: lite, other: classic},
		{name: "ClassicV1 dials LiteV1", dialer: classic, other: lite},
		{name: "LiteV1 dials LiteV1", dialer: lite, other: lite},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			newPeering := func(kpType crop.KeyPairType) *Peering {
				return New(getTestInstanceOfType(t, config.MakeTestConfig(config.Store{
					Router: config.Router{Universe: testUniverse, UniverseSecret: testUniverseSecret},
				}), kpType), nil)
			}
			dialer, other := newPeering(tt.dialer), newPeering(tt.other)
			stateD, msgFromD, err := dialer.createPeeringRequest(true)
			if err != nil {
				t.Fatal(err)
			}
			stateO, msgFromO, err := other.createPeeringRequest(false)
			if err != nil {
				t.Fatal(err)
			}
			for msgFromD != nil || msgFromO != nil {
				newMsgFromD, err := stateD.handle(msgFromO)
				if err != nil {
					t.Fatal(err)
				}
				newMsgFromO, err := stateO.handle(msgFromD)
				if err != nil {
					t.Fatal(err)
				}
				msgFromD, msgFromO = newMsgFromD, newMsgFromO
			}
			for _, s := range []*peeringRequestState{stateD, stateO} {
				_, err := s.finalize()
				if err != nil {
					t.Fatal(err)
				}
			}

			for _, pair := range []struct {
				name         string
				router, peer *Peering
			}{{"dialer", dialer, other}, {"other", other, dialer}} {
				t.Run(pair.name, func(t *testing.T) {
					t.Parallel()

					peer := pair.peer.instance.Identity()
					session := pair.router.instance.State().GetSession(peer.IP)
					if session == nil {
						t.Fatalf("%s not in the table", peer.Type)
					}
					if session.Address().Type != peer.Type {
						t.Fatalf("peer taken with key type %s, want %s", session.Address().Type, peer.Type)
					}
				})
			}
		})
	}
}
