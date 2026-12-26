package peering

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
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

	runHandshake(t, stateA, stateB, msgFromA, msgFromB)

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

// runHandshake has a and b handle each other's frames, from their requests on,
// until neither has a frame to send.
func runHandshake(t *testing.T, a, b *peeringRequestState, fromA, fromB frame.Frame) {
	t.Helper()

	for fromA != nil || fromB != nil {
		var nextFromA, nextFromB frame.Frame
		var err error
		if fromB != nil {
			nextFromA, err = a.handle(fromB)
			if err != nil {
				t.Fatal(err)
			}
		}
		if fromA != nil {
			nextFromB, err = b.handle(fromA)
			if err != nil {
				t.Fatal(err)
			}
		}
		fromA, fromB = nextFromA, nextFromB
	}
}

// TestServerInstallsKeysAtStep3 checks that the server of a handshake with a
// router that it has end-to-end keys with keeps them through step 2, where it
// completes the key exchange, and replaces them only at step 3, once the
// client's ack showed that the client completed it too, which the client sends
// only after that: a handshake that fails before, as when the client refuses
// the server's response for a handshake that crossed this one, or a relay
// drops the server's ack, would otherwise leave the two routers on different
// keys until those fail. After step 3, frames that either router seals open at
// the other.
func TestServerInstallsKeysAtStep3(t *testing.T) {
	t.Parallel()

	iA, iB := introducedTestInstances(t)
	oldCiphers := sessionCiphers(iB, iA.Identity().IP)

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
	responseB, err := b.handle(requestA)
	if err != nil {
		t.Fatal(err)
	}
	early, err := a.handle(responseB)
	if err != nil {
		t.Fatal(err)
	}
	if early != nil {
		t.Fatal("client sent an ack before it completed the key exchange")
	}
	ackB, err := b.handle(responseA)
	if err != nil {
		t.Fatal(err)
	}
	ackA, err := a.handle(ackB)
	if err != nil {
		t.Fatal(err)
	}
	if ackA == nil {
		t.Fatal("client sent no ack")
	}
	if sessionCiphers(iB, iA.Identity().IP) != oldCiphers {
		t.Fatal("server replaced its keys before the client's ack")
	}
	_, err = b.handle(ackA)
	if err != nil {
		t.Fatal(err)
	}
	if ciphers := sessionCiphers(iB, iA.Identity().IP); ciphers[0] == oldCiphers[0] || ciphers[1] == oldCiphers[1] {
		t.Fatal("server kept its old keys after step 3")
	}
	for _, st := range []*peeringRequestState{a, b} {
		_, err = st.finalize()
		if err != nil {
			t.Fatal(err)
		}
	}

	checkFramesOpen(t, iA, iB)
}

// TestServerKeepsKeysWhenClientGivesUp checks that a handshake that the client
// gives up after the server's step 2, as when it refuses the server's response
// for a handshake that crossed this one, leaves both routers on the keys that
// they had, so that their frames still open at each other.
func TestServerKeepsKeysWhenClientGivesUp(t *testing.T) {
	t.Parallel()

	iA, iB := introducedTestInstances(t)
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
	_, err = b.handle(responseA)
	if err != nil {
		t.Fatal(err)
	}
	// The client gives up before its step 2; the server's handshake then
	// fails at its step 3.
	a.cancelKeyExchange()
	b.cancelKeyExchange()
	checkFramesOpen(t, iA, iB)
}

// TestServerRefusesOtherFramesAsAck checks that the server of a handshake does
// not take another frame that the client signed for it in a second handshake,
// dated later, as the client's ack: a response, which anyone who dials the
// client and relays a request of the server gets, or the client's ack as the
// server of a handshake that crosses the first one, which a relay between the
// two gets. Either could otherwise make the server give up the keys that both
// routers have, although the client did not complete the exchange.
func TestServerRefusesOtherFramesAsAck(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"response", "server's ack"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			testServerRefusesAsAck(t, name == "server's ack")
		})
	}
}

// testServerRefusesAsAck runs TestServerRefusesOtherFramesAsAck for the
// client's ack as a server, or else for its response.
func testServerRefusesAsAck(t *testing.T, serverAck bool) {
	t.Helper()

	iA, iB := introducedTestInstances(t)
	oldCiphers := sessionCiphers(iB, iA.Identity().IP)

	// B dials A too: it answers A's request before the other handshake.
	other, requestOther, err := New(iA, nil).createPeeringRequest(false)
	if err != nil {
		t.Fatal(err)
	}
	dialler, relayed, err := New(iB, nil).createPeeringRequest(true)
	if err != nil {
		t.Fatal(err)
	}
	responseB, err := dialler.handle(requestOther)
	if err != nil {
		t.Fatal(err)
	}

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
	_, err = b.handle(responseA)
	if err != nil {
		t.Fatal(err)
	}

	// A answers B's request, and as the server also B's response.
	passedOff, err := other.handle(relayed)
	if err != nil {
		t.Fatal(err)
	}
	if serverAck {
		passedOff, err = other.handle(responseB)
		if err != nil {
			t.Fatal(err)
		}
	}
	_, err = b.handle(passedOff)
	if err == nil {
		t.Error("server took it as the client's ack")
	}
	if sessionCiphers(iB, iA.Identity().IP) != oldCiphers {
		t.Error("server replaced its keys for it")
	}
	for _, handshake := range []*peeringRequestState{a, b, other, dialler} {
		handshake.cancelKeyExchange()
	}
	checkFramesOpen(t, iA, iB)
}

// relayChoice is which of the messages of two handshakes between a client, which
// dials twice, and a server, which takes two connections, a relay between them
// passes on. The numbers are those of the dial or the connection that sent the
// message, from 0.
type relayChoice struct {
	// requestTo is the connection whose request each dial gets.
	requestTo [2]int
	// clientRequestTo is the dial whose request each connection gets.
	clientRequestTo [2]int
	// clientResponseTo is the dial whose response each connection gets. The
	// first connection may get none, -1; it ends before the second goes on.
	clientResponseTo [2]int
	// response and ack are the connections whose response and ack the second
	// dial gets.
	response, ack int
}

// consistent returns whether the second dial and the second connection see the
// same handshake. The server's response is not part of that, as any that echoes
// the client's challenge says the same.
func (c relayChoice) consistent() bool {
	return c.requestTo[1] == 1 && c.clientRequestTo[1] == 1 && c.clientResponseTo[1] == 1 &&
		c.clientRequestTo[c.response] == 1 && c.ack == 1
}

// relayChoices returns every choice of a relay.
func relayChoices() []relayChoice {
	var choices []relayChoice
	for i := range 1 << 6 {
		bit := func(n int) int { return i >> n & 1 }
		for first := -1; first < 2; first++ {
			for second := range 2 {
				choices = append(choices, relayChoice{
					requestTo:        [2]int{bit(0), bit(1)},
					clientRequestTo:  [2]int{bit(2), bit(3)},
					clientResponseTo: [2]int{first, second},
					response:         bit(4),
					ack:              bit(5),
				})
			}
		}
	}
	return choices
}

// TestRelayCannotMixHandshakes checks that a relay that a router dials twice,
// one dial after the other, cannot have the router and a server complete two
// different handshakes, whichever of their messages it passes on: the two link
// only if they saw the same handshake, and the keys that they have after it
// open each other's frames, whether they linked or not. Mixed up, both
// handshakes would succeed with keys that differ, and the relay could stop the
// traffic between the two routers for as long as it is dialled.
func TestRelayCannotMixHandshakes(t *testing.T) {
	t.Parallel()

	// The routers of all choices have the same two identities, as making one
	// costs more than the handshakes, but each choice has its own state.
	idClient, idServer := testIdentity(t, m.AddressKeyToolID), testIdentity(t, m.AddressKeyToolID)
	linked := 0
	for _, choice := range relayChoices() {
		if choice.consistent() {
			linked++
		}
		t.Run(fmt.Sprintf("%+v", choice), func(t *testing.T) {
			t.Parallel()

			iClient, iServer := introducedInstancesOf(t, idClient, idServer)
			testRelayedHandshakes(t, iClient, iServer, choice)
		})
	}
	if linked == 0 {
		t.Error("no choice in which the routers link")
	}
}

// testRelayedHandshakes runs TestRelayCannotMixHandshakes for one choice of the
// relay between the two routers. The relay drops what a router refuses.
func testRelayedHandshakes(t *testing.T, iClient, iServer instance, choice relayChoice) {
	t.Helper()

	pClient, pServer := New(iClient, nil), New(iServer, nil)
	open := func(p *Peering, client bool) (*peeringRequestState, frame.Frame) {
		handshake, request, err := p.createPeeringRequest(client)
		if err != nil {
			t.Fatal(err)
		}
		return handshake, request
	}
	// pass has the handshake handle a copy of the frame, and returns its answer,
	// or none if it refuses the frame.
	pass := func(to *peeringRequestState, f frame.Frame) (frame.Frame, bool) {
		if f == nil {
			return nil, false
		}
		answer, err := to.handle(f.Clone())
		if err != nil {
			return nil, false
		}
		return answer, true
	}
	end := func(handshake *peeringRequestState) {
		handshake.cancelKeyExchange()
		handshake.endHandshake()
	}
	var dials, conns [2]*peeringRequestState
	var clientRequests, requests, clientResponses, responses, acks [2]frame.Frame

	// The server answers on both connections before the handshake of either goes
	// on, as it refuses a second one from then on.
	conns[0], requests[0] = open(pServer, false)
	conns[1], requests[1] = open(pServer, false)
	for i := range dials {
		dials[i], clientRequests[i] = open(pClient, true)
		clientResponses[i], _ = pass(dials[i], requests[choice.requestTo[i]])
		if i == 0 {
			end(dials[i]) // The relay closes it, so that the client dials again.
		}
	}
	for i, conn := range conns {
		responses[i], _ = pass(conn, clientRequests[choice.clientRequestTo[i]])
	}

	client, server := dials[1], conns[1]
	_, clientOn := pass(client, responses[choice.response])
	if choice.clientResponseTo[0] >= 0 {
		acks[0], _ = pass(conns[0], clientResponses[choice.clientResponseTo[0]])
	}
	end(conns[0])
	var serverOn bool
	acks[1], serverOn = pass(server, clientResponses[choice.clientResponseTo[1]])
	var ack frame.Frame
	if clientOn {
		ack, clientOn = pass(client, acks[choice.ack])
	}
	if serverOn {
		_, serverOn = pass(server, ack)
	}

	if serverOn != choice.consistent() {
		t.Errorf("server completed the handshake: %v, want %v", serverOn, choice.consistent())
	}
	if !clientOn {
		end(client)
	}
	if !serverOn {
		end(server)
	}
	if clientOn && serverOn {
		clientLink, err := client.finalize()
		if err != nil {
			t.Fatal(err)
		}
		serverLink, err := server.finalize()
		if err != nil {
			t.Fatal(err)
		}
		_, err = sealTestLinkFrame(t, clientLink, testData).Unseal(serverLink)
		if err != nil {
			t.Errorf("link keys differ: %v", err)
		}
	}
	checkFramesOpen(t, iClient, iServer)
}

// TestRelayCannotMixCrossedHandshakes checks that of two routers that both dial
// a relay, which dials both in turn, neither completes the handshake that it
// dialled once it served the other's: the relay runs both handshakes up to the
// server's ack, closes the server's side of each, and passes the acks on. Each
// ack names the handshake that it belongs to, but completing both would leave
// each router with the keys of another handshake, as each would give up those
// that it shares with the other as server.
func TestRelayCannotMixCrossedHandshakes(t *testing.T) {
	t.Parallel()

	iA, iB := introducedTestInstances(t)
	pA, pB := New(iA, nil), New(iB, nil)
	start := func(p *Peering, client bool) (*peeringRequestState, frame.Frame) {
		handshake, request, err := p.createPeeringRequest(client)
		if err != nil {
			t.Fatal(err)
		}
		return handshake, request
	}
	handle := func(handshake *peeringRequestState, in frame.Frame) frame.Frame {
		answer, err := handshake.handle(in)
		if err != nil {
			t.Fatal(err)
		}
		return answer
	}

	// The two sides of the handshake that A dials, and of the one that B dials.
	// Each router signs its response as client first, so that the other takes
	// both of its responses in the order below.
	clientA, requestClientA := start(pA, true)
	serverB, requestServerB := start(pB, false)
	clientB, requestClientB := start(pB, true)
	serverA, requestServerA := start(pA, false)
	responseClientA := handle(clientA, requestServerB)
	responseClientB := handle(clientB, requestServerA)
	responseServerA := handle(serverA, requestClientB)
	responseServerB := handle(serverB, requestClientA)

	// Both servers send their acks, and then lose their connections.
	ackB := handle(serverB, responseClientA)
	ackA := handle(serverA, responseClientB)
	for _, server := range []*peeringRequestState{serverA, serverB} {
		server.cancelKeyExchange()
		server.endHandshake()
	}

	// Both clients go on, up to the ack.
	handle(clientA, responseServerB)
	handle(clientB, responseServerA)
	_, err := clientA.handle(ackB)
	if err == nil {
		t.Error("router A completed the handshake that it dialled")
	}
	_, err = clientB.handle(ackA)
	if err == nil {
		t.Error("router B completed the handshake that it dialled")
	}
	for _, client := range []*peeringRequestState{clientA, clientB} {
		client.cancelKeyExchange()
		client.endHandshake()
	}
	checkFramesOpen(t, iA, iB)
}

// relayedDial is a handshake between two routers through a relay, which holds
// the messages that are on their way to each side: to side 0, the router that
// dialled, and to side 1, the one that it dialled. A side is nil once its
// connection is closed.
type relayedDial struct {
	sides    [2]*peeringRequestState
	messages [2][]frame.Frame
}

// dialRelayed starts a handshake that the router from dials to the router to.
func dialRelayed(t *testing.T, from, to *Peering) *relayedDial {
	t.Helper()

	// A router dials again only after a while. Its request, which is dated a
	// little before it is made, is refused if it is dated before the router's
	// last message.
	time.Sleep(time.Second)
	d := new(relayedDial)
	for side, p := range []*Peering{from, to} {
		handshake, request, err := p.createPeeringRequest(side == 0)
		if err != nil {
			t.Fatal(err)
		}
		d.sides[side] = handshake
		d.messages[1-side] = append(d.messages[1-side], request)
	}
	return d
}

// deliver has the side handle the next message to it, if there is one, and
// closes its connection if it refuses it or completes the handshake.
func (d *relayedDial) deliver(t *testing.T, side int) {
	t.Helper()

	handshake := d.sides[side]
	if handshake == nil || len(d.messages[side]) == 0 {
		return
	}
	message := d.messages[side][0]
	d.messages[side] = d.messages[side][1:]
	answer, err := handshake.handle(message)
	if err != nil {
		d.close(side)
		return
	}
	if answer != nil {
		d.messages[1-side] = append(d.messages[1-side], answer)
	}
	if handshake.step == 4 {
		_, err = handshake.finalize()
		if err != nil {
			t.Fatal(err)
		}
		handshake.endHandshake()
		d.sides[side] = nil
	}
}

// close closes the connection of the side, before its handshake completed.
func (d *relayedDial) close(side int) {
	d.sides[side].cancelKeyExchange()
	d.sides[side].endHandshake()
	d.sides[side] = nil
}

// TestDroppedAcksKeepKeys checks that a relay that a router dials twice leaves
// it and the server on keys that open each other's frames when it drops the
// client's ack of the first dial and the server's ack of the second: the client
// has the keys of the first dial then, which the server never saw confirmed, and
// must not give up for those of the second.
func TestDroppedAcksKeepKeys(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		iClient, iServer := introducedTestInstances(t)
		pClient, pServer := New(iClient, nil), New(iServer, nil)

		first := dialRelayed(t, pClient, pServer)
		for _, side := range []int{0, 1, 0, 1, 0} {
			first.deliver(t, side)
		}
		if first.sides[0] != nil || len(first.messages[1]) != 1 {
			t.Fatal("client did not complete the first handshake")
		}
		first.close(1)

		second := dialRelayed(t, pClient, pServer)
		for _, side := range []int{0, 1, 0, 1} {
			second.deliver(t, side)
		}
		if second.sides[0] == nil || len(second.messages[0]) != 1 {
			t.Fatal("server did not send its ack in the second handshake")
		}
		second.close(0)
		second.close(1)

		checkFramesOpen(t, iClient, iServer)
	})
}

// TestHeldResponseKeepsKeys checks that a relay leaves two routers on keys that
// open each other's frames when it holds back a client's response, and passes it
// on only after the client completed a later dial, whose ack it dropped: the
// response names the keys that the client had before that, so the server must
// refuse it as older than the last one, and keep the keys that the client has.
func TestHeldResponseKeepsKeys(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		iClient, iServer := introducedTestInstances(t)
		pClient, pServer := New(iClient, nil), New(iServer, nil)

		first := dialRelayed(t, pClient, pServer)
		first.deliver(t, 0)
		first.deliver(t, 1)
		first.close(0)

		second := dialRelayed(t, pClient, pServer)
		for _, side := range []int{0, 1, 0, 1, 0} {
			second.deliver(t, side)
		}
		if second.sides[0] != nil || len(second.messages[1]) != 1 {
			t.Fatal("client did not complete the second handshake")
		}
		second.close(1)

		if first.sides[1] == nil || len(first.messages[1]) != 1 {
			t.Fatal("client's response in the first handshake is not on its way")
		}
		first.deliver(t, 1)
		if first.sides[1] != nil {
			t.Error("server took a response that is older than the last one")
			first.close(1)
		}

		// The server learns from the client's frame which keys it has.
		_ = passFrame(t, iServer, iClient)
		_ = passFrame(t, iClient, iServer)
		checkFramesOpen(t, iClient, iServer)
	})
}

// TestClientHidesKeys checks that a relay cannot tell from a dialing router's
// responses whether the router has keys with the one whose request the relay
// passes on, and whether they are in use: each response has an ID of the keys
// that no other has, and all have the same size. The steps run in order on one
// pair of routers.
func TestClientHidesKeys(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		iClient, iServer := introducedTestInstances(t)
		pClient, pServer := New(iClient, nil), New(iServer, nil)
		client, server := iClient.Identity().IP, iServer.Identity().IP

		size := 0
		seen := make(map[string]bool)
		for _, step := range []struct {
			name    string
			prepare func()
		}{
			{"unused keys", func() {}},
			{"used keys", func() { checkFramesOpen(t, iClient, iServer) }},
			{"no keys", func() {
				iClient.State().GetSession(server).SetEncryptionSession(state.NewEncryptionSession(client, server))
			}},
		} {
			step.prepare()
			for range 2 {
				d := dialRelayed(t, pClient, pServer)
				d.deliver(t, 0)
				message := d.messages[1][1].MessageData()
				var response peeringResponse
				err := cbor.Unmarshal(message, &response)
				if err != nil {
					t.Fatal(err)
				}
				if len(response.KeysID) != 16 || seen[string(response.KeysID)] {
					t.Errorf("%s: response has the ID %x, want 16 bytes that no other has", step.name, response.KeysID)
				}
				seen[string(response.KeysID)] = true
				if size == 0 {
					size = len(message)
				}
				if len(message) != size {
					t.Errorf("%s: response has %d bytes, others %d", step.name, len(message), size)
				}
				d.close(0)
				d.close(1)
			}
		}
	})
}

// TestServerTakesAnyKeysID checks that a handshake succeeds, with an ack of the
// same size, whatever the client sends as the ID of its keys: none, as a client
// of v0.6.0, which it links with, or one that matches no keys, whatever its size.
// An error or another answer would tell the client or a relay about the server's
// keys, and cut off routers of v0.6.0.
func TestServerTakesAnyKeysID(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		iClient, iServer := introducedTestInstances(t)
		pClient, pServer := New(iClient, nil), New(iServer, nil)
		size := 0
		for _, id := range [][]byte{nil, {1}, make([]byte, 16), make([]byte, 17), make([]byte, 5000)} {
			d := dialRelayed(t, pClient, pServer)
			d.deliver(t, 0)
			d.deliver(t, 1)

			// Send the client's response again, with the other ID.
			var response peeringResponse
			err := cbor.Unmarshal(d.messages[1][0].MessageData(), &response)
			if err != nil {
				t.Fatal(err)
			}
			response.KeysID = id
			message, err := cbor.Marshal(&response)
			if err != nil {
				t.Fatal(err)
			}
			client, server := iClient.Identity().IP, iServer.Identity().IP
			f, err := iClient.FrameBuilder().NewFrameV2(client, server, frame.RouterPing, nil, message, nil)
			if err != nil {
				t.Fatal(err)
			}
			err = f.Seal(iClient.State().GetSession(server))
			if err != nil {
				t.Fatal(err)
			}
			d.messages[1][0] = f

			d.deliver(t, 0)
			d.deliver(t, 1)
			if len(d.messages[0]) != 1 {
				t.Fatalf("server refused a response with an ID of %d bytes", len(id))
			}
			ack := len(d.messages[0][0].MessageData())
			if size == 0 {
				size = ack
			}
			if ack != size {
				t.Errorf("ack for an ID of %d bytes has %d bytes, others %d", len(id), ack, size)
			}
			d.deliver(t, 0)
			d.deliver(t, 1)
			if d.sides[0] != nil || d.sides[1] != nil {
				t.Fatalf("handshake with an ID of %d bytes did not complete", len(id))
			}
			checkFramesOpen(t, iClient, iServer)
		}
	})
}

// TestRelayKeepsKeys checks that a relay that one router or both dial again and
// again leaves the two on keys that open each other's frames, at the latest
// after one frame each way, when it closes either side of a dial at any time,
// also instead of passing on its next message, and holds back messages until
// after later dials. Its choices are random, from fixed seeds.
func TestRelayKeepsKeys(t *testing.T) {
	t.Parallel()

	// As in TestRelayCannotMixHandshakes, the identities are the same for all.
	idA, idB := testIdentity(t, m.AddressKeyToolID), testIdentity(t, m.AddressKeyToolID)
	for seed := range int64(300) {
		t.Run(strconv.FormatInt(seed, 10), func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				iA, iB := introducedInstancesOf(t, idA, idB)
				rng := rand.New(rand.NewSource(seed)) //nolint:gosec // Not for secrets: the seed makes the run repeatable.
				testRelayKeepsKeys(t, rng, iA, iB)
			})
		})
	}
}

// testRelayKeepsKeys runs TestRelayKeepsKeys with the choices of rng.
func testRelayKeepsKeys(t *testing.T, rng *rand.Rand, iA, iB instance) {
	t.Helper()

	// The frames of the two that are on their way: they arrive in any order,
	// long after they were sealed, or never.
	ends := []instance{iA, iB}
	type sentFrame struct {
		from int
		f    frame.Frame
	}
	var sent []sentFrame

	// In half of the runs, both routers dial, and in half, the two also send
	// each other frames meanwhile. A router dials another one only once at a
	// time, but the relay may keep the other side of an earlier dial open, and
	// the messages to it.
	dialers, traffic := 1+rng.Intn(2), rng.Intn(2) == 1
	routers := []*Peering{New(iA, nil), New(iB, nil)}
	var dials []*relayedDial
	var last [2]*relayedDial
	for left := 2 + rng.Intn(5); left > 0 || len(dials) > 0; {
		if traffic && rng.Intn(8) == 0 {
			from := rng.Intn(2)
			sent = append(sent, sentFrame{from, sealFrame(t, ends[from], ends[1-from])})
		}
		if len(sent) > 0 && rng.Intn(8) == 0 {
			next := rng.Intn(len(sent))
			from := sent[next].from
			_ = openFrame(sent[next].f, ends[from], ends[1-from])
			sent = slices.Delete(sent, next, next+1)
		}

		dialer := rng.Intn(dialers)
		if left > 0 && (last[dialer] == nil || last[dialer].sides[0] == nil) {
			last[dialer] = dialRelayed(t, routers[dialer], routers[1-dialer])
			dials = append(dials, last[dialer])
			left--
		}

		// The relay passes on a message, or closes the connection instead. It
		// mostly does that to acks: only then can one side complete the
		// handshake without the other.
		next, side := rng.Intn(len(dials)), rng.Intn(2)
		d := dials[next]
		if d.sides[side] != nil {
			closed := 5 // Percent.
			if d.sides[side].step == 3 {
				closed = 40
			}
			if rng.Intn(100) < closed {
				d.close(side)
			} else {
				d.deliver(t, side)
			}
		}
		if d.sides[0] == nil && d.sides[1] == nil {
			dials = slices.Delete(dials, next, next+1)
		}
	}

	// Either router may send first, with keys that the other did not see
	// confirmed, or that it gave up.
	first := rng.Intn(2)
	_ = passFrame(t, ends[first], ends[1-first])
	_ = passFrame(t, ends[1-first], ends[first])
	checkFramesOpen(t, iA, iB)
}

// TestServerTakesEarlyAck checks that a handshake with a client of v0.6.0, which
// sends its ack before the server's ack arrives, ends with keys that both
// routers share, so that routers of both releases link. TODO(peering): drop
// this test — waits on routers of v0.6.0 being gone from the network.
func TestServerTakesEarlyAck(t *testing.T) {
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
	responseClient, err := client.handle(requestServer)
	if err != nil {
		t.Fatal(err)
	}
	responseServer, err := server.handle(requestClient)
	if err != nil {
		t.Fatal(err)
	}

	// The client answers the server's response with its ack.
	answered := responseServer.Clone()
	_, err = client.handle(responseServer)
	if err != nil {
		t.Fatal(err)
	}
	ackClient, err := client.ackFrame(answered, &peeringAck{})
	if err != nil {
		t.Fatal(err)
	}

	ackServer, err := server.handle(responseClient)
	if err != nil {
		t.Fatal(err)
	}
	_, err = server.handle(ackClient)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.handle(ackServer)
	if err != nil {
		t.Fatal(err)
	}
	for _, handshake := range []*peeringRequestState{client, server} {
		_, err = handshake.finalize()
		if err != nil {
			t.Fatal(err)
		}
	}
	checkFramesOpen(t, iClient, iServer)
}

// TestServerSwitchesKeysWithoutAck checks that a handshake that fails at the
// server's step 3 after the client completed the key exchange, as when a relay
// drops the client's ack, leaves the routers with keys that they share: the
// first frame from the client opens and switches the server to the new keys,
// so that its frames open at the client too, and their traffic goes on.
func TestServerSwitchesKeysWithoutAck(t *testing.T) {
	t.Parallel()

	iA, iB := introducedTestInstances(t)
	oldCiphers := sessionCiphers(iB, iA.Identity().IP)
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
	responseB, err := b.handle(requestA)
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.handle(responseB)
	if err != nil {
		t.Fatal(err)
	}
	ackB, err := b.handle(responseA)
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.handle(ackB)
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.finalize()
	if err != nil {
		t.Fatal(err)
	}
	// The server's handshake fails without the client's ack.
	b.cancelKeyExchange()
	if sessionCiphers(iB, iA.Identity().IP) != oldCiphers {
		t.Fatal("server switched its keys before a frame from the client")
	}

	// The client's frame goes first.
	checkFramesOpen(t, iA, iB)
	if sessionCiphers(iB, iA.Identity().IP) == oldCiphers {
		t.Fatal("server kept its old keys after a frame from the client")
	}
}

// introducedTestInstances returns the instances of two routers that know each
// other and have matching end-to-end keys, as a hello sets them up.
func introducedTestInstances(t *testing.T) (iA, iB instance) {
	t.Helper()

	return introducedInstancesOf(t, testIdentity(t, m.AddressKeyToolID), testIdentity(t, m.AddressKeyToolID))
}

// introducedInstancesOf is introducedTestInstances for routers with the
// identities idA and idB.
func introducedInstancesOf(t *testing.T, idA, idB *m.Address) (iA, iB instance) {
	t.Helper()

	iA = getTestInstanceOf(t, config.MakeTestConfig(config.Store{}), idA)
	iB = getTestInstanceOf(t, config.MakeTestConfig(config.Store{}), idB)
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

// checkFramesOpen checks that a frame that either router seals with its
// end-to-end keys opens at the other.
func checkFramesOpen(t *testing.T, iA, iB instance) {
	t.Helper()

	for _, ends := range [][2]instance{{iA, iB}, {iB, iA}} {
		err := passFrame(t, ends[0], ends[1])
		if err != nil {
			t.Fatalf("frame from %s does not open: %v", ends[0].Identity().IP, err)
		}
	}
}

// passFrame seals a frame with the end-to-end keys of the router from, and
// returns the error of opening it at the router to.
func passFrame(t *testing.T, from, to instance) error {
	t.Helper()

	return openFrame(sealFrame(t, from, to), from, to)
}

// sealFrame returns a frame that the router from sealed for the router to.
func sealFrame(t *testing.T, from, to instance) frame.Frame {
	t.Helper()

	src, dst := from.Identity().IP, to.Identity().IP
	f, err := from.FrameBuilder().NewFrameV2(src, dst, frame.NetworkTraffic, nil, testData, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = f.Seal(from.State().GetSession(dst))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// openFrame returns the error of opening a frame of the router from at the
// router to.
func openFrame(f frame.Frame, from, to instance) error {
	return f.Unseal(to.State().GetSession(from.Identity().IP))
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

	return getTestInstanceOf(t, c, testIdentity(t, kpType))
}

// testIdentity returns a new identity of the key pair type.
func testIdentity(t *testing.T, kpType crop.KeyPairType) *m.Address {
	t.Helper()

	id, _, err := m.GeneratePrivacyAddressOfType(context.Background(), kpType)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// getTestInstanceOf returns a test instance with the identity.
func getTestInstanceOf(t *testing.T, c *config.Config, id *m.Address) instance {
	t.Helper()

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
		// The other router takes the request of the refusing one, which
		// refuses the other's.
		_, err = stateO.handle(msgFromR)
		if err != nil {
			t.Fatalf("refusing dials %v: other router failed first: %v", refusingDials, err)
		}
		_, refused := stateR.handle(msgFromO)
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

// TestPeeringResponseKeysIDKnownAnswer pins the encoding of a peering response
// that names the dialing router's keys, so that a change of the format, which
// routers must agree on, fails here; and checks that a router of v0.6.0, which
// does not know the name, reads the rest of the response.
func TestPeeringResponseKeysIDKnownAnswer(t *testing.T) {
	t.Parallel()

	// v060Response is the response as v0.6.0 declares it.
	type v060Response struct {
		Challenge    []byte           `cbor:"c,omitempty"`
		UniverseAuth []byte           `cbor:"ua,omitempty"`
		KeyExchanges []state.KeyShare `cbor:"kxs,omitempty"`
		Err          string           `cbor:"err,omitempty"`
	}

	const want = "a361634109636b787381a2617469436c61737369635631616b4103636b6964420405"
	response := peeringResponse{
		Challenge:    []byte{9},
		KeyExchanges: []state.KeyShare{{Type: m.LegacySuite, Key: []byte{3}}},
		KeysID:       []byte{4, 5},
	}
	got, err := cbor.Marshal(&response)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(got) != want {
		t.Errorf("encoded %x, want %s", got, want)
	}
	var decoded peeringResponse
	err = cbor.Unmarshal(got, &decoded)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(decoded, response) {
		t.Errorf("decoded %+v, want %+v", decoded, response)
	}
	var old v060Response
	err = cbor.Unmarshal(got, &old)
	if err != nil {
		t.Fatalf("v0.6.0 does not read the response: %v", err)
	}
	if want := (v060Response{Challenge: response.Challenge, KeyExchanges: response.KeyExchanges}); !reflect.DeepEqual(old, want) {
		t.Errorf("v0.6.0 reads %+v, want %+v", old, want)
	}
}

// TestPeeringAckKnownAnswers pins the encoding of the acks of a peering
// handshake, the server's and the client's with the hash of the handshake, and
// the one that a client of v0.6.0 sends, so that a change of the format, which
// routers must agree on, fails here; and checks that a router of v0.6.0, which
// does not know the hash, reads the rest of an ack that has one.
func TestPeeringAckKnownAnswers(t *testing.T) {
	t.Parallel()

	// v060Ack is the ack as v0.6.0 declares it.
	type v060Ack struct {
		Ack             bool   `cbor:"ack,omitempty"`
		KeyExchange     []byte `cbor:"kx,omitempty"`
		KeyExchangeType string `cbor:"kxt,omitempty"`
		Err             string `cbor:"err,omitempty"`
	}

	for _, test := range []struct {
		name string
		ack  peeringAck
		want string
	}{
		{
			"server's",
			peeringAck{KeyExchange: []byte{1, 2}, KeyExchangeType: m.LegacySuite, Handshake: []byte{3, 4}},
			"a3626b78420102636b787469436c61737369635631626873420304",
		},
		{"client's", peeringAck{Handshake: []byte{3, 4}}, "a1626873420304"},
		{"client's of v0.6.0", peeringAck{}, "a0"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			got, err := cbor.Marshal(&test.ack)
			if err != nil {
				t.Fatal(err)
			}
			if hex.EncodeToString(got) != test.want {
				t.Fatalf("encoded %x, want %s", got, test.want)
			}
			var decoded peeringAck
			err = cbor.Unmarshal(got, &decoded)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(decoded, test.ack) {
				t.Errorf("decoded %+v, want %+v", decoded, test.ack)
			}
			var old v060Ack
			err = cbor.Unmarshal(got, &old)
			if err != nil {
				t.Fatalf("v0.6.0 does not read the ack: %v", err)
			}
			if want := (v060Ack{KeyExchange: test.ack.KeyExchange, KeyExchangeType: test.ack.KeyExchangeType}); !reflect.DeepEqual(old, want) {
				t.Errorf("v0.6.0 reads %+v, want %+v", old, want)
			}
		})
	}
}

// TestHandshakeHash pins the hash that the routers of a peering handshake send
// each other in their acks, so that a change, which would have them refuse each
// other, fails here; and checks that it differs with every part of the
// handshake, so that no router takes the ack of a handshake that differs in one
// for its own.
func TestHandshakeHash(t *testing.T) {
	t.Parallel()

	type handshake struct {
		client, server                   netip.Addr
		clientChallenge, serverChallenge []byte
		offers                           []state.KeyShare
		kxType                           string
		kxKey                            []byte
	}
	valid := func() handshake {
		return handshake{
			client:          netip.MustParseAddr("fd00::1"),
			server:          netip.MustParseAddr("fd00::2"),
			clientChallenge: []byte{1, 2, 3},
			serverChallenge: []byte{4, 5, 6},
			offers:          []state.KeyShare{{Type: solidV1, Key: []byte{7, 8}}, {Type: m.LegacySuite, Key: []byte{9}}},
			kxType:          solidV1,
			kxKey:           []byte{10, 11},
		}
	}
	hash := func(h handshake) string {
		return hex.EncodeToString(handshakeHash(h.client, h.server, h.clientChallenge, h.serverChallenge, h.offers, h.kxType, h.kxKey))
	}

	const want = "64d44a66ba4be5d3b3bf59f26268f57ac1fa2049937a8e3910e119f4fda49e11"
	if got := hash(valid()); got != want {
		t.Errorf("hash is %s, want %s", got, want)
	}

	seen := map[string]string{want: "the handshake"}
	for _, test := range []struct {
		name   string
		change func(h *handshake)
	}{
		{"routers swapped", func(h *handshake) { h.client, h.server = h.server, h.client }},
		{"other client", func(h *handshake) { h.client = netip.MustParseAddr("fd00::3") }},
		{"other server", func(h *handshake) { h.server = netip.MustParseAddr("fd00::3") }},
		{"other client challenge", func(h *handshake) { h.clientChallenge[0]++ }},
		{"other server challenge", func(h *handshake) { h.serverChallenge[0]++ }},
		{"challenges swapped", func(h *handshake) { h.clientChallenge, h.serverChallenge = h.serverChallenge, h.clientChallenge }},
		{"byte moved between the challenges", func(h *handshake) {
			h.clientChallenge, h.serverChallenge = []byte{1, 2, 3, 4}, []byte{5, 6}
		}},
		{"offer missing", func(h *handshake) { h.offers = h.offers[:1] }},
		{"offers in another order", func(h *handshake) { h.offers[0], h.offers[1] = h.offers[1], h.offers[0] }},
		{"other offered type", func(h *handshake) { h.offers[1].Type = solidV1 }},
		{"other offered key", func(h *handshake) { h.offers[1].Key[0]++ }},
		{"other chosen type", func(h *handshake) { h.kxType = m.LegacySuite }},
		{"other chosen key", func(h *handshake) { h.kxKey[0]++ }},
	} {
		h := valid()
		test.change(&h)
		got := hash(h)
		if other, ok := seen[got]; ok {
			t.Errorf("%s: same hash as %s", test.name, other)
		}
		seen[got] = test.name
	}
}

// TestAckOfAnotherHandshakeRefused checks that both routers of a handshake
// refuse an ack with a hash that is not that of the handshake, without recording
// its signed time or replacing the keys that they have, so that a relay cannot
// pass off the ack of another handshake; and that they take one without a hash,
// as routers of v0.6.0 send it.
func TestAckOfAnotherHandshakeRefused(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name  string
		hash  func(hash []byte) []byte
		taken bool
	}{
		{"right", func(hash []byte) []byte { return hash }, true},
		{"missing", func([]byte) []byte { return nil }, true},
		{"one bit off", func(hash []byte) []byte { return append(slices.Clone(hash[:31]), hash[31]^1) }, false},
		{"cut short", func(hash []byte) []byte { return hash[:31] }, false},
		{"one byte", func(hash []byte) []byte { return hash[:1] }, false},
		{"byte added", func(hash []byte) []byte { return append(slices.Clone(hash), 0) }, false},
	} {
		for _, toServer := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s to server %v", test.name, toServer), func(t *testing.T) {
				t.Parallel()

				testAckHash(t, toServer, test.hash, test.taken)
			})
		}
	}
}

// testAckHash runs TestAckOfAnotherHandshakeRefused for one ack: the client's,
// if toServer is set, or else the server's, whose hash it changes.
func testAckHash(t *testing.T, toServer bool, change func(hash []byte) []byte, taken bool) {
	t.Helper()

	iClient, iServer := introducedTestInstances(t)
	client, requestClient, err := New(iClient, nil).createPeeringRequest(true)
	if err != nil {
		t.Fatal(err)
	}
	server, requestServer, err := New(iServer, nil).createPeeringRequest(false)
	if err != nil {
		t.Fatal(err)
	}
	// handle has the handshake handle the frame, and returns its answer, an ack
	// with the hash changed if changed is set.
	handle := func(handshake *peeringRequestState, f frame.Frame, changed bool) frame.Frame {
		answered := f.Clone()
		answer, err := handshake.handle(f)
		if err != nil {
			t.Fatal(err)
		}
		if !changed {
			return answer
		}
		ack := new(peeringAck)
		err = cbor.Unmarshal(answer.MessageData(), ack)
		if err != nil {
			t.Fatal(err)
		}
		if len(ack.Handshake) != 32 {
			t.Fatalf("ack with a hash of %d bytes", len(ack.Handshake))
		}
		ack.Handshake = change(ack.Handshake)
		answer, err = handshake.ackFrame(answered, ack)
		if err != nil {
			t.Fatal(err)
		}
		return answer
	}

	response := handle(client, requestServer, false)
	handle(client, handle(server, requestClient, false), false)
	ack := handle(server, response, !toServer)
	receiver, local, remote := client, iClient, iServer
	if toServer {
		ack = handle(client, ack, true)
		receiver, local, remote = server, iServer, iClient
	}

	oldCiphers := sessionCiphers(local, remote.Identity().IP)
	signed := ack.SequenceTime()
	_, err = receiver.handle(ack)
	if (err == nil) != taken {
		t.Fatalf("ack taken: %v (%v), want %v", err == nil, err, taken)
	}
	if replaced := sessionCiphers(local, remote.Identity().IP) != oldCiphers; replaced != taken {
		t.Errorf("replaced the keys: %v, want %v", replaced, taken)
	}
	latest := local.State().ReplayInfo(remote.Identity().IP).Latest
	if recorded := !latest.Before(signed); recorded != taken {
		t.Errorf("recorded the time of the ack: %v, want %v", recorded, taken)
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
	ackServer, err := server.handle(response)
	if err != nil {
		t.Fatal(err)
	}
	checkRecorded("response", signed)

	_, err = client.handle(responseServer)
	if err != nil {
		t.Fatal(err)
	}
	ack, err := client.handle(ackServer)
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
			runHandshake(t, stateD, stateO, msgFromD, msgFromO)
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
