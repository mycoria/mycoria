package peering

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/mycoria/crop"
	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/frame"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/mgr"
	"github.com/mycoria/mycoria/state"
	"github.com/mycoria/mycoria/testutil"
)

// testLink returns a link to peer over one end of a pipe, so that Close can
// close it.
func testLink(t *testing.T, p *Peering, peer netip.Addr, outgoing bool) *LinkBase {
	t.Helper()

	conn, other := net.Pipe()
	t.Cleanup(func() { _ = other.Close() })
	link := newLinkBase(conn, nil, outgoing, p)
	link.peer = peer
	return link
}

// pipeProtocol is the name of the protocol that pipePeerings adds.
const pipeProtocol = "pipe"

// pipePeerings returns two peerings that can dial each other over connected
// pipes, both listening; dialPipe dials.
func pipePeerings(t *testing.T, c1, c2 *config.Config) (i1, i2 instance, p1, p2 *Peering) {
	t.Helper()

	return pipePeeringsOfType(t, c1, c2, m.AddressKeyToolID)
}

// pipePeeringsOfType is pipePeerings with identities of the key pair type
// kpType.
func pipePeeringsOfType(t *testing.T, c1, c2 *config.Config, kpType crop.KeyPairType) (i1, i2 instance, p1, p2 *Peering) {
	t.Helper()

	i1 = getTestInstanceOfType(t, c1, kpType)
	i2 = getTestInstanceOfType(t, c2, kpType)
	p1 = New(i1, nil)
	p2 = New(i2, nil)
	t.Cleanup(func() {
		_ = p1.Stop()
		_ = p2.Stop()
	})
	pipe1, pipe2 := NewConnectedPipeStacks()
	p1.AddProtocol(pipeProtocol, pipe1)
	p2.AddProtocol(pipeProtocol, pipe2)
	for _, p := range []*Peering{p1, p2} {
		_, err := p.StartListener(&m.PeeringURL{Protocol: pipeProtocol}, netip.IPv4Unspecified())
		if err != nil {
			t.Fatal(err)
		}
	}
	return i1, i2, p1, p2
}

// dialPipe has p dial the other peering of pipePeerings.
func dialPipe(p *Peering) (Link, error) {
	return p.PeerWith(&m.PeeringURL{Protocol: pipeProtocol}, netip.IPv4Unspecified())
}

// waitFor fails the test if done does not return true within a second.
func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()

	for start := time.Now(); !done(); time.Sleep(time.Millisecond) {
		if time.Since(start) > time.Second {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// TestAddLinkKeepsListedLink checks that AddLink refuses a second link to a
// listed peer and leaves the listed link open, and that removing the refused
// link leaves the peer listed, routed and pinned, and the listed link's label
// listed.
func TestAddLinkKeepsListedLink(t *testing.T) {
	t.Parallel()

	i := getTestInstance(t, config.MakeTestConfig(config.Store{}))
	p := New(i, nil)
	peer := netip.MustParseAddr("fd00::1")
	listed, added := testLink(t, p, peer, false), testLink(t, p, peer, true)
	err := p.AddLink(listed)
	if err != nil {
		t.Fatal(err)
	}

	err = p.AddLink(added)
	if !errors.Is(err, ErrAlreadyLinked) {
		t.Fatalf("got %v, want %v", err, ErrAlreadyLinked)
	}
	if listed.IsClosing() {
		t.Fatal("listed link closed")
	}

	p.RemoveLink(added)
	if p.GetLink(peer) != Link(listed) || p.GetLinkByLabel(listed.SwitchLabel()) != Link(listed) {
		t.Fatal("listed link not listed")
	}
	if _, routed := i.RoutingTable().LookupNearest(peer); !routed {
		t.Fatal("peer not routed")
	}
	if !i.State().ReplayInfo(peer).Pinned {
		t.Fatal("peer not pinned")
	}
}

// TestPeeringEvents checks that a link that is listed and one that is removed
// are reported with their peer, in order, and that a link that AddLink refused
// is not, neither then nor when it is removed, as its peer is still linked:
// other routers would otherwise be told that the link to the peer is lost.
func TestPeeringEvents(t *testing.T) {
	t.Parallel()

	p := New(getTestInstance(t, config.MakeTestConfig(config.Store{})), nil)
	sub := p.PeeringEvents.Subscribe("test", 10)
	defer sub.Cancel()
	peer := netip.MustParseAddr("fd00::1")
	listed, refused := testLink(t, p, peer, false), testLink(t, p, peer, true)
	err := p.AddLink(listed)
	if err != nil {
		t.Fatal(err)
	}
	err = p.AddLink(refused)
	if !errors.Is(err, ErrAlreadyLinked) {
		t.Fatalf("got %v, want %v", err, ErrAlreadyLinked)
	}
	p.RemoveLink(refused)
	p.RemoveLink(listed)

	var got []EventPeering
	for len(sub.Events()) > 0 {
		got = append(got, *<-sub.Events())
	}
	want := []EventPeering{{Peer: peer, State: EventStateUp}, {Peer: peer, State: EventStateDown}}
	if !slices.Equal(got, want) {
		t.Errorf("got the events %v, want %v", got, want)
	}
}

// TestAddLinkGivesEachLinkItsLabel checks that links that are added at the
// same time, to peers whose IPs derive the same switch label, all get listed,
// each with a label of its own, and that removing them frees the labels: two
// links with one label would have the switch send the frames for one of them
// to the other.
func TestAddLinkGivesEachLinkItsLabel(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name  string
		first netip.Addr // the others differ from it in the fifth byte only
	}{
		{"routable", netip.MustParseAddr("fd1f::1234")},
		{"private", netip.MustParseAddr("fd80::1234")},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			derived, ok := m.DeriveSwitchLabelFromIP(test.first)
			if !ok {
				t.Fatal("no label derived")
			}
			p := New(getTestInstance(t, config.MakeTestConfig(config.Store{})), nil)
			links := make([]*LinkBase, 40)
			var added sync.WaitGroup
			for n := range links {
				ip := test.first.As16()
				ip[4] = byte(n)
				links[n] = testLink(t, p, netip.AddrFrom16(ip), false)
				added.Go(func() {
					err := p.AddLink(links[n])
					if err != nil {
						t.Errorf("link %d: %v", n, err)
					}
				})
			}
			added.Wait()

			if p.GetLinkByLabel(derived) == nil {
				t.Errorf("no link has the derived label %d", derived)
			}
			for n, link := range links {
				if p.GetLink(link.Peer()) != Link(link) || p.GetLinkByLabel(link.SwitchLabel()) != Link(link) {
					t.Errorf("link %d not listed by its peer and its label %d", n, link.SwitchLabel())
				}
				p.RemoveLink(link)
				if p.GetLinkByLabel(link.SwitchLabel()) != nil {
					t.Errorf("label %d of removed link %d still taken", link.SwitchLabel(), n)
				}
			}
		})
	}
}

// TestStartHandshake checks that a router is reserved for one handshake at a
// time until endHandshake releases it, and that a router with a listed link is
// refused with an error that names it.
func TestStartHandshake(t *testing.T) {
	t.Parallel()

	p := New(getTestInstance(t, config.MakeTestConfig(config.Store{})), nil)
	router := netip.MustParseAddr("fd00::1")

	err := p.startHandshake(router)
	if err != nil {
		t.Fatal(err)
	}
	if !p.HandshakeInProgress(router) {
		t.Fatal("reserved router not in progress")
	}
	err = p.startHandshake(router)
	if !errors.Is(err, ErrHandshakeInProgress) {
		t.Fatalf("second handshake: got %v, want %v", err, ErrHandshakeInProgress)
	}

	p.endHandshake(router)
	if p.HandshakeInProgress(router) {
		t.Fatal("released router in progress")
	}

	err = p.AddLink(testLink(t, p, router, false))
	if err != nil {
		t.Fatal(err)
	}
	err = p.startHandshake(router)
	var linked *alreadyLinkedError
	if !errors.As(err, &linked) || linked.router != router || !errors.Is(err, ErrAlreadyLinked) {
		t.Fatalf("handshake with linked router: got %v, want %v naming %s", err, ErrAlreadyLinked, router)
	}
	if p.HandshakeInProgress(router) {
		t.Fatal("refused handshake reserved the router")
	}
}

// TestHandshakeGate checks that a router is reserved only once its response
// at step 2 proved that it takes part in the handshake, so that a relayed
// peering request reserves nothing; that frames of a second handshake with a
// reserved router are refused, at step 1 and step 2, before their signature is
// checked, which costs much for post-quantum identities, and leave the
// router's replay time alone, which the next frames of the handshake in
// progress are checked against; and that a
// response from a linked router is refused only after its signature is
// checked, so that the refusal names an authenticated router, and before the
// server's key exchange, so that it leaves the session keys alone.
func TestHandshakeGate(t *testing.T) {
	t.Parallel()

	iA := getTestInstance(t, config.MakeTestConfig(config.Store{}))
	iB := getTestInstance(t, config.MakeTestConfig(config.Store{}))
	pA := New(iA, nil)
	pB := New(iB, nil)
	routerB := iB.Identity().IP

	// newHandshake has both routers create a peering request, A as server.
	// Requests are dated to the millisecond, so wait first: each one is then
	// newer than the last frame.
	type handshake struct {
		a, b               *peeringRequestState
		requestA, requestB frame.Frame
	}
	newHandshake := func() handshake {
		t.Helper()

		time.Sleep(2 * time.Millisecond)
		var h handshake
		var err error
		h.a, h.requestA, err = pA.createPeeringRequest(false)
		if err != nil {
			t.Fatal(err)
		}
		h.b, h.requestB, err = pB.createPeeringRequest(true)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	// step1 runs step 1 on both routers and returns B's response, which A
	// handles at step 2.
	step1 := func(h handshake) frame.Frame {
		t.Helper()

		response, err := h.b.handle(h.requestA)
		if err != nil {
			t.Fatal(err)
		}
		_, err = h.a.handle(h.requestB)
		if err != nil {
			t.Fatal(err)
		}
		return response
	}

	// B answers both handshakes after sending both requests, so that A
	// checks B's frames in the order that B dated them.
	first, second := newHandshake(), newHandshake()
	firstResponse, secondResponse := step1(first), step1(second)
	if pA.HandshakeInProgress(routerB) {
		t.Fatal("peering request reserved the router")
	}

	_, err := first.a.handle(firstResponse)
	if err != nil {
		t.Fatal(err)
	}
	if !pA.HandshakeInProgress(routerB) {
		t.Fatal("peering response did not reserve the router")
	}
	latest := iA.State().ReplayInfo(routerB).Latest

	_, err = second.a.handle(secondResponse)
	if !errors.Is(err, ErrHandshakeInProgress) {
		t.Fatalf("second handshake at step 2: got %v, want %v", err, ErrHandshakeInProgress)
	}
	third := newHandshake()
	_, err = third.a.handle(third.requestB)
	if !errors.Is(err, ErrHandshakeInProgress) {
		t.Fatalf("third handshake at step 1: got %v, want %v", err, ErrHandshakeInProgress)
	}
	if got := iA.State().ReplayInfo(routerB).Latest; !got.Equal(latest) {
		t.Fatalf("refused frames moved the replay time from %v to %v", latest, got)
	}

	first.a.endHandshake()
	err = pA.AddLink(testLink(t, pA, routerB, false))
	if err != nil {
		t.Fatal(err)
	}
	forged := newHandshake()
	forgedResponse := step1(forged)
	forgedResponse.SetSequenceTime(forgedResponse.SequenceTime().Add(time.Millisecond))
	_, err = forged.a.handle(forgedResponse)
	if err == nil || errors.Is(err, ErrAlreadyLinked) {
		t.Fatalf("forged response from linked router: got %v, want a signature error", err)
	}
	last := newHandshake()
	lastResponse := step1(last)
	ciphers := sessionCiphers(iA, routerB)
	_, err = last.a.handle(lastResponse)
	var linked *alreadyLinkedError
	if !errors.As(err, &linked) || linked.router != routerB {
		t.Fatalf("response from linked router: got %v, want %v naming %s", err, ErrAlreadyLinked, routerB)
	}
	if sessionCiphers(iA, routerB) != ciphers {
		t.Fatal("refused response changed the session keys")
	}
}

// sessionCiphers returns the ciphers of the local router's session with
// router, which the first handshake set up, and every later one replaces.
func sessionCiphers(local instance, router netip.Addr) [2]crop.SessionCipher {
	h := &state.EncryptionSessionTestHelper{EncryptionSession: local.State().GetSession(router).Encryption()}
	prio, regular := h.Ciphers()
	return [2]crop.SessionCipher{prio, regular}
}

// TestSetupReleasesRouter checks that a link setup releases the router that
// its handshake reserved, both when the setup succeeds and when it fails
// after the reservation, so that the router is not refused as in progress
// from then on. In the failing setup, the listening router requires the
// universe's secret and the dialling one, which has none, reserves at step 2
// before the listening one refuses its response.
func TestSetupReleasesRouter(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name    string
		secret1 string
	}{
		{"succeeds", ""},
		{"fails", "secret"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			const universe = "shared"
			i1, i2, p1, p2 := pipePeerings(t,
				config.MakeTestConfig(config.Store{Router: config.Router{Universe: universe, UniverseSecret: test.secret1}}),
				config.MakeTestConfig(config.Store{Router: config.Router{Universe: universe}}),
			)
			_, err := dialPipe(p2)
			if (err != nil) != (test.secret1 != "") {
				t.Fatalf("setup error: %v", err)
			}

			if p2.HandshakeInProgress(i1.Identity().IP) {
				t.Fatal("dialling router still reserved")
			}
			waitFor(t, "the listening router's release", func() bool {
				return !p1.HandshakeInProgress(i2.Identity().IP)
			})
		})
	}
}

// TestHandshakeShowsRefusalReason checks that a router whose frame the remote
// refuses, its request or its response, fails with the remote's reason,
// marked as unverified, as the remote does not sign its refusal, rather than
// with a failed signature check, and answers the refusal with no error reply
// of its own. The server, A, refuses the client, B, for a handshake with B
// that it has in progress, or for the universe's secret, which it requires
// and B does not have.
func TestHandshakeShowsRefusalReason(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name    string
		request bool // Whether A refuses B's request, rather than its response.
		reason  string
	}{
		{"refused request", true, "handshake with router in progress"},
		{"refused response", false, "universe auth missing"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			const universe = "shared"
			iA := getTestInstance(t, config.MakeTestConfig(config.Store{Router: config.Router{Universe: universe, UniverseSecret: "secret"}}))
			iB := getTestInstance(t, config.MakeTestConfig(config.Store{Router: config.Router{Universe: universe}}))
			pA := New(iA, nil)
			a, requestA, err := pA.createPeeringRequest(false)
			if err != nil {
				t.Fatal(err)
			}
			b, requestB, err := New(iB, nil).createPeeringRequest(true)
			if err != nil {
				t.Fatal(err)
			}
			responseB, err := b.handle(requestA)
			if err != nil {
				t.Fatal(err)
			}

			var refusal, responseA frame.Frame
			if test.request {
				err = pA.startHandshake(iB.Identity().IP)
				if err != nil {
					t.Fatal(err)
				}
				refusal, err = a.handle(requestB)
			} else {
				responseA, err = a.handle(requestB)
				if err != nil {
					t.Fatal(err)
				}
				_, err = b.handle(responseA)
				if err != nil {
					t.Fatal(err)
				}
				refusal, err = a.handle(responseB)
			}
			if err == nil || refusal == nil {
				t.Fatalf("server did not refuse the client: %v", err)
			}

			reply, err := b.handle(refusal)
			if !errors.Is(err, ErrRemoteDeniedPeering) || !strings.Contains(err.Error(), "(unverified): "+test.reason) {
				t.Fatalf("got %v, want %v with the remote's reason", err, ErrRemoteDeniedPeering)
			}
			if reply != nil {
				t.Fatal("refusal answered with an error reply")
			}
		})
	}
}

// TestHandshakeCleansSignedRefusalReason checks that a reason that the remote
// gives in a signed response or ack, which any router with an identity can
// send, is cleaned as cleanReason cleans it, so that it cannot rewrite the
// log in a terminal or flood it.
func TestHandshakeCleansSignedRefusalReason(t *testing.T) {
	t.Parallel()

	dirty := strings.Repeat("\x1b[2K", 100) + strings.Repeat("a", 2*maxRefusalReason)
	for _, test := range []struct {
		name string
		ack  bool // Whether A refuses in its ack, rather than B in its response.
	}{
		{"response", false},
		{"ack", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			iA := getTestInstance(t, config.MakeTestConfig(config.Store{}))
			iB := getTestInstance(t, config.MakeTestConfig(config.Store{}))
			a, requestA, err := New(iA, nil).createPeeringRequest(false)
			if err != nil {
				t.Fatal(err)
			}
			b, requestB, err := New(iB, nil).createPeeringRequest(true)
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

			// The refusing router signs a message that holds only the reason.
			sender, receiver, msg := iB, a, any(&peeringResponse{Err: dirty})
			if test.ack {
				_, err = b.handle(responseA) // B goes on to wait for the ack.
				if err != nil {
					t.Fatal(err)
				}
				sender, receiver, msg = iA, b, any(&peeringAck{Err: dirty})
			}
			data, err := cbor.Marshal(msg)
			if err != nil {
				t.Fatal(err)
			}
			from, to := sender.Identity().IP, receiver.peering.instance.Identity().IP
			out, err := sender.FrameBuilder().NewFrameV2(from, to, frame.RouterPing, nil, data, nil)
			if err != nil {
				t.Fatal(err)
			}
			err = out.Seal(sender.State().GetSession(to))
			if err != nil {
				t.Fatal(err)
			}

			_, err = receiver.handle(out)
			if !errors.Is(err, ErrRemoteDeniedPeering) {
				t.Fatalf("got %v, want %v", err, ErrRemoteDeniedPeering)
			}
			_, reason, _ := strings.Cut(err.Error(), ErrRemoteDeniedPeering.Error()+": ")
			if reason != cleanReason(dirty) {
				t.Fatalf("got reason %q, want %q", reason, cleanReason(dirty))
			}
		})
	}
}

// TestCheckConnectRecordsLinkedRouter checks that a dial refused because the
// router at the peering URL already linked to this one records the URL as
// connected to that router, so that the connect manager does not dial it, and
// log the refusal, every minute; and that the refused dial drops the key
// exchange that it started, so that its private key does not stay in the
// router's session.
func TestCheckConnectRecordsLinkedRouter(t *testing.T) {
	t.Parallel()

	const peeringURL = "pipe://127.0.0.1:1"
	i1, i2, p1, p2 := pipePeerings(t,
		config.MakeTestConfig(config.Store{Router: config.Router{Connect: []string{peeringURL}}}),
		config.MakeTestConfig(config.Store{}),
	)
	_, err := dialPipe(p2)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the link", func() bool { return p1.GetLink(i2.Identity().IP) != nil })
	// Peering requests are dated a millisecond back; wait, so that the next
	// one is newer than the last frame of the handshake.
	time.Sleep(5 * time.Millisecond)

	connected := make(map[string]netip.Addr)
	err = p1.mgr.Do("check connect", func(w *mgr.WorkerCtx) error {
		p1.checkConnect(w, connected, new(autoConnectPosition))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := connected[peeringURL]; got != i2.Identity().IP {
		t.Fatalf("URL recorded as connected to %v, want %v", got, i2.Identity().IP)
	}
	session := &state.EncryptionSessionTestHelper{EncryptionSession: i1.State().GetSession(i2.Identity().IP).Encryption()}
	if session.ClientKeyExchangePending() {
		t.Fatal("refused dial left its key exchange in the session")
	}
}

// TestCheckListenSkipsFailedListener checks that the listen check logs and
// skips a listen URL whose listener fails to start, such as one with a
// protocol that the router does not know, and starts the listen URLs after
// it, instead of panicking on the listener that StartListener does not
// return.
func TestCheckListenSkipsFailedListener(t *testing.T) {
	t.Parallel()

	const (
		failingURL = "unknown://127.0.0.1:1"
		pipeURL    = "pipe://127.0.0.1:1"
	)
	p := New(getTestInstance(t, config.MakeTestConfig(config.Store{
		Router: config.Router{Listen: []string{failingURL, pipeURL}},
	})), nil)
	t.Cleanup(func() { _ = p.Stop() })
	pipe, _ := NewConnectedPipeStacks()
	p.AddProtocol(pipeProtocol, pipe)

	listening := make(map[string]string)
	err := p.mgr.Do("check listen", func(w *mgr.WorkerCtx) error {
		p.checkListen(w, listening)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := listening[failingURL]; ok {
		t.Errorf("%s recorded as listening", failingURL)
	}
	if id, ok := listening[pipeURL]; !ok || p.GetListener(id) == nil {
		t.Errorf("%s does not listen after the failed listener", pipeURL)
	}
}

// TestSplicedServersReserveNothing checks that a response that a router sent
// as server, which an attacker that dialled two routers relays between them,
// reserves nothing, as it carries no client key exchange: the attacker cannot
// make the routers refuse each other's handshakes as in progress.
func TestSplicedServersReserveNothing(t *testing.T) {
	t.Parallel()

	pA := New(getTestInstance(t, config.MakeTestConfig(config.Store{})), nil)
	iB := getTestInstance(t, config.MakeTestConfig(config.Store{}))
	pB := New(iB, nil)

	// Both routers answer the attacker's connection as server.
	stateA, requestA, err := pA.createPeeringRequest(false)
	if err != nil {
		t.Fatal(err)
	}
	stateB, requestB, err := pB.createPeeringRequest(false)
	if err != nil {
		t.Fatal(err)
	}
	_, err = stateA.handle(requestB)
	if err != nil {
		t.Fatal(err)
	}
	responseB, err := stateB.handle(requestA)
	if err != nil {
		t.Fatal(err)
	}

	_, err = stateA.handle(responseB)
	if err == nil {
		t.Fatal("response without a key exchange accepted")
	}
	if pA.HandshakeInProgress(iB.Identity().IP) {
		t.Fatal("spliced response reserved the router")
	}
}

// TestRemoveLinkTriggersPeering checks that losing a listed link that this
// router dialled, or the last one, triggers peering, but only if the link was
// up for minTriggerUptime, and that removing a link whose setup failed, which
// was never listed, triggers nothing, so that a router that fails each
// handshake, or completes it and closes the link, is not dialled again at
// once; and that losing another link that a peer dialled triggers nothing, so
// that peers that come and go do not make this router dial. The steps run in
// order on one Peering.
func TestRemoveLinkTriggersPeering(t *testing.T) {
	t.Parallel()

	i := getTestInstance(t, config.MakeTestConfig(config.Store{}))
	p := New(i, nil)
	triggered := func() bool {
		select {
		case <-p.triggerPeering:
			return true
		default:
			return false
		}
	}

	p.RemoveLink(testLink(t, p, netip.Addr{}, true))
	if triggered() {
		t.Fatal("link whose setup failed triggered peering")
	}

	for _, test := range []struct {
		uptime   time.Duration
		outgoing bool
		last     bool
		trigger  bool
	}{
		{minTriggerUptime - time.Second, true, true, false},
		{minTriggerUptime, true, true, true},
		{minTriggerUptime, false, true, true},
		{minTriggerUptime - time.Second, true, false, false},
		{minTriggerUptime, true, false, true},
		{minTriggerUptime, false, false, false},
	} {
		link := testLink(t, p, netip.MustParseAddr("fd00::1"), test.outgoing)
		link.started = time.Now().Add(-test.uptime)
		err := p.AddLink(link)
		if err != nil {
			t.Fatal(err)
		}
		if !test.last && p.LinkCnt() == 1 {
			err = p.AddLink(testLink(t, p, netip.MustParseAddr("fd00::2"), false))
			if err != nil {
				t.Fatal(err)
			}
		}
		p.RemoveLink(link)
		if triggered() != test.trigger {
			t.Fatalf("%+v: triggered peering %v", test, !test.trigger)
		}
	}
}

// TestCloseLinkDialsNotAgain checks that a link that the user closes is not
// dialled again at once, as a lost one is, also if it was lost and came back
// shortly before: otherwise, it would be back before the user sees that it is
// closed.
func TestCloseLinkDialsNotAgain(t *testing.T) {
	t.Parallel()

	p := New(getTestInstance(t, config.MakeTestConfig(config.Store{})), nil)
	add := func(ip string) *LinkBase {
		link := testLink(t, p, netip.MustParseAddr(ip), true)
		link.started = time.Now().Add(-minTriggerUptime)
		err := p.AddLink(link)
		if err != nil {
			t.Fatal(err)
		}
		return link
	}
	add("fd00::2")
	p.RemoveLink(add("fd00::1"))
	if len(p.triggerPeering) != 1 || len(p.lost) != 1 {
		t.Fatal("router does not dial the lost link again")
	}
	<-p.triggerPeering

	add("fd00::1")
	p.CloseLink(netip.MustParseAddr("fd00::1"))
	if p.LinkCnt() != 1 {
		t.Fatalf("%d links after one of two was closed", p.LinkCnt())
	}
	if len(p.triggerPeering) != 0 || len(p.lost) != 0 {
		t.Error("router dials the link that was closed again")
	}
}

// TestRedialLostLink checks that a router dials a router again at once after it
// lost the link that it dialled, and every 4 seconds until the link is back,
// but not for longer than a minute, and then every minute, while it has another
// link: so that a short interruption is over before the other routers are told
// that the link is lost. Without another link, it dials every second until
// they are told. It does so for a configured router and for a near one that it
// connected to automatically. The loss of another link does not have it dial a
// router more often that was gone for longer.
func TestRedialLostLink(t *testing.T) {
	t.Parallel()

	for name, router := range map[string]config.Router{
		"configured":     {Connect: []string{"tcp://192.0.2.1:47369"}},
		"auto-connected": {AutoConnect: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			testRedialLostLink(t, config.MakeTestConfig(config.Store{Router: router}))
		})
	}
}

// testRedialLostLink runs TestRedialLostLink for a router with the config,
// which has it dial the one router that it knows.
func testRedialLostLink(t *testing.T, c *config.Config) {
	t.Helper()

	synctest.Test(t, func(t *testing.T) {
		inst := getTestInstance(t, c)
		near := addNearRouter(t, inst, 1, "192.0.2.1")
		p := New(inst, nil)
		other := testLink(t, p, netip.MustParseAddr("fd00::2"), false)
		err := p.AddLink(other)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		var (
			lock    sync.Mutex // Guards the rest, start included.
			dialled []time.Duration
			downFor time.Duration // since start
			link    *LinkBase
		)
		p.AddProtocol("tcp", NewProtocol("tcp", func(_ *Peering, u *m.PeeringURL, _ netip.Addr) (Link, error) {
			if u.Domain != "192.0.2.1" {
				return nil, errors.New("connection refused")
			}
			lock.Lock()
			dialled = append(dialled, time.Since(start))
			down := time.Since(start) < downFor
			lock.Unlock()
			if down {
				// A refusal takes a round trip.
				time.Sleep(50 * time.Millisecond)
				return nil, errors.New("connection refused")
			}
			lock.Lock()
			defer lock.Unlock()
			link = testLink(t, p, near, true)
			link.peeringURL = u
			return link, p.AddLink(link)
		}, nil))
		p.mgr.Go("connect", p.connectMgr)
		defer p.mgr.Cancel()

		// lose has the router lose the link to a router that takes no other for
		// the time down, and checks when it dials the one that it knows, from
		// then on, in the time after.
		lose := func(name string, down, after time.Duration, want ...time.Duration) {
			t.Helper()
			lock.Lock()
			dialled, start, downFor = nil, time.Now(), down
			lost := link
			lock.Unlock()
			p.RemoveLink(lost)
			time.Sleep(after)
			synctest.Wait()
			lock.Lock()
			defer lock.Unlock()
			if !slices.Equal(dialled, want) {
				t.Errorf("%s: dialled after %v, want %v", name, dialled, want)
			}
		}
		// Not on a second, at which the router checks whether to dial.
		time.Sleep(2*time.Minute + 500*time.Millisecond)
		synctest.Wait()
		if len(dialled) != 1 {
			t.Fatalf("dialled after %v with the link up, want once", dialled)
		}
		lose("back at once", 0, 2*time.Minute, 0)
		lose("back after 7 seconds", 7*time.Second, 2*time.Minute, 0, 4500*time.Millisecond, 8500*time.Millisecond)
		want := []time.Duration{0}
		for s := 4; s < 60; s += 4 {
			want = append(want, time.Duration(s)*time.Second+500*time.Millisecond)
		}
		lose("gone", time.Hour, 2*time.Minute, append(want, 120*time.Second-500*time.Millisecond)...)

		// The router is still gone when another link that this one dialled
		// goes down.
		link = testLink(t, p, netip.MustParseAddr("fd00::4"), true)
		link.peeringURL = tcpURL("192.0.2.4")
		link.started = time.Now().Add(-minTriggerUptime)
		err = p.AddLink(link)
		if err != nil {
			t.Fatal(err)
		}
		lose("another link lost", time.Hour, 90*time.Second, 59500*time.Millisecond)

		// The router is back, and then goes down with the only link.
		lock.Lock()
		downFor = 0
		lock.Unlock()
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		p.RemoveLink(other)
		want = []time.Duration{0}
		for s := 1; s < 15; s++ {
			want = append(want, time.Duration(s)*time.Second+500*time.Millisecond)
		}
		lose("only link lost", 14*time.Second, 2*time.Minute, want...)
	})
}

// addNearRouter adds a router to the state of inst that is at the distance from
// it in the address space and announces the hosts, and returns its address.
func addNearRouter(t *testing.T, inst instance, distance byte, hosts ...string) netip.Addr {
	t.Helper()

	ip := inst.Identity().IP.As16()
	ip[15] ^= distance
	router := netip.AddrFrom16(ip)
	err := errors.Join(
		inst.State().AddRouter(&m.PublicAddress{IP: router, Type: crop.KeyPairTypeEd25519}, false),
		inst.State().AddPublicRouterInfo(router, &m.RouterInfo{IANA: hosts, Listeners: []string{"tcp:47369"}}),
	)
	if err != nil {
		t.Error(err)
	}
	return router
}

// TestRedialLostLinkFirst checks that a router dials a lost link again before
// it dials anything else, whether the other end is a configured, a near or a
// bootstrap router, and also if it said that it goes offline, as it does before
// it restarts: many other routers that do not answer delay each try only by the
// dial that is in progress, so that they cannot turn a short interruption into a
// loss.
func TestRedialLostLinkFirst(t *testing.T) {
	t.Parallel()

	const answers = "192.0.2.1"
	url := "tcp://" + answers + ":47369"
	dead := make([]string, 0, 20)
	for i := range 20 {
		dead = append(dead, fmt.Sprintf("tcp://dead%d:47369", i))
	}

	for name, router := range map[string]config.Router{
		"near among near ones":              {AutoConnect: true},
		"configured among near ones":        {AutoConnect: true, Connect: []string{url}},
		"configured among configured ones":  {Connect: slices.Concat(dead, []string{url})},
		"configured, no link but bootstrap": {Connect: []string{url}, Bootstrap: dead},
		"bootstrap among near ones":         {AutoConnect: true, Bootstrap: []string{url}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				inst := getTestInstance(t, config.MakeTestConfig(config.Store{Router: router}))
				var hosts []string
				if len(router.Connect)+len(router.Bootstrap) == 0 {
					hosts = []string{answers}
				}
				near := addNearRouter(t, inst, 1, hosts...)
				for i := range 20 {
					addNearRouter(t, inst, byte(2+i), fmt.Sprintf("dead%d", i))
				}
				p := New(inst, nil)
				var (
					link *LinkBase
					up   time.Time
				)
				p.AddProtocol("tcp", NewProtocol("tcp", func(_ *Peering, u *m.PeeringURL, _ netip.Addr) (Link, error) {
					switch {
					case u.Domain == answers && time.Now().Before(up):
						return nil, errors.New("connection refused")
					case u.Domain != answers:
						return noAnswer(p)
					}
					link = testLink(t, p, near, true)
					link.peeringURL = u
					return link, p.AddLink(link)
				}, nil))
				p.mgr.Go("connect", p.connectMgr)
				defer p.mgr.Cancel()

				// Until the router is linked, and then while a dial to one that
				// does not answer is in progress, mostly.
				time.Sleep(15 * time.Minute)
				if len(router.Bootstrap) < 2 {
					err := p.AddLink(testLink(t, p, netip.MustParseAddr("fd00::2"), false))
					if err != nil {
						t.Fatal(err)
					}
				}
				for range 20 {
					time.Sleep(47 * time.Second)
					synctest.Wait()
					if p.GetLink(near) == nil {
						t.Fatal("not linked before the loss")
					}
					err := inst.State().MarkRouterOffline(near)
					if err != nil {
						t.Fatal(err)
					}
					up = time.Now().Add(5 * time.Second)
					p.RemoveLink(link)
					time.Sleep(36 * time.Second)
					synctest.Wait()
					if p.GetLink(near) == nil {
						t.Fatal("not linked 31 seconds after the router was up again")
					}
				}
			})
		})
	}
}

// TestRedialLostLinkLeavesOthers checks that a lost link that does not come
// back does not keep this router from dialling others: a router without links
// is linked again after one dial to the lost one, through another router or
// another address of the same one.
func TestRedialLostLinkLeavesOthers(t *testing.T) {
	t.Parallel()

	const (
		lost  = "192.0.2.1"
		other = "192.0.2.2"
	)
	lostURL, otherURL := "tcp://"+lost+":47369", "tcp://"+other+":47369"

	for name, test := range map[string]struct {
		router  config.Router
		near    [][]string    // The addresses of each near router.
		refuses bool          // Whether the lost router refuses at once.
		within  time.Duration // How long the router is without a link.
	}{
		"configured router, bootstrap": {
			router: config.Router{Connect: []string{lostURL}, Bootstrap: []string{otherURL}},
			within: 30 * time.Second,
		},
		"two bootstrap routers": {
			router: config.Router{Bootstrap: []string{lostURL, otherURL}},
			within: 30 * time.Second,
		},
		"two near routers": {
			router: config.Router{MinAutoConnect: 1},
			near:   [][]string{{lost}, {other}},
			within: 30 * time.Second,
		},
		"near router with two addresses": {
			router: config.Router{AutoConnect: true},
			near:   [][]string{{lost, other}},
			within: 30 * time.Second,
		},
		"near router with two addresses, one refuses": {
			router:  config.Router{AutoConnect: true},
			near:    [][]string{{lost, other}},
			refuses: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				inst := getTestInstance(t, config.MakeTestConfig(config.Store{Router: test.router}))
				routers := map[string]netip.Addr{
					lost:  netip.MustParseAddr("fd00::1"),
					other: netip.MustParseAddr("fd00::2"),
				}
				for i, hosts := range test.near {
					near := addNearRouter(t, inst, byte(1+i), hosts...)
					for _, host := range hosts {
						routers[host] = near
					}
				}
				p := New(inst, nil)
				var (
					link    *LinkBase
					dialled []string // After the first link.
				)
				p.AddProtocol("tcp", NewProtocol("tcp", func(_ *Peering, u *m.PeeringURL, _ netip.Addr) (Link, error) {
					if link != nil {
						dialled = append(dialled, u.Domain)
						if u.Domain == lost && test.refuses {
							return nil, errors.New("connection refused")
						}
						if u.Domain == lost {
							return noAnswer(p)
						}
					}
					link = testLink(t, p, routers[u.Domain], true)
					link.peeringURL = u
					return link, p.AddLink(link)
				}, nil))
				p.mgr.Go("connect", p.connectMgr)
				defer p.mgr.Cancel()

				time.Sleep(90 * time.Second)
				synctest.Wait()
				p.RemoveLink(link)
				time.Sleep(test.within)
				synctest.Wait()
				if want := []string{lost, other}; p.LinkCnt() != 1 || !slices.Equal(dialled, want) {
					t.Errorf("%d links after %v, dialled %q, want %q", p.LinkCnt(), test.within, dialled, want)
				}
			})
		})
	}
}

// TestRedialEndsSearch checks that a router whose only link comes back while it
// dials another router, as its own was not up yet, dials neither the router's
// other address nor another bootstrap router after that: otherwise, each short
// interruption would leave it with one more link.
func TestRedialEndsSearch(t *testing.T) {
	t.Parallel()

	const (
		lost   = "192.0.2.1"
		other  = "192.0.2.2"
		silent = "192.0.2.3"
	)

	for name, test := range map[string]struct {
		router config.Router
		near   [][]string // The addresses of each near router.
	}{
		"near router with two addresses": {
			router: config.Router{MinAutoConnect: 1},
			near:   [][]string{{silent}, {lost, other}},
		},
		"two bootstrap routers": {
			router: config.Router{
				Connect:   []string{"tcp://" + silent + ":47369"},
				Bootstrap: []string{"tcp://" + lost + ":47369", "tcp://" + other + ":47369"},
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				inst := getTestInstance(t, config.MakeTestConfig(config.Store{Router: test.router}))
				router := netip.MustParseAddr("fd00::1")
				for i, hosts := range test.near {
					router = addNearRouter(t, inst, byte(1+i), hosts...)
				}
				p := New(inst, nil)
				var (
					link    *LinkBase
					up      time.Time
					dialled []string
				)
				p.AddProtocol("tcp", NewProtocol("tcp", func(_ *Peering, u *m.PeeringURL, _ netip.Addr) (Link, error) {
					dialled = append(dialled, u.Domain)
					switch {
					case u.Domain == silent:
						return noAnswer(p)
					case time.Now().Before(up):
						return nil, errors.New("connection refused")
					}
					link = testLink(t, p, router, true)
					link.peeringURL = u
					return link, p.AddLink(link)
				}, nil))
				p.mgr.Go("connect", p.connectMgr)
				defer p.mgr.Cancel()

				// Lose the link between two checks, which run every minute and
				// take 30 seconds.
				time.Sleep(45 * time.Second)
				synctest.Wait()
				dialled, up = nil, time.Now().Add(5*time.Second)
				p.RemoveLink(link)
				time.Sleep(40 * time.Second)
				synctest.Wait()
				if want := []string{lost, silent, lost}; !slices.Equal(dialled, want) {
					t.Errorf("dialled %q, want %q", dialled, want)
				}
			})
		})
	}
}

// TestRedialNewIdentity checks that this router stops to dial a lost link once
// its address is linked, also if another router answers there, as after a
// router changed its identity: otherwise, it would go on for a minute, and
// undo it if the user closes the new link.
func TestRedialNewIdentity(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		p := New(getTestInstance(t, config.MakeTestConfig(config.Store{})), nil)
		u := tcpURL("192.0.2.1")
		oldRouter, newRouter := netip.MustParseAddr("fd00::1"), netip.MustParseAddr("fd00::2")
		other := testLink(t, p, netip.MustParseAddr("fd00::3"), false)
		link := testLink(t, p, oldRouter, true)
		link.peeringURL = u
		for _, link := range []*LinkBase{other, link} {
			err := p.AddLink(link)
			if err != nil {
				t.Fatal(err)
			}
		}
		var dials int
		p.AddProtocol("tcp", NewProtocol("tcp", func(_ *Peering, u *m.PeeringURL, _ netip.Addr) (Link, error) {
			dials++
			link := testLink(t, p, newRouter, true)
			link.peeringURL = u
			return link, p.AddLink(link)
		}, nil))
		p.mgr.Go("connect", p.connectMgr)
		defer p.mgr.Cancel()

		time.Sleep(20 * time.Second)
		p.RemoveLink(link)
		time.Sleep(20 * time.Second)
		synctest.Wait()
		if dials != 1 || p.GetLink(newRouter) == nil {
			t.Fatalf("dialled %d times, want once and a link to the new router", dials)
		}
		p.CloseLink(newRouter)
		time.Sleep(20 * time.Second)
		synctest.Wait()
		if dials != 1 {
			t.Error("router dials the link that was closed again")
		}
	})
}

// TestRedialTwoLostLinks checks that of two links that are lost at once, the
// one whose router does not answer does not keep the other one from coming
// back.
func TestRedialTwoLostLinks(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		p := New(getTestInstance(t, config.MakeTestConfig(config.Store{})), nil)
		err := p.AddLink(testLink(t, p, netip.MustParseAddr("fd00::3"), false))
		if err != nil {
			t.Fatal(err)
		}
		routers := map[string]netip.Addr{
			"silent":  netip.MustParseAddr("fd00::1"),
			"answers": netip.MustParseAddr("fd00::2"),
		}
		add := func(u *m.PeeringURL) (Link, error) {
			link := testLink(t, p, routers[u.Domain], true)
			link.peeringURL = u
			return link, p.AddLink(link)
		}
		p.AddProtocol("tcp", NewProtocol("tcp", func(_ *Peering, u *m.PeeringURL, _ netip.Addr) (Link, error) {
			if u.Domain == "silent" {
				return noAnswer(p)
			}
			return add(u)
		}, nil))
		p.mgr.Go("connect", p.connectMgr)
		defer p.mgr.Cancel()

		// The order in which the two are dialled is random, so try often.
		for range 20 {
			for host, router := range routers {
				if p.GetLink(router) == nil {
					_, err = add(tcpURL(host))
					if err != nil {
						t.Fatal(err)
					}
				}
			}
			time.Sleep(2 * time.Minute)
			synctest.Wait()
			for _, router := range routers {
				p.RemoveLink(p.GetLink(router))
			}
			time.Sleep(31 * time.Second)
			synctest.Wait()
			if p.GetLink(routers["answers"]) == nil {
				t.Fatal("link not back after the first dial to the router that does not answer")
			}
		}
	})
}

// tcpURL returns the peering URL of the host.
func tcpURL(host string) *m.PeeringURL {
	return &m.PeeringURL{Protocol: "tcp", Domain: host, Port: 47369}
}

// noAnswer dials an address that does not answer, which takes 30 seconds unless
// the peering manager stops.
func noAnswer(p *Peering) (Link, error) {
	select {
	case <-time.After(30 * time.Second):
		return nil, errors.New("no answer")
	case <-p.mgr.Ctx().Done():
		return nil, p.mgr.Ctx().Err()
	}
}

// TestRedialHandsOver checks that a router whose link is lost for longer than
// redialTime is dialled as usual from then on, also in a check that began
// before: skipping it as one that redialLost dials would leave it out until the
// next check.
func TestRedialHandsOver(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		const silent, lost = "192.0.2.1", "192.0.2.2"
		p := New(getTestInstance(t, config.MakeTestConfig(config.Store{Router: config.Router{
			Connect: []string{"tcp://" + silent + ":47369", "tcp://" + lost + ":47369"},
		}})), nil)
		err := p.AddLink(testLink(t, p, netip.MustParseAddr("fd00::2"), false))
		if err != nil {
			t.Fatal(err)
		}
		var (
			link *LinkBase
			up   time.Time
		)
		p.AddProtocol("tcp", NewProtocol("tcp", func(_ *Peering, u *m.PeeringURL, _ netip.Addr) (Link, error) {
			switch {
			case u.Domain == silent:
				return noAnswer(p)
			case time.Now().Before(up):
				return nil, errors.New("connection refused")
			}
			link = testLink(t, p, netip.MustParseAddr("fd00::1"), true)
			link.peeringURL = u
			return link, p.AddLink(link)
		}, nil))
		p.mgr.Go("connect", p.connectMgr)
		defer p.mgr.Cancel()

		// The checks run every minute and dial the silent router for 30 seconds
		// first. Lose the link so that redialTime ends in the middle of that.
		time.Sleep(75 * time.Second)
		synctest.Wait()
		up = time.Now().Add(redialTime)
		p.RemoveLink(link)
		time.Sleep(redialTime + 16*time.Second)
		synctest.Wait()
		if p.GetLink(link.Peer()) == nil {
			t.Error("router not dialled in the check in which redialTime ended")
		}
	})
}

// numbered returns the name with the numbers 1 to n.
func numbered(name string, n int) []string {
	list := make([]string, n)
	for i := range list {
		list[i] = fmt.Sprintf("%s-%d", name, i+1)
	}
	return list
}

// TestAutoConnectPerRouter checks that a near router that announces 1000 dead
// addresses, on any number of listeners, has this router dial only a few of
// them, and holds up neither the bootstrap routers for long nor the near routers
// after it for good, even if another such router appears that is nearer:
// otherwise, one announcement could keep a router offline. After the last near
// router, this router begins with the nearest one again.
func TestAutoConnectPerRouter(t *testing.T) {
	t.Parallel()

	const (
		answers   = "answers"
		bootstrap = "bootstrap"
	)
	for name, test := range map[string]struct {
		listeners int
		answer    bool // Whether the dead addresses refuse at once.
		want      []string
	}{
		"no answer": {1, false, []string{
			"dead-1", "dead-2", bootstrap, "dead-3", "dead-4", bootstrap, "dead-5", "dead-6", bootstrap,
			"dead-7", "dead-8", bootstrap, "dead-9", "dead-10", bootstrap, answers,
			"nearer-1", "nearer-2", "nearer-3", "nearer-4",
		}},
		"refused": {1, true, slices.Concat(
			numbered("dead", 10), []string{answers}, numbered("dead", 10),
		)},
		"refused on many listeners": {1000, true, slices.Concat(
			numbered("dead", 10), []string{answers}, numbered("dead", 10),
		)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				inst := getTestInstance(t, config.MakeTestConfig(config.Store{Router: config.Router{
					AutoConnect: true,
					Bootstrap:   []string{"tcp://" + bootstrap + ":47369"},
				}}))
				dead := addNearRouter(t, inst, 2, "dead")
				err := inst.State().AddPublicRouterInfo(dead, &m.RouterInfo{
					IANA:      numbered("dead", 1000),
					Listeners: slices.Repeat([]string{"tcp:47369"}, test.listeners),
				})
				if err != nil {
					t.Fatal(err)
				}
				near := addNearRouter(t, inst, 3, answers)

				p := New(inst, nil)
				var dialled []string
				p.AddProtocol("tcp", NewProtocol("tcp", func(_ *Peering, u *m.PeeringURL, _ netip.Addr) (Link, error) {
					dialled = append(dialled, u.Domain)
					switch {
					case u.Domain == answers:
						link := testLink(t, p, near, true)
						return link, p.AddLink(link)
					case u.Domain == bootstrap && len(dialled) == 3:
						addNearRouter(t, inst, 1, numbered("nearer", 1000)...)
					case u.Domain != bootstrap && !test.answer:
						return noAnswer(p)
					}
					return nil, errors.New("connection refused")
				}, nil))
				p.mgr.Go("connect", p.connectMgr)
				defer p.mgr.Cancel()

				time.Sleep(9 * time.Minute)
				synctest.Wait()
				if len(dialled) < len(test.want) || !slices.Equal(dialled[:len(test.want)], test.want) {
					t.Errorf("dialled %q, want first %q", dialled, test.want)
				}
			})
		})
	}
}

// TestAutoConnectPerMinute checks how many addresses of near routers a router
// that has a link dials in each minute: if they refuse at once, a limited
// number, so that many routers that announce the addresses of someone else do
// not make it flood them; and if they do not answer, as many as fit, so that it
// gets to the routers that do answer as soon as it can.
func TestAutoConnectPerMinute(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		answer bool // Whether the addresses refuse at once.
		want   []int
	}{
		"refused":   {true, []int{20, 20, 10, 20, 20, 10}},
		"no answer": {false, []int{2, 2, 2, 2, 2, 2}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				inst := getTestInstance(t, config.MakeTestConfig(config.Store{Router: config.Router{AutoConnect: true}}))
				for i := range 5 {
					addNearRouter(t, inst, byte(1+i), numbered(fmt.Sprintf("router%d", i), 10)...)
				}
				p := New(inst, nil)
				err := p.AddLink(testLink(t, p, netip.MustParseAddr("fd00::2"), false))
				if err != nil {
					t.Fatal(err)
				}
				start := time.Now()
				dials := make([]int, len(test.want))
				p.AddProtocol("tcp", NewProtocol("tcp", func(*Peering, *m.PeeringURL, netip.Addr) (Link, error) {
					dials[int(time.Since(start).Minutes())]++
					if test.answer {
						return nil, errors.New("connection refused")
					}
					return noAnswer(p)
				}, nil))
				p.mgr.Go("connect", p.connectMgr)
				defer p.mgr.Cancel()

				time.Sleep(time.Duration(len(test.want))*time.Minute - time.Second)
				synctest.Wait()
				if !slices.Equal(dials, test.want) {
					t.Errorf("dialled %v addresses in each minute, want %v", dials, test.want)
				}
			})
		})
	}
}

// remoteAddrConn is a net.Conn with the remote address addr, so that a link
// over a pipe has the remote address of a network connection.
type remoteAddrConn struct {
	net.Conn

	addr net.Addr
}

// RemoteAddr returns addr.
func (c remoteAddrConn) RemoteAddr() net.Addr { return c.addr }

// TestRemoveLinkHoldsOneFormerPeerPerSource checks that removing a listed link
// holds its peer as a former peer of the link's source, an IPv4 address or an
// IPv6 /48, so that the router table holds only the latest former peer of
// each source, and the former peers of other sources stay held. The steps run
// in order on one Peering.
func TestRemoveLinkHoldsOneFormerPeerPerSource(t *testing.T) {
	t.Parallel()

	i := getTestInstance(t, config.MakeTestConfig(config.Store{}))
	p := New(i, nil)
	// formerPeerHeld returns whether the router table holds the router as a
	// former peer: of the holds that these routers can have, only that one
	// lasts a day.
	formerPeerHeld := func(router netip.Addr) bool {
		return i.State().ReplayInfo(router).KeepUntil.After(time.Now().Add(24 * time.Hour))
	}

	steps := []struct {
		peer   netip.Addr
		remote string
	}{
		{netip.MustParseAddr("fd00::1"), "192.0.2.1:1001"},
		{netip.MustParseAddr("fd00::2"), "192.0.2.1:1002"},
		{netip.MustParseAddr("fd00::3"), "198.51.100.1:1001"},
		{netip.MustParseAddr("fd00::4"), "[2001:db8:1:1::1]:1001"},
		{netip.MustParseAddr("fd00::5"), "[2001:db8:1:2::1]:1001"},
		{netip.MustParseAddr("fd00::6"), "[2001:db8:2::1]:1001"},
	}
	for _, step := range steps {
		err := i.State().AddRouter(&m.PublicAddress{IP: step.peer, Type: crop.KeyPairTypeEd25519}, false)
		if err != nil {
			t.Fatal(err)
		}
		link := testLink(t, p, step.peer, true)
		link.conn = remoteAddrConn{Conn: link.conn, addr: net.TCPAddrFromAddrPort(netip.MustParseAddrPort(step.remote))}
		err = p.AddLink(link)
		if err != nil {
			t.Fatal(err)
		}
		p.RemoveLink(link)
		if !formerPeerHeld(step.peer) {
			t.Fatalf("%s from %s not held after its link was removed", step.peer, step.remote)
		}
	}

	// fd00::1 and fd00::4 had the source of a later former peer.
	for _, step := range steps {
		want := step.peer != netip.MustParseAddr("fd00::1") && step.peer != netip.MustParseAddr("fd00::4")
		if formerPeerHeld(step.peer) != want {
			t.Errorf("%s from %s: held %v, want %v", step.peer, step.remote, !want, want)
		}
	}
}

// TestSetupErrorLevel checks that a setup refused because the router is
// linked, or because a handshake with it is in progress, is logged at Debug,
// as it is normal when two routers dial each other, and any other failure at
// Warn.
func TestSetupErrorLevel(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name string
		err  error
		want slog.Level
	}{
		{"linked to the router", fmt.Errorf("peering step 1: %w", &alreadyLinkedError{router: netip.MustParseAddr("fd00::1")}), slog.LevelDebug},
		{"handshake in progress", fmt.Errorf("peering step 1: %w", ErrHandshakeInProgress), slog.LevelDebug},
		{"ErrAlreadyLinked", ErrAlreadyLinked, slog.LevelDebug},
		{"other failure", errors.New("universe mismatch"), slog.LevelWarn},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := setupErrorLevel(test.err); got != test.want {
				t.Errorf("%v: got %v, want %v", test.err, got, test.want)
			}
		})
	}
}

// TestSetupTimesOut checks that a setup whose remote stops answering after
// the handshake reserved its router fails at the setup deadline, releases the
// router and drops the key exchange that it completed as server at step 2, so
// that a remote that vanished mid-handshake neither locks its router out of
// every later handshake nor leaves the exchange's keys in the router's
// session.
func TestSetupTimesOut(t *testing.T) {
	t.Parallel()

	i1 := getTestInstance(t, config.MakeTestConfig(config.Store{}))
	i2 := getTestInstance(t, config.MakeTestConfig(config.Store{}))
	p1 := New(i1, nil)
	// Leave the setup time for step 2, also under the race detector.
	p1.setupTimeout = time.Second
	p2 := New(i2, nil)
	conn1, conn2 := net.Pipe()
	t.Cleanup(func() {
		_ = conn1.Close()
		_ = conn2.Close()
	})
	link1 := newLinkBase(conn1, nil, false, p1)
	link2 := newLinkBase(conn2, nil, true, p2)

	// The remote sends its peering request, answers the request that it
	// reads at step 1, so that the setup reserves the remote's router at
	// step 2, and then stops answering. Its reads and writes run apart, as a
	// pipe has no buffer. It reads the setup's request, its response and
	// then its ack, which shows that step 2 ran.
	remote, request, err := p2.createPeeringRequest(true)
	if err != nil {
		t.Fatal(err)
	}
	in := make(chan frame.Frame, 4)
	go func() {
		defer close(in)
		for {
			f, err := link2.readFrame(i2.FrameBuilder())
			if err != nil {
				return
			}
			in <- f
		}
	}()
	out := make(chan frame.Frame, 2)
	go func() {
		for f := range out {
			err := link2.writeFrame(f)
			if err != nil {
				return
			}
		}
	}()
	out <- request
	acked := make(chan struct{})
	go func() {
		defer close(out)
		f, ok := <-in
		if !ok {
			return
		}
		response, err := remote.handle(f)
		if err == nil {
			out <- response
		}
		frames := 1
		for range in {
			frames++
			if frames == 3 {
				close(acked)
			}
		}
	}()

	result := make(chan error, 1)
	go func() {
		_, err := link1.handleSetupMessages(false)
		result <- err
	}()
	select {
	case err := <-result:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("got %v, want %v", err, os.ErrDeadlineExceeded)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("setup without answers did not time out")
	}
	select {
	case <-acked:
	case <-time.After(5 * time.Second):
		t.Fatal("setup timed out before step 2")
	}
	if p1.HandshakeInProgress(i2.Identity().IP) {
		t.Fatal("router still reserved after the setup timed out")
	}
	routerSession := i1.State().GetSession(i2.Identity().IP)
	if routerSession == nil {
		t.Fatal("no session with the remote's router")
	}
	session := &state.EncryptionSessionTestHelper{EncryptionSession: routerSession.Encryption()}
	if session.CompletedKeyExchangeKept() {
		t.Fatal("server kept its completed key exchange after the setup timed out")
	}
}

// errLiftRefused is the error of a deadlineConn that refuses to lift its
// deadline.
var errLiftRefused = errors.New("lifting the deadline refused")

// deadlineConn records the deadline that SetDeadline set last. If refuseLift
// is set, it refuses to lift the deadline, as a closed connection does.
type deadlineConn struct {
	net.Conn

	refuseLift bool
	set        bool
	deadline   time.Time
}

func (c *deadlineConn) SetDeadline(deadline time.Time) error {
	if c.refuseLift && deadline.IsZero() {
		return errLiftRefused
	}
	c.set, c.deadline = true, deadline
	return c.Conn.SetDeadline(deadline)
}

// pipeSetup runs the setup of a link between p1, as server, and p2, as
// client, over two pipes that a copy connects, as the pipe protocol does, so
// that both sides can send their request first. If refuseLift is set, the
// client's connection refuses to lift the setup deadline. It returns both
// connections, which only the setups used, and the error of each setup.
func pipeSetup(t *testing.T, p1, p2 *Peering, refuseLift bool) (server, client *deadlineConn, serverErr, clientErr error) {
	t.Helper()

	c, a := net.Pipe()
	b, s := net.Pipe()
	go copyPipe(a, b)
	go copyPipe(b, a)
	server = &deadlineConn{Conn: s}
	client = &deadlineConn{Conn: c, refuseLift: refuseLift}
	t.Cleanup(func() {
		_ = server.Close()
		_ = client.Close()
	})

	serverResult := make(chan error, 1)
	go func() {
		_, err := newLinkBase(server, nil, false, p1).handleSetupMessages(false)
		serverResult <- err
	}()
	_, clientErr = newLinkBase(client, nil, true, p2).handleSetupMessages(true)
	return server, client, <-serverResult, clientErr
}

// TestSetupLiftsDeadline checks that a setup that succeeds lifts the deadline
// that bounded it, on both sides, so that the deadline bounds the setup and
// not the link.
func TestSetupLiftsDeadline(t *testing.T) {
	t.Parallel()

	p1 := New(getTestInstance(t, config.MakeTestConfig(config.Store{})), nil)
	p2 := New(getTestInstance(t, config.MakeTestConfig(config.Store{})), nil)
	server, client, serverErr, clientErr := pipeSetup(t, p1, p2, false)
	if serverErr != nil || clientErr != nil {
		t.Fatalf("setup failed: server: %v, client: %v", serverErr, clientErr)
	}
	for _, conn := range []*deadlineConn{server, client} {
		if !conn.set || !conn.deadline.IsZero() {
			t.Fatalf("setup left the deadline %v on the connection (set: %v)", conn.deadline, conn.set)
		}
	}
}

// TestSetupDropsCompletedKeyExchange checks that a setup that fails after the
// client completed its key exchange at step 3, here because lifting the setup
// deadline fails, drops the exchange, so that its keys do not stay in the
// router's session.
func TestSetupDropsCompletedKeyExchange(t *testing.T) {
	t.Parallel()

	i1 := getTestInstance(t, config.MakeTestConfig(config.Store{}))
	i2 := getTestInstance(t, config.MakeTestConfig(config.Store{}))
	_, _, serverErr, clientErr := pipeSetup(t, New(i1, nil), New(i2, nil), true)
	if serverErr != nil {
		t.Fatal(serverErr)
	}
	if !errors.Is(clientErr, errLiftRefused) {
		t.Fatalf("got %v, want %v", clientErr, errLiftRefused)
	}
	session := &state.EncryptionSessionTestHelper{EncryptionSession: i2.State().GetSession(i1.Identity().IP).Encryption()}
	if session.CompletedKeyExchangeKept() {
		t.Fatal("client kept its completed key exchange after the setup failed")
	}
}

// TestServerDropsFailedKeyExchange checks that a server whose key exchange
// fails, as it does when the client offers a low-order X25519 point, keeps no
// keys of it in the router's session once the handshake failed.
func TestServerDropsFailedKeyExchange(t *testing.T) {
	t.Parallel()

	iA := getTestInstance(t, config.MakeTestConfig(config.Store{}))
	iB := getTestInstance(t, config.MakeTestConfig(config.Store{}))
	routerA, routerB := iA.Identity().IP, iB.Identity().IP
	a, requestA, err := New(iA, nil).createPeeringRequest(false)
	if err != nil {
		t.Fatal(err)
	}
	b, requestB, err := New(iB, nil).createPeeringRequest(true)
	if err != nil {
		t.Fatal(err)
	}
	response, err := b.handle(requestA)
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.handle(requestB)
	if err != nil {
		t.Fatal(err)
	}

	// B signs a response that offers LegacySuite's X25519 key exchange with an
	// all-zero key, a low-order point, whose ECDH fails.
	r := new(peeringResponse)
	err = cbor.Unmarshal(response.MessageData(), r)
	if err != nil {
		t.Fatal(err)
	}
	r.KeyExchanges = []state.KeyShare{{Type: m.LegacySuite, Key: make([]byte, 32)}}
	msg, err := cbor.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	err = response.ReplyTo(routerB, routerA, nil, msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = response.Seal(iB.State().GetSession(routerA))
	if err != nil {
		t.Fatal(err)
	}

	_, err = a.handle(response)
	if err == nil {
		t.Fatal("low-order key exchange accepted")
	}
	// The failure comes after the reservation, at the key exchange.
	if !a.peering.HandshakeInProgress(routerB) {
		t.Fatalf("handshake failed before the key exchange: %v", err)
	}
	a.cancelKeyExchange()
	a.endHandshake()
	session := &state.EncryptionSessionTestHelper{EncryptionSession: iA.State().GetSession(routerB).Encryption()}
	if session.CompletedKeyExchangeKept() {
		t.Fatal("server kept the keys of its failed key exchange")
	}
}

// TestCopyLinksLocksLinks checks that copying the link list, as Stop does,
// takes the lock that AddLink and RemoveLink write the list under: a copy that
// races a write aborts the process.
func TestCopyLinksLocksLinks(t *testing.T) {
	t.Parallel()

	p := New(getTestInstance(t, config.MakeTestConfig(config.Store{})), nil)
	router := netip.MustParseAddr("fd00::1")
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 10000 {
			p.linksLock.Lock()
			p.links[router] = nil
			p.linksLock.Unlock()
			p.linksLock.Lock()
			delete(p.links, router)
			p.linksLock.Unlock()
		}
	}()
	for {
		select {
		case <-done:
			return
		default:
			_ = p.copyLinksWithLocking()
		}
	}
}

// dialedLinkStub is the link of a connection that a handshake comes through,
// before the handshake is done.
type dialedLinkStub struct {
	frame.LinkAccessor

	outgoing bool
}

func (l dialedLinkStub) Peer() netip.Addr { return netip.Addr{} }
func (l dialedLinkStub) Outgoing() bool   { return l.outgoing }

// TestHandshakeAdmitsDialedPeerToFullTable checks that a full router table
// admits the router of a handshake on a connection that this router opened,
// so that a full table does not keep this router from peering, and refuses
// the router of a connection that the other router opened.
func TestHandshakeAdmitsDialedPeerToFullTable(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name     string
		outgoing bool
	}{
		{"dialed here", true},
		{"dialed there", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			iA := getTestInstance(t, config.MakeTestConfig(config.Store{Router: config.Router{NetworkSize: 1}}))
			iB := getTestInstance(t, config.MakeTestConfig(config.Store{}))
			held := netip.MustParseAddr("fd00::1")
			err := iA.State().AddRouter(&m.PublicAddress{IP: held, Type: crop.KeyPairTypeEd25519}, false)
			if err != nil {
				t.Fatal(err)
			}
			iA.State().GetSession(held).RecordTraffic(false)

			a, _, err := New(iA, nil).createPeeringRequest(false)
			if err != nil {
				t.Fatal(err)
			}
			_, requestB, err := New(iB, nil).createPeeringRequest(true)
			if err != nil {
				t.Fatal(err)
			}
			requestB.SetRecvLink(dialedLinkStub{outgoing: test.outgoing})
			_, err = a.handle(requestB)

			admitted := iA.State().GetSession(iB.Identity().IP) != nil
			if admitted != test.outgoing {
				t.Fatalf("router admitted: %v, want %v (err: %v)", admitted, test.outgoing, err)
			}
			if !test.outgoing && !errors.Is(err, state.ErrTableFull) {
				t.Fatalf("got %v, want %v", err, state.ErrTableFull)
			}
		})
	}
}

// TestLinkSetupWithIdentityTypes checks that two routers with identities of
// each identity key pair type, offering every suite, set up a link
// through the link reader, which bounds the frames of the setup to
// maxSetupLength, and take each other into their tables with that type, so
// that the setup messages of post-quantum identities fit the bound.
func TestLinkSetupWithIdentityTypes(t *testing.T) {
	t.Parallel()

	for _, kpType := range []crop.KeyPairType{m.AddressKeyToolID, crop.KeyPairTypeMLDSA65Ed25519, crop.KeyPairTypeMLDSA87ECDSAP521} {
		t.Run(string(kpType), func(t *testing.T) {
			t.Parallel()

			// Offer every suite, which makes the setup messages largest.
			every := config.Store{Router: config.Router{EncryptionSuites: m.SuiteNames()}}
			i1, i2, p1, p2 := pipePeeringsOfType(t, config.MakeTestConfig(every), config.MakeTestConfig(every), kpType)
			link, err := dialPipe(p2)
			if err != nil {
				t.Fatal(err)
			}
			waitFor(t, "the link", func() bool { return p1.GetLink(i2.Identity().IP) != nil })
			if link.Peer() != i1.Identity().IP {
				t.Fatalf("link to %s, want %s", link.Peer(), i1.Identity().IP)
			}
			for _, pair := range []struct {
				name         string
				router, peer instance
			}{{"listener", i1, i2}, {"dialer", i2, i1}} {
				t.Run(pair.name, func(t *testing.T) {
					t.Parallel()

					session := pair.router.State().GetSession(pair.peer.Identity().IP)
					if session == nil || session.Address().Type != kpType {
						t.Fatalf("peer not in the table with key pair type %s", kpType)
					}
				})
			}
		})
	}
}

// TestSendReturnsDroppedFrame checks that a link whose send queue is full
// returns the frame that it drops to the pool, for priority and regular
// frames, so that frames dropped under load do not each cost a new slice.
func TestSendReturnsDroppedFrame(t *testing.T) {
	t.Parallel()

	for _, prio := range []bool{true, false} {
		t.Run(fmt.Sprintf("priority %v", prio), func(t *testing.T) {
			t.Parallel()

			// Unbuffered queues that no one reads are full.
			link := &LinkBase{sendQueuePrio: make(chan frame.Frame), sendQueueRegl: make(chan frame.Frame)}
			f, err := frame.NewFrameBuilder().NewFrameV2(netip.MustParseAddr("fd00::1"), netip.MustParseAddr("fd00::2"), frame.RouterPing, nil, []byte("ping"), nil)
			if err != nil {
				t.Fatal(err)
			}
			send := link.Send
			if prio {
				send = link.SendPriority
			}
			err = send(f)
			if err != nil {
				t.Fatal(err)
			}
			if !testutil.ReturnedToPool(f) {
				t.Error("dropped frame not returned to the pool")
			}
		})
	}
}
