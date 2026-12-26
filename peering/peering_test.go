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
// checked, so that they leave the router's replay time alone, which the next
// frames of the handshake in progress are checked against; and that a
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
		p1.checkConnect(w, connected)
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

// TestRemoveLinkTriggersPeering checks that losing the last listed link
// triggers peering only if the link was up for minTriggerUptime, and that
// removing a link whose setup failed, which was never listed, triggers
// nothing, so that a router that fails each handshake, or completes it and
// closes the link, is not dialled again at once. The steps run in order on
// one Peering.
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
		uptime  time.Duration
		trigger bool
	}{
		{minTriggerUptime - time.Second, false},
		{minTriggerUptime, true},
	} {
		link := testLink(t, p, netip.MustParseAddr("fd00::1"), true)
		link.started = time.Now().Add(-test.uptime)
		err := p.AddLink(link)
		if err != nil {
			t.Fatal(err)
		}
		p.RemoveLink(link)
		if triggered() != test.trigger {
			t.Fatalf("link up for %v: triggered peering %v, want %v", test.uptime, !test.trigger, test.trigger)
		}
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
