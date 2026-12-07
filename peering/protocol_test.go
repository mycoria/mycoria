package peering

import (
	"net/netip"
	"os"
	"testing"

	"golang.org/x/exp/slog"

	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/frame"
	"github.com/mycoria/mycoria/m"
)

var testRequest = "hello world"

func TestProtocol(t *testing.T) {
	t.Parallel()

	// Configure logging.
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelDebug})))

	// Build peering instances.
	c := config.MakeTestConfig(config.Store{
		Router: config.Router{
			Universe:       "test",
			UniverseSecret: "password",
		},
	})
	i1 := getTestInstance(t, c)
	i2 := getTestInstance(t, c)
	p1 := New(i1, make(chan frame.Frame))
	p2 := New(i2, make(chan frame.Frame))

	err := p1.Start()
	if err != nil {
		t.Fatal(err)
	}
	err = p2.Start()
	if err != nil {
		t.Fatal(err)
	}

	// Handle frames to receive result.
	var (
		result1  string
		arrived1 = make(chan struct{})
	)
	go func() {
		f := <-p1.frameHandler
		result1 = string(f.MessageData())
		close(arrived1)
	}()

	// Add pipe protocol for testing.
	pipe1, pipe2 := NewConnectedPipeStacks()
	p1.AddProtocol("pipe", pipe1)
	p2.AddProtocol("pipe", pipe2)

	// Start listener.
	_, err = p1.StartListener(&m.PeeringURL{Protocol: "pipe"}, netip.IPv4Unspecified())
	if err != nil {
		t.Fatal(err)
	}

	// Connect to listener.
	link, err := p2.PeerWith(&m.PeeringURL{Protocol: "pipe"}, netip.IPv4Unspecified())
	if err != nil {
		t.Fatal(err)
	}

	testFrame, err := i2.FrameBuilder().NewFrameV1(
		m.RouterAddress,
		m.RouterAddress,
		frame.NetworkTraffic,
		nil,
		[]byte(testRequest),
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	err = link.Send(testFrame)
	if err != nil {
		t.Fatal(err)
	}

	// Wait for message to arrive.
	<-arrived1
	if result1 != testRequest {
		t.Fatalf("received %q, want %q", result1, testRequest)
	}
	t.Log("received test message!")

	// Linked peers are pinned in each other's replay table, and their
	// handshake recorded no link.
	for _, view := range []struct {
		local  instance
		remote netip.Addr
	}{
		{i1, i2.Identity().IP},
		{i2, i1.Identity().IP},
	} {
		info := view.local.State().ReplayInfo(view.remote)
		if !info.Known || !info.Pinned || info.Via.IsValid() {
			t.Fatalf("replay entry of linked peer: %+v", info)
		}
	}

	err = p1.Stop()
	if err != nil {
		t.Fatal(err)
	}
	err = p2.Stop()
	if err != nil {
		t.Fatal(err)
	}

	// Peers whose links are closed are no longer pinned.
	if i1.State().ReplayInfo(i2.Identity().IP).Pinned {
		t.Fatal("peer still pinned after its link closed")
	}
}

// TestRemoveReplacedLink checks that removing a link that a second link to
// the same peer replaced leaves the peer listed, routed and pinned in the
// replay table, and the second link's label listed, so that a peer that
// connected twice keeps working when one of the links closes.
func TestRemoveReplacedLink(t *testing.T) {
	t.Parallel()

	i := getTestInstance(t, config.MakeTestConfig(config.Store{}))
	p := New(i, nil)
	peer := netip.MustParseAddr("fd00::1")
	// Both setups may derive the same switch label.
	first := &LinkBase{peer: peer, switchLabel: 1, peering: p}
	second := &LinkBase{peer: peer, switchLabel: 1, peering: p}
	for _, link := range []*LinkBase{first, second} {
		err := p.AddLink(link)
		if err != nil {
			t.Fatal(err)
		}
	}

	p.RemoveLink(first)
	if p.GetLink(peer) != Link(second) || p.GetLinkByLabel(1) != Link(second) {
		t.Fatal("second link not listed after the first was removed")
	}
	if _, routed := i.RoutingTable().LookupNearest(peer); !routed {
		t.Fatal("peer not routed after the first link was removed")
	}
	if !i.State().ReplayInfo(peer).Pinned {
		t.Fatal("peer not pinned after the first link was removed")
	}

	p.RemoveLink(second)
	if p.GetLink(peer) != nil || p.GetLinkByLabel(1) != nil {
		t.Fatal("link listed after both were removed")
	}
	if _, routed := i.RoutingTable().LookupNearest(peer); routed {
		t.Fatal("peer routed after both links were removed")
	}
	if i.State().ReplayInfo(peer).Pinned {
		t.Fatal("peer pinned after both links were removed")
	}
}
