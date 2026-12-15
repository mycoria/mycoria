package peering

import (
	"net/netip"
	"os"
	"testing"
	"time"

	"golang.org/x/exp/slog"

	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/frame"
	"github.com/mycoria/mycoria/m"
)

var testRequest = "hello world"

// TestProtocol checks that two routers link through a peering protocol and
// exchange a frame, that linked peers are pinned in each other's tables, and
// that a former peer is no longer pinned once the links close, but held for a
// week. The steps run in order on one pair of routers.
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
	linked := time.Now()
	link, err := p2.PeerWith(&m.PeeringURL{Protocol: "pipe"}, netip.IPv4Unspecified())
	if err != nil {
		t.Fatal(err)
	}

	testFrame, err := i2.FrameBuilder().NewFrameV2(
		m.RouterAddress,
		m.RouterAddress,
		frame.RouterPing,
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

	// Linked peers are pinned in each other's router table, and the keys that
	// peering set up hold them as long as unused keys stay, as keys set up by
	// a hello do.
	for _, view := range []struct {
		local  instance
		remote netip.Addr
	}{
		{i1, i2.Identity().IP},
		{i2, i1.Identity().IP},
	} {
		info := view.local.State().ReplayInfo(view.remote)
		if !info.Known || !info.Pinned || info.KeepUntil.Before(linked.Add(time.Hour)) {
			t.Fatalf("table entry of linked peer: %+v", info)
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

	// Peers whose links are closed are no longer pinned, but held for a week.
	info := i1.State().ReplayInfo(i2.Identity().IP)
	if info.Pinned {
		t.Fatal("peer still pinned after its link closed")
	}
	if info.KeepUntil.Before(time.Now().Add(7*24*time.Hour - time.Minute)) {
		t.Fatalf("former peer held until %v, want a week", info.KeepUntil)
	}
}
