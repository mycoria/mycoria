package switchr

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/frame"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/mgr"
	"github.com/mycoria/mycoria/peering"
	"github.com/mycoria/mycoria/state"
	"github.com/mycoria/mycoria/testutil"
)

// testInstance is an instance with a peering that has no links, and the
// given identity or an empty one.
type testInstance struct {
	peering  *peering.Peering
	identity *m.Address
}

func (i *testInstance) Version() string        { return "v0.0.0" }
func (i *testInstance) Config() *config.Config { return &config.Config{} }
func (i *testInstance) Identity() *m.Address {
	if i.identity != nil {
		return i.identity
	}
	return &m.Address{}
}
func (i *testInstance) State() *state.State       { return nil }
func (i *testInstance) Peering() *peering.Peering { return i.peering }

// TestForwardByLabelRefusesLargeFrames checks that ForwardByLabel refuses a
// frame larger than frame.MaxForwardedFrameSize before it looks for the link,
// so that a peer cannot fill a link's send queue with frames that take the
// largest pooled slices; and that it takes a frame of that size.
func TestForwardByLabelRefusesLargeFrames(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name    string
		size    int
		refused bool
	}{
		{"largest forwarded", frame.MaxForwardedFrameSize, false},
		{"one byte larger", frame.MaxForwardedFrameSize + 1, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			s := New(&testInstance{peering: peering.New(nil, nil)}, nil)
			f := testFrameOfSize(t, test.size)
			defer f.ReturnToPool()

			err := s.ForwardByLabel(f, 5)
			if got := errors.Is(err, frame.ErrTooLargeToForward); got != test.refused {
				t.Fatalf("refused as too large: %v (%v), want %v", got, err, test.refused)
			}
			if !test.refused && err == nil {
				t.Fatal("forwarded to a label without a link")
			}
		})
	}
}

// testFrameOfSize returns an unsigned ping frame that takes size bytes, as an
// appendix fills what its message does not.
func testFrameOfSize(t *testing.T, size int) frame.Frame {
	t.Helper()

	src := netip.MustParseAddr("fd00::1")
	dst := netip.MustParseAddr("fd00::2")
	b := frame.NewFrameBuilder()
	message := make([]byte, 1000)
	f, err := b.NewFrameV2(src, dst, frame.RouterPing, nil, message, nil)
	if err != nil {
		t.Fatal(err)
	}
	appendix := make([]byte, size-f.Size())
	f.ReturnToPool()
	f, err = b.NewFrameV2(src, dst, frame.RouterPing, nil, message, appendix)
	if err != nil {
		t.Fatal(err)
	}
	if f.Size() != size {
		t.Fatalf("frame takes %d bytes, want %d", f.Size(), size)
	}
	return f
}

// TestHandleReturnsDroppedFrames checks that the switch returns to the pool
// every frame that it drops: one that the router's full input does not take,
// one that fails to switch, and one from this router that a peer sent back,
// so that frames that any peer can make the switch drop do not each cost a
// new slice.
func TestHandleReturnsDroppedFrames(t *testing.T) {
	t.Parallel()

	src := netip.MustParseAddr("fd00::1")
	dst := netip.MustParseAddr("fd00::2")
	for _, test := range []struct {
		name     string
		labels   []byte
		identity *m.Address
	}{
		{"router input full", nil, nil},
		{"no recv link to switch by", []byte{1, 2}, nil},
		{"from this router", nil, &m.Address{IP: src}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// An unbuffered router input that no one reads is full.
			s := New(&testInstance{peering: peering.New(nil, nil), identity: test.identity}, make(chan frame.Frame))
			f, err := frame.NewFrameBuilder().NewFrameV2(src, dst, frame.RouterPing, test.labels, []byte("ping"), nil)
			if err != nil {
				t.Fatal(err)
			}
			var w *mgr.WorkerCtx
			err = mgr.New("test").Do("test", func(wc *mgr.WorkerCtx) error {
				w = wc
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}

			s.handle(w, f)
			if !testutil.ReturnedToPool(f) {
				t.Error("dropped frame not returned to the pool")
			}
		})
	}
}
