package router

import (
	"errors"
	"testing"

	"github.com/mycoria/mycoria/frame"
	"github.com/mycoria/mycoria/m"
)

// TestRouteFrameRefusesLargeFrames checks that RouteFrame refuses a frame
// larger than frame.MaxForwardedFrameSize before it looks for a route, so
// that a peer cannot fill a link's send queue with frames that take the
// largest pooled slices, and that this router sends no frame that the next
// hop would drop; and that it takes a frame of that size.
func TestRouteFrameRefusesLargeFrames(t *testing.T) {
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

			r := newTestRouter(t)
			src := r.instance.Identity().IP
			dst := m.RoutingAddressPrefix.Addr().Next()
			f := testFrameOfSize(t, src, dst, test.size)
			defer f.ReturnToPool()

			err := r.RouteFrame(f)
			if got := errors.Is(err, frame.ErrTooLargeToForward); got != test.refused {
				t.Fatalf("refused as too large: %v (%v), want %v", got, err, test.refused)
			}
			if !test.refused && !errors.Is(err, ErrTableEmpty) {
				t.Fatalf("got %v, want %v from the empty table", err, ErrTableEmpty)
			}
		})
	}
}
