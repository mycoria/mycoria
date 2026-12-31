package router

import "testing"

// TestInputTakesBursts checks that the router's input takes a burst of frames
// while no worker is waiting for one. The switch drops a frame that the input
// does not take at once, so an input without room for a burst loses traffic,
// pings and key exchanges whenever all workers are busy for a moment.
func TestInputTakesBursts(t *testing.T) {
	t.Parallel()

	// The router is not started, so no worker takes a frame out.
	r := newTestRouter(t)
	for i := range 100 {
		select {
		case r.Input() <- nil:
		default:
			t.Fatalf("input refused frame %d of a burst of 100", i+1)
		}
	}
}
