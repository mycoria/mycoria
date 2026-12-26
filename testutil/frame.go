package testutil

import "github.com/mycoria/mycoria/frame"

// ReturnedToPool reports whether f went back to its pool, as returning it
// again then panics; if not, it returns f now. It holds only once every frame
// built after f went back too, as the pool hands f out again.
func ReturnedToPool(f frame.Frame) (returned bool) {
	defer func() {
		returned = recover() != nil
	}()
	f.ReturnToPool()
	return false
}
