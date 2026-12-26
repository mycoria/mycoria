package state

import (
	"maps"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// Quality is how well regular frames, such as of traffic, get from this router
// to another one and back, end to end, as the other router's acknowledgements
// tell. It is the other router's word, for display only.
type Quality struct {
	// Loss is how many percent of the 64 frames before the latest one that
	// the router opened it did not open: they got lost, are late, or came
	// too late.
	Loss uint8
	// RoundTrip is the shortest of the latest round trips measured, or zero
	// if there is none. The router acknowledges a frame on the next one that
	// it sends, so that a round trip is as long as a frame takes there and
	// back only while traffic flows both ways, and longer otherwise.
	RoundTrip time.Duration
}

// RouterQuality is the Quality of the frames to a router.
type RouterQuality struct {
	Quality

	Router netip.Addr
}

const (
	// roundTripSamples is how many round trips a session keeps, of which it
	// reports the shortest: enough to hide the ones that waited for the
	// other router to send something, and few enough to follow a change of
	// the route.
	roundTripSamples = 16

	// maxRoundTrip is the longest round trip that counts as one. A longer one
	// only tells how long the other router had nothing to send.
	maxRoundTrip = 5 * time.Second
)

// sendQuality measures the Quality of the frames that a session cipher seals.
// To measure round trips, it times one frame at a time: from when it is sealed
// to when the router acknowledges it, or a later one if it got lost. It is
// safe for concurrent use.
type sendQuality struct {
	// timed is the sequence number of the frame that is being timed, or zero
	// if there is none.
	timed atomic.Uint64

	lock     sync.Mutex
	timedAt  time.Time
	acked    bool // whether the router acknowledged a frame
	recvRate uint8
	// roundTrips are the latest round trips, in a ring whose next slot is
	// next; zero ones are not measured yet.
	roundTrips [roundTripSamples]time.Duration
	next       int
}

// frameSealed starts to time the frame seq, which was just sealed, if none is
// being timed. It reads the time only then, not for every frame.
func (q *sendQuality) frameSealed(seq uint64) {
	if q.timed.Load() != 0 {
		return
	}
	q.lock.Lock()
	defer q.lock.Unlock()

	if q.timed.Load() == 0 {
		q.timedAt = time.Now()
		q.timed.Store(seq)
	}
}

// frameAcked records the router's highest acknowledgement, ack, and its
// receive rate in percent, from a frame that opened.
func (q *sendQuality) frameAcked(ack uint64, recvRate uint8) {
	q.lock.Lock()
	defer q.lock.Unlock()

	q.acked = true
	q.recvRate = min(recvRate, 100)
	if timed := q.timed.Load(); timed == 0 || ack < timed {
		return
	}
	roundTrip := time.Since(q.timedAt)
	q.timed.Store(0)
	if roundTrip <= maxRoundTrip {
		q.roundTrips[q.next] = roundTrip
		q.next = (q.next + 1) % len(q.roundTrips)
	}
}

// get returns the quality, or false if the router acknowledged no frame yet.
func (q *sendQuality) get() (quality Quality, ok bool) {
	q.lock.Lock()
	defer q.lock.Unlock()

	if !q.acked {
		return Quality{}, false
	}
	quality.Loss = 100 - q.recvRate
	for _, roundTrip := range q.roundTrips {
		if roundTrip != 0 && (quality.RoundTrip == 0 || roundTrip < quality.RoundTrip) {
			quality.RoundTrip = roundTrip
		}
	}
	return quality, true
}

// Quality returns how well the regular frames of the session get to the router
// and back, since its last key exchange, or false if the router acknowledged
// none yet. It is safe for concurrent use.
func (s *EncryptionSession) Quality() (quality Quality, ok bool) {
	if s == nil {
		return Quality{}, false
	}
	class := s.class(false)
	if class == nil {
		return Quality{}, false
	}
	return class.quality.get()
}

// RouterQualities returns the quality of the frames to each router that
// acknowledged some since the last key exchange with it, sorted by the
// router's IP. It is safe for concurrent use.
func (state *State) RouterQualities() []RouterQuality {
	state.routersLock.Lock()
	sessions := slices.Collect(maps.Values(state.routers))
	state.routersLock.Unlock()

	qualities := make([]RouterQuality, 0, 8)
	for _, s := range sessions {
		if quality, ok := s.currentEncryption().Quality(); ok {
			qualities = append(qualities, RouterQuality{Quality: quality, Router: s.id})
		}
	}
	slices.SortFunc(qualities, func(a, b RouterQuality) int { return a.Router.Compare(b.Router) })
	return qualities
}
