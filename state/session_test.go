package state

import (
	mathrand "math/rand"
	"net/netip"
	"testing"
	"time"

	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/m"
)

var testData = []byte("The quick brown fox jumps over the lazy dog. ")

// TestReceiveTracker checks the ack and receive rate that frames carry back:
// the highest sequence number opened, and the percentage of the 64 below it
// that were opened, whatever order they came in.
func TestReceiveTracker(t *testing.T) {
	t.Parallel()

	seqs := func(from, to, step uint64) []uint64 {
		var s []uint64
		for seq := from; seq <= to; seq += step {
			s = append(s, seq)
		}
		return s
	}
	tests := []struct {
		name     string
		seqs     []uint64
		wantAck  uint64
		wantRate uint8
	}{
		{name: "none", wantAck: 0, wantRate: 100},
		{name: "in order", seqs: seqs(1, 100, 1), wantAck: 100, wantRate: 100},
		{name: "every other one", seqs: seqs(2, 200, 2), wantAck: 200, wantRate: 50},
		{name: "gap", seqs: append(seqs(1, 10, 1), seqs(12, 20, 1)...), wantAck: 20, wantRate: 98},
		{name: "late one fills its gap", seqs: append(append(seqs(1, 10, 1), seqs(12, 20, 1)...), 11), wantAck: 20, wantRate: 100},
		{name: "late one at the window's edge", seqs: append(append(seqs(1, 35, 1), seqs(37, 100, 1)...), 36), wantAck: 100, wantRate: 100},
		{name: "gap of 64", seqs: []uint64{1, 65}, wantAck: 65, wantRate: 1},
		{name: "gap beyond the window", seqs: []uint64{1, 100}, wantAck: 100, wantRate: 0},
		{name: "older than the window", seqs: append(seqs(1, 100, 1), 30), wantAck: 100, wantRate: 100},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rt := &receiveTracker{received: fullReceived}
			for _, seq := range tt.seqs {
				rt.record(seq)
			}
			ack, rate := rt.ack()
			if ack != tt.wantAck || rate != tt.wantRate {
				t.Errorf("%s: ack %d, rate %d; want %d, %d", tt.name, ack, rate, tt.wantAck, tt.wantRate)
			}
		})
	}
}

// TestTimeSequence checks that the replay check accepts the times that Next
// hands out in order, and refuses duplicates and late ones when they arrive
// shuffled.
func TestTimeSequence(t *testing.T) {
	t.Parallel()

	var (
		sh        = NewTimeSequenceHandler(DefaultPrecision)
		s         = &Session{id: netip.MustParseAddr("fd00::1"), state: &State{}}
		batches   = 100
		batchSize = 100
	)
	for i := 0; i < batches; i++ {
		// Create batch.
		times := make([]time.Time, batchSize)
		for i := 0; i < batchSize; i++ {
			t := sh.Next()
			// Create duplicate frame every 10 frames.
			if i != 0 && i%3 == 0 {
				times[i-1] = t
			}
			times[i] = t
		}

		// Shuffle batch!
		mathrand.Shuffle(len(times), func(i, j int) {
			times[i], times[j] = times[j], times[i]
		})

		// Check and count how many make it.
		var (
			received int
			errs     = make(map[string]int)
		)
		for _, timestamp := range times {
			err := s.checkSignedTime(timestamp, time.Now())
			if err != nil {
				errs[err.Error()]++
			} else {
				received++
			}
		}
		t.Logf("received %d/%d", received, len(times))
		for err, cnt := range errs {
			t.Logf("%s: %d", err, cnt)
		}
		if received < 1 {
			t.Errorf("only received %d frames, should at least get 1", received)
		}
		if errs["delayed frame"] == 0 {
			t.Error("should have at least one delayed frame error")
		}
		if errs["immediate duplicate frame"] == 0 {
			t.Error("should have at least one duplicate frame error")
		}
	}
}

// instanceStub is a stub to easily create an inst.Ance.
type instanceStub struct {
	IdentityStub *m.Address
	ConfigStub   *config.Config
}

// Identity returns the identity.
func (stub *instanceStub) Identity() *m.Address {
	return stub.IdentityStub
}

// Config returns the config.
func (stub *instanceStub) Config() *config.Config {
	return stub.ConfigStub
}
