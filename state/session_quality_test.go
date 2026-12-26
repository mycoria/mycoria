package state

import (
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mycoria/crop"
	"github.com/mycoria/mycoria/m"
)

// testReply is a regular message that a router sealed, with the
// acknowledgement and the receive rate that it carries.
type testReply struct {
	sealed   []byte
	ack      uint64
	recvRate uint8
}

// sealTestReply seals a regular message with what the session acknowledges.
func sealTestReply(t *testing.T, s *EncryptionSession) testReply {
	t.Helper()

	_, ack, recvRate, err := s.Out(false)
	if err != nil {
		t.Fatal(err)
	}
	return testReply{sealTestMessage(t, s, false), ack, recvRate}
}

// openTestReply opens the message.
func openTestReply(t *testing.T, s *EncryptionSession, r testReply) {
	t.Helper()

	_, _, err := s.OpenAcked(false, nil, r.sealed, testAdditionalData, r.ack, r.recvRate)
	if err != nil {
		t.Fatal(err)
	}
}

// TestSessionQuality checks that a session reports as round trip the shortest
// time from sealing a frame to its acknowledgement, and not one that waited
// for the other router to send something; and as loss the share of the latest
// frames that the router did not open; both only from the highest
// acknowledgement on a frame that opened, so that neither a late nor a forged
// frame changes them. The steps run in order on one session, on the clock of
// the test's bubble.
func TestSessionQuality(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		client, server := newSessionPair()
		if _, ok := client.Quality(); ok {
			t.Fatal("quality of a session without keys")
		}
		err := runKeyExchange(t, client, server, m.DefaultSuite, nil)
		if err != nil {
			t.Fatal(err)
		}
		// send sends a frame to the server, which takes 10 ms, and returns the
		// server's reply after wait, which takes another 10 ms.
		send := func(wait time.Duration) testReply {
			sealed := sealTestMessage(t, client, false)
			time.Sleep(10 * time.Millisecond)
			_, err := server.Open(false, nil, sealed, testAdditionalData)
			if err != nil {
				t.Fatal(err)
			}
			time.Sleep(wait)
			r := sealTestReply(t, server)
			time.Sleep(10 * time.Millisecond)
			return r
		}
		check := func(name string, want Quality) {
			got, ok := client.Quality()
			if !ok || got != want {
				t.Errorf("%s: got %+v, %v; want %+v", name, got, ok, want)
			}
		}

		openTestReply(t, client, sealTestReply(t, server))
		if _, ok := client.Quality(); ok {
			t.Error("quality before the router acknowledged a frame")
		}
		openTestReply(t, client, send(maxRoundTrip))
		check("reply after more than maxRoundTrip", Quality{})
		openTestReply(t, client, send(200*time.Millisecond))
		check("late reply", Quality{RoundTrip: 220 * time.Millisecond})
		openTestReply(t, client, send(0))
		check("reply at once", Quality{RoundTrip: 20 * time.Millisecond})
		openTestReply(t, client, send(time.Second))
		check("later reply", Quality{RoundTrip: 20 * time.Millisecond})
		_ = sealTestMessage(t, client, false) // still on its way to the server
		time.Sleep(time.Millisecond)
		openTestReply(t, client, sealTestReply(t, server))
		check("reply that crossed a frame", Quality{RoundTrip: 20 * time.Millisecond})

		// Of 65 frames, the server opens each fourth one, and so 16 of the 64
		// before the last.
		late := send(0)
		for i := range 65 {
			sealed := sealTestMessage(t, client, false)
			if i%4 != 0 {
				continue
			}
			_, err := server.Open(false, nil, sealed, testAdditionalData)
			if err != nil {
				t.Fatal(err)
			}
		}
		lossy := sealTestReply(t, server)
		openTestReply(t, client, lossy)
		check("lost frames", Quality{Loss: 75, RoundTrip: 20 * time.Millisecond})
		openTestReply(t, client, late)
		check("frame from before", Quality{Loss: 75, RoundTrip: 20 * time.Millisecond})

		forged := sealTestReply(t, server)
		forged.sealed[len(forged.sealed)-1] ^= 1
		_, _, err = client.OpenAcked(false, nil, forged.sealed, testAdditionalData, forged.ack+1, 100)
		if err == nil {
			t.Fatal("forged frame opened")
		}
		check("forged frame", Quality{Loss: 75, RoundTrip: 20 * time.Millisecond})

		// The new time stands once the ring holds no shorter one.
		for range roundTripSamples {
			openTestReply(t, client, send(80*time.Millisecond))
		}
		got, _ := client.Quality()
		if got.RoundTrip != 100*time.Millisecond {
			t.Errorf("round trip %v after the route changed, want 100ms", got.RoundTrip)
		}

		impossible := send(0)
		impossible.recvRate = 200
		openTestReply(t, client, impossible)
		check("receive rate over 100 %", Quality{RoundTrip: 20 * time.Millisecond})
	})
}

// TestSessionQualityOfRegularFramesOnly checks that priority frames, which
// overtake the regular ones in every queue and are few, do not count for the
// quality.
func TestSessionQualityOfRegularFramesOnly(t *testing.T) {
	t.Parallel()

	client, server := newSessionPair()
	err := runKeyExchange(t, client, server, m.DefaultSuite, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = sealTestMessage(t, client, true)
	sealed := sealTestMessage(t, server, true)
	_, _, err = client.OpenAcked(true, nil, sealed, testAdditionalData, 1, 50)
	if err != nil {
		t.Fatal(err)
	}
	if quality, ok := client.Quality(); ok {
		t.Errorf("quality %+v from a priority frame", quality)
	}
}

// TestQualityTimesHighestFrame checks that a session does not time a frame
// whose Seal returned after that of a later one: the router may have
// acknowledged the later one already, so that the round trip would come out
// too short, and stay as the shortest.
func TestQualityTimesHighestFrame(t *testing.T) {
	t.Parallel()

	client, server := newSessionPair()
	err := runKeyExchange(t, client, server, m.DefaultSuite, nil)
	if err != nil {
		t.Fatal(err)
	}
	(&EncryptionSessionTestHelper{EncryptionSession: client}).SetHighestSealed(false, 2)
	for seq, want := range []uint64{1: 0, 2: 2, 3: 2} {
		if seq == 0 {
			continue
		}
		_ = sealTestMessage(t, client, false)
		if got := client.class(false).quality.timed.Load(); got != want {
			t.Errorf("frame %d sealed: timing frame %d, want %d", seq, got, want)
		}
	}
}

// TestRouterQualities checks that the state lists the quality of the frames to
// each router that acknowledged some, sorted by the router's IP, and leaves
// out the routers without keys and those that acknowledged none; and that
// neither this nor the look for routers with a due ack, both of which go
// through the whole table, makes an encryption session for a router without.
func TestRouterQualities(t *testing.T) {
	t.Parallel()

	state := newTestTable(t, 10, netip.MustParseAddr("fd00::f"))
	routers := []netip.Addr{
		netip.MustParseAddr("fd00::4"), netip.MustParseAddr("fd00::2"),
		netip.MustParseAddr("fd00::3"), netip.MustParseAddr("fd00::1"),
	}
	for i, router := range routers {
		err := state.AddRouter(&m.PublicAddress{IP: router, Type: crop.KeyPairTypeEd25519}, false)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			continue // no keys
		}
		client, server := newSessionPair()
		err = runKeyExchange(t, client, server, m.DefaultSuite, nil)
		if err != nil {
			t.Fatal(err)
		}
		err = state.SetEncryptionSession(router, client)
		if err != nil {
			t.Fatal(err)
		}
		if i == 1 {
			continue // no acknowledgement
		}
		openTestReply(t, client, testReply{sealTestMessage(t, server, false), 1, uint8(100 - i)}) //nolint:gosec // Small.
	}

	got := state.RouterQualities()
	want := []RouterQuality{
		{Router: routers[3], Loss: 3},
		{Router: routers[2], Loss: 2},
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
	state.RoutersWithAckDue(time.Now())
	if state.GetSession(routers[0]).currentEncryption() != nil {
		t.Error("going through all routers made an encryption session for one without keys")
	}
}
