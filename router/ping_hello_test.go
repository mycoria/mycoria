package router

import (
	"net/netip"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/mycoria/mycoria/frame"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/state"
)

// TestHelloCleanCancelsExpired checks that Clean cancels the key exchange of
// an expired hello that got no response, so that its key does not stay in
// memory and a late response cannot complete it; and that it leaves alone the
// encryption session of a hello that completed, which the router's session
// uses from then on, and in which a new key exchange may be under way.
func TestHelloCleanCancelsExpired(t *testing.T) {
	t.Parallel()

	for _, suite := range m.SuiteNames() {
		t.Run(suite, func(t *testing.T) {
			t.Parallel()

			h := NewHelloPingHandler(nil)
			expired := time.Now().Add(-time.Second)

			// A hello that got no response.
			unanswered := state.NewEncryptionSession()
			kxKey, kxType, err := unanswered.InitKeyClientStart(suite)
			if err != nil {
				t.Fatal(err)
			}
			reply, replyType, err := state.NewEncryptionSession().InitKeyServer(kxKey, kxType)
			if err != nil {
				t.Fatal(err)
			}
			unansweredIP := netip.MustParseAddr("fd00::1")
			h.setActive(unansweredIP, &helloPingState{encSession: unanswered, expires: expired})

			// A hello that completed, whose session started a new key exchange.
			completed := state.NewEncryptionSession()
			pendingKey, pendingType, err := completed.InitKeyClientStart(suite)
			if err != nil {
				t.Fatal(err)
			}
			pendingReply, pendingReplyType, err := state.NewEncryptionSession().InitKeyServer(pendingKey, pendingType)
			if err != nil {
				t.Fatal(err)
			}
			completedState := &helloPingState{encSession: completed, expires: expired}
			completedState.done.Store(true)
			h.setActive(netip.MustParseAddr("fd00::2"), completedState)

			err = h.Clean(nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(h.active) != 0 {
				t.Fatalf("%d expired hellos left", len(h.active))
			}
			err = unanswered.InitKeyClientComplete(reply, replyType)
			if err == nil {
				t.Fatal("expired hello completed its key exchange")
			}
			err = completed.InitKeyClientComplete(pendingReply, pendingReplyType)
			if err != nil {
				t.Fatalf("Clean canceled the key exchange of a completed hello's session: %s", err)
			}
		})
	}
}

// startTestHello starts a key exchange of the given suite as a hello client
// does, and returns its session and a server's valid reply to it.
func startTestHello(t *testing.T, suite string) (encSession *state.EncryptionSession, reply []byte, replyType string) {
	t.Helper()

	encSession = state.NewEncryptionSession()
	kxKey, kxType, err := encSession.InitKeyClientStart(suite)
	if err != nil {
		t.Fatal(err)
	}
	reply, replyType, err = state.NewEncryptionSession().InitKeyServer(kxKey, kxType)
	if err != nil {
		t.Fatal(err)
	}
	return encSession, reply, replyType
}

// TestHelloSetActiveCancelsReplaced checks that a hello state that replaces
// one that got no response, such as an expired one that Clean did not remove
// yet, cancels its key exchange, so that its key does not stay in memory; and
// that setting a state again, or replacing a completed hello's state, leaves
// its session alone.
func TestHelloSetActiveCancelsReplaced(t *testing.T) {
	t.Parallel()

	for _, suite := range m.SuiteNames() {
		t.Run(suite, func(t *testing.T) {
			t.Parallel()

			h := NewHelloPingHandler(nil)
			ip := netip.MustParseAddr("fd00::1")
			expired := time.Now().Add(-time.Second)

			unanswered, reply, replyType := startTestHello(t, suite)
			unansweredState := &helloPingState{encSession: unanswered, expires: expired}
			h.setActive(ip, unansweredState)
			h.setActive(ip, unansweredState)
			if unansweredState.done.Load() {
				t.Fatal("setting a state again claimed it")
			}
			completed, pendingReply, pendingReplyType := startTestHello(t, suite)
			completedState := &helloPingState{encSession: completed, expires: expired}
			completedState.done.Store(true)
			h.setActive(ip, completedState)
			h.setActive(ip, completedState)
			h.setActive(ip, &helloPingState{encSession: state.NewEncryptionSession()})

			err := unanswered.InitKeyClientComplete(reply, replyType)
			if err == nil {
				t.Fatal("replaced hello completed its key exchange")
			}
			err = completed.InitKeyClientComplete(pendingReply, pendingReplyType)
			if err != nil {
				t.Fatalf("replacing a completed hello's state canceled its session's key exchange: %s", err)
			}
		})
	}
}

// TestHelloResponseFailureCancels checks that a hello client whose key
// exchange fails to complete with a response cancels it, so that its key does
// not stay in memory and no later response completes it.
func TestHelloResponseFailureCancels(t *testing.T) {
	t.Parallel()

	for _, suite := range m.SuiteNames() {
		t.Run(suite, func(t *testing.T) {
			t.Parallel()

			h := NewHelloPingHandler(nil)
			src := netip.MustParseAddr("fd00::1")
			encSession, reply, replyType := startTestHello(t, suite)
			h.setActive(src, &helloPingState{
				pingID:     1,
				encSession: encSession,
				expires:    time.Now().Add(time.Minute),
			})

			data, err := cbor.Marshal(&HelloPingResponse{KeyExchange: []byte{1, 2, 3}, KeyExchangeType: replyType})
			if err != nil {
				t.Fatal(err)
			}
			f, err := frame.NewFrameBuilder().NewFrameV1(src, netip.MustParseAddr("fd00::2"), frame.RouterPing, nil, data, nil)
			if err != nil {
				t.Fatal(err)
			}
			err = h.handlePingHelloResponse(nil, f, &PingHeader{PingID: 1, FollowUp: true}, data)
			if err == nil {
				t.Fatal("response with an invalid key exchange completed")
			}

			err = encSession.InitKeyClientComplete(reply, replyType)
			if err == nil {
				t.Fatal("failed hello completed its key exchange later")
			}
		})
	}
}
