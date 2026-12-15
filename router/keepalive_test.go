package router

import (
	"sync"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/mycoria/mycoria/frame"
	"github.com/mycoria/mycoria/peering"
)

// TestNeedsKeepAlive checks that a link gets a keepalive ping when it
// received nothing since the last check, or when its latency was last
// measured latencySampleInterval or longer ago, and only then, so that links
// that carry data are pinged once a minute, for their latency, and a link
// that falls silent is pinged at once.
func TestNeedsKeepAlive(t *testing.T) {
	t.Parallel()

	now := time.Now()
	for _, tt := range []struct {
		name    string
		state   keepAliveState
		bytesIn uint64
		want    bool
	}{
		{name: "new link", state: keepAliveState{}, bytesIn: 100, want: true},
		{name: "data, measured recently", state: keepAliveState{bytesIn: 100, measured: now.Add(-30 * time.Second)}, bytesIn: 200, want: false},
		{name: "data, measured a minute ago", state: keepAliveState{bytesIn: 100, measured: now.Add(-latencySampleInterval)}, bytesIn: 200, want: true},
		{name: "silent, measured recently", state: keepAliveState{bytesIn: 100, measured: now.Add(-time.Second)}, bytesIn: 100, want: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := tt.state.needsKeepAlive(tt.bytesIn, now); got != tt.want {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
}

// TestKeepAliveSchedule checks the keepalive pings of a link over two
// minutes of checks every 15 seconds: a link that receives nothing but the
// pongs to its pings is pinged at every check, so that a pong does not count
// as data that shows the link alive; a link that receives data between
// checks is pinged once per latencySampleInterval, but at every check while
// its pings fail, which measure no latency; and a fast check, after the
// device slept, pings every link.
func TestKeepAliveSchedule(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name      string
		data      bool
		fail      bool // The pings get no pong.
		fastCheck bool
		want      int
	}{
		{name: "silent link", want: 8},
		{name: "link with data", data: true, want: 2},
		{name: "link with data, pings fail", data: true, fail: true, want: 8},
		{name: "fast check", data: true, fastCheck: true, want: 8},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var (
				state   keepAliveState
				bytesIn uint64
				pings   int
			)
			start := time.Now()
			for i := range 8 {
				if tt.data {
					bytesIn += 1000
				}
				state = state.check(start.Add(time.Duration(i)*15*time.Second), tt.fastCheck,
					func() uint64 { return bytesIn },
					func() bool {
						pings++
						if tt.fail {
							return false
						}
						bytesIn += 100 // The pong.
						return true
					},
				)
			}
			if pings != tt.want {
				t.Fatalf("%d pings, want %d", pings, tt.want)
			}
		})
	}
}

// TestKeepAliveSealed checks that a keepalive ping to a peer is sealed when
// the router has keys with the peer, and signed otherwise and when retried,
// and that the pong answers in kind, so that keepalives between peers with
// keys carry no identity key or signature, which take kilobytes with
// post-quantum identities, and that a peer that lost the keys, which drops a
// sealed ping, answers the retry.
func TestKeepAliveSealed(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name  string
		keys  bool
		retry bool
		want  frame.MessageType
	}{
		{name: "keys", keys: true, want: frame.RouterCtrl},
		{name: "keys, retry", keys: true, retry: true, want: frame.RouterPing},
		{name: "no keys", keys: false, want: frame.RouterPing},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			a, b := newTestRouter(t), newTestRouter(t)
			introduceTestRouters(t, a, b)
			aIP, bIP := a.instance.Identity().IP, b.instance.Identity().IP
			if tt.keys {
				client, server := testKeys(t, aIP, bIP)
				a.instance.State().GetSession(bIP).SetEncryptionSession(client)
				b.instance.State().GetSession(aIP).SetEncryptionSession(server)
			}
			var (
				lock sync.Mutex
				sent []sendPingOpts
			)
			record := func(opts sendPingOpts) error {
				lock.Lock()
				defer lock.Unlock()

				sent = append(sent, opts)
				return nil
			}
			a.PingPong.send, b.PingPong.send = record, record

			var retryPingID uint64
			if tt.retry {
				retryPingID = 1
			}
			_, _, err := a.PingPong.Send(bIP, true, retryPingID)
			if err != nil {
				t.Fatal(err)
			}
			data, err := cbor.Marshal(&pingPongMsg{Msg: "ping"})
			if err != nil {
				t.Fatal(err)
			}
			f, err := frame.NewFrameBuilder().NewFrameV2(aIP, bIP, sent[0].msgType, nil, data, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer f.ReturnToPool()
			err = b.PingPong.handleRequest(testWorker(t), f, &PingHeader{PingID: sent[0].pingID}, data)
			if err != nil {
				t.Fatal(err)
			}

			if len(sent) != 2 {
				t.Fatalf("sent %d pings, want 2", len(sent))
			}
			for i, what := range []string{"ping", "pong"} {
				if sent[i].msgType != tt.want {
					t.Errorf("%s sent as %s, want %s", what, sent[i].msgType, tt.want)
				}
			}
		})
	}
}

// TestSealedPingWithoutKeysGetsNoKeysError checks that a sealed ping that
// does not open as the receiver has no keys with its sender, as after the
// receiver lost them, or does not know the sender, is answered with a signed
// "no encryption keys" error, as sealed traffic is, which makes the sender
// drop its keys, so that a link that carries only keepalives sets up new
// keys; and that it is not answered while a hello to the sender is pending,
// whose response sets up the keys.
func TestSealedPingWithoutKeysGetsNoKeysError(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name    string
		known   bool
		pending bool
	}{
		{"keys lost", true, false},
		{"sender unknown", false, false},
		{"keys lost, hello pending", true, true},
		{"sender unknown, hello pending", false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			sender, receiver := newTestRouter(t), newTestRouter(t)
			senderIP, receiverIP := sender.instance.Identity().IP, receiver.instance.Identity().IP
			err := sender.instance.State().AddRouter(&receiver.instance.Identity().PublicAddress, false)
			if err != nil {
				t.Fatal(err)
			}
			if test.known {
				err = receiver.instance.State().AddRouter(&sender.instance.Identity().PublicAddress, false)
				if err != nil {
					t.Fatal(err)
				}
			}
			client, _ := testKeys(t, senderIP, receiverIP)
			sender.instance.State().GetSession(receiverIP).SetEncryptionSession(client)
			if test.pending {
				receiver.HelloPing.setActive(senderIP, &helloPingState{
					notify:  make(chan struct{}),
					expires: time.Now().Add(helloTimeout),
				})
			}
			sentErrors := recordErrors(receiver)

			data, err := sender.pingMessage(sendPingOpts{
				msgType:  frame.RouterCtrl,
				pingID:   newPingID(),
				pingType: pingPongPingType,
			})
			if err != nil {
				t.Fatal(err)
			}
			f, err := sender.instance.FrameBuilder().NewFrameV2(senderIP, receiverIP, frame.RouterCtrl, nil, data, nil)
			if err != nil {
				t.Fatal(err)
			}
			err = f.Seal(sender.instance.State().GetSession(receiverIP))
			if err != nil {
				t.Fatal(err)
			}

			err = receiver.handlePing(testWorker(t), f)
			if err == nil {
				t.Fatal("handled a sealed ping without keys")
			}
			want := 1
			if test.pending {
				want = 0
			}
			if got := sentErrors(senderIP, pingCodeErrorNoEncryptionKeys); got != want {
				t.Fatalf("sent %d \"no encryption keys\" errors, want %d", got, want)
			}
		})
	}
}

// TestPruneKeepAliveStates checks that the keepalive states of links that
// are gone are removed, and those of current links kept, so that the worker
// does not keep closed links.
func TestPruneKeepAliveStates(t *testing.T) {
	t.Parallel()

	kept, gone := &peering.LinkBase{}, &peering.LinkBase{}
	states := map[peering.Link]keepAliveState{kept: {bytesIn: 1}, gone: {bytesIn: 2}}
	pruneKeepAliveStates(states, []peering.Link{kept})
	if _, ok := states[gone]; ok || len(states) != 1 || states[kept].bytesIn != 1 {
		t.Fatalf("states after pruning: %v", states)
	}
}
