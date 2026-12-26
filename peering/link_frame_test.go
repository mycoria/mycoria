package peering

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/mycoria/crop"
	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/frame"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/state"
)

// The addresses of the two routers between which the tests set up links.
var (
	testRouterA = netip.MustParseAddr("fd00::a")
	testRouterB = netip.MustParseAddr("fd00::b")
)

// testKeyExchange runs a key exchange of the given suite between the routers
// clientIP, the client, and serverIP, and returns the encryption sessions of
// both ends, with the exchange keys still there.
func testKeyExchange(tb testing.TB, clientIP, serverIP netip.Addr, suite string) (client, server *state.EncryptionSession) {
	tb.Helper()

	client = state.NewEncryptionSession(clientIP, serverIP)
	server = state.NewEncryptionSession(serverIP, clientIP)
	offers, err := client.InitKeyClientStart([]string{suite})
	if err != nil {
		tb.Fatal(err)
	}
	kxKey, kxType, err := server.InitKeyServer(offers, []string{suite})
	if err != nil {
		tb.Fatal(err)
	}
	err = client.InitKeyClientComplete(kxKey, kxType)
	if err != nil {
		tb.Fatal(err)
	}
	return client, server
}

// newTestLinkSessions runs a key exchange of the given suite between router A,
// the client, and router B, and returns the link sessions of both ends.
func newTestLinkSessions(tb testing.TB, suite string) (client, server *state.EncryptionSession) {
	tb.Helper()

	c, s := testKeyExchange(tb, testRouterA, testRouterB, suite)
	client, err := c.DeriveSessionFromKX(linkFramesPurpose)
	if err != nil {
		tb.Fatal(err)
	}
	server, err = s.DeriveSessionFromKX(linkFramesPurpose)
	if err != nil {
		tb.Fatal(err)
	}
	return client, server
}

// sealTestLinkFrame seals data into a link frame with the session.
func sealTestLinkFrame(tb testing.TB, s *state.EncryptionSession, data []byte) LinkFrame {
	tb.Helper()

	buf := make([]byte, FrameOffset+len(data)+FrameOverhead)
	copy(buf[FrameOffset:], data)
	lf, err := SealLinkFrame(s, buf)
	if err != nil {
		tb.Fatal(err)
	}
	return lf
}

// TestLinkFrameKnownAnswers pins the layout of link frame v2, sealed with
// fixed keys of each cipher, so that a change of the layout, of what the
// authentication covers or of the link's keys, which would break the links
// between releases, fails.
func TestLinkFrameKnownAnswers(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		suite string
		want  string
	}{
		{liteV1, "0000004d026400000000000000000001bd45797aa9d30c89a2d6630f8ba2bf8c0d7d2a7b494fc3d7dd44d5b7471189d59c7bb33856e4794b73a736530280812c0105f6b246610e5cc00a731e22"},
		{solidV1, "0000005902640000000000000000000193d83b1af367b5a7b25f6b57501b76558099bdd1b80f21c3cb367b738373b3a816167f30f2dd10cabd99ab953c4531b396660688496266d008e56fcf9aa17a769c0000000000000001"},
	} {
		t.Run(tt.suite, func(t *testing.T) {
			t.Parallel()

			suite, _ := m.GetSuite(tt.suite)
			keyMaker, err := crop.NewKeyMaker(suite.KeyMakerType(), bytes.Repeat([]byte{0x42}, 32))
			if err != nil {
				t.Fatal(err)
			}
			s, err := state.NewEncryptionSessionWithKeys(testRouterA, testRouterB, tt.suite, linkFramesPurpose, keyMaker)
			if err != nil {
				t.Fatal(err)
			}
			lf := sealTestLinkFrame(t, s, testData)
			if got := hex.EncodeToString(lf); got != tt.want {
				t.Errorf("%s: link frame %s, want %s", tt.suite, got, tt.want)
			}
		})
	}
}

// TestLinkFrameRoundTrip checks that link frames of every suite open at the
// other end with their header as sent, carry the ack and receive rate of what
// their sender opened, and open once: a replay, a frame with any byte changed
// and a frame sent back to its sender fail.
func TestLinkFrameRoundTrip(t *testing.T) {
	t.Parallel()

	for _, suite := range m.SuiteNames() {
		client, server := newTestLinkSessions(t, suite)
		for i := range 3 {
			lf := sealTestLinkFrame(t, client, testData)
			switch {
			case int(lf.Length()) != len(lf):
				t.Fatalf("%s: length %d of a link frame of %d bytes", suite, lf.Length(), len(lf))
			case lf.Version() != linkFrameVersion:
				t.Fatalf("%s: version %d", suite, lf.Version())
			}
			replay := bytes.Clone(lf)
			data, err := lf.Unseal(server)
			if err != nil {
				t.Fatalf("%s: %d: %s", suite, i, err)
			}
			if !bytes.Equal(data, testData) {
				t.Fatalf("%s: opened %q", suite, data)
			}
			_, err = LinkFrame(replay).Unseal(server)
			if err == nil {
				t.Fatalf("%s: replayed link frame opened", suite)
			}
		}

		back := sealTestLinkFrame(t, server, testData)
		if back.Ack() != 3 || back.RecvRate() != 100 {
			t.Fatalf("%s: ack %d, rate %d; want 3, 100", suite, back.Ack(), back.RecvRate())
		}
		_, err := LinkFrame(bytes.Clone(back)).Unseal(server)
		if err == nil {
			t.Fatalf("%s: a link frame opened at its sender", suite)
		}

		for i := range back {
			changed := LinkFrame(bytes.Clone(back))
			changed[i] ^= 0x01
			_, err := changed.Unseal(client)
			if err == nil {
				t.Fatalf("%s: link frame with byte %d changed opened", suite, i)
			}
		}
		_, err = back.Unseal(client)
		if err != nil {
			t.Fatalf("%s: %s", suite, err)
		}
	}
}

// TestLinkFrameUnsealRejects checks that Unseal rejects link frames too short
// to hold the header and the tag, and link frames of another version, before
// it slices them: the bytes come from the peer before anything is
// authenticated, and slicing a short frame would panic the link reader.
func TestLinkFrameUnsealRejects(t *testing.T) {
	t.Parallel()

	_, server := newTestLinkSessions(t, m.LegacySuite)
	for n := range FrameOffset + linkFrameMinTail {
		f := make(LinkFrame, n)
		if n > 4 {
			f[4] = linkFrameVersion
		}
		_, err := f.Unseal(server)
		if !errors.Is(err, errLinkFrameTooShort) {
			t.Fatalf("%d bytes: got %v, want %v", n, err, errLinkFrameTooShort)
		}
	}

	f := make(LinkFrame, FrameOffset+FrameOverhead+5)
	f[4] = 1
	_, err := f.Unseal(server)
	if !errors.Is(err, errUnsupportedLinkFrameVersion) {
		t.Fatalf("got %v, want %v", err, errUnsupportedLinkFrameVersion)
	}
}

// TestLinkForwardsBetweenCiphers checks that a frame that a link read can be
// forwarded in place on a link whose cipher puts more after the frame, also
// when the received link frame nearly fills a pooled slice: the reader asks
// the pool for room for the most that a link frame puts after a frame.
func TestLinkForwardsBetweenCiphers(t *testing.T) {
	t.Parallel()

	inst := getTestInstance(t, config.MakeTestConfig(config.Store{}))
	p := New(inst, nil)
	b := inst.FrameBuilder()
	newLinkPair := func(suite string) (from, to *LinkBase) {
		c1, c2 := net.Pipe()
		t.Cleanup(func() {
			_ = c1.Close()
			_ = c2.Close()
		})
		from = newLinkBase(c1, nil, true, p)
		to = newLinkBase(c2, nil, false, p)
		from.encSession, to.encSession = newTestLinkSessions(t, suite)
		return from, to
	}
	inFrom, inTo := newLinkPair(liteV1)
	outFrom, outTo := newLinkPair(solidV1)

	// Link frames of 1589 to 1600 bytes fill the pooled slice of 1600 bytes,
	// but for less than AES-256-GCM's 28 bytes after the frame.
	for size := 1589; size <= 1600; size++ {
		message := bytes.Repeat([]byte{0x55}, size-FrameOffset-linkFrameMinTail-50)
		f, err := b.NewFrameV2(testRouterA, testRouterB, frame.RouterPing, nil, message, nil)
		if err != nil {
			t.Fatal(err)
		}
		errs := make(chan error, 2)
		go func() { errs <- inFrom.writeFrame(f) }()
		received, err := inTo.readFrame(b)
		if err != nil {
			t.Fatalf("%d bytes: read: %s", size, err)
		}
		go func() { errs <- outFrom.writeFrame(received) }()
		forwarded, err := outTo.readFrame(b)
		if err != nil {
			t.Fatalf("%d bytes: read forwarded: %s", size, err)
		}
		for range 2 {
			err := <-errs
			if err != nil {
				t.Fatalf("%d bytes: write: %s", size, err)
			}
		}
		if !bytes.Equal(forwarded.MessageData(), message) {
			t.Fatalf("%d bytes: forwarded frame differs", size)
		}
		forwarded.ReturnToPool()
	}
}

// TestLinkCarriesLargestFrame checks that a link of every suite carries a
// frame of frame.MaxFrameSize, which takes the most that crop seals in one
// message with the link frame's header, so that a router can send every frame
// that it may build or forward.
func TestLinkCarriesLargestFrame(t *testing.T) {
	t.Parallel()

	inst := getTestInstance(t, config.MakeTestConfig(config.Store{}))
	p := New(inst, nil)
	b := inst.FrameBuilder()
	key, err := crop.MakeEd25519KeyPair(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize)), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, suite := range []string{m.LegacySuite, liteV1, solidV1} {
		c1, c2 := net.Pipe()
		from := newLinkBase(c1, nil, true, p)
		to := newLinkBase(c2, nil, false, p)
		from.encSession, to.encSession = newTestLinkSessions(t, suite)

		message := []byte("largest")
		f, err := b.NewFrameV2(testRouterA, testRouterB, frame.RouterPing, nil, message, nil)
		if err != nil {
			t.Fatal(err)
		}
		err = f.Sign(key)
		if err != nil {
			t.Fatal(err)
		}
		data, err := f.FrameDataWithMargins(0, 0)
		if err != nil {
			t.Fatal(err)
		}
		appendix := bytes.Repeat([]byte{0x55}, frame.MaxFrameSize-len(data))
		largest, err := f.CloneWithAppendix(appendix)
		if err != nil {
			t.Fatalf("%s: %v", suite, err)
		}
		errs := make(chan error, 1)
		go func() { errs <- from.writeFrame(largest) }()
		received, err := to.readFrame(b)
		if err != nil {
			t.Fatalf("%s: read: %v", suite, err)
		}
		err = <-errs
		if err != nil {
			t.Fatalf("%s: write: %v", suite, err)
		}
		if !bytes.Equal(received.AppendixData(), appendix) {
			t.Fatalf("%s: received frame differs", suite)
		}
		received.ReturnToPool()
		f.ReturnToPool()
		_ = c1.Close()
		_ = c2.Close()
	}
}

// TestLinkCloseBurnsKeys checks that a link burns its keys when it closes, so
// that the keys of a closed link do not stay usable.
func TestLinkCloseBurnsKeys(t *testing.T) {
	t.Parallel()

	inst := getTestInstance(t, config.MakeTestConfig(config.Store{}))
	c1, c2 := net.Pipe()
	t.Cleanup(func() { _ = c2.Close() })
	link := newLinkBase(c1, nil, true, New(inst, nil))
	link.encSession, _ = newTestLinkSessions(t, m.LegacySuite)

	link.Close(nil)
	if link.encSession.IsSetUp() {
		t.Fatal("closed link's keys not burned")
	}
}

// TestReadLinkFrameLength checks the bounds of the length that a link frame
// starts with, which comes from the peer before anything is authenticated: a
// length that holds no frame is refused, as the plain frame's parsing would
// slice past a shorter one; a link frame that fills the largest pooled slice
// but for FrameOverhead is read in full, with room for FrameOverhead after it,
// and a longer one closes the link, as no pooled slice holds it with that
// room; and before the link's keys are set up, a link frame over
// maxSetupLength closes the link, so that a connection that never
// authenticates cannot make the router hold a slice for the largest frame.
func TestReadLinkFrameLength(t *testing.T) {
	t.Parallel()

	inst := getTestInstance(t, config.MakeTestConfig(config.Store{}))
	p := New(inst, nil)
	largest := uint32(frame.MaxPooledSliceSize - FrameOverhead)
	for _, tt := range []struct {
		name     string
		length   uint32
		keys     bool
		wantRead bool
		wantErr  error
	}{
		{name: "zero", length: 0},
		{name: "shorter than the length field", length: linkLengthSize - 1},
		{name: "only the length field", length: linkLengthSize},
		{name: "one byte after the length field", length: linkLengthSize + 1, wantRead: true},
		{name: "setup maximum", length: maxSetupLength, wantRead: true},
		{name: "over the setup maximum", length: maxSetupLength + 1, wantErr: ErrNetworkReadError},
		{name: "over the setup maximum with keys", length: maxSetupLength + 1, keys: true, wantRead: true},
		{name: "largest", length: largest, keys: true, wantRead: true},
		{name: "over the largest", length: largest + 1, keys: true, wantErr: ErrNetworkReadError},
		{name: "largest uint32", length: ^uint32(0), keys: true, wantErr: ErrNetworkReadError},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			c1, c2 := net.Pipe()
			link := newLinkBase(c1, nil, false, p)
			if tt.keys {
				link.encSession, _ = newTestLinkSessions(t, solidV1)
			}
			// Send the whole link frame where it fits a pooled slice, so that a
			// link frame read past a bound shows as read rather than as a
			// reader waiting for more; then close, so that no reader waits.
			size := linkLengthSize
			if tt.length > linkLengthSize && tt.length <= largest+1 {
				size = int(tt.length)
			}
			sent := bytes.Repeat([]byte{0x55}, size)
			m.PutUint32(sent, tt.length)
			go func() {
				_, _ = c2.Write(sent)
				_ = c2.Close()
			}()

			data, err := link.readLengthAndData(inst.FrameBuilder())
			_ = c1.Close()
			_ = c2.Close()
			switch {
			case tt.wantRead && err != nil:
				t.Fatalf("length %d, keys %v: %s", tt.length, tt.keys, err)
			case tt.wantRead && (!bytes.Equal(data, sent) || cap(data) < len(data)+FrameOverhead):
				t.Fatalf("length %d, keys %v: read %d bytes with room for %d", tt.length, tt.keys, len(data), cap(data)-len(data))
			case !tt.wantRead && err == nil:
				t.Fatalf("length %d, keys %v: read", tt.length, tt.keys)
			case tt.wantErr != nil && !errors.Is(err, tt.wantErr):
				t.Fatalf("length %d, keys %v: got %v, want %v", tt.length, tt.keys, err, tt.wantErr)
			}
		})
	}
}

// TestReadFrameReturnsPooledSlice checks that the link reader returns the
// pooled slice that it read a link frame into, which clears it, on every
// error: a read that breaks off, a link frame that does not open, and a frame
// that does not parse, opened or plain. Otherwise every invalid link frame
// that a peer sends costs a new slice of up to 256 KiB, and the plaintext of
// one that opened stays in memory until the garbage collector frees it. The
// cases run in order on one frame builder, whose pool they check.
func TestReadFrameReturnsPooledSlice(t *testing.T) {
	t.Parallel()

	inst := getTestInstance(t, config.MakeTestConfig(config.Store{}))
	p := New(inst, nil)
	b := inst.FrameBuilder()
	client, server := newTestLinkSessions(t, m.LegacySuite)
	garbage := bytes.Repeat([]byte{0x55}, 100)
	withLength := func(length int, data []byte) []byte {
		lf := make([]byte, linkLengthSize, linkLengthSize+len(data))
		m.PutUint32(lf, uint32(length)) //nolint:gosec // A few bytes.
		return append(lf, data...)
	}
	for _, tt := range []struct {
		name       string
		encSession *state.EncryptionSession
		send       func() []byte
	}{
		{"read breaks off", nil, func() []byte { return withLength(200, garbage) }},
		{"link frame does not open", server, func() []byte {
			lf := withLength(linkLengthSize+len(garbage), garbage)
			lf[4] = linkFrameVersion
			return lf
		}},
		{"opened frame does not parse", server, func() []byte { return sealTestLinkFrame(t, client, garbage) }},
		{"plain frame does not parse", nil, func() []byte { return withLength(linkLengthSize+len(garbage), garbage) }},
	} {
		// The pool drops some returned slices under the race detector:
		// try until the slice that the reader took comes back.
		returned := false
		for range 20 {
			seed := b.GetPooledSlice(len(garbage))
			b.ReturnPooledSlice(seed)
			c1, c2 := net.Pipe()
			link := newLinkBase(c1, nil, false, p)
			link.encSession = tt.encSession
			send := tt.send()
			go func() {
				_, _ = c2.Write(send)
				_ = c2.Close()
			}()
			_, err := link.readFrame(b)
			_ = c1.Close()
			if err == nil {
				t.Fatalf("%s: read a frame", tt.name)
			}
			got := b.GetPooledSlice(len(garbage))
			if &got[0] == &seed[0] {
				returned = true
				break
			}
		}
		if !returned {
			t.Errorf("%s: pooled slice not returned", tt.name)
		}
	}
}

// failingCipher is a session cipher whose Seal fails with err.
type failingCipher struct {
	crop.SessionCipher

	err error
}

func (c failingCipher) Seal(_, _, _ []byte) ([]byte, uint64, error) {
	return nil, 0, c.err
}

// TestLinkClosesWhenKeysNeedRenewal checks that a link whose cipher needs a
// new key closes at its first failed write, as it can seal no more frames
// and a new link sets up new keys; and that another seal error leaves it
// open, as it concerns the one frame.
func TestLinkClosesWhenKeysNeedRenewal(t *testing.T) {
	t.Parallel()

	inst := getTestInstance(t, config.MakeTestConfig(config.Store{}))
	p := New(inst, nil)
	for _, tt := range []struct {
		name  string
		err   error
		close bool
	}{
		{"other error", errors.New("message too large"), false},
		{"key needs renewal", crop.ErrLimitReached, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			c1, c2 := net.Pipe()
			link := newLinkBase(c1, nil, true, p)
			client, _ := newTestLinkSessions(t, m.LegacySuite)
			(&state.EncryptionSessionTestHelper{EncryptionSession: client}).WrapCipher(false, func(c crop.SessionCipher) crop.SessionCipher {
				return failingCipher{SessionCipher: c, err: tt.err}
			})
			link.encSession = client
			p.mgr.Go("link writer", link.writer)

			f, err := inst.FrameBuilder().NewFrameV2(testRouterA, testRouterB, frame.RouterPing, nil, testData, nil)
			if err != nil {
				t.Fatal(err)
			}
			err = link.Send(f)
			if err != nil {
				t.Fatal(err)
			}
			select {
			case <-link.closed:
				if !tt.close {
					t.Fatalf("%v: link closed", tt.err)
				}
			case <-time.After(200 * time.Millisecond):
				if tt.close {
					t.Fatalf("%v: link not closed", tt.err)
				}
			}
			link.Close(nil)
			_ = c2.Close()
		})
	}
}

// TestLinkWriterServesRegularFrames checks that the link writer takes a
// waiting regular frame after each priority frame, so that priority frames
// take at most every other frame while regular frames wait: hops take a
// frame's queue from its message type, which they cannot authenticate, and
// frames of a priority type that a node routes over the link would otherwise
// keep its regular frames, such as network traffic, from going out.
func TestLinkWriterServesRegularFrames(t *testing.T) {
	t.Parallel()

	inst := getTestInstance(t, config.MakeTestConfig(config.Store{}))
	p := New(inst, nil)
	c1, c2 := net.Pipe()
	link := newLinkBase(c1, nil, true, p)
	reader := newLinkBase(c2, nil, false, p)
	t.Cleanup(func() {
		link.Close(nil)
		reader.Close(nil)
	})
	// Frames that say which queue they took: the writer does not look at
	// their type.
	const queued = 4
	for range queued {
		for _, prio := range []bool{true, false} {
			f, err := inst.FrameBuilder().NewFrameV2(testRouterA, testRouterB, frame.RouterPing, nil, []byte{testPrioByte(prio)}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if prio {
				err = link.SendPriority(f)
			} else {
				err = link.Send(f)
			}
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	p.mgr.Go("link writer", link.writer)

	for i := range 2 * queued {
		f, err := reader.readFrame(inst.FrameBuilder())
		if err != nil {
			t.Fatal(err)
		}
		if got, want := f.MessageData()[0], testPrioByte(i%2 == 0); got != want {
			t.Fatalf("frame %d is from the priority queue: %v, want %v", i+1, got == testPrioByte(true), want == testPrioByte(true))
		}
		f.ReturnToPool()
	}
}

// testPrioByte returns the message of a frame that the test queues as a
// priority frame or not.
func testPrioByte(prio bool) byte {
	if prio {
		return 'p'
	}
	return 'r'
}
