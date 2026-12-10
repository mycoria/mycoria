package peering

import (
	"bytes"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"testing"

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

// newTestLinkSessions runs a key exchange of the given suite between router A,
// the client, and router B, and returns the link sessions of both ends.
func newTestLinkSessions(tb testing.TB, suite string) (client, server *state.EncryptionSession) {
	tb.Helper()

	c := state.NewEncryptionSession(testRouterA, testRouterB)
	s := state.NewEncryptionSession(testRouterB, testRouterA)
	kxKey, kxType, err := c.InitKeyClientStart(suite)
	if err != nil {
		tb.Fatal(err)
	}
	kxKey, kxType, err = s.InitKeyServer(kxKey, kxType)
	if err != nil {
		tb.Fatal(err)
	}
	err = c.InitKeyClientComplete(kxKey, kxType)
	if err != nil {
		tb.Fatal(err)
	}
	client, err = c.DeriveSessionFromKX(linkFramesPurpose)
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
		{"LiteV1", "0000004d026400000000000000000001bd45797aa9d30c89a2d6630f8ba2bf8c0d7d2a7b494fc3d7dd44d5b7471189d59c7bb33856e4794b73a736530280812c0105f6b246610e5cc00a731e22"},
		{"SolidV1", "0000005902640000000000000000000193d83b1af367b5a7b25f6b57501b76558099bdd1b80f21c3cb367b738373b3a816167f30f2dd10cabd99ab953c4531b396660688496266d008e56fcf9aa17a769c0000000000000001"},
	} {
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
	inFrom, inTo := newLinkPair("LiteV1")
	outFrom, outTo := newLinkPair("SolidV1")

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
// but for FrameOverhead is read in full, with room for FrameOverhead after it;
// and a longer one closes the link, as no pooled slice holds it with that
// room.
func TestReadLinkFrameLength(t *testing.T) {
	t.Parallel()

	inst := getTestInstance(t, config.MakeTestConfig(config.Store{}))
	p := New(inst, nil)
	largest := uint32(frame.MaxPooledSliceSize - FrameOverhead)
	for _, tt := range []struct {
		length   uint32
		wantRead bool
		wantErr  error
	}{
		{length: 0},
		{length: linkLengthSize - 1},
		{length: linkLengthSize},
		{length: linkLengthSize + 1, wantRead: true},
		{length: largest, wantRead: true},
		{length: largest + 1, wantErr: ErrNetworkReadError},
		{length: ^uint32(0), wantErr: ErrNetworkReadError},
	} {
		c1, c2 := net.Pipe()
		link := newLinkBase(c1, nil, false, p)
		sent := make([]byte, linkLengthSize)
		if tt.wantRead {
			sent = bytes.Repeat([]byte{0x55}, int(tt.length))
		}
		m.PutUint32(sent, tt.length)
		go func() { _, _ = c2.Write(sent) }()

		data, err := link.readLengthAndData()
		_ = c1.Close()
		_ = c2.Close()
		switch {
		case tt.wantRead && err != nil:
			t.Fatalf("length %d: %s", tt.length, err)
		case tt.wantRead && (!bytes.Equal(data, sent) || cap(data) < len(data)+FrameOverhead):
			t.Fatalf("length %d: read %d bytes with room for %d", tt.length, len(data), cap(data)-len(data))
		case !tt.wantRead && err == nil:
			t.Fatalf("length %d: read", tt.length)
		case tt.wantErr != nil && !errors.Is(err, tt.wantErr):
			t.Fatalf("length %d: got %v, want %v", tt.length, err, tt.wantErr)
		}
	}
}
