package peering

import (
	"errors"
	"testing"

	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/state"
)

// newTestLinkSessions runs a key exchange of the given suite and returns the
// link sessions of both ends.
func newTestLinkSessions(tb testing.TB, suite string) (client, server *state.EncryptionSession) {
	tb.Helper()

	c := state.NewEncryptionSession()
	s := state.NewEncryptionSession()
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
	client, err = c.DeriveSessionFromKX(true, "link layer crypt")
	if err != nil {
		tb.Fatal(err)
	}
	server, err = s.DeriveSessionFromKX(false, "link layer crypt")
	if err != nil {
		tb.Fatal(err)
	}
	return client, server
}

// TestLinkFrameUnsealRejects checks that Unseal rejects link frames too short
// to hold the header and the MAC, and link frames of another version, before
// it slices them: the bytes come from the peer before anything is
// authenticated, and slicing a short frame would panic the link reader.
func TestLinkFrameUnsealRejects(t *testing.T) {
	t.Parallel()

	_, server := newTestLinkSessions(t, m.LegacySuite)
	for n := range FrameOffset + FrameOverhead {
		f := make(LinkFrame, n)
		if n >= 3 {
			f.SetVersion(1)
		}
		err := f.Unseal(server)
		if !errors.Is(err, errLinkFrameTooShort) {
			t.Fatalf("%d bytes: got %v, want %v", n, err, errLinkFrameTooShort)
		}
	}

	f := make(LinkFrame, FrameOffset+FrameOverhead+5)
	f.SetVersion(2)
	err := f.Unseal(server)
	if !errors.Is(err, errUnsupportedLinkFrameVersion) {
		t.Fatalf("got %v, want %v", err, errUnsupportedLinkFrameVersion)
	}
}

// TestLinkFrameRollover checks that link frames keep opening while the key of
// one direction rolls over, and in the other direction after it.
func TestLinkFrameRollover(t *testing.T) {
	t.Parallel()

	client, server := newTestLinkSessions(t, m.LegacySuite)
	clientH := &state.EncryptionSessionTestHelper{EncryptionSession: client}
	serverH := &state.EncryptionSessionTestHelper{EncryptionSession: server}
	clientH.ReglSetOut(0xFFFF_FFFF - 50)
	oldKey := clientH.OutKey()
	data := []byte("link frame data")
	send := func(from, to *state.EncryptionSession, i int) {
		t.Helper()

		f := make(LinkFrame, FrameOffset+len(data)+FrameOverhead)
		copy(f.LinkData(), data)
		err := f.Seal(from)
		if err != nil {
			t.Fatalf("seal %d: %s", i, err)
		}
		err = f.Unseal(to)
		if err != nil {
			t.Fatalf("unseal %d: %s", i, err)
		}
		if string(f.LinkData()) != string(data) {
			t.Fatalf("frame %d opened to other data", i)
		}
	}
	for i := range 100 {
		send(client, server, i)
	}
	for i := range 10 {
		send(server, client, i)
	}
	if ack, _ := serverH.ReglSeq().Ack(); ack != 50 {
		t.Fatalf("server's sequence is at %d, want 50", ack)
	}
	if string(clientH.OutKey()) == string(oldKey) || string(serverH.InKey()) != string(clientH.OutKey()) {
		t.Fatal("key did not roll over on both ends")
	}
}
