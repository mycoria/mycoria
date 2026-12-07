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
