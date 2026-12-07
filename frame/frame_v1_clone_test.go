package frame

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"net/netip"
	"testing"
)

// TestCloneLargeFrame checks that Clone copies frames of every size with their
// margins. Announcements are cloned to forward them, so a clone that fits only
// small frames lets any node panic the router with a large announcement.
func TestCloneLargeFrame(t *testing.T) {
	t.Parallel()

	b := NewFrameBuilder()
	b.SetFrameMargins(12, 16)
	for _, size := range []int{10, 600, 2000, 10000} {
		f, err := b.NewFrameV1(
			netip.MustParseAddr("fd00::1"), netip.MustParseAddr("fd00::2"),
			RouterPing, nil, bytes.Repeat([]byte{1}, size), bytes.Repeat([]byte{2}, size),
		)
		if err != nil {
			t.Fatal(err)
		}

		c := f.Clone()
		if !bytes.Equal(c.MessageData(), f.MessageData()) || !bytes.Equal(c.AppendixData(), f.AppendixData()) {
			t.Fatalf("size %d: clone differs", size)
		}
		_, err = c.FrameDataWithMargins(12, 16)
		if err != nil {
			t.Fatalf("size %d: clone lost its margins: %s", size, err)
		}
		c.ReturnToPool()
		f.ReturnToPool()
	}
}

// TestVerifyRawKeySize checks that verification fails, instead of panicking,
// with a key that is not an Ed25519 public key.
func TestVerifyRawKeySize(t *testing.T) {
	t.Parallel()

	b := NewFrameBuilder()
	f, err := b.NewFrameV1(netip.MustParseAddr("fd00::1"), netip.MustParseAddr("fd00::2"), RouterPing, nil, []byte("message"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer f.ReturnToPool()

	err = f.VerifyRaw(make(ed25519.PublicKey, 31))
	if !errors.Is(err, ErrVerificationFailed) {
		t.Fatalf("got %v, want %v", err, ErrVerificationFailed)
	}
}
