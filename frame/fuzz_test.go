package frame

import (
	"crypto/ed25519"
	"net/netip"
	"testing"

	"github.com/mycoria/crop"
)

// FuzzParseFrame feeds ParseFrame the bytes that a link reads from a peer.
// Whatever they are, parsing fails or returns a frame whose accessors stay in
// bounds, also when it is cloned and given an appendix for forwarding, and
// when it is opened or verified, so that no frame can panic the link reader,
// the switch or a handler.
func FuzzParseFrame(f *testing.F) {
	b := NewFrameBuilder()
	src := netip.MustParseAddr("fd00::1")
	dst := netip.MustParseAddr("fd00::2")
	key, err := crop.MakeEd25519KeyPair(ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)), nil)
	if err != nil {
		f.Fatal(err)
	}
	pubKey := key.ToPublic()
	sealer := newKnownSession(f, "LiteV1", src, dst)
	opener := newKnownSession(f, "LiteV1", dst, src)
	for _, msgType := range []MessageType{RouterPing, NetworkTraffic} {
		var appendix []byte
		if !msgType.IsEncrypted() {
			appendix = []byte("appendix")
		}
		fr, err := b.NewFrameV2(src, dst, msgType, []byte{1, 2}, []byte("message"), appendix)
		if err != nil {
			f.Fatal(err)
		}
		if msgType.IsEncrypted() {
			err = fr.seal(sealer, false)
		} else {
			err = fr.Sign(key)
		}
		if err != nil {
			f.Fatal(err)
		}
		f.Add(append([]byte(nil), fr.data...))
		fr.ReturnToPool()
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		// Copy into a pooled slice, as the link reader does.
		pooled := b.GetPooledSlice(len(data))
		if pooled == nil {
			return // Longer than any link frame.
		}
		copy(pooled, data)
		fr, err := b.ParseFrame(pooled[:len(data)], pooled, 0)
		if err != nil {
			b.ReturnPooledSlice(pooled)
			return
		}
		defer fr.ReturnToPool()

		_ = fr.Version()
		_ = fr.TTL()
		_ = fr.HasFlowFlag(FlowControlFlagHoldFlow)
		_ = fr.RecvRate()
		_ = fr.MessageType()
		_ = fr.Ack()
		_ = fr.SequenceTime()
		_ = fr.SrcIP()
		_ = fr.DstIP()
		_ = fr.SwitchBlock()
		_ = fr.MessageData()
		_, _ = fr.MessageDataWithOffset(10)
		_ = fr.Signature()
		_ = fr.AppendixData()
		_, _ = fr.FrameDataWithMargins(0, 0)

		c := fr.Clone()
		defer c.ReturnToPool()
		fwd, err := fr.CloneWithAppendix([]byte("forwarded"))
		if err == nil {
			fwd.ReturnToPool()
		}

		v2, ok := fr.(*FrameV2)
		if !ok {
			t.Fatalf("parsed a %T", fr)
		}
		if v2.MessageType().IsEncrypted() {
			_, _ = v2.open(opener, v2.MessageType().Class() == MessageClassPriorityEncrypted)
			_ = v2.MessageData()
		} else {
			_ = v2.Verify(pubKey)
		}
	})
}
