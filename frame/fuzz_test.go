package frame

import (
	"net/netip"
	"testing"
)

// FuzzParseFrame feeds ParseFrame the bytes that a link reads from a peer.
// Whatever they are, parsing fails or returns a frame whose accessors stay in
// bounds, also when it is cloned and given an appendix for forwarding, so that
// no frame can panic the link reader, the switch or a handler.
func FuzzParseFrame(f *testing.F) {
	b := NewFrameBuilder()
	src := netip.MustParseAddr("fd00::1")
	dst := netip.MustParseAddr("fd00::2")
	for _, msgType := range []MessageType{RouterPing, NetworkTraffic} {
		fr, err := b.NewFrameV1(src, dst, msgType, []byte{1, 2}, []byte("message"), []byte("appendix"))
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
		_ = fr.SequenceNum()
		_ = fr.SequenceAck()
		_ = fr.SequenceTime()
		_ = fr.SrcIP()
		_ = fr.DstIP()
		_ = fr.SwitchBlock()
		_ = fr.MessageData()
		_ = fr.MessageDataWithAuth()
		_, _ = fr.MessageDataWithOffset(10)
		_ = fr.AuthData()
		_ = fr.AppendixData()
		_, _ = fr.FrameDataWithMargins(0, 0)

		c := fr.Clone()
		defer c.ReturnToPool()
		_ = c.SetAppendixData([]byte("forwarded"))
	})
}
