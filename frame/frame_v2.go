package frame

import (
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/tevino/abool"

	"github.com/mycoria/mycoria/m"
)

// Frame V2:
// --- 16B
// - Version (uint8)
// - TTL (uint8) [zeroed for authentication]
// - Flow Control Flags (uint8) [set by switch hops, zeroed for authentication]
// - Recv Rate (uint8) [sealed frames: 0-100, the percentage of the 64 frames
//   of the class below the ack that the sender opened; zero in signed frames]
// - Message Type (uint8) [types are prio/regular and signed/sealed]
// - Switch Block Length (uint8; zero for no switching)
// - Message Length (uint16)
// - Sealed frames: Ack (uint64) [the highest sequence number of the class
//   that the sender opened]
//   Signed frames: Sequence Time (uint64) [Unix milliseconds]
// --- 32B
// - SrcIPData [16]byte
// - DstIPData [16]byte
// --- ~B
// - Switch Block ([]byte; if any) [authenticated in the form the destination
//   receives it, after every switch hop rotated it]
// - Message Data ([]byte; Message Length bytes)
//   - Sealed frames: crop's sealed message — sequence number (uint32),
//     ciphertext, tag [16]byte and, for AES-256-GCM, nonce [12]byte —
//     authenticated with everything before it as additional data, with the
//     TTL and the flow control flags zeroed
//   - Signed frames: the message
// --- signed frames only
// - Signature Length (uint16)
// - Signature ([]byte) [of the sender's identity key, with the context
//   "mycoria frame v2", of everything before the signature length, with the
//   TTL and the flow control flags zeroed]
// ----
// - Message Appendix Data [not authenticated]
//   - Only for Router Messages for router to tack on their data, which may be signed or encrypted.

// FrameV2 is a frame in version 2.
type FrameV2 struct {
	// Raw frame - a subslice of pooledSlice.
	data []byte

	// Data block indexes: where the message field starts, where the message
	// data starts and ends, and where the appendix starts. The message data is
	// the message of a signed frame, the sealed message of a sealed frame that
	// is sealed, and its plaintext when it is not.
	messageIndex  int
	dataStart     int
	dataEnd       int
	appendixIndex int
	// sealed is whether the message field of a sealed frame holds a sealed
	// message: after Seal, and in a parsed frame until Unseal opened it.
	sealed bool

	// Parsed data
	src netip.Addr
	dst netip.Addr

	// Link
	recvLink LinkAccessor

	// Pooling
	builder        *Builder
	pooledSlice    []byte
	psDataOffset   int
	dblReturnCheck abool.AtomicBool
}

const (
	frameV2HeaderSize = 48

	// frameV2MessageLimit is the most message data that a frame takes: what
	// the 16-bit message length holds once sealing added frameV2SealRoom.
	frameV2MessageLimit = 0xFFFF - frameV2SealRoom

	frameV2SwitchBlockIndex = 48

	// frameV2SealRoom is the most that sealing adds to a message: crop's
	// sequence number, tag and AES-256-GCM's nonce (see
	// crop.SessionCipher.Overhead).
	frameV2SealRoom = 4 + 16 + 12
	// frameV2SigSize is the room that a signed frame reserves for its
	// signature: Ed25519's, ClassicV1 identities'; Sign moves a frame whose
	// key makes larger signatures into a larger pooled slice.
	frameV2SigSize = 64
	// frameV2SigLengthSize is the size of the signature length.
	frameV2SigLengthSize = 2
	// frameV2SeqSize is the size of crop's sequence number at the start of a
	// sealed message, after which a sealed frame's plaintext waits.
	frameV2SeqSize = 4
)

// errAppendixNotSigned is returned for an appendix on a frame that is not of
// a signed message type: receivers refuse one, see ParseFrameV2.
var errAppendixNotSigned = errors.New("only signed frames carry an appendix")

// NewFrameV2 returns a new frame (v2) with the given data set. Only a frame
// of a signed message type may have an appendix.
func (b *Builder) NewFrameV2(
	src, dst netip.Addr,
	msgType MessageType,
	switchLabels, data, appendixData []byte,
) (*FrameV2, error) {
	// Create and initialize frame.
	f := b.framePool.Get().(*FrameV2) //nolint:forcetypeassert
	f.dblReturnCheck.UnSet()
	err := f.initFrame(
		src, dst,
		msgType,
		switchLabels, data, appendixData,
	)
	if err != nil {
		return nil, err
	}

	return f, nil
}

// Reply transforms the frame into a reply.
func (f *FrameV2) Reply(switchLabels, data, appendixData []byte) error {
	return f.initFrame(
		f.DstIP(), f.SrcIP(),
		f.MessageType(),
		switchLabels, data, appendixData,
	)
}

// ReplyTo transforms the frame into a reply with the given src and dst addresses.
func (f *FrameV2) ReplyTo(src, dst netip.Addr, switchLabels, data, appendixData []byte) error {
	return f.initFrame(
		src, dst,
		f.MessageType(),
		switchLabels, data, appendixData,
	)
}

// initFrame lays out a new frame. The message of a sealed frame waits for
// Seal behind room for crop's sequence number, and the frame's pooled slice
// has room for what Seal or Sign add, so that they work in place.
func (f *FrameV2) initFrame(
	src, dst netip.Addr,
	msgType MessageType,
	switchBlock, message, appendix []byte,
) error {
	// Check sizes.
	class := msgType.Class()
	switch {
	case class == MessageClassUnknown:
		return fmt.Errorf("%w: %d", ErrUnknownMessageType, msgType)
	case len(switchBlock) > 255:
		return errors.New("switch labels too big")
	case len(message) == 0:
		return errors.New("message data may not be empty")
	case len(message) > frameV2MessageLimit:
		return errors.New("message data too big")
	case class != MessageClassSigned && len(appendix) > 0:
		return errAppendixNotSigned
	}

	// Determine sizes.
	offset, overhead := f.builder.FrameMargins()
	authRoom := frameV2SealRoom
	if class == MessageClassSigned {
		authRoom = frameV2SigLengthSize + frameV2SigSize
	}
	frameSize := frameV2HeaderSize + len(switchBlock) + len(message) + authRoom + len(appendix)
	if frameSize > MaxFrameSize {
		return fmt.Errorf("frame of %d bytes exceeds %d", frameSize, MaxFrameSize)
	}
	requiredSize := offset + frameSize + overhead

	// Get new pooled slice if not big enough.
	if len(f.pooledSlice) < requiredSize {
		// Get new pooled slice.
		if f.builder == nil {
			return errors.New("frame has no builder")
		}
		ps := f.builder.GetPooledSlice(requiredSize)
		if ps == nil {
			return errors.New("frame too big for slice")
		}

		// Return pooled slice to pool.
		if f.pooledSlice != nil {
			f.builder.ReturnPooledSlice(f.pooledSlice)
		}
		f.pooledSlice = ps
	}

	// Set offset.
	// Overhead is what is left over after the frame.
	f.data = f.pooledSlice[offset:]
	f.psDataOffset = offset

	// Header.
	f.data[0] = V2
	f.data[1] = DefaultTTL
	f.data[2] = 0 // Flow Control Flags
	f.data[3] = 0 // Recv Rate
	f.data[4] = uint8(msgType)
	f.data[5] = uint8(len(switchBlock)) //nolint:gosec // Checked above.
	// Message Length, and Ack or Sequence Time: set below, or by Seal and
	// SetSequenceTime.
	clear(f.data[6:16])
	f.src = src
	srcData := src.As16()
	copy(f.data[16:32], srcData[:])
	f.dst = dst
	dstData := dst.As16()
	copy(f.data[32:48], dstData[:])

	// Switch block.
	f.messageIndex = frameV2SwitchBlockIndex + copy(f.data[frameV2SwitchBlockIndex:], switchBlock)

	// Message.
	if class == MessageClassSigned {
		m.PutUint16(f.data[6:8], uint16(len(message))) //nolint:gosec // Checked above.
		f.dataStart = f.messageIndex
		f.dataEnd = f.dataStart + copy(f.data[f.dataStart:], message)
		// No signature yet.
		clear(f.data[f.dataEnd : f.dataEnd+frameV2SigLengthSize])
		f.appendixIndex = f.dataEnd + frameV2SigLengthSize
	} else {
		// The message length is set by Seal.
		clear(f.data[f.messageIndex : f.messageIndex+frameV2SeqSize])
		f.dataStart = f.messageIndex + frameV2SeqSize
		f.dataEnd = f.dataStart + copy(f.data[f.dataStart:], message)
		f.appendixIndex = f.dataEnd
	}
	f.sealed = false

	// Appendix.
	endIndex := f.appendixIndex + copy(f.data[f.appendixIndex:], appendix)
	f.data = f.data[:endIndex]

	// Reset link.
	f.recvLink = nil

	return nil
}

// ParseFrameV2 parses a version 2 frame. It checks that the lengths in the
// frame fit its data, and fails for a message type that it does not know, as
// the message class decides the layout.
func (b *Builder) ParseFrameV2(data, pooledSlice []byte, dataOffset int) (*FrameV2, error) {
	// Check the length before reading the header, which comes from the peer.
	// A frame over MaxFrameSize is refused, as no router builds one: a
	// router could not forward it.
	if len(data) < frameV2HeaderSize {
		return nil, ErrInsufficientFrameData
	}
	if len(data) > MaxFrameSize {
		return nil, fmt.Errorf("%w: frame of %d bytes exceeds %d", ErrIncorrectLength, len(data), MaxFrameSize)
	}
	class := MessageType(data[4]).Class()
	if class == MessageClassUnknown {
		return nil, fmt.Errorf("%w: %d", ErrUnknownMessageType, data[4])
	}

	// Check all length attributes and save the ranges.
	messageIndex := frameV2SwitchBlockIndex + int(data[5])
	messageEnd := messageIndex + int(m.GetUint16(data[6:8]))
	appendixIndex := messageEnd
	if class != MessageClassSigned && messageEnd-messageIndex < frameV2SeqSize {
		// Opening slices the sequence number off a sealed message before
		// anything is authenticated: a shorter one would panic the receiver.
		return nil, fmt.Errorf(
			"%w: sealed message of %d bytes",
			ErrInsufficientFrameData,
			messageEnd-messageIndex,
		)
	}
	if class == MessageClassSigned {
		if len(data) < messageEnd+frameV2SigLengthSize {
			return nil, fmt.Errorf(
				"%w: not enough space for message and signature length (%d<%d)",
				ErrInsufficientFrameData,
				len(data),
				messageEnd+frameV2SigLengthSize,
			)
		}
		sigLength := int(m.GetUint16(data[messageEnd : messageEnd+frameV2SigLengthSize]))
		appendixIndex = messageEnd + frameV2SigLengthSize + sigLength
	}
	if len(data) < appendixIndex {
		return nil, fmt.Errorf(
			"%w: not enough space for switch block, message and signature (%d<%d)",
			ErrInsufficientFrameData,
			len(data),
			appendixIndex,
		)
	}
	if class != MessageClassSigned && len(data) > appendixIndex {
		// Only announcements, which are signed, carry an appendix. One on a
		// sealed frame is not authenticated and serves no one: refuse it, so
		// that a peer cannot pad the frames it sends to this router up to
		// MaxFrameSize, four times the memory that MaxForwardedFrameSize
		// allows a forwarded frame.
		return nil, fmt.Errorf(
			"%w: sealed frame with an appendix of %d bytes",
			ErrIncorrectLength,
			len(data)-appendixIndex,
		)
	}

	// Build frame.
	f := b.framePool.Get().(*FrameV2) //nolint:forcetypeassert
	f.dblReturnCheck.UnSet()
	f.builder = b
	f.data = data
	f.pooledSlice = pooledSlice
	f.psDataOffset = dataOffset
	f.messageIndex = messageIndex
	f.dataStart = messageIndex
	f.dataEnd = messageEnd
	f.appendixIndex = appendixIndex
	f.sealed = class != MessageClassSigned

	return f, nil
}

// Version returns the frame version.
func (f *FrameV2) Version() uint8 {
	return f.data[0]
}

// TTL returns the TTL.
func (f *FrameV2) TTL() uint8 {
	return f.data[1]
}

// SetTTL sets the TTL.
func (f *FrameV2) SetTTL(ttl uint8) {
	f.data[1] = ttl
}

// ReduceTTL reduces the ttl by the given amount.
// Will not drop below zero.
func (f *FrameV2) ReduceTTL(by uint8) {
	if by < f.data[1] {
		f.data[1] -= by
	} else {
		f.data[1] = 0
	}
}

// HasFlowFlag returns whether the given flow control flag is set.
func (f *FrameV2) HasFlowFlag(flag FlowControlFlag) bool {
	return FlowControlFlag(f.data[2])&flag == flag
}

// SetFlowFlag sets the given flow control flag.
func (f *FrameV2) SetFlowFlag(flag FlowControlFlag) {
	f.data[2] |= uint8(flag)
}

// RecvRate returns the recv rate.
func (f *FrameV2) RecvRate() uint8 {
	return f.data[3]
}

// MessageType returns the message type.
func (f *FrameV2) MessageType() MessageType {
	return MessageType(f.data[4])
}

// Ack returns the ack of a sealed frame: the highest sequence number of its
// class that the sender opened.
func (f *FrameV2) Ack() uint64 {
	return m.GetUint64(f.data[8:16])
}

// SequenceTime returns the sequence time of a signed frame. A time beyond
// int64 turns into one before 1970, which the replay check refuses.
func (f *FrameV2) SequenceTime() time.Time {
	return time.UnixMilli(int64(m.GetUint64(f.data[8:16]))) //nolint:gosec // See above.
}

// SetSequenceTime sets the sequence time of a signed frame.
func (f *FrameV2) SetSequenceTime(t time.Time) {
	m.PutUint64(f.data[8:16], uint64(t.UnixMilli()))
}

// SrcIP returns the frame source IP.
func (f *FrameV2) SrcIP() netip.Addr {
	if f.src.IsValid() {
		return f.src
	}
	f.src = netip.AddrFrom16([16]byte(f.data[16:32]))
	return f.src
}

// DstIP returns the frame destination IP.
func (f *FrameV2) DstIP() netip.Addr {
	if f.dst.IsValid() {
		return f.dst
	}
	f.dst = netip.AddrFrom16([16]byte(f.data[32:48]))
	return f.dst
}

// SwitchBlock returns the switch block.
func (f *FrameV2) SwitchBlock() []byte {
	return f.data[frameV2SwitchBlockIndex:f.messageIndex]
}

// MessageData returns the message data.
func (f *FrameV2) MessageData() []byte {
	return f.data[f.dataStart:f.dataEnd]
}

// MessageDataWithOffset returns the message data with the given offset.
// If you change any of the data, consider the frame invalid.
func (f *FrameV2) MessageDataWithOffset(offset int) ([]byte, error) {
	start := f.dataStart - offset
	if start < 0 {
		return nil, fmt.Errorf(
			"margins out of bound: request offset of %d, but only %d is available",
			offset,
			f.dataStart,
		)
	}
	return f.data[start:f.dataEnd], nil
}

// Signature returns the signature of a signed frame, which is empty until the
// frame is signed, and nil for a sealed frame.
func (f *FrameV2) Signature() []byte {
	if f.MessageType().Class() != MessageClassSigned {
		return nil
	}
	return f.data[f.dataEnd+frameV2SigLengthSize : f.appendixIndex]
}

// AppendixData returns the appendix data.
func (f *FrameV2) AppendixData() []byte {
	return f.data[f.appendixIndex:]
}

// FrameDataWithMargins returns the whole frame, including the given offset and overhead.
// It fails for a frame of a sealed message type that is not sealed, so that
// its plaintext never goes out.
func (f *FrameV2) FrameDataWithMargins(offset, overhead int) ([]byte, error) {
	if f.MessageType().IsEncrypted() && !f.sealed {
		return nil, errNotSealed
	}
	start := f.psDataOffset - offset
	end := f.psDataOffset + len(f.data) + overhead
	if start < 0 {
		return nil, fmt.Errorf(
			"margins out of bound: request offset of %d, but only %d is available (%d/%d)",
			offset, f.psDataOffset,
			len(f.data), len(f.pooledSlice),
		)
	}
	if end > len(f.pooledSlice) {
		return nil, fmt.Errorf(
			"margins out of bound: request overhead of %d, but only %d is available (%d/%d)",
			overhead,
			len(f.pooledSlice)-(f.psDataOffset+len(f.data)),
			len(f.data), len(f.pooledSlice),
		)
	}

	return f.pooledSlice[start:end], nil
}

// Clone return an exact copy of the frame.
func (f *FrameV2) Clone() Frame {
	// Copy the pooled slice to a new pooled slice of the same size, so that
	// the clone keeps the frame's margins. A slice larger than every pool
	// size is not pooled.
	ps := f.builder.GetPooledSlice(len(f.pooledSlice))
	if ps == nil {
		ps = make([]byte, len(f.pooledSlice))
	}
	copy(ps, f.pooledSlice)
	return f.copyInto(ps, f.psDataOffset, len(f.data))
}

// CloneWithAppendix returns a copy of the frame with the given appendix in
// place of its own. The copy gets a pooled slice sized for the new appendix
// and the builder's margins, whatever slice the frame is in, so that the
// copy can be sent on a link: a copy in a slice of the frame's size, with the
// appendix grown into its margins, would fail to send. It fails for an
// appendix on a frame that is not of a signed message type, which receivers
// refuse, and for a copy over MaxFrameSize. The frame is left as it is.
func (f *FrameV2) CloneWithAppendix(appendix []byte) (Frame, error) {
	if f.appendixIndex <= 0 {
		return nil, errors.New("frame is not initialized")
	}
	if f.MessageType().Class() != MessageClassSigned && len(appendix) > 0 {
		return nil, errAppendixNotSigned
	}
	size := f.appendixIndex + len(appendix)
	if size > MaxFrameSize {
		return nil, fmt.Errorf("frame of %d bytes exceeds %d", size, MaxFrameSize)
	}

	offset, overhead := f.builder.FrameMargins()
	ps := f.builder.GetPooledSlice(offset + size + overhead)
	if ps == nil {
		return nil, errors.New("frame too big for slice")
	}
	copy(ps[offset:], f.data[:f.appendixIndex])
	copy(ps[offset+f.appendixIndex:], appendix)
	return f.copyInto(ps, offset, size), nil
}

// copyInto returns a frame from the pool with the fields of the frame, whose
// data is the size bytes of pooledSlice from psDataOffset on.
func (f *FrameV2) copyInto(pooledSlice []byte, psDataOffset, size int) *FrameV2 {
	c := f.builder.framePool.Get().(*FrameV2) //nolint:forcetypeassert
	c.dblReturnCheck.UnSet()

	c.messageIndex = f.messageIndex
	c.dataStart = f.dataStart
	c.dataEnd = f.dataEnd
	c.appendixIndex = f.appendixIndex
	c.sealed = f.sealed
	c.src = f.src
	c.dst = f.dst
	c.recvLink = f.recvLink
	c.builder = f.builder
	c.pooledSlice = pooledSlice
	c.psDataOffset = psDataOffset
	c.data = pooledSlice[psDataOffset : psDataOffset+size]
	return c
}

// Size returns the number of bytes that the frame takes, from its header to
// the end of its appendix.
func (f *FrameV2) Size() int {
	return len(f.data)
}

// RecvLink returns the receive link.
func (f *FrameV2) RecvLink() LinkAccessor {
	return f.recvLink
}

// SetRecvLink sets the receive link.
func (f *FrameV2) SetRecvLink(link LinkAccessor) {
	f.recvLink = link
}

// ReturnToPool returns the frame and the included pooled slice to the pool.
func (f *FrameV2) ReturnToPool() {
	// Do nothing if no builder is referenced.
	if f.builder == nil {
		return
	}

	// Check if frame was already returned.
	if !f.dblReturnCheck.SetToIf(false, true) {
		panic("double return to pool!")
	}

	// Return pooled slice to pool.
	if f.pooledSlice != nil {
		f.builder.ReturnPooledSlice(f.pooledSlice)
	}

	// Clear frame data.
	f.data = nil
	f.messageIndex = 0
	f.dataStart = 0
	f.dataEnd = 0
	f.appendixIndex = 0
	f.sealed = false
	f.src = netip.Addr{}
	f.dst = netip.Addr{}
	f.pooledSlice = nil
	f.psDataOffset = 0
	// Return frame to pool.
	f.builder.framePool.Put(f)
}
