package peering

import (
	"errors"
	"fmt"

	"github.com/mycoria/crop"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/state"
)

// Link Frame V2:
// --- 12B [the additional data of the sealed message]
// - Length (uint32) [of the whole link frame, these 4 bytes included]
// - Version (uint8)
// - Recv Rate (uint8) [0-100; the percentage of the 64 link frames below the
//   ack that the sender opened]
// - Flags (uint8) [none defined yet: senders set zero, receivers ignore
//   unknown bits]
// - Reserved (uint8) [zero]
// - Ack (uint32) [the low 32 bits of the highest sequence number that the
//   sender opened]
// --- crop's sealed message
// - Sequence Number (uint32)
// - Frame []byte [encrypted; starts at offset 16]
// - Tag [16]byte
// - Nonce [12]byte [AES-256-GCM only]
//
// Before a link's keys are set up, frames go unencrypted:
// - Length (uint32) [of the whole link frame, these 4 bytes included]
// - Frame []byte

// Required Frame Margins.
const (
	// FrameOffset is how many bytes a link frame puts before the frame: the
	// header and crop's sequence number.
	FrameOffset = linkFrameHeaderSize + crop.SessionSeqSize
	// FrameOverhead is the most that a link frame puts after the frame: the
	// tag and, for AES-256-GCM, the nonce.
	FrameOverhead = 16 + 12

	// linkFrameHeaderSize is the size of a link frame's header.
	linkFrameHeaderSize = 12
	// linkFrameMinTail is the least that a link frame puts after the frame:
	// the tag.
	linkFrameMinTail = 16
	// linkFrameVersion is the link frame version.
	linkFrameVersion = 2
	// linkLengthSize is the size of the length that starts every link frame.
	linkLengthSize = 4
	// plainFrameOffset is the offset of a frame in a link frame that is not
	// encrypted.
	plainFrameOffset = linkLengthSize
	// maxSetupLength is the longest link frame that a link reads before its
	// keys are set up, so that a connection that never authenticates cannot
	// make the router hold a slice for the largest frame. The setup messages
	// stay well under it, also with a post-quantum identity and 16 key
	// exchange offers of post-quantum suites.
	maxSetupLength = 1 << 16
)

var (
	errLinkFrameTooShort           = errors.New("link frame too short")
	errUnsupportedLinkFrameVersion = errors.New("unsupported link frame version")
)

// LinkFrame is a minimal frame used to protect links.
type LinkFrame []byte

// Length returns the full frame length.
func (f LinkFrame) Length() uint32 {
	return m.GetUint32(f[:4])
}

// Version returns the frame version.
func (f LinkFrame) Version() uint8 {
	return f[4]
}

// RecvRate returns the recv rate.
func (f LinkFrame) RecvRate() uint8 {
	return f[5]
}

// Ack returns the low 32 bits of the highest sequence number that the sender
// opened.
func (f LinkFrame) Ack() uint32 {
	return m.GetUint32(f[8:12])
}

// SealLinkFrame seals the frame in buf into a link frame in place, with the
// link's session, and returns the link frame: a start of buf. The frame is
// buf without FrameOffset bytes before it and FrameOverhead bytes after it,
// as Frame.FrameDataWithMargins returns it.
func SealLinkFrame(encrypt *state.EncryptionSession, buf []byte) (LinkFrame, error) {
	n := len(buf) - FrameOffset - FrameOverhead
	if n < 0 {
		return nil, fmt.Errorf("link frame buffer too short (%d bytes)", len(buf))
	}
	c, ack, recvRate, err := encrypt.Out(false)
	if err != nil {
		return nil, err
	}
	size := FrameOffset + n + c.Overhead() - crop.SessionSeqSize
	if size > len(buf) {
		return nil, fmt.Errorf("no room to seal link frame: needs %d bytes, has %d", size, len(buf))
	}

	// Set the header, which is the additional data.
	f := LinkFrame(buf[:size])
	m.PutUint32(f[0:4], uint32(size)) //nolint:gosec // At most len(buf), from a pooled slice, far below 2³².
	f[4] = linkFrameVersion
	f[5] = recvRate
	f[6] = 0 // Flags
	f[7] = 0 // Reserved
	// The header carries the low 32 bits of the ack.
	m.PutUint32(f[8:12], uint32(ack)) //nolint:gosec // See above.

	// Seal in place, and check that it did, or the frame would go out
	// unencrypted.
	header := f[:linkFrameHeaderSize]
	sealed, _, err := c.Seal(header, f[FrameOffset:FrameOffset+n], header)
	if err != nil {
		return nil, err
	}
	if len(sealed) != size || &sealed[0] != &f[0] {
		return nil, errors.New("link frame was not sealed in place")
	}
	return f, nil
}

// Unseal authenticates and decrypts the link frame in place, with the link's
// session, and returns the frame it carries. It fails for a link frame that is
// too short to hold the header and the tag, or of another version. The session
// rejects a replayed link frame.
func (f LinkFrame) Unseal(encrypt *state.EncryptionSession) ([]byte, error) {
	// Check the size and version before slicing: the bytes come from the peer,
	// before anything is authenticated.
	if len(f) < FrameOffset+linkFrameMinTail {
		return nil, errLinkFrameTooShort
	}
	if f.Version() != linkFrameVersion {
		return nil, errUnsupportedLinkFrameVersion
	}

	// Open into the sealed message, and never past it.
	return encrypt.Open(false, f[FrameOffset:FrameOffset:len(f)], f[linkFrameHeaderSize:], f[:linkFrameHeaderSize])
}
