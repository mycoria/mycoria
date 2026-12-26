package frame

import (
	"errors"
	"net/netip"
	"time"

	"github.com/mycoria/crop"
	"github.com/mycoria/mycoria/state"
)

const (
	// V2 is frame version 2.
	V2 = 2

	// DefaultTTL is the TTL of a new frame: how many links it may take.
	DefaultTTL = 32

	// MaxFrameSize is the most bytes that a frame takes, from its header to
	// the end of its appendix: room for an announcement with 16 hop
	// attachments of routers with post-quantum identities, of up to about
	// 7.6 KB each. A link seals a frame as one crop session message, which
	// holds at most 2¹⁸ - 16 bytes, with the link frame's 12-byte header as
	// additional data.
	MaxFrameSize = 1<<18 - 16 - 12

	// MaxForwardedFrameSize is the most bytes that a frame takes that a
	// router forwards by switch label or by route: those of the largest
	// sealed frame, with the largest switch block and message. Signed frames,
	// such as pings between routers without keys, stay far below it. Only
	// announcements, whose hop attachments take more, reach MaxFrameSize, and
	// they go from peer to peer. A link's send queues bound the number of
	// frames, not their bytes, and a forwarded frame keeps the slice that it
	// was read into: larger frames, which take slices of four times the
	// size, would let a peer that sends them towards a link that does not
	// drain make a router hold four times the memory.
	MaxForwardedFrameSize = frameV2HeaderSize + 0xFF + 0xFFFF
)

// Errors.
var (
	ErrInsufficientFrameData   = errors.New("insufficient frame data")
	ErrIncorrectLength         = errors.New("incorrect length")
	ErrUnsupportedFrameVersion = errors.New("unsupported frame version")
	ErrUnknownMessageType      = errors.New("unknown message type")
	ErrVerificationFailed      = errors.New("verification failed")
	ErrTooLargeToForward       = errors.New("frame too large to forward")
)

// Frame is a common interface to different frame versions.
type Frame interface {
	// Header

	// Version returns the frame version.
	Version() uint8
	// TTL returns the TTL.
	TTL() uint8
	// SetTTL sets the TTL.
	SetTTL(ttl uint8)
	// ReduceTTL reduces the ttl by the given amount.
	// Will not drop below zero.
	ReduceTTL(by uint8)
	// HasFlowFlag returns whether the given flow control flag is set.
	HasFlowFlag(flag FlowControlFlag) bool
	// SetFlowFlag sets the given flow control flag.
	SetFlowFlag(flag FlowControlFlag)
	// RecvRate returns the recv rate.
	RecvRate() uint8

	// ---

	// MessageType returns the message type.
	MessageType() MessageType
	// Ack returns the ack of a sealed frame: the highest sequence number of
	// its class that the sender opened.
	Ack() uint64
	// SequenceTime returns the sequence time of a signed frame.
	SequenceTime() time.Time
	// SetSequenceTime sets the sequence time of a signed frame.
	SetSequenceTime(t time.Time)

	// Src/Dst

	// SrcIP returns the frame source IP.
	SrcIP() netip.Addr
	// DstIP returns the frame destination IP.
	DstIP() netip.Addr

	// Size returns the number of bytes that the frame takes, from its header
	// to the end of its appendix.
	Size() int
	// SwitchBlock returns the switch block.
	SwitchBlock() []byte
	// MessageData returns the message data: the message of a signed frame,
	// and of a sealed frame its plaintext, or its sealed message while it is
	// sealed.
	MessageData() []byte
	// MessageDataWithOffset returns the message data with the given offset.
	// If you change any of the data, consider the frame invalid.
	MessageDataWithOffset(offset int) ([]byte, error)
	// Signature returns the signature of a signed frame.
	Signature() []byte
	// AppendixData returns the appendix data.
	AppendixData() []byte
	// FrameDataWithMargins returns the whole frame, including the given offset and overhead.
	FrameDataWithMargins(offset, overhead int) ([]byte, error)
	// Clone return an exact copy of the frame.
	Clone() Frame
	// CloneWithAppendix returns a copy of the frame with the given appendix
	// in place of its own, in a pooled slice sized for it and the builder's
	// margins.
	CloneWithAppendix(appendix []byte) (Frame, error)

	// Cryptography Handlers

	// Seal signs or encrypts the frame using the given session. It fails for
	// a frame that is signed or sealed already. When the session cipher
	// needs a new key, it drops the session's keys.
	Seal(s *state.Session) error
	// Unseal verifies or decrypts the frame using the given session, and
	// rejects a replayed frame. A sealed frame that fails to unseal is
	// unusable, as its sealed message may be cleared: drop it. When a sealed
	// frame's ack lags so far behind the frames sealed in its class that the
	// router may soon open none of them, or when frames keep failing to open
	// under keys that never opened one, it drops the session's keys.
	Unseal(s *state.Session) error
	// Verify checks the signature of a frame of a signed message type with
	// the key, without the replay checks of Unseal, which need a session.
	Verify(key crop.KeyPair) error

	// Received From Link

	// RecvLink returns the receive link.
	RecvLink() LinkAccessor
	// SetRecvLink sets the receive link.
	SetRecvLink(recvLink LinkAccessor)

	// Other

	// Reply transforms the frame into a reply.
	Reply(switchLabels, data, appendixData []byte) error
	// ReplyTo transforms the frame into a reply with the given src and dst addresses.
	ReplyTo(src, dst netip.Addr, switchLabels, data, appendixData []byte) error
	// ReturnToPool returns the frame and the included pooled slice to the pool.
	ReturnToPool()
}

// FlowControlFlag is a set of flow control flags.
type FlowControlFlag uint8

// Flow Control Flags.
const (
	FlowControlFlagDecreaseFlow FlowControlFlag = iota + 1
	FlowControlFlagHoldFlow
	FlowControlFlagIncreaseFlow
)

// ParseFrame parses a frame.
func (b *Builder) ParseFrame(data, pooledSlice []byte, dataOffset int) (Frame, error) {
	if len(data) < 1 {
		return nil, ErrInsufficientFrameData
	}
	switch data[0] {
	case V2:
		return b.ParseFrameV2(data, pooledSlice, dataOffset)
	default:
		return nil, ErrUnsupportedFrameVersion
	}
}
