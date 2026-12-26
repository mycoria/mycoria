package router

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"regexp"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/mycoria/crop"
	"github.com/mycoria/mycoria/frame"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/mgr"
	"github.com/mycoria/mycoria/peering"
	"github.com/mycoria/mycoria/state"
)

// Ping message format, version 2:
// - Version (uint8): 2
// - Reserved (uint8): zero; receivers ignore it
// - Header Length (uint16): at most maxPingHeaderSize
// - Header ([]byte): PingHeader, CBOR
// - Body ([]byte): CBOR, per ping type

const (
	// pingVersion is the version of the ping messages that routers send and
	// take.
	pingVersion = 2
	// pingFixedSize is the size of a ping message's version, reserved byte
	// and header length.
	pingFixedSize = 4
	// maxPingHeaderSize is the size of the largest ping header that a router
	// decodes: a signed ping's header holds the sender's public key, which
	// takes up to 2.7 KB with a post-quantum identity.
	maxPingHeaderSize = 4096
)

// Errors.
var (
	ErrAlreadyActive = errors.New("already active")
)

var pingTypeRegex = regexp.MustCompile(`^[a-z0-9\.]+$`)

// PingHeader is the header used for every ping message. Only signed pings
// carry the sender's address (AddrHash, KeyType, PublicKey and Easing), from
// which a router that does not know the sender verifies it: a sealed ping
// opens only under keys from a key exchange that the sender signed, so its
// receiver knows the sender already.
type PingHeader struct {
	PingID    uint64           `cbor:"i,omitempty" json:"i,omitempty"`
	PingType  string           `cbor:"t,omitempty" json:"t,omitempty"`
	PingCode  uint8            `cbor:"c,omitempty" json:"c,omitempty"`
	FollowUp  bool             `cbor:"f,omitempty" json:"f,omitempty"`
	AddrHash  crop.Hash        `cbor:"h,omitempty" json:"h,omitempty"`
	KeyType   crop.KeyPairType `cbor:"a,omitempty" json:"a,omitempty"`
	PublicKey []byte           `cbor:"k,omitempty" json:"k,omitempty"`
	Easing    uint64           `cbor:"e,omitempty" json:"e,omitempty"`
}

// PingHandler handles ping messages of a type.
type PingHandler interface {
	Type() string
	// Handle handles the ping of the frame. It leaves the frame to the
	// caller, which returns it to the pool, also when it succeeds: it keeps
	// neither the frame nor any of its data, and sends only copies of it.
	Handle(w *mgr.WorkerCtx, f frame.Frame, pingHdr *PingHeader, pingData []byte) error
	Clean(w *mgr.WorkerCtx) error
}

// RegisterPingHandler registers the given ping handler in the router.
func (r *Router) RegisterPingHandler(handler PingHandler) error {
	r.pingHandlersLock.Lock()
	defer r.pingHandlersLock.Unlock()

	// Check if ping type matches format.
	pingType := handler.Type()
	if !pingTypeRegex.MatchString(pingType) {
		return fmt.Errorf("invalid ping type %q", pingType)
	}

	// Check if there is already a handler with this ping type.
	_, ok := r.pingHandlers[pingType]
	if ok {
		return fmt.Errorf("ping handler %q already registered", pingType)
	}

	// Add handler.
	r.pingHandlers[pingType] = handler
	return nil
}

// GetPingHandler returns the ping handler of the given ping type.
func (r *Router) GetPingHandler(pingType string) PingHandler {
	r.pingHandlersLock.RLock()
	defer r.pingHandlersLock.RUnlock()

	return r.pingHandlers[pingType]
}

func (r *Router) handlePing(w *mgr.WorkerCtx, f frame.Frame) error {
	// Parse ping header.
	hdr, data, err := r.parsePingMsg(f)
	if err != nil {
		answerErr := r.answerPingWithoutKeys(w, f, err)
		if answerErr != nil {
			return errors.Join(err, answerErr)
		}
		return err
	}

	// Get handler for ping type.
	handler := r.GetPingHandler(hdr.PingType)
	if handler == nil {
		return fmt.Errorf("unknown ping type %s", hdr.PingType)
	}

	// Handle ping. The frame handler returns the frame to the pool when this
	// returns an error.
	err = handler.Handle(w, f, hdr, data)
	if err != nil {
		return err
	}
	f.ReturnToPool()
	return nil
}

type sendPingOpts struct { //nolint:maligned
	// Route to destination.
	dst netip.Addr
	// Send to peer.
	peer netip.Addr
	// Use message type.
	msgType frame.MessageType
	// Define ping ID to use.
	// A new will be generated if 0.
	pingID uint64
	// Define ping type.
	// Mandatory.
	pingType string
	// Define ping code.
	// Optional and only valid for some ping types.
	pingCode uint8
	// Ping data to send.
	// Mandatory.
	pingData []byte
	// Define this message is a response or follow up.
	followUp bool
}

func (opts sendPingOpts) validate() error {
	switch {
	case opts.dst.IsValid() == opts.peer.IsValid():
		return errors.New("(only) dst or peer must be set")
	case opts.msgType != frame.RouterHopPingDeprecated &&
		opts.msgType != frame.RouterPing &&
		opts.msgType != frame.RouterCtrl &&
		opts.msgType != frame.RouterHopPing:
		return fmt.Errorf("%s is not a valid ping message type", opts.msgType)
	case opts.pingType == "":
		return errors.New("ping type is mandatory")
	case len(opts.pingData) == 0:
		return errors.New("ping data is mandatory")
	default:
		return nil
	}
}

func (r *Router) sendPingMsg(opts sendPingOpts) error {
	f, err := r.pingFrame(opts, time.Now())
	if err != nil {
		return err
	}

	// Send to peer, or route to destination. On an error, the frame is still
	// this router's.
	if !opts.dst.IsValid() {
		err = r.instance.Switch().ForwardByPeer(f, opts.peer)
		if err != nil {
			f.ReturnToPool()
			return fmt.Errorf("send ping frame to peer: %w", err)
		}
		return nil
	}
	err = r.RouteFrame(f)
	if err != nil {
		f.ReturnToPool()
		return fmt.Errorf("send ping frame: %w", err)
	}
	return nil
}

// sendToEach sends a copy of f to the peer of each of the links that skip,
// which may be nil, does not skip, through send, and then returns f to the
// pool, so that no frame is left over, also without links. A copy whose send
// fails goes back to the pool, and the other links still get theirs; it
// returns the first such error. The caller must not use f after.
func sendToEach(f frame.Frame, links []peering.Link, skip func(peering.Link) bool, send func(frame.Frame, netip.Addr) error) error {
	defer f.ReturnToPool()

	var firstErr error
	for _, link := range links {
		if skip != nil && skip(link) {
			continue
		}
		c := f.Clone()
		err := send(c, link.Peer())
		if err != nil {
			c.ReturnToPool()
			if firstErr == nil {
				firstErr = fmt.Errorf("send to %s: %w", link.Peer(), err)
			}
		}
	}
	return firstErr
}

// pingFrame returns the frame of the ping of opts: sealed with the session of
// its destination, or, if there is none, signed with this router's key and
// dated now, rounded to the replay checks' precision and set back by one, so
// that it is not dated after now. Pings that a cycle sends to several peers
// pass one now, so that their frames are dated the same.
func (r *Router) pingFrame(opts sendPingOpts, now time.Time) (frame.Frame, error) {
	// Validate options.
	err := opts.validate()
	if err != nil {
		return nil, fmt.Errorf("internal error: invalid ping options: %w", err)
	}

	// Get ping ID, if not set.
	if opts.pingID == 0 {
		opts.pingID = newPingID()
	}

	// Build complete frame data.
	frameData, err := r.pingMessage(opts)
	if err != nil {
		return nil, err
	}

	// Make frame.
	dst := opts.dst
	if !dst.IsValid() {
		dst = opts.peer
	}
	f, err := r.instance.FrameBuilder().NewFrameV2(
		r.instance.Identity().IP, dst, opts.msgType,
		nil, frameData, nil,
	)
	if err != nil {
		return nil, fmt.Errorf("build frame: %w", err)
	}

	// Sign frame.
	session := r.instance.State().GetSession(dst)
	switch {
	case session != nil:
		// Sign or encrypt with the existing session.
		err = f.Seal(session)
		if err != nil {
			f.ReturnToPool()
			return nil, fmt.Errorf("sign frame: %w", err)
		}

	case opts.msgType.IsEncrypted():
		// If there is no session and the message type is encrypted,
		// abort with error.
		f.ReturnToPool()
		return nil, errors.New("encryption is not set up")

	default:
		// Destination router is not known, sign raw.
		f.SetSequenceTime(now.Round(state.DefaultPrecision).Add(-state.DefaultPrecision))
		err = f.Sign(r.instance.Identity().KeyPair)
		if err != nil {
			f.ReturnToPool()
			return nil, fmt.Errorf("sign frame: %w", err)
		}
	}
	return f, nil
}

// pingMessage returns the ping message of opts: its header, with this
// router's address in a signed ping only, and its ping data.
func (r *Router) pingMessage(opts sendPingOpts) ([]byte, error) {
	hdr := PingHeader{
		PingID:   opts.pingID,
		PingType: opts.pingType,
		PingCode: opts.pingCode,
		FollowUp: opts.followUp,
	}
	if !opts.msgType.IsEncrypted() {
		id := r.instance.Identity()
		hdr.AddrHash = id.Hash
		hdr.KeyType = id.Type
		hdr.PublicKey = id.PublicKey
		hdr.Easing = id.Easing
	}
	hdrData, err := cbor.Marshal(&hdr)
	if err != nil {
		return nil, fmt.Errorf("marshal ping header: %w", err)
	}
	if len(hdrData) > maxPingHeaderSize {
		return nil, fmt.Errorf("ping header too big: %d bytes", len(hdrData))
	}

	msg := make([]byte, pingFixedSize+len(hdrData)+len(opts.pingData))
	msg[0] = pingVersion
	m.PutUint16(msg[2:4], uint16(len(hdrData))) //nolint:gosec // Checked above.
	copy(msg[pingFixedSize:], hdrData)
	copy(msg[pingFixedSize+len(hdrData):], opts.pingData)
	return msg, nil
}

// errSealedPingFromUnknownRouter is returned for a sealed ping from a router
// that is not in the table.
var errSealedPingFromUnknownRouter = errors.New("sealed ping from unknown router")

// answerPingWithoutKeys answers a sealed ping that failed with err, as sealed
// traffic is answered, if it failed as this router has no keys with its
// router: see answerMissingKeys and answerUnknownSender. Without it, a router
// that seals its pings with keys that this router lost, as on a link that
// carries only keepalives, never learns so and never sets up new keys.
func (r *Router) answerPingWithoutKeys(w *mgr.WorkerCtx, f frame.Frame, err error) error {
	switch {
	case errors.Is(err, errSealedPingFromUnknownRouter):
		return r.answerUnknownSender(f.SrcIP())
	case errors.Is(err, state.ErrEncryptionNotSetUp):
		session := r.instance.State().GetSession(f.SrcIP())
		if session == nil {
			return r.answerUnknownSender(f.SrcIP())
		}
		return r.answerMissingKeys(w, f.SrcIP(), session)
	}
	return nil
}

var (
	// errHopPingType is returned for a hop ping that is not an announcement.
	errHopPingType = errors.New("hop ping is not an announcement")

	// errPingToAllType is returned for a ping to all routers, hop pings aside,
	// that is not a disconnect ping.
	errPingToAllType = errors.New("ping to all routers is not a disconnect ping")

	// errPingNotToAll is returned for a disconnect ping or an announcement to
	// one router.
	errPingNotToAll = errors.New("ping goes to all routers only")
)

// parsePingMsg checks and opens the ping of the frame, adds its router to the
// table if that is new, and returns the ping's header and body. It refuses a
// signed frame that holds no ping, or a ping that checkPingFrame refuses,
// before it changes anything, and a sealed one once it is open.
func (r *Router) parsePingMsg(f frame.Frame) (hdr *PingHeader, body []byte, err error) {
	// Check the header of a signed ping before its router gets into the table
	// and Unseal records the signed time. The messages of the peering handshake
	// are signed frames of the same type: any node that connects to a router
	// gets its request, and by passing it messages of this router also the
	// response and the ack that it signs for this one. As pings, they would
	// otherwise make this router refuse those that the router dated before them
	// and that are still on their way. The signature covers the header: until
	// sessionFromPingHeader, for a new router, or Unseal verifies it, only
	// refuse the ping for what the header says.
	hopPing := f.MessageType() == frame.RouterHopPingDeprecated || f.MessageType() == frame.RouterHopPing
	var dataOffset int
	if !f.MessageType().IsEncrypted() {
		hdr, dataOffset, err = parsePingHeader(f)
		if err != nil {
			return nil, nil, fmt.Errorf("parse ping header: %w", err)
		}
		err = checkPingFrame(f, hopPing, hdr.PingType)
		if err != nil {
			return nil, nil, err
		}
	}

	// Get (or create) session.
	session := r.instance.State().GetSession(f.SrcIP())
	if session == nil {
		// Refuse a sealed ping from a router that is not in the table before
		// reading anything of it: a sealed ping opens only under keys from a
		// key exchange with the router, and its message is unauthenticated
		// until it opens.
		if f.MessageType().IsEncrypted() {
			return nil, nil, errSealedPingFromUnknownRouter
		}
		session, err = r.sessionFromPingHeader(f, hdr)
		if err != nil {
			return nil, nil, fmt.Errorf("session from ping: %w", err)
		}
	}

	// Unseal ping message.
	if err := f.Unseal(session); err != nil {
		// Hop pings may have immediate duplicate frames, as the pings hop and
		// spread and we might receive variants of the same message from different
		// peers. The handler of announcements, the only hop pings, takes the
		// copy of each path once; see state.Session.TakeHopCopy.
		if !hopPing || !errors.Is(err, state.ErrImmediateDuplicateFrame) {
			return nil, nil, fmt.Errorf("unseal: %w", err)
		}
	}

	// Get the header of a sealed ping, which can be read only once it is open.
	if f.MessageType().IsEncrypted() {
		hdr, dataOffset, err = parsePingHeader(f)
		if err != nil {
			return nil, nil, fmt.Errorf("parse ping header: %w", err)
		}
		err = checkPingFrame(f, hopPing, hdr.PingType)
		if err != nil {
			return nil, nil, err
		}
	}

	return hdr, f.MessageData()[dataOffset:], nil
}

// checkPingFrame returns an error if routers do not send pings of the type in
// a frame such as f, by its message type, of which hopPing says whether it is
// one of hop pings, and its destination.
func checkPingFrame(f frame.Frame, hopPing bool, pingType string) error {
	toAll := f.DstIP() == m.RouterAddress
	switch {
	case hopPing && pingType != announcePingType:
		// A hop ping of another type would get past the replay check, which
		// lets duplicates of hop pings through, and repeat its effect.
		return fmt.Errorf("%w: %s", errHopPingType, m.SafeString(pingType))

	case !hopPing && toAll && pingType != disconnectPingType:
		// One that is answered, such as a hello, could have every router that
		// gets it answer.
		return fmt.Errorf("%w: %s", errPingToAllType, m.SafeString(pingType))

	case !toAll && (pingType == announcePingType || pingType == disconnectPingType):
		// Their handlers pass them on to other routers, for which a ping to
		// this one alone is not meant. A sealed ping to all routers does not
		// get here; see handleFrame.
		return fmt.Errorf("%w: %s", errPingNotToAll, m.SafeString(pingType))
	}
	return nil
}

// sessionFromPingHeader adds the router of the signed ping with the header to
// the table, if the ping comes from it, and returns its session.
func (r *Router) sessionFromPingHeader(f frame.Frame, hdr *PingHeader) (*state.Session, error) {
	// Create public address from header, verify and add it.
	addr := &m.PublicAddress{
		IP:        f.SrcIP(),
		Hash:      hdr.AddrHash,
		Type:      hdr.KeyType,
		PublicKey: hdr.PublicKey,
		Easing:    hdr.Easing,
	}
	// Refuse an identity that the router does not accept before checking
	// the address and the signature, which costs much more for post-quantum
	// key pair types, so that a ping of a refused type costs no verification.
	if !r.instance.Config().AcceptsIdentity(addr.Type) {
		return nil, state.IdentityNotAccepted(addr.Type)
	}
	key, err := addr.VerifiedKey()
	if err != nil {
		return nil, fmt.Errorf("ping header address data invalid: %w", err)
	}
	// Check the ping's signature with the address's key, and its signed
	// time, before adding the router, so that a ping that does not come from
	// the router, which any node can make up from the router's public
	// address, and a replay of an old ping of the router change no state:
	// they would take a place in the router table, also in a full one while
	// a hello to the router is pending. Unseal checks both again, with the
	// session, and the time against the router's latest one.
	err = f.Verify(key)
	if err != nil {
		return nil, fmt.Errorf("verify ping from new router: %w", err)
	}
	err = r.instance.State().CheckNewRouterTime(f.SrcIP(), f.SequenceTime())
	if err != nil {
		return nil, fmt.Errorf("ping from new router: %w", err)
	}
	// Admit a router that answers a hello of this router also to a full
	// router table, so that the local user can reach new routers.
	err = r.instance.State().AddRouter(addr, r.HelloPing.pending(f.SrcIP()))
	if err != nil {
		return nil, fmt.Errorf("add router to state: %w", err)
	}

	// Get session for newly added router.
	session := r.instance.State().GetSession(f.SrcIP())
	if session == nil {
		return nil, errors.New("internal state failure")
	}
	return session, nil
}

// parsePingHeader returns the header of a ping message and the offset of its
// body. It checks the lengths, which come from the sender, before it decodes
// anything, and decodes no header over maxPingHeaderSize, so that a ping
// cannot make a router decode a header of up to a frame's message.
func parsePingHeader(f frame.Frame) (hdr *PingHeader, dataOffset int, err error) {
	// Get header data.
	data := f.MessageData()
	if len(data) < pingFixedSize {
		return nil, 0, errors.New("not enough data")
	}
	if data[0] != pingVersion {
		return nil, 0, fmt.Errorf("unsupported ping version %d", data[0])
	}
	hdrLen := int(m.GetUint16(data[2:4]))
	if hdrLen > maxPingHeaderSize {
		return nil, 0, fmt.Errorf("ping header of %d bytes, at most %d", hdrLen, maxPingHeaderSize)
	}
	if len(data) < pingFixedSize+hdrLen {
		return nil, 0, errors.New("not enough data")
	}
	hdrData := data[pingFixedSize : pingFixedSize+hdrLen]

	// Parse header.
	hdr = &PingHeader{}
	if err := cbor.Unmarshal(hdrData, hdr); err != nil {
		return nil, 0, fmt.Errorf("unmarshal: %w", err)
	}

	// Check ping type format.
	if !pingTypeRegex.MatchString(hdr.PingType) {
		return nil, 0, errors.New("invalid ping type")
	}

	return hdr, pingFixedSize + hdrLen, nil
}

func newPingID() uint64 {
	// Reads from crypto/rand.Reader never fail: the fallback only replaces a
	// drawn ID of 0, which stands for an ID that is not set. The ID is random so
	// that IDs do not clash. It is no secret: a ping that is not sealed shows it
	// to every router on its path.
	var pingID uint64
	err := binary.Read(rand.Reader, binary.BigEndian, &pingID)
	if err != nil || pingID == 0 {
		slog.Error("failed to generate random ping ID", "err", err)
		// Fall back to nanoseconds.
		pingID = uint64(time.Now().Nanosecond())
	}
	return pingID
}

func (r *Router) cleanPingHandlersWorker(w *mgr.WorkerCtx) error {
	ticker := time.NewTicker(1 * time.Minute)

	for {
		select {
		case <-w.Done():
			return nil
		case <-ticker.C:
			r.cleanPingHandlers(w)
		}
	}
}

func (r *Router) cleanPingHandlers(w *mgr.WorkerCtx) {
	r.pingHandlersLock.RLock()
	defer r.pingHandlersLock.RUnlock()

	for _, handler := range r.pingHandlers {
		if err := handler.Clean(w); err != nil {
			w.Warn(
				"ping clean failed",
				"type", handler.Type(),
				"err", err,
			)
		}
	}
}
