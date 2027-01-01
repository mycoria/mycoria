package peering

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"time"
	"unicode"

	"github.com/fxamacker/cbor/v2"

	"github.com/mycoria/crop"
	"github.com/mycoria/mycoria/frame"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/state"
)

// Peering Errors.
var (
	ErrUnsupportedVersion = errors.New("unsupported version")
	// ErrRemoteDeniedPeering is returned when the remote refused peering.
	// Error replies are not signed, so the refusal may come from anyone on
	// the connection: log it, but do not act on it, as by blocking the
	// remote.
	ErrRemoteDeniedPeering = errors.New("remote denied peering")
	ErrAlreadyLinked       = errors.New("already linked to router")
	ErrHandshakeInProgress = errors.New("handshake with router in progress")
)

// alreadyLinkedError is ErrAlreadyLinked with the router that it refused, so
// that the connect manager can record a peering URL as connected when the
// router at it dialled this one first.
type alreadyLinkedError struct {
	router netip.Addr
}

func (e *alreadyLinkedError) Error() string {
	return ErrAlreadyLinked.Error() + " " + e.router.String()
}

func (e *alreadyLinkedError) Unwrap() error {
	return ErrAlreadyLinked
}

// setupErrorLevel returns the level to log a failed link setup at. A
// handshake refused because the router is linked, or because a handshake with
// it is in progress, is normal when two routers dial each other.
func setupErrorLevel(err error) slog.Level {
	if errors.Is(err, ErrAlreadyLinked) || errors.Is(err, ErrHandshakeInProgress) {
		return slog.LevelDebug
	}
	return slog.LevelWarn
}

const (
	challengeSize    = 32
	minChallengeSize = 16

	// handshakeHashContext labels the hash of a handshake, so that it never
	// equals a hash of other data; see handshakeHash.
	handshakeHashContext = "mycoria peering handshake v1"
)

type peeringRequestState struct { //nolint:maligned
	peering *Peering

	// step is the message of the other router that the handshake waits for:
	// 1: its request, which this router answers with its response
	// 2: its response, which a server answers with its ack
	// 3: its ack, which a client answers with its own
	// 4: none, as the handshake is done
	step int

	client  bool
	session *state.Session
	// reserved is the router that startHandshake reserved for this
	// handshake, until endHandshake.
	reserved netip.Addr
	// kxStarted is whether this handshake started a key exchange as client,
	// and kxCompleting whether it went on to complete one, as server at step
	// 2 or as client at step 3, whether that succeeded or not; see
	// cancelKeyExchange.
	kxStarted    bool
	kxCompleting bool

	remoteIP      netip.Addr
	remoteVersion string
	remoteLite    bool
	// remoteTunMTU is the TUN MTU of the router's request, which its session
	// gets at step 2, once the router proved that it takes part in this
	// handshake.
	remoteTunMTU int

	// challenge and remoteChallenge are the challenges of this router's and of
	// the other router's request, and offers the key exchanges that the client
	// offers in its response, as this router sent or received them.
	challenge       []byte
	remoteChallenge []byte
	offers          []state.KeyShare
	// hash is the handshakeHash of this handshake, from the server's ack on.
	hash []byte
}

type peeringRequest struct {
	RouterVersion string `cbor:"v,omitempty"  json:"v,omitempty"`
	Universe      string `cbor:"u,omitempty"  json:"u,omitempty"`
	LiteMode      bool   `cbor:"lm,omitempty" json:"lm,omitempty"`

	Address   m.PublicAddress `cbor:"a,omitempty" json:"a,omitempty"`
	Challenge []byte          `cbor:"c,omitempty" json:"c,omitempty"`

	LinkVersion int `cbor:"lv,omitempty"   json:"lv,omitempty"`
	TunMTU      int `cbor:"tmtu,omitempty" json:"tmtu,omitempty"`
}

// peeringResponse answers a peering request. In it, the dialing router offers
// a key exchange of each suite that it sets up encryption with, by its
// preference, and names the keys that its session with the other router has
// with KeysID, the ID that state.EncryptionSession.KeysID makes for these
// offers, so that the other router keeps them until this one shows that it has
// the new ones; see handlePeeringResponse.
//
// The router that is dialled, with router.auto_connect any that announces an
// address, may be a relay that sends the request of a third router as its own.
// So the dialing router always sends the ID, which is random if it has no keys
// with the other one, and looks random to a relay if it has. A relay learns from
// it only that this router is not of v0.6.0, which neither sends nor reads it,
// as a router's announcements tell, too.
type peeringResponse struct {
	Challenge    []byte           `cbor:"c,omitempty"   json:"c,omitempty"`
	UniverseAuth []byte           `cbor:"ua,omitempty"  json:"ua,omitempty"`
	KeyExchanges []state.KeyShare `cbor:"kxs,omitempty" json:"kxs,omitempty"`
	KeysID       []byte           `cbor:"kid,omitempty" json:"kid,omitempty"`

	Err string `cbor:"err,omitempty" json:"err,omitempty"`
}

// peeringAck ends the handshake. The server's carries its exchange key, and the
// client's, which carries none, shows the server that the client completed the
// key exchange. Handshake is the handshakeHash of the handshake that the ack
// belongs to; routers of v0.6.0 neither send nor check it. Challenge is never
// set: a peering response sets it, so that neither one nor the server's ack
// passes as the client's; see handlePeeringAck.
type peeringAck struct {
	Challenge       []byte `cbor:"c,omitempty"   json:"c,omitempty"`
	Ack             bool   `cbor:"ack,omitempty" json:"ack,omitempty"`
	KeyExchange     []byte `cbor:"kx,omitempty"  json:"kx,omitempty"`
	KeyExchangeType string `cbor:"kxt,omitempty" json:"kxt,omitempty"`
	Handshake       []byte `cbor:"hs,omitempty"  json:"hs,omitempty"`

	Err string `cbor:"err,omitempty" json:"err,omitempty"`
}

type peeringErr struct {
	Err string `cbor:"err,omitempty" json:"err,omitempty"`
}

// maxRefusalReason bounds the reason that a remote gives for refusing a
// peering frame, which this router logs.
const maxRefusalReason = 200

// cleanReason returns the reason that a remote gave for refusing a peering
// frame as this router logs it: without control and other unprintable
// characters, so that the remote cannot move the cursor or rewrite earlier
// lines in a terminal, nor backslashes, as the colour log handler turns the
// text \x1b into an escape character; and cut to maxRefusalReason bytes of
// valid UTF-8. If nothing is left, it returns "(unprintable)", so that a
// refusal still reads as one.
func cleanReason(reason string) string {
	reason = strings.Map(func(r rune) rune {
		if r == '\\' || !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, reason)
	if len(reason) > maxRefusalReason {
		reason = reason[:maxRefusalReason]
	}
	reason = strings.ToValidUTF8(reason, "")
	if reason == "" {
		return "(unprintable)"
	}
	return reason
}

// refusalReason returns the reason in data if data is an error reply with a
// reason, with which the remote refused this router's last peering frame,
// cleaned with cleanReason, or an empty string if not.
func refusalReason(data []byte) string {
	r := new(peeringErr)
	if cbor.Unmarshal(data, r) != nil || r.Err == "" {
		return ""
	}
	return cleanReason(r.Err)
}

// verify verifies the signature of the peering frame in, which answers a frame
// of this router. It does not record the frame's signed time: anyone who
// connects to two routers can relay a frame that the one signed elsewhere to
// the other, whose recorded time would make this router refuse the frames of
// the router dated before it, as those on their way. Once the frame proves to be
// for this router and to fit the step, the caller records it with
// state.Session.CheckSignedTime, which refuses a replay.
//
// If verify fails and in is an error reply with a reason, it returns an error
// that wraps ErrRemoteDeniedPeering with the reason, cleaned with cleanReason:
// error replies are not signed, so neither the reason nor that the remote sent
// it is verified, but the reason says more than the failed signature check.
func (state *peeringRequestState) verify(in frame.Frame) error {
	key, err := state.session.Signing().RemoteKey()
	if err != nil {
		return err
	}
	err = in.Verify(key)
	if err == nil {
		return nil
	}
	if reason := refusalReason(in.MessageData()); reason != "" {
		return fmt.Errorf("%w (unverified): %s", ErrRemoteDeniedPeering, reason)
	}
	return fmt.Errorf("integrity violated: %w", err)
}

func (p *Peering) createPeeringRequest(client bool) (*peeringRequestState, frame.Frame, error) {
	// crypto/rand.Read fills the challenge and never returns an error; it
	// crashes the program instead. The challenge is unpredictable, so that
	// the remote's signed response, which must carry it, was made for this
	// request.
	challenge := make([]byte, challengeSize)
	_, err := rand.Read(challenge)
	if err != nil {
		return nil, nil, fmt.Errorf("generate nonce: %w", err)
	}

	// Create request.
	r := &peeringRequest{
		RouterVersion: p.instance.Version(),
		Universe:      p.instance.Config().Router.Universe,
		LiteMode:      p.instance.Config().Router.Lite,
		Address:       p.instance.Identity().PublicAddress,
		Challenge:     challenge,
		LinkVersion:   1,
		TunMTU:        p.instance.Config().TunMTU(),
	}
	msg, err := cbor.Marshal(r)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal peering request: %w", err)
	}

	// Make and sign frame.
	f, err := p.instance.FrameBuilder().NewFrameV2(
		p.instance.Identity().IP,
		m.RouterAddress,
		frame.RouterPing,
		nil,
		msg,
		nil,
	)
	if err != nil {
		return nil, nil, fmt.Errorf("build frame: %w", err)
	}
	f.SetTTL(1)
	f.SetSequenceTime(time.Now().Round(state.DefaultPrecision).Add(-state.DefaultPrecision))
	err = f.Sign(p.instance.Identity().KeyPair)
	if err != nil {
		return nil, nil, fmt.Errorf("sign frame: %w", err)
	}

	return &peeringRequestState{
		peering:   p,
		challenge: challenge,
		client:    client,
		step:      1,
	}, f, nil
}

func (state *peeringRequestState) handle(in frame.Frame) (response frame.Frame, err error) {
	switch state.step {
	case 1: // waiting for request
		response, err = state.handlePeeringRequest(in)
	case 2: // waiting for response
		response, err = state.handlePeeringResponse(in)
	case 3: // waiting for ack
		response, err = state.handlePeeringAck(in)
	default:
		return nil, errors.New("invalid peering state")
	}

	// Create default error response.
	if err != nil && response == nil && !errors.Is(err, ErrRemoteDeniedPeering) {
		data, respErr := cbor.Marshal(&peeringErr{Err: err.Error()})
		if respErr != nil {
			goto done
		}
		respErr = in.Reply(nil, data, nil)
		if respErr != nil {
			goto done
		}
		response = in
	}

done:
	if err != nil {
		return response, fmt.Errorf("peering step %d: %w", state.step, err)
	}
	state.step++
	return response, nil
}

// identityNotAccepted returns state.IdentityNotAccepted(t), for the methods
// of peeringRequestState, whose receiver hides the state package.
func identityNotAccepted(t crop.KeyPairType) error {
	return state.IdentityNotAccepted(t)
}

func (state *peeringRequestState) handlePeeringRequest(in frame.Frame) (frame.Frame, error) {
	if state.step != 1 {
		return nil, fmt.Errorf("wrong step for receiving peering request: %d", state.step)
	}

	// Check if we are connecting to self.
	if in.SrcIP() == state.peering.instance.Identity().IP {
		return nil, errors.New("received peering request from myself")
	}

	// Unmarshal request.
	r := new(peeringRequest)
	err := cbor.Unmarshal(in.MessageData(), r)
	if err != nil {
		return nil, fmt.Errorf("unmarshal peering request: %w", err)
	}
	if in.MessageType() != frame.RouterPing {
		return nil, fmt.Errorf("unexpected frame message type: %s", in.MessageType())
	}
	if in.SrcIP() != r.Address.IP {
		return nil, fmt.Errorf("peering request IP (%s) does not match frame source (%s)", r.Address.IP, in.SrcIP())
	}

	// Refuse an identity that the router does not accept before checking
	// the address and the signature, which costs much more for post-quantum
	// key pair types, so that a request of a refused type costs no
	// verification.
	remoteAddr := &r.Address
	if !state.peering.instance.Config().AcceptsIdentity(remoteAddr.Type) {
		return nil, identityNotAccepted(remoteAddr.Type)
	}

	// Check address integrity.
	remoteKey, err := remoteAddr.VerifiedKey()
	if err != nil {
		return nil, fmt.Errorf("verify address: %w", err)
	}

	// Refuse a second handshake with the router before checking the
	// request's signature, which costs much for post-quantum identities.
	// The router is reserved at step 2.
	if state.peering.HandshakeInProgress(r.Address.IP) {
		return nil, ErrHandshakeInProgress
	}

	// Check the request's signature with the address's key, which is the key
	// of the router's session too, before anything changes state, so that a
	// request that does not come from the router, which any node can make up
	// from the router's public address, changes none.
	err = in.Verify(remoteKey)
	if err != nil {
		return nil, fmt.Errorf("integrity violated: %w", err)
	}

	// Get session and add router if necessary.
	session := state.peering.instance.State().GetSession(remoteAddr.IP)
	if session == nil {
		// Check the request's signed time before adding the router, so that a
		// replay of an old request of the router adds no router. The time is
		// checked again below, with the session.
		err = state.peering.instance.State().CheckNewRouterTime(remoteAddr.IP, in.SequenceTime())
		if err != nil {
			return nil, fmt.Errorf("request from new router: %w", err)
		}
		// Admit the peer of a connection that this router opened also to a
		// full router table, so that a full table does not keep this router
		// from peering.
		dialed := in.RecvLink() != nil && in.RecvLink().Outgoing()
		err = state.peering.instance.State().AddRouter(remoteAddr, dialed)
		if err != nil {
			return nil, fmt.Errorf("add router to state: %w", err)
		}
		session = state.peering.instance.State().GetSession(remoteAddr.IP)
		if session == nil {
			return nil, errors.New("session manager failure")
		}
	}
	state.session = session

	// Check the signed time against the router's latest one, without
	// recording it: anyone can relay a request that the router sent
	// elsewhere, whose time would otherwise make this router refuse the
	// router's frames dated before it, as those on their way. The response
	// at step 2, which the router signs for this handshake, records its
	// time. A replay of the request passes this step again, which costs this
	// router a signature, as a fresh request does: the setup limits bound
	// both. A known limit: the replay also holds the router for the setup
	// below, as anyone who dials the router can make it send a fresh request
	// for that.
	err = session.PeekSignedTime(in.SequenceTime())
	if err != nil {
		return nil, fmt.Errorf("integrity violated: %w", err)
	}

	// Check link version.
	if r.LinkVersion != 1 {
		return nil, errors.New("unsupported link version")
	}

	// Populate state.
	state.remoteIP = r.Address.IP
	state.remoteVersion = r.RouterVersion
	state.remoteLite = r.LiteMode
	state.remoteTunMTU = r.TunMTU

	// Start building response.
	resp := &peeringResponse{}

	// Check universe.
	if r.Universe != state.peering.instance.Config().Router.Universe {
		return nil, errors.New("universe mismatch")
	}
	// Add universe auth, if set.
	if r.Universe != "" && state.peering.instance.Config().Router.UniverseSecret != "" {
		resp.UniverseAuth = makeUniverseAuth(
			r.Universe,
			state.peering.instance.Config().Router.UniverseSecret,
			r.Challenge,
			state.remoteIP,
			state.peering.instance.Identity().IP,
		)
	}

	// Check and compute challenge.
	if len(r.Challenge) < minChallengeSize {
		return nil, errors.New("invalid challenge")
	}
	// Copy challenge to response.
	// Sign it with the frame later.
	resp.Challenge = r.Challenge
	state.remoteChallenge = r.Challenge

	// Hold the router for the rest of the setup: a newcomer to a full table
	// may evict a router that only the replay hold of a signed frame keeps,
	// which would fail the handshake. Once linked, the router is a peer,
	// which stays. A known limit: the hold stays when the setup fails, so a
	// flood of setups can hold up to setupsPerSecond times the setup timeout
	// routers, 3000, which newcomers cannot evict: enough to fill a table of
	// that size or smaller.
	session.HoldUntil(time.Now().Add(state.peering.setupTimeout))

	// Offer a key exchange of every suite that this router sets up
	// encryption with; the peer picks one. It comes before the router is
	// reserved at step 2 and replaces exchanges that this router started with
	// it before, which the session keeps apart from that of a hello that this
	// router serves. That is safe because this router dials one router at a
	// time, as the connect manager does: two dials to one router at once would
	// replace each other's exchanges. A handshake that the other router dialled
	// drops them when this router serves it; see handlePeeringResponse.
	if state.client {
		offers, err := state.session.Encryption().InitKeyClientStart(state.peering.instance.Config().EncryptionSuites())
		if err != nil {
			return nil, fmt.Errorf("init key exchange: %w", err)
		}
		state.kxStarted = true
		state.offers = offers
		resp.KeyExchanges = offers
		resp.KeysID, err = state.session.Encryption().KeysID(offers)
		if err != nil {
			return nil, err
		}
	}

	// Create response frame.
	msg, err := cbor.Marshal(resp)
	if err != nil {
		return nil, fmt.Errorf("marshal response: %w", err)
	}
	if err := in.ReplyTo(state.peering.instance.Identity().IP, state.remoteIP, nil, msg, nil); err != nil {
		return nil, fmt.Errorf("frame reply: %w", err)
	}
	response := in

	// Sign and return.
	if err := response.Seal(state.session); err != nil {
		return nil, err
	}
	return response, nil
}

func (state *peeringRequestState) handlePeeringResponse(in frame.Frame) (frame.Frame, error) {
	if state.step != 2 {
		return nil, fmt.Errorf("wrong step for receiving peering response: %d", state.step)
	}

	// Refuse a second handshake before checking the signature, as at step 1.
	if state.peering.HandshakeInProgress(state.remoteIP) {
		return nil, ErrHandshakeInProgress
	}

	// Verify integrity and check IPs.
	if in.MessageType() != frame.RouterPing {
		return nil, fmt.Errorf("unexpected frame type: %s", in.MessageType())
	}
	err := state.verify(in)
	if err != nil {
		return nil, err
	}
	if in.SrcIP() != state.remoteIP {
		return nil, errors.New("peering response src IP does not match session")
	}
	if in.DstIP() != state.peering.instance.Identity().IP {
		return nil, errors.New("peering response dst IP does not match session")
	}

	// Unmarshal request.
	r := new(peeringResponse)
	err = cbor.Unmarshal(in.MessageData(), r)
	if err != nil {
		return nil, fmt.Errorf("unmarshal peering response: %w", err)
	}

	// Check for error.
	if r.Err != "" {
		return nil, fmt.Errorf("%w: %s", ErrRemoteDeniedPeering, cleanReason(r.Err))
	}

	// Check challenge value. subtle.ConstantTimeCompare returns 1 only for
	// equal slices, and 0 at once for slices of different lengths. The
	// challenge went out in the request, so it is no secret: constant time
	// is not needed, only harmless.
	if subtle.ConstantTimeCompare(state.challenge, r.Challenge) == 0 {
		return nil, errors.New("challenge mismatch")
	}

	// Check universe auth.
	if state.peering.instance.Config().Router.UniverseSecret != "" {
		if len(r.UniverseAuth) == 0 {
			return nil, errors.New("universe auth missing")
		}
		universeCheckAuth := makeUniverseAuth(
			state.peering.instance.Config().Router.Universe,
			state.peering.instance.Config().Router.UniverseSecret,
			state.challenge,
			state.peering.instance.Identity().IP,
			state.remoteIP,
		)
		// Compare in constant time, as the expected auth derives from the
		// universe secret.
		if subtle.ConstantTimeCompare(r.UniverseAuth, universeCheckAuth) == 0 {
			return nil, errors.New("universe auth failed")
		}
	}

	// Only a client offers key exchanges. Refuse the response of a router that
	// is on the same side as this one before recording its time and reserving
	// the router: an attacker that dialled both routers, or that both dialled,
	// can relay one, which echoes this handshake's challenge.
	if !state.client && len(r.KeyExchanges) == 0 {
		return nil, errors.New("key exchange missing")
	}
	if state.client && len(r.KeyExchanges) > 0 {
		return nil, errors.New("got a client's response as client")
	}

	// Check and record the signed time, as the response is for this handshake.
	err = state.session.CheckSignedTime(in.SequenceTime())
	if err != nil {
		return nil, fmt.Errorf("integrity violated: %w", err)
	}

	// Reserve the router for this handshake, or refuse it if another one
	// runs or a link to it is listed, before a key exchange changes the
	// router's session: the server completes its key exchange at this step,
	// and the client at step 3. Only now has the router proved that it takes
	// part in this handshake opposite this router, by signing this
	// connection's challenge: anyone can relay a peering request that it sent
	// elsewhere.
	err = state.peering.startHandshake(state.remoteIP)
	if err != nil {
		return nil, err
	}
	state.reserved = state.remoteIP

	// Apply metadata, only now for the same reason: a replayed request must
	// not change the router's session.
	if state.remoteTunMTU > 0 {
		state.session.SetTunMTU(state.remoteTunMTU)
	}

	// The client waits for the server's ack, which completes its key exchange,
	// before it sends its own; see handlePeeringAck.
	if state.client {
		return nil, nil //nolint:nilnil // No frame to answer with.
	}

	// Process key exchange. Keep the router's session keys until step 3,
	// where the client's ack shows that it completed the exchange, so that a
	// handshake that fails before, as when the client refuses this response
	// for a handshake that crossed this one, or a relay drops this router's
	// ack, leaves the routers on the keys that both have. The client completes
	// the exchange once this router's ack arrives, so a handshake whose step 3
	// fails here after that, as when a relay drops the client's ack, or the
	// ack comes too late or is refused, leaves only the client on the new
	// keys: this router's session keeps them too, and switches to them with
	// the first frame from the client that opens under them, or here, once the
	// client dials again and names them in its response. The response is the
	// newest signed frame that this router got from the client, as its time was
	// checked, so that no older one names keys that the client gave up since. A
	// known limit: until the client sends a frame, it does not open this
	// router's frames, and replaces its keys if that lasts; see
	// state.ErrKeysDoNotOpen.
	//
	// Another one: a client of v0.6.0 sends its ack at its step 2, before it
	// completes the exchange. A relay that passes that on and drops this
	// router's ack leaves this router on the new keys and the client on the
	// old ones, until those that do not open are replaced. TODO(peering): drop
	// this note — waits on routers of v0.6.0 being gone from the network.
	//
	// And another: the acks of v0.6.0 do not name their handshake. A relay that
	// a client dials twice within the setup timeout can hand the server the
	// client's response of the first dial, and the client, in the second one,
	// the server's ack to it. If either of the two runs v0.6.0, both handshakes
	// then succeed with keys that differ, until those that do not open are
	// replaced; otherwise, the client refuses the ack; see handlePeeringAck.
	//
	// And the last: a client of v0.6.0 does not name its keys. If a relay drops
	// its ack of one dial and this router's ack of the next, this router gives up
	// the keys of the first, which the client is on, for those of the second,
	// which the client does not get, until those that do not open are replaced. A
	// server of v0.6.0, which does not read the name, does the same to a client
	// that names them.
	// TODO(peering): drop this note — waits on routers of v0.6.0 being gone from
	// the network.
	//
	// The key exchange here also drops the one of a handshake that this router
	// dialled to the same router, so that it fails at its step 3 if it gets
	// there, as after this one failed: completing it would burn the keys that
	// the client may get from this one. A relay that both routers dial could
	// otherwise have each complete the handshake that it dialled itself, with
	// keys that differ.
	state.kxCompleting = true
	kxKey, kxType, err := state.session.Encryption().InitKeyServerDeferred(r.KeyExchanges, state.peering.instance.Config().EncryptionSuites(), r.KeysID)
	if err != nil {
		return nil, fmt.Errorf("process key exchange: %w", err)
	}
	state.offers = r.KeyExchanges
	state.setHash(kxType, kxKey)
	return state.ackFrame(in, &peeringAck{KeyExchange: kxKey, KeyExchangeType: kxType, Handshake: state.hash})
}

// setHash sets the hash of the handshake, in which the server chose the key
// exchange kxType and answered it with kxKey.
func (state *peeringRequestState) setHash(kxType string, kxKey []byte) {
	local, remote := state.peering.instance.Identity().IP, state.remoteIP
	if state.client {
		state.hash = handshakeHash(local, remote, state.challenge, state.remoteChallenge, state.offers, kxType, kxKey)
	} else {
		state.hash = handshakeHash(remote, local, state.remoteChallenge, state.challenge, state.offers, kxType, kxKey)
	}
}

// handshakeHash returns the hash of a peering handshake as one of its routers
// saw it: of the routers, the challenges of their requests, the key exchanges
// that the client offered, in their order, and the one that the server chose,
// with its key. The routers of one handshake get the same hash, and no two
// handshakes have the same one, as the challenges are random. Each router signs
// it in its ack, so that the other completes the key exchange only if both saw
// the same handshake; see handlePeeringAck. It leaves out the client's KeysID:
// the server acts on it before either ack, and the offers, which are new for
// each handshake, tie it to this one, as the client signs both in one response.
// The hash is not secret.
func handshakeHash(client, server netip.Addr, clientChallenge, serverChallenge []byte, offers []state.KeyShare, kxType string, kxKey []byte) []byte {
	// crop.NewValueHasher writes every field with its position, type and
	// length, so that no field can shift into the next; its methods panic for a
	// nil hash, which crop.Hash.New returns for an unknown name only, not for the
	// constant BLAKE3. Sum, called once, appends the digest to nil: a new slice.
	vh := crop.NewValueHasher(crop.BLAKE3.New())
	vh.AddString(handshakeHashContext)
	vh.Add(client.AsSlice())
	vh.Add(server.AsSlice())
	vh.Add(clientChallenge)
	vh.Add(serverChallenge)
	vh.AddUint(uint64(len(offers)))
	for _, offer := range offers {
		vh.AddString(offer.Type)
		vh.Add(offer.Key)
	}
	vh.AddString(kxType)
	vh.Add(kxKey)
	return vh.Sum(nil)
}

// ackFrame returns the signed frame of the ack that answers in, whose memory it
// takes over.
func (state *peeringRequestState) ackFrame(in frame.Frame, ack *peeringAck) (frame.Frame, error) {
	msg, err := cbor.Marshal(ack)
	if err != nil {
		return nil, fmt.Errorf("marshal ack: %w", err)
	}
	err = in.Reply(nil, msg, nil)
	if err != nil {
		return nil, fmt.Errorf("frame reply: %w", err)
	}
	err = in.Seal(state.session)
	if err != nil {
		return nil, err
	}
	return in, nil
}

// handlePeeringAck handles the other router's ack at step 3, which ends the
// handshake. On the server, it switches to the new keys, and returns no frame.
// On the client, it completes the key exchange, and returns the client's ack,
// which the server waits for: the client sends it only now, so that the server
// does not give up the keys that both have while the client may still fail to
// get the new ones.
func (state *peeringRequestState) handlePeeringAck(in frame.Frame) (frame.Frame, error) {
	if state.step != 3 {
		return nil, fmt.Errorf("wrong step for receiving peering ack: %d", state.step)
	}

	// Verify integrity and check IPs.
	if in.MessageType() != frame.RouterPing {
		return nil, fmt.Errorf("unexpected frame type: %s", in.MessageType())
	}
	err := state.verify(in)
	if err != nil {
		return nil, err
	}
	if in.SrcIP() != state.remoteIP {
		return nil, errors.New("peering ack src IP does not match session")
	}
	if in.DstIP() != state.peering.instance.Identity().IP {
		return nil, errors.New("peering ack dst IP does not match session")
	}

	// Unmarshal request.
	r := new(peeringAck)
	err = cbor.Unmarshal(in.MessageData(), r)
	if err != nil {
		return nil, fmt.Errorf("unmarshal peering ack: %w", err)
	}

	// Check for error.
	if r.Err != "" {
		return nil, fmt.Errorf("%w: %s", ErrRemoteDeniedPeering, cleanReason(r.Err))
	}

	// On the server, refuse the other frames that a client signs for this router
	// in a handshake: a peering response, which decodes as an ack with a
	// challenge, and the ack of a server, which carries a key exchange. A relay
	// can get the client to sign one, by dialling it or in a handshake that
	// crosses this one, and pass it off as the client's ack, although the client
	// did not complete this handshake's key exchange.
	if !state.client && (len(r.Challenge) > 0 || len(r.KeyExchange) > 0) {
		return nil, errors.New("got another peering frame for the client's ack")
	}
	if state.client && (len(r.KeyExchange) == 0 || r.KeyExchangeType == "") {
		return nil, errors.New("key exchange missing")
	}

	// Refuse the ack of another handshake: its key exchange does not go with the
	// one that this router offered or answered here, which completing it would
	// not show, as any key gives session keys. A relay can hold the messages of
	// several handshakes between two routers, and pass those of one off as those
	// of another. A router that signs the hash always does, so that a relay
	// cannot leave it out. TODO(peering): refuse acks without the hash, and drop
	// the check for other frames above, which the hash covers then — waits on
	// routers of v0.6.0 being gone from the network.
	if state.client {
		state.setHash(r.KeyExchangeType, r.KeyExchange)
	}
	// subtle.ConstantTimeCompare returns 1 only for equal slices, and 0 at once
	// for slices of different lengths. The hash is not secret: constant time is
	// not needed, only harmless.
	if len(r.Handshake) > 0 && subtle.ConstantTimeCompare(r.Handshake, state.hash) == 0 {
		return nil, errors.New("ack of another handshake")
	}

	// Check and record the signed time, as the frame is an ack for this router.
	err = state.session.CheckSignedTime(in.SequenceTime())
	if err != nil {
		return nil, fmt.Errorf("integrity violated: %w", err)
	}

	// On the server, switch to the keys of the key exchange that it completed
	// at step 2, unless a frame from the client did that already; on the
	// client, complete the key exchange.
	if !state.client {
		err = state.session.Encryption().InitKeyServerInstall()
		if err != nil {
			return nil, fmt.Errorf("install keys: %w", err)
		}
		return nil, nil //nolint:nilnil // No frame to answer with.
	}
	state.kxCompleting = true
	err = state.session.Encryption().InitKeyClientComplete(r.KeyExchange, r.KeyExchangeType)
	if err != nil {
		return nil, fmt.Errorf("complete key exchange: %w", err)
	}
	return state.ackFrame(in, &peeringAck{Handshake: state.hash})
}

// endHandshake releases the router that the handshake reserved, if any. It
// accepts a nil state, which a failed setup may return.
func (state *peeringRequestState) endHandshake() {
	if state == nil || !state.reserved.IsValid() {
		return
	}
	state.peering.endHandshake(state.reserved)
	state.reserved = netip.Addr{}
}

// cancelKeyExchange drops the key exchange of a failed handshake, so that its
// keys do not stay in the router's session until the next exchange with the
// router: one that the handshake started as client and did not complete, and
// one that it completed, or failed to complete after storing its keys, which
// only finalize cleans up otherwise. The session ciphers of one that it
// completed as server stay, as the client may have completed it too; see
// state.EncryptionSession.InitKeyServerDeferred. It accepts a nil state.
func (state *peeringRequestState) cancelKeyExchange() {
	if state == nil {
		return
	}
	if state.kxStarted {
		state.session.Encryption().InitKeyClientCancel()
		state.kxStarted = false
	}
	if state.kxCompleting {
		state.session.Encryption().InitCleanup()
		state.kxCompleting = false
	}
}

// linkFramesPurpose is the purpose of the session ciphers of link frames,
// which the peering handshake derives from its key exchange.
const linkFramesPurpose = "link frames"

func (state *peeringRequestState) finalize() (*state.EncryptionSession, error) {
	encSession := state.session.Encryption()
	// Clean up exchange keys when done.
	defer encSession.InitCleanup()
	// Derive link layer encryption session.
	linkSession, err := encSession.DeriveSessionFromKX(linkFramesPurpose)
	if err != nil {
		return nil, err
	}
	// Record that the router's keys are set up, which holds the router and
	// starts the time after which unused keys are dropped; the key exchange
	// set them up in place. Hellos and "no encryption keys" errors leave them
	// alone while the handshake is in progress, see HandshakeInProgress, but for
	// one that the router was already handling as the handshake started. If that
	// replaced them before the derivation above, the setup fails, as the
	// replacement holds no keys of this exchange. If it replaced them since, the
	// replacement stays, and the link's keys work regardless: their ciphers
	// keep what they derived.
	state.session.RecordKeysSetUp(encSession)
	return linkSession, nil
}

func makeUniverseAuth(universe, secret string, challenge []byte, remoteIP, idIP netip.Addr) []byte {
	// Convert to slices.
	universeData := []byte(universe)
	secretData := []byte(secret)

	// Put all data together.
	authData := make([]byte, 0, len(universeData)+len(challenge)+len(secretData)+32)
	authData = append(authData, universeData...)
	authData = append(authData, challenge...)
	authData = append(authData, secretData...)
	authData = append(authData, remoteIP.AsSlice()...)
	authData = append(authData, idIP.AsSlice()...)

	// Hash and return. crop.Hash.Digest(data) panics for a hash that crop
	// does not know; BLAKE3 is a constant that it knows. The digest goes out
	// before the link is encrypted, and to anyone who names the universe:
	// whoever has one can test guesses of a weak universe secret offline.
	return crop.BLAKE3.Digest(authData)
}
