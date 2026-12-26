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
)

type peeringRequestState struct { //nolint:maligned
	peering *Peering

	// step designates the current peering step:
	// 0: waiting for request
	// 1: waiting for response
	// 2: waiting for ack
	// 3: finished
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
	challenge    []byte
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
// preference.
type peeringResponse struct {
	Challenge    []byte           `cbor:"c,omitempty"   json:"c,omitempty"`
	UniverseAuth []byte           `cbor:"ua,omitempty"  json:"ua,omitempty"`
	KeyExchanges []state.KeyShare `cbor:"kxs,omitempty" json:"kxs,omitempty"`

	Err string `cbor:"err,omitempty" json:"err,omitempty"`
}

type peeringAck struct {
	Ack             bool   `cbor:"ack,omitempty" json:"ack,omitempty"`
	KeyExchange     []byte `cbor:"kx,omitempty"  json:"kx,omitempty"`
	KeyExchangeType string `cbor:"kxt,omitempty" json:"kxt,omitempty"`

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
// the router dated before it, as those on their way. Once the frame shows that
// it belongs to this handshake, the caller records it with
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
		err = state.handlePeeringAck(in)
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
	// it before, which the session keeps apart from server exchanges. That is
	// safe because this router dials one router at a time, as the connect
	// manager does: two dials to one router at once would replace each
	// other's exchanges.
	if state.client {
		offers, err := state.session.Encryption().InitKeyClientStart(state.peering.instance.Config().EncryptionSuites())
		if err != nil {
			return nil, fmt.Errorf("init key exchange: %w", err)
		}
		state.kxStarted = true
		resp.KeyExchanges = offers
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

	// Check challenge value.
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
	// runs or a link to it is listed, before a key exchange sets the
	// router's session keys: the server's at this step, the client's at
	// step 3. Only now has the router proved that it takes part in this
	// handshake opposite this router, by signing this connection's challenge:
	// anyone can relay a peering request that it sent elsewhere.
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

	// Start building response.
	resp := &peeringAck{}

	// Process key exchange.
	if !state.client {
		state.kxCompleting = true
		kxKey, kxType, err := state.session.Encryption().InitKeyServer(r.KeyExchanges, state.peering.instance.Config().EncryptionSuites())
		if err != nil {
			return nil, fmt.Errorf("process key exchange: %w", err)
		}
		resp.KeyExchange = kxKey
		resp.KeyExchangeType = kxType
	}

	// Create response frame.
	msg, err := cbor.Marshal(resp)
	if err != nil {
		return nil, fmt.Errorf("marshal ack: %w", err)
	}
	if err := in.Reply(nil, msg, nil); err != nil {
		return nil, fmt.Errorf("frame reply: %w", err)
	}
	response := in

	// Sign and return.
	if err := response.Seal(state.session); err != nil {
		return nil, err
	}
	return response, nil
}

func (state *peeringRequestState) handlePeeringAck(in frame.Frame) error {
	if state.step != 3 {
		return fmt.Errorf("wrong step for receiving peering ack: %d", state.step)
	}

	// Verify integrity and check IPs.
	if in.MessageType() != frame.RouterPing {
		return fmt.Errorf("unexpected frame type: %s", in.MessageType())
	}
	err := state.verify(in)
	if err != nil {
		return err
	}
	if in.SrcIP() != state.remoteIP {
		return errors.New("peering response src IP does not match session")
	}
	if in.DstIP() != state.peering.instance.Identity().IP {
		return errors.New("peering response dst IP does not match session")
	}

	// Unmarshal request.
	r := new(peeringAck)
	err = cbor.Unmarshal(in.MessageData(), r)
	if err != nil {
		return fmt.Errorf("unmarshal peering ack: %w", err)
	}

	// Check for error.
	if r.Err != "" {
		return fmt.Errorf("%w: %s", ErrRemoteDeniedPeering, cleanReason(r.Err))
	}

	if state.client && (len(r.KeyExchange) == 0 || r.KeyExchangeType == "") {
		return errors.New("key exchange missing")
	}

	// Check and record the signed time, as the frame is an ack for this router.
	err = state.session.CheckSignedTime(in.SequenceTime())
	if err != nil {
		return fmt.Errorf("integrity violated: %w", err)
	}

	// Complete key exchange, if on client.
	if state.client {
		state.kxCompleting = true
		if err := state.session.Encryption().InitKeyClientComplete(r.KeyExchange, r.KeyExchangeType); err != nil {
			return fmt.Errorf("complete key exchange: %w", err)
		}
	}

	return nil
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
// only finalize cleans up otherwise. It accepts a nil state.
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
	// set them up in place. Hellos leave them alone while the handshake is in
	// progress, but for one that set up its keys while the handshake started,
	// see HandshakeInProgress. An error ping that replaced them
	// before the derivation above made it fail, as the replacement holds no
	// keys of this exchange, and the setup fails. One that replaced them
	// since stays, and the link's keys work regardless: their ciphers keep
	// what they derived.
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

	// Hash and return.
	return crop.BLAKE3.Digest(authData)
}
