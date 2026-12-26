package router

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/mycoria/mycoria/frame"
	"github.com/mycoria/mycoria/mgr"
	"github.com/mycoria/mycoria/state"
)

const (
	helloPingType = "hello"

	// helloTimeout is how long a hello waits for its response. A response
	// takes a round trip, which is well under a second even over many hops;
	// while a lost one waits, no new hello to the router starts, so traffic to
	// it is dropped. While it waits, the router's hellos to this one get no
	// response either if this router's address is higher; see
	// handlePingHelloRequest.
	helloTimeout = 10 * time.Second
	// helloCooldown is how long after a response no new hello to the same
	// router starts, so that a router cannot be asked for hellos too quickly.
	helloCooldown = 5 * time.Second
)

// HelloPingHandler handles hello pings.
type HelloPingHandler struct {
	r *Router
	// send sends a ping; a test can replace it.
	send func(sendPingOpts) error
	// handshakeInProgress returns whether a peering handshake with the
	// router is in progress; a test can replace it.
	handshakeInProgress func(router netip.Addr) bool

	sendLock sync.Mutex

	active     map[netip.Addr]*helloPingState
	activeLock sync.Mutex
}

// helloPingState is hello ping state. Whoever sets done first owns the key
// exchange: the response handler, which closes notify, or a canceling path.
type helloPingState struct {
	pingID     uint64
	encSession *state.EncryptionSession

	done   atomic.Bool
	notify chan struct{}
	// expires is guarded by the handler's activeLock once the state is set.
	expires time.Time
}

var _ PingHandler = &HelloPingHandler{}

// NewHelloPingHandler returns a new hello ping handler.
func NewHelloPingHandler(r *Router) *HelloPingHandler {
	return &HelloPingHandler{
		r:    r,
		send: r.sendPingMsg,
		handshakeInProgress: func(router netip.Addr) bool {
			return r.instance.Peering().HandshakeInProgress(router)
		},
		active: make(map[netip.Addr]*helloPingState),
	}
}

// Type returns the ping type.
func (h *HelloPingHandler) Type() string {
	return helloPingType
}

func (h *HelloPingHandler) getActive(remote netip.Addr) *helloPingState {
	h.activeLock.Lock()
	defer h.activeLock.Unlock()

	state := h.active[remote]
	if state != nil && time.Now().Before(state.expires) {
		return state
	}

	return nil
}

// setActive sets the hello state of a remote router. It cancels the key
// exchange of a state that it replaces and that got no response, such as an
// expired one that Clean did not remove yet.
func (h *HelloPingHandler) setActive(remote netip.Addr, helloState *helloPingState) {
	h.activeLock.Lock()
	defer h.activeLock.Unlock()

	if old := h.active[remote]; old != nil && old != helloState && old.done.CompareAndSwap(false, true) {
		old.encSession.InitKeyClientCancel()
	}
	h.active[remote] = helloState
}

// removeActive removes the hello state of a remote router, unless another
// state replaced it.
func (h *HelloPingHandler) removeActive(remote netip.Addr, helloState *helloPingState) {
	h.activeLock.Lock()
	defer h.activeLock.Unlock()

	if h.active[remote] == helloState {
		delete(h.active, remote)
	}
}

// finish ends a hello that got its response, also one whose key exchange
// failed: it closes notify, so that waiters go on, and keeps the state for
// helloCooldown, unless another state replaced it, so that no new hello to the
// router starts before then.
func (h *HelloPingHandler) finish(remote netip.Addr, helloState *helloPingState) {
	h.activeLock.Lock()
	defer h.activeLock.Unlock()

	close(helloState.notify)
	if h.active[remote] == helloState {
		helloState.expires = time.Now().Add(helloCooldown)
	}
}

// pending returns whether a hello to the remote router waits for its response
// or handles it: until finish closes notify, after the response set up the
// keys or failed. A hello stops being pending once it times out, also while
// its response is handled; frames of the response's keys that come in that
// moment are answered with "no encryption keys", and the session heals with a
// new hello after the cooldown.
func (h *HelloPingHandler) pending(remote netip.Addr) bool {
	return h.pendingHello(remote) != nil
}

// pendingHello returns the state of the hello to the remote router while it
// is pending, and nil otherwise; see pending.
func (h *HelloPingHandler) pendingHello(remote netip.Addr) *helloPingState {
	helloState := h.getActive(remote)
	if helloState == nil {
		return nil
	}
	select {
	case <-helloState.notify:
		return nil
	default:
		return helloState
	}
}

// Clean cleans any internal state of the ping handler. It cancels the key
// exchange of an expired hello that got no response, which the response
// handler then refuses.
func (h *HelloPingHandler) Clean(w *mgr.WorkerCtx) error {
	h.activeLock.Lock()
	defer h.activeLock.Unlock()

	now := time.Now()
	for remote, helloState := range h.active {
		if now.After(helloState.expires) {
			if helloState.done.CompareAndSwap(false, true) {
				helloState.encSession.InitKeyClientCancel()
			}
			delete(h.active, remote)
		}
	}

	return nil
}

// HelloPingRequest is a hello ping request. It offers a key exchange of each
// suite that the sender sets up encryption with, by its preference.
type HelloPingRequest struct {
	KeyExchanges []state.KeyShare `cbor:"kxs,omitempty" json:"kxs,omitempty"`

	MTU int `cbor:"mtu,omitempty" json:"mtu,omitempty"`
}

// HelloPingResponse is a hello ping response.
type HelloPingResponse struct {
	KeyExchange     []byte `cbor:"kx,omitempty"  json:"kx,omitempty"`
	KeyExchangeType string `cbor:"kxt,omitempty" json:"kxt,omitempty"`

	MTU int `cbor:"mtu,omitempty" json:"mtu,omitempty"`

	Err string `cbor:"err,omitempty" json:"err,omitempty"`
}

// Send sends a hello message to the given destination.
func (h *HelloPingHandler) Send(dstIP netip.Addr) (notify <-chan struct{}, err error) {
	// Make sure we don't sent a hello ping twice.
	h.sendLock.Lock()
	defer h.sendLock.Unlock()

	// Check if we already have an active hello ping.
	if pingState := h.getActive(dstIP); pingState != nil {
		return pingState.notify, ErrAlreadyActive
	}
	pingState := &helloPingState{
		pingID: newPingID(),
		notify: make(chan struct{}),
	}

	// Initialize encryption session decoupled, as destination may not be
	// known. Offer a key exchange of every suite that this router sets up
	// encryption with; the destination picks one.
	pingState.encSession = state.NewEncryptionSession(h.r.instance.Identity().IP, dstIP)
	offers, err := pingState.encSession.InitKeyClientStart(h.r.instance.Config().EncryptionSuites())
	if err != nil {
		return nil, fmt.Errorf("init key exchange: %w", err)
	}
	// Withdraw the hello and cancel its key exchange if it is not sent.
	defer func() {
		if err != nil {
			h.removeActive(dstIP, pingState)
			if pingState.done.CompareAndSwap(false, true) {
				pingState.encSession.InitKeyClientCancel()
			}
		}
	}()

	// Create request and send it.
	request := HelloPingRequest{
		KeyExchanges: offers,
		MTU:          h.r.instance.Config().TunMTU(),
	}
	data, err := cbor.Marshal(&request)
	if err != nil {
		return nil, fmt.Errorf("marshal: %w", err)
	}

	// Save the state before sending, so that a fast response finds it.
	pingState.expires = time.Now().Add(helloTimeout)
	h.setActive(dstIP, pingState)

	// Send new ping.
	err = h.send(sendPingOpts{
		dst:      dstIP,
		msgType:  frame.RouterPing,
		pingID:   pingState.pingID,
		pingType: helloPingType,
		pingData: data,
	})
	if err != nil {
		return nil, fmt.Errorf("send ping: %w", err)
	}

	h.r.mgr.Debug(
		"sent hello ping",
		"router", dstIP,
	)
	return pingState.notify, nil
}

// errHelloNotSigned is returned for a hello that comes in a sealed frame.
var errHelloNotSigned = errors.New("hello is not in a signed frame")

// Handle handles incoming ping frames. It refuses a hello request or response
// that does not come as a signed frame.RouterPing with errHelloNotSigned,
// before it changes anything.
func (h *HelloPingHandler) Handle(w *mgr.WorkerCtx, f frame.Frame, hdr *PingHeader, data []byte) error {
	// Take hellos only in signed frames, as which routers send them: a hello
	// replaces the keys, and can change their suite, so the other router's
	// identity must sign it. A sealed frame shows only that its sender has the
	// keys that the hello would replace.
	if f.MessageType() != frame.RouterPing {
		return fmt.Errorf("%w: %s", errHelloNotSigned, f.MessageType())
	}

	if hdr.FollowUp {
		return h.handlePingHelloResponse(w, f, hdr, data)
	}
	return h.handlePingHelloRequest(w, f, hdr, data)
}

func (h *HelloPingHandler) handlePingHelloRequest(w *mgr.WorkerCtx, f frame.Frame, hdr *PingHeader, data []byte) error {
	// Parse request.
	request := HelloPingRequest{}
	if err := cbor.Unmarshal(data, &request); err != nil {
		return fmt.Errorf("unmarshal request: %w", err)
	}

	// Of two hellos that cross, only the higher router's sets up keys: each
	// router would otherwise set up the other's keys in place below, and then
	// replace them with its own hello's once the response arrives, so that
	// each ends on other keys. The higher router ignores the lower one's hello
	// while its own to it is pending; the lower one serves the higher one's,
	// whose response sets up the same keys at both, and cancels its own
	// hello, which the higher one ignored; see below. The higher router also
	// ignores the lower one's hellos
	// while its own is lost, until it times out: it cannot tell a lost hello
	// from a late one, and serving the lower one's before a late one arrives
	// would again set up other keys at each.
	if h.r.instance.Identity().IP.Compare(f.SrcIP()) > 0 && h.pending(f.SrcIP()) {
		w.Debug(
			"ignoring hello that crossed this router's own",
			"router", f.SrcIP(),
		)
		return nil
	}

	// Ignore a hello from a router that a peering handshake with this router
	// is in progress with: the handshake sets up keys with the key exchange
	// of the router's session, which the hello's would replace and clean up,
	// so that the handshake fails. The handshake sets up the keys that the
	// hello asks for, and the hello times out. A handshake that stalls, as
	// when the other router or a router that relays it stops answering,
	// blocks hellos with the router until the setup deadline ends it.
	if h.handshakeInProgress(f.SrcIP()) {
		w.Debug(
			"ignoring hello during a peering handshake",
			"router", f.SrcIP(),
		)
		return nil
	}

	// The higher router serves the lower one's hello when its own to it is
	// not yet pending, as when the lower one's comes in while it makes its
	// key exchange; its own response then sets up the keys of its own hello
	// at it. So the lower router cancels its own hello to the higher one
	// here, so that the higher one's wins at both: a response to its own that
	// came after would replace the keys that it sets up below. If that
	// response is being handled, it ignores the higher one's hello instead:
	// the higher router served its own, and keeps those keys once its hello
	// here times out.
	if h.r.instance.Identity().IP.Compare(f.SrcIP()) < 0 {
		if own := h.pendingHello(f.SrcIP()); own != nil {
			if !own.done.CompareAndSwap(false, true) {
				w.Debug(
					"ignoring hello while this router's own to it completes",
					"router", f.SrcIP(),
				)
				return nil
			}
			own.encSession.InitKeyClientCancel()
			// Let the waiters go on once the keys below are set up.
			defer h.finish(f.SrcIP(), own)
		}
	}

	// Do key exchange.
	session := h.r.instance.State().GetSession(f.SrcIP())
	if session == nil {
		return fmt.Errorf("internal error: router %s unknown", f.SrcIP())
	}
	// Drop the exchange keys once the keys are set up, as nothing derives
	// more sessions from a hello's key exchange.
	encSession := session.Encryption()
	kxKey, kxType, err := encSession.InitKeyServer(request.KeyExchanges, h.r.instance.Config().EncryptionSuites())
	if err != nil {
		return fmt.Errorf("server key exchange: %w", err)
	}
	encSession.InitCleanup()
	// Record that the keys are set up, which holds the router and starts the
	// time after which unused keys are dropped. A hello or an error ping that
	// replaced the session meanwhile burned its keys: a response would set up
	// keys at the client that this router no longer has.
	if !session.RecordKeysSetUp(encSession) {
		return errors.New("encryption session replaced during the key exchange")
	}
	if request.MTU > 0 {
		session.SetTunMTU(request.MTU)
	}

	// Create response and send it.
	response := HelloPingResponse{
		KeyExchange:     kxKey,
		KeyExchangeType: kxType,
		MTU:             h.r.instance.Config().TunMTU(),
	}
	data, err = cbor.Marshal(&response)
	if err != nil {
		return fmt.Errorf("init client key exchange: %w", err)
	}
	err = h.send(sendPingOpts{
		dst:      f.SrcIP(),
		msgType:  frame.RouterPing,
		pingID:   hdr.PingID,
		pingType: helloPingType,
		pingData: data,
		followUp: true,
	})
	if err != nil {
		return fmt.Errorf("send hello response: %w", err)
	}

	w.Debug(
		"hello ping successful (server)",
		"router", f.SrcIP(),
	)
	return nil
}

func (h *HelloPingHandler) handlePingHelloResponse(w *mgr.WorkerCtx, f frame.Frame, hdr *PingHeader, data []byte) error {
	// Parse response.
	response := HelloPingResponse{}
	if err := cbor.Unmarshal(data, &response); err != nil {
		return fmt.Errorf("unmarshal response: %w", err)
	}

	// Get ping state.
	pingState := h.getActive(f.SrcIP())
	if pingState == nil {
		return errors.New("no state")
	}
	// Check ping ID.
	if pingState.pingID != hdr.PingID {
		return errors.New("ping ID mismatch")
	}

	// Check if the already received a response for this ID.
	if !pingState.done.CompareAndSwap(false, true) {
		return errors.New("hello response already processed")
	}
	// Notify waiters and set the cooldown when done, also if it fails, so
	// that waiters do not wait in vain and the next hello can start soon.
	// Do so after the keys are set, as pending and the waiters' check of the
	// keys rely on it.
	defer h.finish(f.SrcIP(), pingState)

	// Drop the response while a peering handshake with the router is in
	// progress: setting the hello's session would replace the router's
	// session, whose key exchange the handshake sets up keys with, so that
	// the handshake fails. A completed handshake sets up keys at both
	// routers. Where a hello and a handshake overlap otherwise, the two
	// routers can end with different keys until keys that do not open are
	// replaced, as for a lost hello response: when the router answered the
	// hello after its side of the handshake ended; when it answered before
	// its side started, and this router handles the response after its own
	// side ended; and before step 2, where the handshake reserves the router,
	// when the response replaces the session, and with it the key exchange
	// that this router started as the handshake's client, so that the
	// handshake fails until the next dial. As HandshakeInProgress can change
	// right after it is checked, a handshake that starts during the hello's
	// own key setup can fail too.
	if h.handshakeInProgress(f.SrcIP()) {
		pingState.encSession.InitKeyClientCancel()
		w.Debug(
			"dropping hello response during a peering handshake",
			"router", f.SrcIP(),
		)
		return nil
	}

	// Finalize key exchange and set it.
	err := pingState.encSession.InitKeyClientComplete(response.KeyExchange, response.KeyExchangeType)
	if err != nil {
		pingState.encSession.InitKeyClientCancel()
		return fmt.Errorf("complete client key exchange: %w", err)
	}
	pingState.encSession.InitCleanup()

	// Save to session.
	session := h.r.instance.State().GetSession(f.SrcIP())
	if session == nil {
		return fmt.Errorf("internal error: router %s unknown", f.SrcIP())
	}
	session.SetEncryptionSession(pingState.encSession)
	if response.MTU > 0 {
		session.SetTunMTU(response.MTU)
	}

	w.Debug(
		"hello ping successful (client)",
		"router", f.SrcIP(),
	)
	return nil
}
