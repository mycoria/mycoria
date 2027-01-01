package router

import (
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/fxamacker/cbor/v2"
	"golang.org/x/time/rate"

	"github.com/mycoria/mycoria/frame"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/mgr"
)

const (
	errorPingType = "error"

	// errorsToKnownPerSecond is how many error pings per second this router
	// sends to routers in its router table, and errorsToUnknownPerSecond to
	// other sources, each also in a burst. Errors answer frames, whose source
	// is not authenticated, so the budgets bound what answering costs,
	// whatever the frames claim: the signing, and the traffic that frames with
	// a made-up source could reflect at others. Sources that are not in the
	// table have a budget of their own, so that frames with made-up sources
	// do not use up the one of the routers in the table. A known limit:
	// frames that claim the sources of routers in the table can still use up
	// their budget, and the "no encryption keys" errors that a router whose
	// keys this router lost needs then do not come. That router then sets up
	// new keys once its own go unanswered; see
	// state.EncryptionSession.Silent.
	errorsToKnownPerSecond   = 100
	errorsToUnknownPerSecond = 10

	// errorsPerRouterPerSecond is how many error pings of one code per second
	// this router sends to one router, in a burst of errorsPerRouterBurst,
	// before the budgets: so that a flood of frames that all claim one source
	// can use up neither the budget that the errors owed to other routers come
	// from, nor reflect it at that source, as each frame of about 60 bytes
	// would make a signed error of several KB with a post-quantum identity.
	// The limit is per code, so that frames that make this router send one
	// error, such as "unreachable", cannot use up another that the router
	// needs, such as "no encryption keys". It tracks up to maxErrorLimits
	// limits at a time.
	errorsPerRouterPerSecond = 1
	errorsPerRouterBurst     = 3
	maxErrorLimits           = 4096
)

// ErrorPingHandler handles error pings. It takes the errors that it receives
// without a limit per router, as they come signed and taking one again only
// repeats its effect; it ignores only "no encryption keys" errors during a
// hello or a peering handshake, see Handle. It sends errors within a limit per router and code and
// out of two budgets; see errorsToKnownPerSecond and
// errorsPerRouterPerSecond.
type ErrorPingHandler struct {
	r *Router
	// send sends a ping; a test can replace it.
	send func(sendPingOpts) error

	toKnown   *rate.Limiter
	toUnknown *rate.Limiter

	// toRouterLock guards toRouter, the limit of each router and code of the
	// errors that went to it lately.
	toRouterLock sync.Mutex
	toRouter     map[routerError]*rate.Limiter
}

type errCode uint8

// routerError is the router and code of the errors that a limit counts.
type routerError struct {
	to   netip.Addr
	code errCode
}

var _ PingHandler = &ErrorPingHandler{}

// NewErrorPingHandler returns a new error ping handler.
func NewErrorPingHandler(r *Router) *ErrorPingHandler {
	return &ErrorPingHandler{
		r:         r,
		send:      r.sendPingMsg,
		toKnown:   rate.NewLimiter(errorsToKnownPerSecond, errorsToKnownPerSecond),
		toUnknown: rate.NewLimiter(errorsToUnknownPerSecond, errorsToUnknownPerSecond),
		toRouter:  make(map[routerError]*rate.Limiter),
	}
}

// Type returns the ping type.
func (h *ErrorPingHandler) Type() string {
	return errorPingType
}

// maySend returns whether the limit of the router to and the error code, and
// the budget for errors to the router, have room, and takes an error from
// both if so: the budget of the routers in the router table, or the one of
// other sources. It checks the limit first, so that errors that it refuses
// take nothing from the budget. It refuses internal addresses, which no router owns: pings to the
// router address go to every peer, so errors to frames that claim it as their
// source would multiply.
func (h *ErrorPingHandler) maySend(to netip.Addr, code errCode) bool {
	if m.InternalPrefix.Contains(to) || !h.routerAllows(to, code) {
		return false
	}
	if h.r.instance.State().GetSession(to) != nil {
		return h.toKnown.Allow()
	}
	return h.toUnknown.Allow()
}

// routerAllows takes an error from the limit of the router to and the code,
// and returns whether it had room. With maxErrorLimits limits tracked, it
// drops an arbitrary one for the new limit: its router may then get a new
// burst, within the budgets, while a flood of frames with made-up sources
// cannot keep errors from the routers that come after it.
func (h *ErrorPingHandler) routerAllows(to netip.Addr, code errCode) bool {
	h.toRouterLock.Lock()
	defer h.toRouterLock.Unlock()

	key := routerError{to: to, code: code}
	limit := h.toRouter[key]
	if limit == nil {
		if len(h.toRouter) >= maxErrorLimits {
			for other := range h.toRouter {
				delete(h.toRouter, other)
				break
			}
		}
		limit = rate.NewLimiter(errorsPerRouterPerSecond, errorsPerRouterBurst)
		h.toRouter[key] = limit
	}
	return limit.Allow()
}

// Clean drops the limits that counted no error for long enough to have their
// whole burst again, as a new limit has.
func (h *ErrorPingHandler) Clean(w *mgr.WorkerCtx) error {
	h.toRouterLock.Lock()
	defer h.toRouterLock.Unlock()

	now := time.Now()
	for key, limit := range h.toRouter {
		if limit.TokensAt(now) >= errorsPerRouterBurst {
			delete(h.toRouter, key)
		}
	}
	return nil
}

// Error Ping Codes.
const (
	// Undefined error.
	// Drop connection.
	pingCodeErrorGeneric errCode = 0

	// No route to router.
	// Reply with ICMP error 1.3: "address unreachable".
	pingCodeErrorUnreachable errCode = 1

	// Encryption is not set up.
	pingCodeErrorNoEncryptionKeys errCode = 2

	// Denied by policy.
	// Reply with ICMP error 1.5: "source address failed ingress/egress policy".
	// Note: If denied locally, ICMP error 1.1 is used instead.
	pingCodeErrorAccessDenied errCode = 3

	// Rejected for technical or operational reason.
	// Reply with ICMP error 1.6: "reject route to destination".
	pingCodeErrorRejected errCode = 4
)

type unreachableMsg struct {
	Unreachable netip.Addr `cbor:"u,omitempty" json:"u,omitempty"`
}

type accessDeniedMsg struct {
	DstIP    netip.Addr `cbor:"d,omitempty" json:"d,omitempty"`
	Protocol uint8      `cbor:"t,omitempty" json:"t,omitempty"`
	DstPort  uint16     `cbor:"p,omitempty" json:"p,omitempty"`
}

// SendGeneric sends a generic error.
func (h *ErrorPingHandler) SendGeneric(to netip.Addr, text string) error {
	return h.sendError(to, frame.RouterPing, pingCodeErrorGeneric, text)
}

// SendUnreachable sends an unreachable error.
func (h *ErrorPingHandler) SendUnreachable(to, unreachable netip.Addr) error {
	return h.sendError(to, frame.RouterPing, pingCodeErrorUnreachable, &unreachableMsg{
		Unreachable: unreachable,
	})
}

// SendNoEncryptionKeys sends a "no encryption keys" error.
func (h *ErrorPingHandler) SendNoEncryptionKeys(to netip.Addr) error {
	return h.sendError(to, frame.RouterPing, pingCodeErrorNoEncryptionKeys, nil)
}

// SendAccessDenied sends an access denied error.
func (h *ErrorPingHandler) SendAccessDenied(to netip.Addr, dstIP netip.Addr, protocol uint8, dstPort uint16) error {
	return h.sendError(to, frame.RouterCtrl, pingCodeErrorAccessDenied, &accessDeniedMsg{
		DstIP:    dstIP,
		Protocol: protocol,
		DstPort:  dstPort,
	})
}

// SendRejected sends a rejected error.
func (h *ErrorPingHandler) SendRejected(to netip.Addr, dstIP netip.Addr, protocol uint8, dstPort uint16) error {
	return h.sendError(to, frame.RouterCtrl, pingCodeErrorRejected, &accessDeniedMsg{
		DstIP:    dstIP,
		Protocol: protocol,
		DstPort:  dstPort,
	})
}

// sendError sends an error ping to the given router, if its budget has room;
// see maySend.
func (h *ErrorPingHandler) sendError(to netip.Addr, msgType frame.MessageType, errCode errCode, data any) error {
	if !h.maySend(to, errCode) {
		return nil
	}

	// Marshal error message.
	pingData, err := cbor.Marshal(data)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}

	// Send error.
	err = h.send(sendPingOpts{
		dst:      to,
		msgType:  msgType,
		pingType: errorPingType,
		pingCode: uint8(errCode),
		pingData: pingData,
	})
	if err != nil {
		return fmt.Errorf("send ping: %w", err)
	}

	// Log that we sent an error.
	h.r.mgr.Debug(
		"sent error ping",
		"router", to,
		"err", errCode,
	)

	return nil
}

// Handle handles incoming ping frames.
func (h *ErrorPingHandler) Handle(w *mgr.WorkerCtx, f frame.Frame, hdr *PingHeader, data []byte) error {
	// Handle depending on error code.
	switch errCode(hdr.PingCode) {
	case pingCodeErrorGeneric:
		// Log at Debug, as the other errors: no router sends generic errors,
		// and any router can send them as fast as it likes, each with a text
		// of up to a frame, which would fill the log at the default level.
		w.Debug(
			"received generic error ping",
			"router", f.SrcIP(),
			"err", m.SafeString(string(data)),
		)

	case pingCodeErrorUnreachable:
		// Parse error message.
		msg := &unreachableMsg{}
		err := cbor.Unmarshal(data, msg)
		if err != nil {
			return fmt.Errorf("unmarshal: %w", err)
		}
		// Only the routers on the route to the destination see this
		// router's frames to it, and so may say that it is unreachable: any
		// other router could otherwise cut this router off from it by
		// sending the error again and again. A router that forwards the
		// frames by a route of its own is not on this router's route, so
		// its errors are not taken; see onRouteTo.
		if !h.r.onRouteTo(msg.Unreachable, f.SrcIP()) {
			return fmt.Errorf("unreachable error about %s from a router not on the route to it", msg.Unreachable)
		}
		h.r.markRouterUnreachable(msg.Unreachable)
		w.Debug(
			"received unreachable error",
			"router", f.SrcIP(),
			"unreachable", msg.Unreachable,
		)

	case pingCodeErrorNoEncryptionKeys:
		// While a hello to the router is active, pending or just done, the
		// error is about the keys that it replaces: a delayed one must not
		// drop the keys that the hello sets up.
		if h.r.HelloPing.getActive(f.SrcIP()) != nil {
			w.Debug(
				"ignoring no encryption keys error during hello",
				"router", f.SrcIP(),
			)
			return nil
		}
		// A peering handshake with the router sets up new keys in the session
		// itself, which dropping it would burn, so that the handshake fails:
		// anyone can make the router send the error at that time, with a frame
		// in this router's name that does not open. As in sendPacket, the
		// handshake is in progress only from its step 2.
		if h.r.HelloPing.handshakeInProgress(f.SrcIP()) {
			w.Debug(
				"ignoring no encryption keys error during a peering handshake",
				"router", f.SrcIP(),
			)
			return nil
		}
		// Removing the encryption setting will trigger the next packet to that
		// router to setup up new encryption keys.
		// Error is only returned when router has no session.
		_ = h.r.instance.State().SetEncryptionSession(f.SrcIP(), nil)
		w.Debug(
			"received no encryption keys error",
			"router", f.SrcIP(),
		)

	case pingCodeErrorAccessDenied, pingCodeErrorRejected:
		// Parse error message.
		msg := &accessDeniedMsg{}
		err := cbor.Unmarshal(data, msg)
		if err != nil {
			return fmt.Errorf("unmarshal: %w", err)
		}
		// Only the destination itself may say that it denied or rejected a
		// connection: any other router could otherwise cut this router off
		// from it.
		if msg.DstIP != f.SrcIP() {
			return fmt.Errorf("%s error about %s from another router", errCode(hdr.PingCode), msg.DstIP)
		}
		if errCode(hdr.PingCode) == pingCodeErrorAccessDenied {
			h.r.markConnectionDst(connStatusDenied, msg.DstIP, msg.Protocol, msg.DstPort)
			w.Debug(
				"received access denied error",
				"router", f.SrcIP(),
				"dstIP", msg.DstIP,
				"protocol", msg.Protocol,
				"dstPort", msg.DstIP,
			)
		} else {
			h.r.markConnectionDst(connStatusRejected, msg.DstIP, msg.Protocol, msg.DstPort)
			w.Debug(
				"received rejected error",
				"router", f.SrcIP(),
				"dstIP", msg.DstIP,
				"protocol", msg.Protocol,
				"dstPort", msg.DstIP,
			)
		}

	default:
		w.Debug(
			"received unknown error ping",
			"router", f.SrcIP(),
			"code", hdr.PingCode,
			"err", m.SafeString(string(data)),
		)
	}

	return nil
}

func (errCode errCode) String() string {
	switch errCode {
	case pingCodeErrorGeneric:
		return "generic"
	case pingCodeErrorUnreachable:
		return "unreachable"
	case pingCodeErrorNoEncryptionKeys:
		return "no encryption keys"
	case pingCodeErrorAccessDenied:
		return "access denied"
	case pingCodeErrorRejected:
		return "rejected"
	default:
		return "unknown"
	}
}
