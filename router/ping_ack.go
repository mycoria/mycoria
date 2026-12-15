package router

import (
	"time"

	"github.com/mycoria/mycoria/frame"
	"github.com/mycoria/mycoria/mgr"
)

// ackPingType is the type of the ack ping: a ping without content, sealed
// with the session keys of the router that it goes to, which learns from its
// opening that its keys reach this router.
const ackPingType = "ack"

// ackPingData is the data of the ack ping, an empty CBOR map, as a ping must
// carry data.
var ackPingData = []byte{0xa0}

// ackCheckInterval is how often the router looks for the routers that are
// due an ack, so that an ack goes out at most this long after it is due.
const ackCheckInterval = 10 * time.Second

// AckPingHandler sends and takes ack pings: a router that only receives
// frames from another acks them, so that the other learns that its keys
// reach the router, and does not take them as lost; see
// state.EncryptionSession.AckDue and state.EncryptionSession.Silent.
type AckPingHandler struct {
	r *Router
	// send sends a ping; a test can replace it.
	send func(sendPingOpts) error
}

var _ PingHandler = &AckPingHandler{}

// NewAckPingHandler returns a new ack ping handler.
func NewAckPingHandler(r *Router) *AckPingHandler {
	return &AckPingHandler{
		r:    r,
		send: r.sendPingMsg,
	}
}

// Type returns the ping type.
func (h *AckPingHandler) Type() string {
	return ackPingType
}

// Handle takes an ack ping, which needs nothing more: unsealing it recorded
// that the keys opened a frame.
func (h *AckPingHandler) Handle(*mgr.WorkerCtx, frame.Frame, *PingHeader, []byte) error {
	return nil
}

// Clean does nothing, as the handler keeps no state.
func (h *AckPingHandler) Clean(*mgr.WorkerCtx) error {
	return nil
}

// sendDue sends an ack ping to every router that is due one at now; see
// state.State.RoutersWithAckDue.
func (h *AckPingHandler) sendDue(w *mgr.WorkerCtx, now time.Time) {
	for _, router := range h.r.instance.State().RoutersWithAckDue(now) {
		err := h.send(sendPingOpts{
			dst:      router,
			msgType:  frame.RouterCtrl,
			pingType: ackPingType,
			pingData: ackPingData,
		})
		if err != nil {
			w.Debug(
				"failed to send ack",
				"router", router,
				"err", err,
			)
		}
	}
}

// worker sends the acks that are due, every ackCheckInterval.
func (h *AckPingHandler) worker(w *mgr.WorkerCtx) error {
	ticker := time.NewTicker(ackCheckInterval)
	defer ticker.Stop()

	for {
		select {
		case <-w.Done():
			return nil
		case now := <-ticker.C:
			h.sendDue(w, now)
		}
	}
}
