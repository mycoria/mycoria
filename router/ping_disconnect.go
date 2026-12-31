package router

import (
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/mycoria/mycoria/frame"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/mgr"
	"github.com/mycoria/mycoria/peering"
)

const disconnectPingType = "disconnect"

const (
	// disconnectForwardInterval is how long after forwarding a disconnect
	// ping of a router this router forwards none of the router's, counted on
	// their own for those that say that it goes offline; see
	// state.Session.ForwardDisconnect. The routes of a ping that is not
	// forwarded stay beyond the peers, until they expire.
	disconnectForwardInterval = 10 * time.Second

	// maxDisconnected is how many lost links a disconnect ping may name, so
	// that a ping cannot make each router compare every hop of its routes
	// with thousands of addresses.
	maxDisconnected = 100

	// maxDisconnectPingSize is the most bytes that the message of a disconnect
	// ping may take: its header and maxDisconnected addresses of 17 bytes each,
	// with room to spare.
	maxDisconnectPingSize = pingFixedSize + maxPingHeaderSize + 2000

	// linkLossDelay is how long a link has been down when this router tells
	// the others, so that a link that comes back soon costs no routes, and
	// the least time between two such reports. The router that dialled a lost
	// link dials it again at once and every 4 seconds; see peering.redialLost.
	// It is longer than disconnectForwardInterval, so that a report that takes
	// a few seconds less to arrive than the one before is still forwarded.
	//
	// A known limit: a link that was down for longer brings back at once only
	// the routes to the two routers that it links, which announce themselves on
	// it. The routes to the routers beyond it, which the report removed, come
	// back with the next announcement of each, up to announceInterval later.
	linkLossDelay = disconnectForwardInterval + 5*time.Second
)

// DisconnectPingHandler handles disconnect pings.
type DisconnectPingHandler struct {
	r *Router

	// links returns the links to forward disconnect pings on, and send sends
	// a frame to a peer; a test can replace them. On an error, send leaves
	// the frame to the caller.
	links func() []peering.Link
	send  func(f frame.Frame, peer netip.Addr) error
}

var _ PingHandler = &DisconnectPingHandler{}

// NewDisconnectPingHandler returns a new disconnect ping handler.
func NewDisconnectPingHandler(r *Router) *DisconnectPingHandler {
	return &DisconnectPingHandler{
		r: r,
		links: func() []peering.Link {
			return r.instance.Peering().GetLinks()
		},
		send: func(f frame.Frame, peer netip.Addr) error {
			return r.instance.Switch().ForwardByPeer(f, peer)
		},
	}
}

// Type returns the ping type.
func (h *DisconnectPingHandler) Type() string {
	return disconnectPingType
}

// Clean cleans any internal state of the ping handler.
func (h *DisconnectPingHandler) Clean(w *mgr.WorkerCtx) error {
	return nil
}

// DisconnectPingMsg is a disconnect ping message.
type DisconnectPingMsg struct {
	// GoingDown signifies that the router is about to go offline.
	GoingDown bool `cbor:"off,omitempty" json:"off,omitempty"`

	// Disconnected holds a list of routers that are no longer connected to the announcing router,
	// at least one and at most maxDisconnected.
	// Ignored when GoingDown is set.
	Disconnected []netip.Addr `cbor:"d,omitempty" json:"d,omitempty"`
}

// Send tells every peer that this router goes offline, or else that it lost
// its links to the disconnected routers, at least one and at most
// maxDisconnected. The peers that remove a route for it forward it. A known
// limit: a router of v0.6.0 does not take the ping, but routes it on as
// traffic, so that it, and the routers that only it links to this one, keep
// their routes until these expire.
func (h *DisconnectPingHandler) Send(goingDown bool, disconnected []netip.Addr) error {
	// Create msg.
	msg := DisconnectPingMsg{
		GoingDown: goingDown,
	}
	if !goingDown {
		msg.Disconnected = disconnected
	}
	data, err := cbor.Marshal(&msg)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}

	// Send it on all links.
	f, err := h.r.pingFrame(sendPingOpts{
		dst:      m.RouterAddress,
		msgType:  frame.RouterPing,
		pingType: disconnectPingType,
		pingData: data,
	}, time.Now())
	if err != nil {
		return fmt.Errorf("create ping: %w", err)
	}
	err = sendToEach(f, h.links(), nil, h.send)
	if err != nil {
		return fmt.Errorf("send ping: %w", err)
	}

	if goingDown {
		h.r.mgr.Info(
			"sent disconnect ping",
			"disconnect", "all",
		)
	} else {
		h.r.mgr.Info(
			"sent disconnect ping",
			"disconnect", len(disconnected),
		)
	}

	return nil
}

// Handle handles incoming ping frames.
func (h *DisconnectPingHandler) Handle(w *mgr.WorkerCtx, f frame.Frame, hdr *PingHeader, data []byte) error {
	// Refuse a ping larger than any that a router sends before it changes
	// anything: every router that removes a route for it forwards it on all
	// its links, so that a router could otherwise make each of them send the
	// 64 KB that a message can take.
	if size := len(f.MessageData()); size > maxDisconnectPingSize {
		return fmt.Errorf("disconnect ping of %d bytes, at most %d", size, maxDisconnectPingSize)
	}

	// Parse disconnect msg.
	msg := &DisconnectPingMsg{}
	err := cbor.Unmarshal(data, msg)
	if err != nil {
		return fmt.Errorf("unmarshal message data: %w", err)
	}

	switch {
	case msg.GoingDown:
		// Mark router as offline in state/storage.
		if err := h.r.instance.State().MarkRouterOffline(f.SrcIP()); err != nil {
			w.Warn(
				"failed to mark router as offline",
				"router", f.SrcIP(),
				"err", err,
			)
		}
		msg.Disconnected = nil
	case len(msg.Disconnected) == 0:
		// The routing table takes an empty list as every link of the router.
		return errors.New("disconnect ping names no lost link")
	case len(msg.Disconnected) > maxDisconnected:
		return fmt.Errorf("disconnect ping names %d lost links, over the limit of %d", len(msg.Disconnected), maxDisconnected)
	}

	// Remove the routes through the router, or only those over the links that
	// it lost: a router signs its pings, and so can only remove routes that
	// lead through itself.
	removed := h.r.table.RemoveDisconnected(f.SrcIP(), msg.Disconnected)

	// If nothing was removed, do not process further: a ping spreads only as
	// far as it removes routes. A known limit: a router that learned a route
	// from this one, which this one replaced with a better one since, may
	// keep it until it expires.
	if removed == 0 {
		return nil
	}

	// Log route removal.
	w.Debug(
		"removed disconnected routes",
		"router", f.SrcIP(),
		"count", removed,
	)

	// Never forward if router is a stub.
	if h.r.instance.Config().Router.Stub {
		return nil
	}

	// Get recv link.
	recvLink := f.RecvLink()
	if recvLink == nil {
		return errors.New("disconnect ping requires recv link for handling")
	}

	// Forward a router's disconnect pings at most once per
	// disconnectForwardInterval.
	session := h.r.instance.State().GetSession(f.SrcIP())
	if session == nil || !session.ForwardDisconnect(msg.GoingDown, disconnectForwardInterval) {
		return nil
	}

	// Forward to every peer but the origin and the peer that delivered it,
	// and to lite routers only from a lite router. A router that relays only
	// for friends does the same: each of its peers can have a route to a friend
	// from it, and that may lead through the origin, friend or not. Give the
	// ping a new TTL: it is not signed, so that a peer that hands the ping on
	// first, with a TTL that is about to run out, could keep it from the routers
	// beyond, which get no other copy. Each router takes a ping once, which
	// ends its spread. Leave out its appendix for the same reason: routers send
	// none, and a peer that adds one could make every router beyond send up to
	// 256 KB on each link. Refusing the ping instead would let the peer stop it.
	fwd, err := f.CloneWithAppendix(nil)
	if err != nil {
		return fmt.Errorf("copy ping to forward: %w", err)
	}
	fwd.SetTTL(frame.DefaultTTL)
	lite := h.r.instance.Config().Router.Lite
	err = sendToEach(fwd, h.links(), func(link peering.Link) bool {
		return link == nil ||
			(link.Lite() && !lite) ||
			link.Peer() == f.SrcIP() ||
			link.Peer() == recvLink.Peer()
	}, h.send)
	if err != nil {
		w.Warn(
			"failed to forward disconnect ping",
			"err", err,
		)
	}
	return nil
}

// disconnectWorker tells the other routers about the links that this router
// lost and did not get back within linkLossDelay, several in one ping. It
// remembers at most maxDisconnected of them, so that routers that connect and
// disconnect again and again do not fill its memory; the routes over a lost
// link that it does not report stay with the other routers until they expire.
func (r *Router) disconnectWorker(w *mgr.WorkerCtx) error {
	// Subscribe to peering events.
	sub := r.instance.Peering().PeeringEvents.Subscribe("send disconnect pings", 100)
	defer sub.Cancel()

	var (
		lost       = make(map[netip.Addr]time.Time) // peer to when its link went down
		reportedAt time.Time
	)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case event := <-sub.Events():
			switch {
			case event.State == peering.EventStateUp:
				delete(lost, event.Peer)
			case len(lost) < maxDisconnected:
				lost[event.Peer] = time.Now()
			}

		case now := <-ticker.C:
			if now.Sub(reportedAt) < linkLossDelay {
				continue
			}
			var disconnected []netip.Addr
			for peer, since := range lost {
				if now.Sub(since) >= linkLossDelay {
					disconnected = append(disconnected, peer)
					delete(lost, peer)
				}
			}
			if len(disconnected) == 0 {
				continue
			}
			reportedAt = now
			err := r.DisconnectPing.Send(false, disconnected)
			if err != nil {
				w.Warn(
					"failed to send disconnect ping",
					"err", err,
				)
			}

		case <-w.Done():
			return nil
		}
	}
}
