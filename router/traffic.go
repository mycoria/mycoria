package router

import (
	"errors"
	"fmt"
	"net/netip"
	"time"

	"golang.org/x/net/icmp"

	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/frame"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/mgr"
	"github.com/mycoria/mycoria/state"
)

func (r *Router) handleIncomingTraffic(w *mgr.WorkerCtx, f frame.Frame) error {
	// Get session.
	session := r.instance.State().GetSession(f.SrcIP())
	if session == nil {
		err := r.answerUnknownSender(f.SrcIP())
		if err != nil {
			return fmt.Errorf("unknown src router %s: send error ping no encryption keys: %w", f.SrcIP(), err)
		}
		return fmt.Errorf("unknown src router: %s", f.SrcIP())
	}

	// Unseal.
	if err := f.Unseal(session); err != nil {
		// Send error ping if encryption is not set up.
		if errors.Is(err, state.ErrEncryptionNotSetUp) {
			err := r.answerMissingKeys(w, f.SrcIP(), session)
			if err != nil {
				return err
			}
			// A handler that returns nil is done with the frame.
			f.ReturnToPool()
			return nil
		}
		return fmt.Errorf("unseal: %w", err)
	}

	// Get packet metadata.
	packetData := f.MessageData()
	if len(packetData) < 44 {
		return fmt.Errorf("packet too small: %d bytes", len(packetData))
	}
	src := netip.AddrFrom16([16]byte(packetData[8:24]))
	dst := netip.AddrFrom16([16]byte(packetData[24:40]))
	var (
		srcPort uint16
		dstPort uint16
	)
	protocol := packetData[6]
	if protocol == 6 || protocol == 17 {
		// TODO: Handle additional IPv6 headers.
		srcPort = m.GetUint16(packetData[40:42])
		dstPort = m.GetUint16(packetData[42:44])
	}

	// Check integrity. The frame handler returns the frame to the pool when
	// this returns an error.
	switch {
	case src != f.SrcIP():
		return errors.New("invalid packet: src IPs do not match")

	case dst != f.DstIP():
		return errors.New("invalid packet: dst IPs do not match")

	case m.InternalPrefix.Contains(f.DstIP()):
		return errors.New("invalid packet: dst IP is internal range")
	}

	// Check if handling is enabled. Reject only after the integrity check,
	// so that the error names this router as the destination, as receivers
	// require. The dashboard for other routers needs no TUN device.
	forDashboard := r.instance.DashboardStack() != nil &&
		protocol == 6 && dstPort == config.RemoteDashboardPort
	if !r.handleTraffic.Load() && !forDashboard {
		err := r.ErrorPing.SendRejected(src, dst, protocol, dstPort)
		if err != nil {
			return fmt.Errorf("send rejected ping: %w", err)
		}
		f.ReturnToPool()
		return nil
	}
	// Check policy.
	status, _, openedHere := r.checkPolicy(w, true, connStateKey{
		localIP:    dst,
		remoteIP:   src,
		protocol:   protocol,
		localPort:  dstPort,
		remotePort: srcPort,
	}, len(packetData))
	// A connection marked unreachable takes inbound packets: the mark is
	// about the route from this router to the other one, which a packet from
	// it does not use. Answering with "access denied" instead would make the
	// other router deny the connection, which no error lifts while traffic
	// flows.
	if status != connStatusAllowed && status != connStatusUnreachable {
		// Packet may not be received.
		err := r.ErrorPing.SendAccessDenied(src, dst, protocol, dstPort)
		if err != nil {
			return fmt.Errorf("send access denied ping: %w", err)
		}
		f.ReturnToPool()
		return nil
	}

	session.RecordTraffic(openedHere)
	// Note the dashboards of other routers that answer a local program, so that the
	// user can save them.
	if openedHere && protocol == 6 && srcPort == config.RemoteDashboardPort {
		r.openedDashboards.record(src, time.Now())
	}

	// Hand the packet to the dashboard's stack, if the policy lets the other
	// router open connections to it. It does not check that of the packets of a
	// connection opened here: if a local program uses the dashboard's port to
	// connect to a router that is not in system.dashboard_for, that router could
	// otherwise answer with a connection to the dashboard.
	if forDashboard && !openedHere {
		r.instance.DashboardStack().SubmitPacket(packetData) // It copies the packet.
		f.ReturnToPool()
		return nil
	}
	if r.instance.TunDevice() == nil {
		return errors.New("no tun device for the packet")
	}

	// Hand frame to tun device.
	select {
	case r.instance.TunDevice().SendFrame <- f:
	default:
		select {
		case r.instance.TunDevice().SendFrame <- f:
		case <-time.After(time.Second):
			return errors.New("submitting to tun timed out")
		}
	}
	return nil
}

// handleDashboardStack sends the packets of the stack that serves the dashboard
// to other routers.
func (r *Router) handleDashboardStack(w *mgr.WorkerCtx) error {
	// The stack gets no ICMPv6 errors: its segments are of the size that the other
	// side asked for, and a connection that the other router refuses times out.
	noICMP6 := func(netip.Addr, icmp.Message) error { return nil }

	for {
		packetData := r.instance.DashboardStack().ReadPacket(w.Ctx())
		if packetData == nil {
			return nil
		}
		r.sendPacket(w, packetData, noICMP6)
	}
}

// answerMissingKeys answers a sealed frame of the router src, whose session
// this is, that did not open as this router has no keys with it, with "no
// encryption keys", so that the router drops the keys that it seals with and
// the next frame between the routers sets up new ones. A router that answered
// a hello may send frames with the new keys before its response arrives or
// while it is handled. Answering those with "no encryption keys" would make
// it drop the keys that the response sets up. Check the keys after the hello,
// as the response can set them up after Unseal and end the hello before the
// check. If the response is lost, this router drops the frames until the
// hello times out, as it cannot send to the router before then either.
// Nor does this router answer during a peering handshake with the router, which
// sets up new keys at both: a router of v0.6.0 would drop them for the error.
//
// A known limit: the keys of a peering handshake that failed at its last
// message do not count, as the router may not have them; see
// state.EncryptionSession.InitKeyServerDeferred. If it does, a forged frame in
// its name that arrives before its own first one makes it drop them, and the
// next frame between the routers sets up new ones.
func (r *Router) answerMissingKeys(w *mgr.WorkerCtx, src netip.Addr, session *state.Session) error {
	if r.HelloPing.pending(src) || r.HelloPing.handshakeInProgress(src) || session.Encryption().IsSetUp() {
		w.Debug(
			"dropping frame that came before its keys",
			"router", src,
		)
		return nil
	}
	err := r.ErrorPing.SendNoEncryptionKeys(src)
	if err != nil {
		return fmt.Errorf("send error ping no encryption keys: %w", err)
	}
	return nil
}

// answerUnknownSender answers a sealed frame from src, which has no entry in
// the router table, with "no encryption keys". A router that this router
// forgot, as after a restart, may still send with the keys that they set up
// before, and never drop them while it sends; the error makes it set up new
// ones. It sends none while a hello to src is pending, whose response sets
// them up, and none if src has an entry after the hello: a response handled
// since added it, and set up the keys that the frame may use.
func (r *Router) answerUnknownSender(src netip.Addr) error {
	if r.HelloPing.pending(src) || r.instance.State().GetSession(src) != nil {
		return nil
	}
	return r.ErrorPing.SendNoEncryptionKeys(src)
}

func (r *Router) cleanConnStatesWorker(w *mgr.WorkerCtx) error {
	ticker := time.NewTicker(10 * time.Second)
	for {
		select {
		case <-w.Done():
			return nil
		case <-ticker.C:
			r.cleanConnStates()
		}
	}
}

func (r *Router) cleanConnStates() {
	removeThreshold := time.Now().Add(-10 * time.Minute).Unix()
	shortRemoveThreshold := time.Now().Add(-10 * time.Second).Unix()

	r.connStatesLock.Lock()
	defer r.connStatesLock.Unlock()

	for key, entry := range r.connStates {
		switch {
		case entry.shortLived:
			if entry.lastSeen.Load() < shortRemoveThreshold {
				r.removeConnState(key, entry)
			}
		default:
			if entry.lastSeen.Load() < removeThreshold {
				r.removeConnState(key, entry)
			}
		}
	}
}
