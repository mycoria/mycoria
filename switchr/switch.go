package switchr

import (
	"errors"
	"fmt"
	"net/netip"
	"runtime"

	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/frame"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/mgr"
	"github.com/mycoria/mycoria/peering"
	"github.com/mycoria/mycoria/state"
)

// errNotRelayed is returned for a frame with a switch block that this router
// refuses to forward, as it relays only for friends, and neither the frame's
// source nor its destination is one.
var errNotRelayed = errors.New("not relaying: neither source nor destination is a friend")

// Switch handles packets based on switch labels.
type Switch struct {
	mgr *mgr.Manager

	input       chan frame.Frame
	routerInput chan frame.Frame

	instance instance
}

// instance is an interface subset of inst.Ance.
type instance interface {
	Version() string
	Config() *config.Config
	Identity() *m.Address
	State() *state.State
	Peering() *peering.Peering
}

// New returns a new switch.
func New(instance instance, upstreamHandler chan frame.Frame) *Switch {
	return &Switch{
		mgr:         mgr.New("switch"),
		input:       make(chan frame.Frame),
		routerInput: upstreamHandler,
		instance:    instance,
	}
}

// Manager returns the module's manager.
func (s *Switch) Manager() *mgr.Manager {
	return s.mgr
}

// Start starts the switch.
func (s *Switch) Start() error {
	for i := 0; i < runtime.NumCPU(); i++ {
		s.mgr.Go("switch", s.handler)
	}
	return nil
}

// Stop stops the switch.
func (s *Switch) Stop() error {
	return nil
}

// Input returns the input channel for the switch.
func (s *Switch) Input() chan frame.Frame {
	return s.input
}

func (s *Switch) handler(w *mgr.WorkerCtx) error {
	for {
		select {
		case f := <-s.input:
			s.handle(w, f)
		case <-w.Done():
			return nil
		}
	}
}

// handle switches the frame, and returns it to the pool if that fails: every
// error comes before a link or the router took the frame.
func (s *Switch) handle(w *mgr.WorkerCtx, f frame.Frame) {
	err := s.handleFrame(f)
	if err != nil {
		w.Debug(
			"failed to handle frame",
			"router", f.SrcIP(),
			"err", err,
		)
		f.ReturnToPool()
	}
}

func (s *Switch) handleFrame(f frame.Frame) error {
	// Drop frames from this router: a peer sent one back.
	if f.SrcIP() == s.instance.Identity().IP {
		f.ReturnToPool()
		return nil
	}

	// Get switch block.
	switchBlock := f.SwitchBlock()
	if len(switchBlock) == 0 {
		return s.escalateFrame(f)
	}

	// Get recv link.
	recvLink := f.RecvLink()
	if recvLink == nil {
		return errors.New("missing recv link")
	}

	// Rotate switch block.
	nextHopLabel, err := m.NextRotateSwitchBlock(switchBlock, recvLink.SwitchLabel())
	if err != nil {
		return fmt.Errorf("rotate switch block: %w", err)
	}

	// Check if we are the destination.
	if nextHopLabel == 0 {
		return s.escalateFrame(f)
	}

	// Refuse what the router would refuse to relay without a switch block:
	// any router can add one, and would otherwise get around router.relay.
	if !s.instance.Config().RelaysBetween(f.SrcIP(), f.DstIP()) {
		return errNotRelayed
	}

	// Forward frame to next hop.
	return s.ForwardByLabel(f, nextHopLabel)
}

// escalateFrame hands the frame to the router. It takes the frame: on a full
// router input, it drops it and returns it to the pool.
func (s *Switch) escalateFrame(f frame.Frame) error {
	select {
	case s.routerInput <- f:
	default:
		f.ReturnToPool()
	}
	return nil
}

// ForwardByLabel forwards a frame by the given switch label. It refuses a
// frame larger than frame.MaxForwardedFrameSize with
// frame.ErrTooLargeToForward. On nil, the link took the frame; on an error,
// the caller still has it, and returns it to the pool if it drops it.
func (s *Switch) ForwardByLabel(f frame.Frame, nextHopLabel m.SwitchLabel) error {
	if f.Size() > frame.MaxForwardedFrameSize {
		return fmt.Errorf("%w: %d bytes", frame.ErrTooLargeToForward, f.Size())
	}

	// Get link by switch label.
	link := s.instance.Peering().GetLinkByLabel(nextHopLabel)
	if link == nil {
		return errors.New("next hop unavailable")
	}

	return s.forwardToLink(f, link)
}

// ForwardByPeer forwards a frame by the given peer IP; see ForwardByLabel for
// who has the frame after it.
func (s *Switch) ForwardByPeer(f frame.Frame, peerIP netip.Addr) error {
	// Get link by switch label.
	link := s.instance.Peering().GetLink(peerIP)
	if link == nil {
		return errors.New("next hop unavailable")
	}

	return s.forwardToLink(f, link)
}

func (s *Switch) forwardToLink(f frame.Frame, link peering.Link) error {
	// Decrease and check TTL.
	f.ReduceTTL(1)
	if f.TTL() == 0 {
		return errors.New("TTL expired")
	}

	// Add flow control flag.
	if recvLink := f.RecvLink(); recvLink != nil {
		f.SetFlowFlag(recvLink.FlowControlIndicator())
	}

	// Forward message.
	if f.MessageType().IsPriority() {
		return link.SendPriority(f)
	}
	return link.Send(f)
}
