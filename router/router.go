package router

import (
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mycoria/mycoria/api/httpapi"
	"github.com/mycoria/mycoria/api/netstack"
	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/frame"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/mgr"
	"github.com/mycoria/mycoria/peering"
	"github.com/mycoria/mycoria/state"
	"github.com/mycoria/mycoria/switchr"
	"github.com/mycoria/mycoria/tun"
)

// Router is the primary handler for frames.
type Router struct {
	mgr *mgr.Manager

	routerConfig  Config
	input         chan frame.Frame
	handleTraffic atomic.Bool

	table *m.RoutingTable

	pingHandlers     map[string]PingHandler
	pingHandlersLock sync.RWMutex

	connStates map[connStateKey]*connStateEntry
	// connStatesByRemote holds the entries of connStates by remote router,
	// so that the checks that every outbound packet and every error ping
	// run look only at that router's entries.
	connStatesByRemote map[netip.Addr]map[connStateKey]*connStateEntry
	// openableConnStates is how many entries of connStates are openable; see
	// maxOpenableConnStates. connStatesLock guards the three.
	openableConnStates int
	connStatesLock     sync.RWMutex
	// deniedConns holds the recent inbound connections that the policy
	// denied, which get no entry in connStates.
	deniedConns deniedConns
	// openedDashboards holds the dashboards of other routers that the programs
	// on this device opened.
	openedDashboards openedDashboards

	HelloPing      *HelloPingHandler
	PingPong       *PingPongHandler
	ErrorPing      *ErrorPingHandler
	AnnouncePing   *AnnouncePingHandler
	DisconnectPing *DisconnectPingHandler
	AckPing        *AckPingHandler

	instance instance
}

// instance is an interface subset of inst.Ance.
type instance interface {
	Version() string
	Config() *config.Config
	Identity() *m.Address
	FrameBuilder() *frame.Builder

	State() *state.State
	NetStack() *netstack.NetStack
	DashboardStack() *netstack.NetStack
	API() *httpapi.API

	TunDevice() *tun.Device
	Switch() *switchr.Switch
	Peering() *peering.Peering
}

// inputQueueSize is how many frames can wait for a router worker. The switch
// drops a frame that the input does not take at once, so that a busy router
// does not hold up the frames that it forwards for others. Without a queue, it
// would drop every frame that comes while no worker is waiting for one, which
// on few CPUs also happens while they are mostly idle.
//
// The size is a compromise. A longer queue hardly makes a router faster, but
// drops fewer small packets when the router is at its limit. However, pings
// and key exchanges wait in the same queue as traffic. A known limit: a peer
// can fill it with announcements that take a worker 16 ms and more each, for
// the post-quantum signatures of up to maxAnnounceHops routers and one of this
// router for each link that it forwards them on. The other frames then wait
// for seconds, and on slow CPUs or with many links for longer than
// helloTimeout, so that hellos fail until the queue drains. With frames of
// frame.MaxFrameSize, the queue holds about 130 MB, as much as the queues for
// regular frames of two links can.
const inputQueueSize = 512

// Config configures the router.
type Config struct {
	Table m.RoutingTableConfig
}

// New returns a new router.
func New(instance instance, routerConfig Config) (*Router, error) {
	// Setup routing table.
	// Get router IP and default prefix.
	routerIP := instance.Identity().IP
	routerPrefix := netip.PrefixFrom(routerIP, m.RegionPrefixBits)
	// Make prefix more precise by looking up the country marker.
	marker, err := m.LookupCountryMarker(routerIP)
	if err == nil {
		routerPrefix = marker.Prefix
	}
	if !routerPrefix.Contains(routerIP) {
		return nil, errors.New("internal error: failed to derive router IP prefix")
	}
	// Create routing table.
	tbl := m.NewRoutingTable(m.RoutingTableConfig{
		RoutablePrefixes: m.GetRoutablePrefixesFor(routerIP, routerPrefix),
		RouterIP:         routerIP,
	})

	// Create router.
	r := &Router{
		mgr:                mgr.New("router"),
		routerConfig:       routerConfig,
		input:              make(chan frame.Frame, inputQueueSize),
		table:              tbl,
		pingHandlers:       make(map[string]PingHandler),
		connStates:         make(map[connStateKey]*connStateEntry),
		connStatesByRemote: make(map[netip.Addr]map[connStateKey]*connStateEntry),
		instance:           instance,
	}
	if r.instance.Config().System.DisableTun {
		r.handleTraffic.Store(false)
	} else {
		r.handleTraffic.Store(true)
	}

	// Set and register ping handlers.
	r.HelloPing = NewHelloPingHandler(r)
	if err := r.RegisterPingHandler(r.HelloPing); err != nil {
		return nil, err
	}
	r.PingPong = NewPingPongHandler(r)
	if err := r.RegisterPingHandler(r.PingPong); err != nil {
		return nil, err
	}
	r.ErrorPing = NewErrorPingHandler(r)
	if err := r.RegisterPingHandler(r.ErrorPing); err != nil {
		return nil, err
	}
	r.AnnouncePing = NewAnnouncePingHandler(r)
	if err := r.RegisterPingHandler(r.AnnouncePing); err != nil {
		return nil, err
	}
	r.DisconnectPing = NewDisconnectPingHandler(r)
	if err := r.RegisterPingHandler(r.DisconnectPing); err != nil {
		return nil, err
	}
	r.AckPing = NewAckPingHandler(r)
	err = r.RegisterPingHandler(r.AckPing)
	if err != nil {
		return nil, err
	}

	return r, nil
}

// Manager returns the module's manager.
func (r *Router) Manager() *mgr.Manager {
	return r.mgr
}

// Start starts the router.
func (r *Router) Start() error {
	r.mgr.Go("announce router", r.announceWorker)
	r.mgr.Go("accounce disconnects", r.disconnectWorker)
	r.mgr.Go("keep-alive peers", r.keepAliveWorker)
	r.mgr.Go("send acks", r.AckPing.worker)

	r.mgr.Go("clean conn states", r.cleanConnStatesWorker)
	r.mgr.Go("clean ping handlers", r.cleanPingHandlersWorker)
	r.mgr.Go("clean routing table", r.cleanRoutingTableWorker)

	if r.instance.DashboardStack() != nil {
		// Only one worker, so that the packets of a connection keep their order.
		r.mgr.Go("dashboard handler", r.handleDashboardStack)
	}

	for i := 0; i < runtime.NumCPU(); i++ {
		r.mgr.Go("router", r.frameHandler)

		if !r.instance.Config().System.DisableTun {
			r.mgr.Go("tun handler", r.handleTun)
		}
	}

	return nil
}

// Stop stops the router.
func (r *Router) Stop() error {
	// Disable traffic handling.
	r.handleTraffic.Store(false)

	// Send disconnect message to tell others we are going offline.
	if err := r.DisconnectPing.Send(true, nil); err != nil {
		r.mgr.Warn(
			"failed to send disconnect ping",
			"err", err,
		)
	}

	// Wait for 100ms for disconnect ping to be sent.
	// TODO: Can we improve this?
	time.Sleep(100 * time.Millisecond)

	return nil
}

// Input returns the router input channel, which holds up to inputQueueSize
// frames that wait for a worker. Send to it without blocking, and return the
// frame to the pool if it is full.
func (r *Router) Input() chan frame.Frame {
	return r.input
}

// Table returns the routing table.
func (r *Router) Table() *m.RoutingTable {
	return r.table
}

func (r *Router) frameHandler(w *mgr.WorkerCtx) error {
	for {
		select {
		case f := <-r.input:
			r.handleFrameOrDrop(w, f)
		case <-w.Done():
			return nil
		}
	}
}

// handleFrameOrDrop handles the frame, and returns it to the pool if that
// fails: handlers return a frame to the pool themselves only when they handle
// it without an error.
func (r *Router) handleFrameOrDrop(w *mgr.WorkerCtx, f frame.Frame) {
	err := r.handleFrame(w, f)
	if err != nil {
		w.Debug(
			"failed to handle frame",
			"router", f.SrcIP(),
			"dst", f.DstIP(),
			"msgtype", f.MessageType(),
			"err", err,
		)
		f.ReturnToPool()
	}
}

func (r *Router) handleFrame(w *mgr.WorkerCtx, f frame.Frame) error {
	switch {
	case f.DstIP() == r.instance.Identity().IP:
		// If the frame is destined to us, handle as incoming frame.
		return r.handleIncomingFrame(w, f)

	case f.MessageType() == frame.RouterHopPingDeprecated:
		fallthrough
	case f.MessageType() == frame.RouterHopPing:
		// If the frame is a hop ping, handle as incoming frame.
		return r.handleIncomingFrame(w, f)

	case f.MessageType() == frame.RouterPing && f.DstIP() == m.RouterAddress:
		// If the frame is a ping to all routers, handle as incoming frame.
		return r.handleIncomingFrame(w, f)

	default:
		// Otherwise, handle as unsolicited frame.
		return r.handleUnsolicitedFrame(f)
	}
}

func (r *Router) handleIncomingFrame(w *mgr.WorkerCtx, f frame.Frame) error {
	switch f.MessageType() {
	case frame.RouterPing, frame.RouterCtrl, frame.RouterHopPing, frame.RouterHopPingDeprecated:
		return r.handlePing(w, f)

	case frame.NetworkTraffic:
		return r.handleIncomingTraffic(w, f)

	case frame.SessionCtrl:
		return errors.New("not yet supported")

	case frame.SessionData:
		return errors.New("not yet supported")

	default:
		return fmt.Errorf("unknown message type: %d", f.MessageType())
	}
}

// handleUnsolicitedFrame relays the frame, which is for another router, if
// this router relays between its source and its destination. It answers a
// frame that it refuses, or that would loop, with an "unreachable" error, so
// that the sender does not wait for its timeout.
func (r *Router) handleUnsolicitedFrame(f frame.Frame) error {
	err := ErrNotRelayed
	if r.instance.Config().RelaysBetween(f.SrcIP(), f.DstIP()) {
		err = r.RouteFrame(f)
	}
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrWouldLoop), errors.Is(err, ErrNotRelayed):
		err = r.ErrorPing.SendUnreachable(f.SrcIP(), f.DstIP())
		if err != nil {
			return fmt.Errorf("send unreachable ping: %w", err)
		}
		// A handler that returns nil is done with the frame.
		f.ReturnToPool()
		return nil
	default:
		return err
	}
}
