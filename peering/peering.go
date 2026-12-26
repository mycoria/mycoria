package peering

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/frame"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/mgr"
	"github.com/mycoria/mycoria/state"
	"github.com/mycoria/mycoria/tun"
)

// defaultSetupTimeout bounds a link's setup; see handleSetupMessages.
const defaultSetupTimeout = 30 * time.Second

// minTriggerUptime is how long a link must have been up for its loss
// to trigger peering at once; see RemoveLink. Uptime counts from when the
// link's connection opened, handshake included.
const minTriggerUptime = 10 * time.Second

// Peering is a peering manager.
type Peering struct {
	mgr            *mgr.Manager
	instance       instance
	frameHandler   chan frame.Frame
	triggerPeering chan struct{}

	links        map[netip.Addr]Link
	linksByLabel map[m.SwitchLabel]Link
	handshakes   map[netip.Addr]struct{}  // Routers with a handshake in progress; see startHandshake.
	lost         map[netip.Addr]*lostLink // Links that this router dialled and lost; see redialLost.
	linksLock    sync.RWMutex

	// setupTimeout is defaultSetupTimeout, or shorter in tests.
	setupTimeout time.Duration
	// setups bounds the inbound link setups.
	setups *setupLimits

	listeners     map[string]Listener
	listenersLock sync.RWMutex

	protocols     map[string]Protocol
	protocolsLock sync.RWMutex

	// PeeringEvents reports each link that is listed, by AddLink, and each
	// listed link that is removed, by RemoveLink, in that order.
	PeeringEvents *mgr.EventMgr[*EventPeering]
}

// instance is an interface subset of inst.Ance.
type instance interface {
	Version() string
	Config() *config.Config
	Identity() *m.Address
	FrameBuilder() *frame.Builder

	State() *state.State

	TunDevice() *tun.Device
	RoutingTable() *m.RoutingTable
}

// New returns a new peering manager.
func New(instance instance, frameHandler chan frame.Frame) *Peering {
	p := &Peering{
		mgr:            mgr.New("peering"),
		instance:       instance,
		frameHandler:   frameHandler,
		triggerPeering: make(chan struct{}, 1),
		links:          make(map[netip.Addr]Link),
		linksByLabel:   make(map[m.SwitchLabel]Link),
		handshakes:     make(map[netip.Addr]struct{}),
		lost:           make(map[netip.Addr]*lostLink),
		setupTimeout:   defaultSetupTimeout,
		setups:         newSetupLimits(),
		listeners:      make(map[string]Listener),
		protocols:      make(map[string]Protocol),
	}
	p.PeeringEvents = mgr.NewEventMgr[*EventPeering]("peering", p.mgr)

	return p
}

// Manager returns the module's manager.
func (p *Peering) Manager() *mgr.Manager {
	return p.mgr
}

// Start starts the peering manager. It:
// - Starts configured listeners.
// - Connects to configured peers.
func (p *Peering) Start() error {
	p.mgr.Go("listen manager", p.listenMgr)
	p.mgr.Go("connect manager", p.connectMgr)

	return nil
}

// Stop stops all listeners and links.
func (p *Peering) Stop() error {
	p.mgr.Cancel()

	p.closeAllListeners()
	p.closeAllLinks()

	return nil
}

// LinkCnt returns the current amount of active peering links.
func (p *Peering) LinkCnt() int {
	p.linksLock.RLock()
	defer p.linksLock.RUnlock()

	return len(p.links)
}

// GetLink returns the link to the given peer, if available.
func (p *Peering) GetLink(ip netip.Addr) Link {
	p.linksLock.RLock()
	defer p.linksLock.RUnlock()

	return p.links[ip]
}

// GetLinkByLabel returns the link to the given peer by switch label, if available.
func (p *Peering) GetLinkByLabel(label m.SwitchLabel) Link {
	p.linksLock.RLock()
	defer p.linksLock.RUnlock()

	return p.linksByLabel[label]
}

// GetLinkByRemoteHost returns the link with the given peering host.
func (p *Peering) GetLinkByRemoteHost(peeringHost string) Link {
	p.linksLock.RLock()
	defer p.linksLock.RUnlock()

	for _, link := range p.links {
		if link.PeeringURL() != nil && link.PeeringURL().Domain == peeringHost {
			return link
		}
	}

	return nil
}

// GetLinks returns a list of all links.
func (p *Peering) GetLinks() []Link {
	p.linksLock.RLock()
	defer p.linksLock.RUnlock()

	list := make([]Link, 0, len(p.links))
	for _, link := range p.links {
		list = append(list, link)
	}

	// TODO: Sort by nearest.
	slices.SortFunc[[]Link, Link](list, func(a, b Link) int {
		return a.Peer().Compare(b.Peer())
	})

	return list
}

// AddLink adds the link to the peering list and assigns its switch label. It
// returns ErrAlreadyLinked, and leaves the listed link alone, if a link to the
// same peer is listed: a router keeps one link per peer. startHandshake
// already refuses a handshake with a listed peer, so this guards that rule
// rather than enforcing it. The lock that lists the link also covers the
// choice of its label, so that two links that are added at once cannot get the
// same one: the switch would send the frames for one to the other.
func (p *Peering) AddLink(link *LinkBase) error {
	p.linksLock.Lock()
	defer p.linksLock.Unlock()

	if p.links[link.Peer()] != nil {
		return ErrAlreadyLinked
	}
	label, err := p.freeSwitchLabel(link.Peer())
	if err != nil {
		return err
	}

	_, err = p.instance.RoutingTable().AddRoute(m.RoutingTableEntry{
		DstIP:   link.Peer(),
		NextHop: link.Peer(),
		Source:  m.RouteSourcePeer,
	})
	if err != nil {
		return fmt.Errorf("add link to routing table: %w", err)
	}

	link.switchLabel = label
	p.links[link.Peer()] = link
	p.linksByLabel[label] = link
	delete(p.lost, link.Peer())
	p.instance.State().LinkUp(link.Peer())
	p.PeeringEvents.Submit(&EventPeering{Peer: link.Peer(), State: EventStateUp})
	return nil
}

// freeSwitchLabel returns a switch label for a link to the peer that no listed
// link has: the one derived from the peer's IP, or else a random one. The
// caller holds linksLock, and lists the link before it releases it.
func (p *Peering) freeSwitchLabel(peer netip.Addr) (m.SwitchLabel, error) {
	// Derive label from address.
	label, ok := m.DeriveSwitchLabelFromIP(peer)
	if ok && label != 0 && p.linksByLabel[label] == nil {
		return label, nil
	}

	// Try 100 times to generate a random short label for routable addresses.
	if m.RoutingAddressPrefix.Contains(peer) {
		for range 100 {
			label, ok := m.GetRandomSwitchLabel(true)
			if ok && label != 0 && p.linksByLabel[label] == nil {
				return label, nil
			}
		}
	}

	// Then try 1000 time for a longer one.
	for range 1000 {
		label, ok := m.GetRandomSwitchLabel(false)
		if ok && label != 0 && p.linksByLabel[label] == nil {
			return label, nil
		}
	}

	return 0, errors.New("no suitable switch label found")
}

// HandshakeInProgress returns whether a peering handshake with the router is
// in progress; see startHandshake. From its step 2 on, the handshake sets up
// keys with the key exchange of the router's session, which nothing else
// should change until the handshake ends. It is safe for concurrent use, but
// its answer can change as soon as it returns: a handshake that starts right
// after it returned false can still meet what the caller does next.
func (p *Peering) HandshakeInProgress(router netip.Addr) bool {
	p.linksLock.RLock()
	defer p.linksLock.RUnlock()

	_, ok := p.handshakes[router]
	return ok
}

// startHandshake reserves the router for one handshake, until endHandshake
// releases it. Two handshakes with one router, as when two routers dial each
// other at the same time, would share the key exchange of the router's
// session and could end with session keys that differ between the two
// routers. startHandshake returns ErrHandshakeInProgress while another
// handshake with the router runs, and an error that wraps ErrAlreadyLinked
// and names the router while a link to it is listed. Call it only once the
// router has signed this connection's challenge, opposite this router, so
// that relaying the router's frames reserves it only for an attacker that one
// of the two routers dialled, which could relay a link between them as well.
// While a handshake that such an attacker stalls runs, until the setup
// deadline ends it, the two routers also ignore each other's hellos and "no
// encryption keys" errors, and send no such errors; see HandshakeInProgress.
func (p *Peering) startHandshake(router netip.Addr) error {
	p.linksLock.Lock()
	defer p.linksLock.Unlock()

	if p.links[router] != nil {
		return &alreadyLinkedError{router: router}
	}
	if _, ok := p.handshakes[router]; ok {
		return ErrHandshakeInProgress
	}
	p.handshakes[router] = struct{}{}
	return nil
}

// endHandshake releases the router that startHandshake reserved.
func (p *Peering) endHandshake(router netip.Addr) {
	p.linksLock.Lock()
	defer p.linksLock.Unlock()

	delete(p.handshakes, router)
}

// RemoveLink removes the link from the peering list, as it is lost.
// The link is not closed by this function!
func (p *Peering) RemoveLink(link Link) {
	p.removeLink(link, true)
}

// removeLink is RemoveLink, but this router dials a link that it had dialled
// again only if redial is set; see redialLost.
func (p *Peering) removeLink(link Link, redial bool) {
	p.linksLock.Lock()
	defer p.linksLock.Unlock()

	// Only the listed link removes its peer: a link that AddLink refused,
	// or whose setup failed after its peer was known, leaves the peer, its
	// route and its pin alone.
	if p.links[link.Peer()] == link {
		delete(p.links, link.Peer())
		delete(p.linksByLabel, link.SwitchLabel())
		p.instance.RoutingTable().RemoveNextHop(link.Peer())
		// The router table holds one former peer per source that the setup
		// limits count, so that a source cannot get a new network for each
		// setup.
		p.instance.State().LinkDown(link.Peer(), sourcePrefix(link.RemoteAddr()))
		p.PeeringEvents.Submit(&EventPeering{Peer: link.Peer(), State: EventStateDown})

		// Trigger peering if this router dialled the link, so that one that
		// was only interrupted is back before the other routers are told that
		// it is lost, or if it was the last one. The loss of another link that
		// a peer dialled triggers nothing, so that peers that come and go do
		// not make this router dial. Nor does that of a link that was up for
		// less than minTriggerUptime, or whose setup failed and which was
		// never listed: both are dialled again on the connect schedule, not at
		// once, so that a router that fails each handshake, or completes it
		// and closes the link, is not dialled in a tight loop.
		if link.Uptime() < minTriggerUptime || p.mgr.IsDone() {
			return
		}
		redial = redial && link.Outgoing()
		if redial {
			p.lost[link.Peer()] = &lostLink{url: link.PeeringURL(), at: time.Now()}
		}
		if redial || len(p.links) == 0 {
			p.TriggerPeering()
		}
	}
}

// CloseLink closes the link to the given peer, which this router does not dial
// again at once, unless it was the last link.
func (p *Peering) CloseLink(ip netip.Addr) {
	var link Link
	func() {
		p.linksLock.Lock()
		defer p.linksLock.Unlock()

		link = p.links[ip]
	}()

	if link != nil {
		// Remove the link first, as closing it removes it as a lost one.
		p.removeLink(link, false)
		link.Close(func() {
			p.mgr.Info(
				"closing link (by manager)",
				"peer", link.Peer(),
				"remote", link.RemoteAddr(),
			)
		})
	}
}

func (p *Peering) closeAllLinks() {
	for _, l := range p.copyLinksWithLocking() {
		link := l
		link.Close(func() {
			p.mgr.Info(
				"closing link (by manager)",
				"peer", link.Peer(),
				"remote", link.RemoteAddr(),
			)
		})
		p.RemoveLink(link)
	}
}

// IsStub returns whether the router is currently a dead end:
// It only has 1 peer or only lite peers.
func (p *Peering) IsStub() bool {
	p.linksLock.RLock()
	defer p.linksLock.RUnlock()

	// Check if there is only one peer.
	if len(p.links) <= 1 {
		return true
	}

	// Check if there are only lite peers.
	for _, link := range p.links {
		if !link.Lite() {
			return false
		}
	}
	return true
}

// GetListener returns the listener with the given ID.
func (p *Peering) GetListener(id string) Listener {
	p.listenersLock.Lock()
	defer p.listenersLock.Unlock()

	return p.listeners[id]
}

// AddListener adds the listener to the listener list.
func (p *Peering) AddListener(id string, listener Listener) {
	p.listenersLock.Lock()
	defer p.listenersLock.Unlock()

	p.listeners[id] = listener
}

// RemoveListener removes the listener from the listener list.
func (p *Peering) RemoveListener(id string) {
	p.listenersLock.Lock()
	defer p.listenersLock.Unlock()

	delete(p.listeners, id)
}

// CloseListener closes the listener with the given ID.
func (p *Peering) CloseListener(id string) {
	var ln Listener
	func() {
		p.listenersLock.Lock()
		defer p.listenersLock.Unlock()

		ln = p.listeners[id]
	}()

	if ln != nil {
		ln.Close(func() {
			p.mgr.Info(
				"closing listener (by manager)",
				"bind", ln.ID(),
			)
		})
		p.RemoveListener(id)
	}
}

func (p *Peering) closeAllListeners() {
	for id, l := range p.copyListenersWithLocking() {
		ln := l
		ln.Close(func() {
			p.mgr.Info(
				"closing listener (by manager)",
				"bind", ln.ID(),
			)
		})
		p.RemoveListener(id)
	}
}

func (p *Peering) copyLinksWithLocking() map[netip.Addr]Link {
	p.linksLock.RLock()
	defer p.linksLock.RUnlock()

	return maps.Clone[map[netip.Addr]Link, netip.Addr, Link](p.links)
}

func (p *Peering) copyListenersWithLocking() map[string]Listener {
	p.listenersLock.Lock()
	defer p.listenersLock.Unlock()

	return maps.Clone[map[string]Listener, string, Listener](p.listeners)
}
