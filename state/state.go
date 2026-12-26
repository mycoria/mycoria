package state

import (
	"errors"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/mgr"
	"github.com/mycoria/mycoria/storage"
)

// State manages and stores states.
type State struct {
	mgr *mgr.Manager

	storage storage.Storage

	// routers is the router table; see AddRouter and makeRoom.
	routers     map[netip.Addr]*Session
	routersLock sync.Mutex
	// limit is how many routers the table holds, except those admitted past
	// it: the config's network size outside tests.
	limit int
	// pinned holds the routers that the config names, and peers the current
	// peers; see pinnedRouters. formerPeers holds the former peer of each
	// network that State.LinkDown holds. They are guarded by routersLock.
	pinned      map[netip.Addr]struct{}
	peers       map[netip.Addr]struct{}
	formerPeers map[netip.Prefix]netip.Addr
	// fullUntil is until when makeRoom refuses newcomers without scanning
	// the table; see makeRoom.
	fullUntil time.Time

	// started is when the router started; see floor.
	started time.Time
	// sinceStart returns how long before now the router started:
	// now.Sub(started), which Go measures with the monotonic clock when both
	// times come from time.Now. Tests replace it to step the clock.
	sinceStart func(now time.Time) time.Duration

	clockSkew *clockSkew

	instance instance
}

// instance is an interface subset of inst.Ance.
type instance interface {
	Identity() *m.Address
	Config() *config.Config
}

// New returns a new state manager, with the routers that the storage keeps.
// The router table keeps no latest times of signed frames across restarts,
// which is a known limit: a router that restarted accepts once more each
// signed frame that is dated after its start and still within maxTimeSkew of
// its clock. Only the frames of routers whose clocks are ahead of this
// router's can be such frames. The frames of routers whose clocks lag this
// router's by d are refused for d after the start.
func New(instance instance, store storage.Storage) *State {
	// Fallback to memory storage.
	if store == nil {
		store = storage.NewMemStorage()
	}

	cfg := instance.Config()
	started := cfg.Started()
	state := &State{
		mgr:     mgr.New("state"),
		storage: store,

		routers:     make(map[netip.Addr]*Session),
		limit:       cfg.NetworkSize(),
		pinned:      newPins(cfg),
		peers:       make(map[netip.Addr]struct{}),
		formerPeers: make(map[netip.Prefix]netip.Addr),

		started:    started,
		sinceStart: func(now time.Time) time.Duration { return now.Sub(started) },

		clockSkew: newClockSkew(),
		instance:  instance,
	}
	state.load(store.LoadRouters())
	return state
}

// Manager returns the module's manager.
func (state *State) Manager() *mgr.Manager {
	return state.mgr
}

// Start starts brings the device online and starts workers.
func (state *State) Start() error {
	state.mgr.Go("router table cleaner", state.cleanerWorker)
	return nil
}

// Stop stops the workers and hands the routers to the storage, which stops
// after the state.
func (state *State) Stop() error {
	// Notify workers.
	state.mgr.Cancel()
	// Wait for all workers.
	state.mgr.WaitForWorkers(10 * time.Second)

	state.save()
	return nil
}

// QueryRouters runs the query on the routers of the router table.
func (state *State) QueryRouters(q *storage.RouterQuery) error {
	for _, router := range state.storedRouters() {
		q.Add(router)
	}
	return nil
}

// offlineTime is how long after its last announcement a router that said that
// it goes offline is left out of the nearest routers. It is longer than the time
// between two announcements, 5 minutes, so that a router that stays offline is
// left out at first, and short, as a router that restarted may have no link to
// announce itself on before another router dials it.
const offlineTime = 15 * time.Minute

// QueryNearestRouters returns up to max routers of the router table that this
// router can dial, those nearest to the given IP first: they announced
// addresses, are in its universe, and are not offline; see offlineTime.
func (state *State) QueryNearestRouters(ip netip.Addr, max int) ([]*storage.StoredRouter, error) {
	q := storage.NewRouterQuery(
		func(a *storage.StoredRouter) bool {
			return (!a.Offline || time.Since(a.UpdatedAt) >= offlineTime) &&
				a.PublicInfo != nil &&
				len(a.PublicInfo.IANA) > 0 &&
				len(a.PublicInfo.Listeners) > 0 &&
				a.Universe == state.instance.Config().Router.Universe
		},
		func(a, b *storage.StoredRouter) int {
			aDist := m.IPDistance(ip, a.Address.IP)
			bDist := m.IPDistance(ip, b.Address.IP)
			return aDist.Compare(bDist)
		},
		max,
	)
	err := state.QueryRouters(q)
	if err != nil {
		return nil, err
	}
	return q.Result(), nil
}

// AddPublicRouterInfo sets the public router info of the router with the
// given IP. It fails if the router has no entry in the router table.
func (state *State) AddPublicRouterInfo(id netip.Addr, info *m.RouterInfo) error {
	session := state.GetSession(id)
	if session == nil {
		return errors.New("router unknown")
	}

	session.lock.Lock()
	firstInfo := session.info == nil
	session.info = info
	session.universe = state.instance.Config().Router.Universe
	session.updatedAt = time.Now()
	session.offline = false
	session.lock.Unlock()

	if state.mgr != nil {
		if firstInfo {
			state.mgr.Info(
				"router info added",
				"router", id,
			)
		} else {
			state.mgr.Debug(
				"router info updated",
				"router", id,
			)
		}
	}
	return nil
}

// MarkRouterOffline marks that the router has announced it is going offline.
// It fails if the router has no entry in the router table.
func (state *State) MarkRouterOffline(id netip.Addr) error {
	session := state.GetSession(id)
	if session == nil {
		return errors.New("router unknown")
	}

	session.lock.Lock()
	session.offline = true
	session.lock.Unlock()

	state.mgr.Debug(
		"router going offline",
		"router", id,
	)
	return nil
}

// SetEncryptionSession sets the encryption session of the router with the
// given IP; see Session.SetEncryptionSession. It fails if the router has no
// entry in the router table.
func (state *State) SetEncryptionSession(ip netip.Addr, encSession *EncryptionSession) error {
	session := state.GetSession(ip)
	if session == nil {
		return errors.New("router unknown")
	}
	session.SetEncryptionSession(encSession)
	return nil
}

// LinkUp records that a link to the given peer is up: the peer is pinned
// while it lasts. It is safe for concurrent use.
func (state *State) LinkUp(peer netip.Addr) {
	state.routersLock.Lock()
	defer state.routersLock.Unlock()

	state.peers[peer] = struct{}{}
}

// LinkDown records that the link to the given peer is down: the peer is no
// longer pinned, but held for keepFormerPeer, as a router to connect to
// again. Of the peers whose links came from one network, the remote address
// of the link as a prefix, such as an IPv4 address or an IPv6 /48, only the
// latest is held so: else a host that peers with one new identity after
// another, as the setup limits allow once a second, and hangs up could fill
// the table with routers held for a week, which newcomers cannot evict. The
// network is to be one that a host cannot have many of, so that it cannot
// take a new one for each setup. The peer of a link without a network, as
// of a pipe, is held all the same. It is safe for concurrent use.
func (state *State) LinkDown(peer netip.Addr, network netip.Prefix) {
	state.routersLock.Lock()
	defer state.routersLock.Unlock()

	delete(state.peers, peer)
	session := state.routers[peer]
	if session == nil {
		return
	}
	state.forgetFormerPeer(session)
	if network.IsValid() {
		if former := state.routers[state.formerPeers[network]]; former != nil {
			former.formerUntil.Store(0)
			state.forgetFormerPeer(former)
		}
		state.formerPeers[network] = peer
		session.formerNetwork = network
	}
	raiseUnixNano(&session.formerUntil, time.Now().Add(keepFormerPeer))
}

// RoutersWithAckDue returns the routers whose keys are due an ack at now; see
// EncryptionSession.AckDue. It is safe for concurrent use.
func (state *State) RoutersWithAckDue(now time.Time) []netip.Addr {
	state.routersLock.Lock()
	sessions := slices.Collect(maps.Values(state.routers))
	state.routersLock.Unlock()

	due := make([]netip.Addr, 0, 8)
	for _, s := range sessions {
		if s.currentEncryption().AckDue(now) {
			due = append(due, s.id)
		}
	}
	return due
}

// forgetFormerPeer removes the router of the session as the former peer of
// its network, if it is that. state.routersLock must be held.
func (state *State) forgetFormerPeer(s *Session) {
	if s.formerNetwork.IsValid() && state.formerPeers[s.formerNetwork] == s.id {
		delete(state.formerPeers, s.formerNetwork)
	}
	s.formerNetwork = netip.Prefix{}
}

// ReplayInfo is what the router table holds for a router's replay check and
// holds, for diagnostics.
type ReplayInfo struct {
	// Known is whether the router has an entry; Latest and KeepUntil are zero
	// if not.
	Known bool
	// Latest is the latest sequence time accepted from the router.
	Latest time.Time
	// KeepUntil is until when the router's holds keep it at least.
	KeepUntil time.Time
	// Pinned is whether the router is never evicted, and admitted also when
	// the table is full.
	Pinned bool
}

// ReplayInfo returns what the router table holds for the given router. It is
// safe for concurrent use.
func (state *State) ReplayInfo(ip netip.Addr) ReplayInfo {
	state.routersLock.Lock()
	_, pinned := state.pinnedRouters()[ip]
	session := state.routers[ip]
	state.routersLock.Unlock()

	info := ReplayInfo{Pinned: pinned}
	if session != nil {
		session.lock.Lock()
		info.Latest = session.latest
		session.lock.Unlock()
		info.Known = true
		info.KeepUntil = session.keptUntil()
	}
	return info
}

// GetSession returns the session of the given router, its entry in the
// router table, or nil if it has none; see AddRouter. It is safe for
// concurrent use.
func (state *State) GetSession(ip netip.Addr) *Session {
	state.routersLock.Lock()
	defer state.routersLock.Unlock()

	return state.routers[ip]
}
