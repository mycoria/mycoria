package state

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/mycoria/crop"
	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/mgr"
	"github.com/mycoria/mycoria/storage"
)

// The router table holds a Session for each router that this router knows,
// at most the config's network size of them, except those admitted past it;
// see AddRouter. Each event below holds a router for a time: it is kept at
// least until then, also when the table is full. When a new router needs its
// place, the routers whose holds all ran out are evicted, those whose holds
// ran out first before others; see makeRoom. More important state holds a
// router longer, and so it is evicted later. The routers that the config
// names, the peers and the routers that a domain mapping names are pinned:
// they are never evicted.
//
// A signed frame holds a router until a replay of it would be refused as too
// old; see Session.checkSignedTime. That also covers the route that an
// announcement adds, which expires ten minutes after it, unless its sender
// sets a later expiry.
const (
	// keepFormerPeer holds a router after its link went down, as a router to
	// connect to again.
	keepFormerPeer = 7 * 24 * time.Hour
	// keepOpenedHere holds a router after a packet of a connection that this
	// router opened to it: the local user chose to talk to it.
	keepOpenedHere = 7 * 24 * time.Hour
	// keepOpenedThere holds a router after a packet of a connection that it
	// opened, and that the policy allowed.
	keepOpenedThere = time.Hour
	// keepKeys holds a router after its keys were set up, or sealed or
	// opened a frame. The keys are dropped after as long without use; see
	// dropIdleKeys.
	keepKeys = time.Hour
)

// ErrTableFull is returned by AddRouter when the router table holds its limit
// of routers and none of them may be evicted.
var ErrTableFull = errors.New("router table is full")

// ErrIdentityNotAccepted is returned for a router whose identity is of a
// suite that the config does not accept (router.identity_suites), by AddRouter
// and by the checks that refuse such a router before verifying it; see
// IdentityNotAccepted.
var ErrIdentityNotAccepted = errors.New("identity of a suite that is not accepted")

// IdentityNotAccepted returns ErrIdentityNotAccepted for an identity of the
// key pair type t, which comes from another node. It names t only if crop
// knows the type: an unknown one may be any string, as long as the message
// that carries it, and would go into logs and into the refusal that the node
// gets.
func IdentityNotAccepted(t crop.KeyPairType) error {
	// crop.KeyPairType.IsValid reports whether crop knows the type name.
	if !t.IsValid() {
		return fmt.Errorf("%w: unknown key pair type", ErrIdentityNotAccepted)
	}
	return fmt.Errorf("%w: %s", ErrIdentityNotAccepted, t)
}

// ErrRouterEvicted is returned for a signed frame that is checked on a
// router's entry after it was evicted from the router table; see
// Session.evict.
var ErrRouterEvicted = errors.New("router was evicted from the router table")

// newPins returns the routers that cfg names: friends, the IPs of resolve
// mappings and the IPs in services' "for" lists.
func newPins(cfg *config.Config) map[netip.Addr]struct{} {
	pinned := make(map[netip.Addr]struct{})
	for _, friend := range cfg.Friends {
		pinned[friend.IP] = struct{}{}
	}
	for _, ip := range cfg.Resolve {
		pinned[ip] = struct{}{}
	}
	for _, service := range cfg.Services {
		for _, ip := range service.For {
			pinned[ip] = struct{}{}
		}
	}
	return pinned
}

// AddRouter adds the router with the given address to the router table, if
// it has no entry yet. The address must be verified, and so must the
// signature of the input that brings the router, with the address's key, so
// that input that any node can make up from a router's public address adds
// no router, and the input's signed time, if it has one, with
// CheckNewRouterTime, so that a replay of old input does not either. When
// the table holds its limit of routers, the router is added only if routers
// whose holds ran out, or that only a replay hold keeps, are evicted for it,
// see makeRoom, or if it is pinned or
// pastLimit is set: for the peer of a handshake on a connection that this
// router opened, and for a router that answers a hello that this router sent.
// It returns ErrTableFull if not. It refuses a router whose identity is of a
// suite that router.identity_suites leaves out, with ErrIdentityNotAccepted.
// It is safe for concurrent use.
func (state *State) AddRouter(address *m.PublicAddress, pastLimit bool) error {
	if !state.instance.Config().AcceptsIdentity(address.Type) {
		return IdentityNotAccepted(address.Type)
	}
	now := time.Now()

	state.routersLock.Lock()
	defer state.routersLock.Unlock()

	if state.routers[address.IP] != nil {
		return nil
	}
	if len(state.routers) >= state.limit && !pastLimit {
		pinned := state.pinnedRouters()
		if _, ok := pinned[address.IP]; !ok && !state.makeRoom(now, pinned, 1) {
			return ErrTableFull
		}
	}

	s := &Session{
		id:        address.IP,
		address:   address,
		universe:  state.instance.Config().Router.Universe,
		createdAt: now,
		updatedAt: now,
		state:     state,
	}
	// Hold the router until now, so that a full table evicts the routers
	// whose holds ran out earlier before it.
	s.hold(now)
	state.routers[address.IP] = s
	if state.mgr != nil {
		state.mgr.Info(
			"new router",
			"router", address.IP,
		)
	}
	return nil
}

// makeRoom evicts routers until the table holds at most its limit minus free
// routers, and returns whether it does. It evicts only routers whose holds ran
// out, those whose holds ran out first before others, and never pinned ones.
// For a newcomer, it also evicts routers that only the replay hold of a
// signed frame keeps, once there are no others: else anyone with many
// identities could fill every router's table with one signed frame each,
// dated up to maxTimeSkew ahead, and keep newcomers out network-wide. It
// evicts those that entered the table last before others, so that a flood
// of newcomers evicts mostly its own entries, and routers that were there
// before keep their latest times. A known limit: the signed frames of an
// evicted router, one that entered during such a flood or among the newest
// when it began, may be replayed within maxTimeSkew of their time, also more
// than once, as the router enters again as the newest; a replay may undo
// newer state, as a replayed "going down" ping marks the router offline.
// Another: routers that set up keys with a hello hold their entries for
// keepKeys, which a newcomer does not cut, so that one who makes key
// exchanges from many identities can still fill a table.
// When it evicts for a newcomer, it evicts a hundredth of the limit more, so
// that a flood of newcomers does not scan the table for each; and when it
// finds too few to evict, it refuses newcomers at once until the next hold
// that it would cut runs out. A router that loses its pin, as when its domain
// mapping is deleted, may wait until then. state.routersLock must be held.
func (state *State) makeRoom(now time.Time, pinned map[netip.Addr]struct{}, free int) bool {
	excess := len(state.routers) - (state.limit - free)
	if excess <= 0 {
		return true
	}
	if free > 0 && now.Before(state.fullUntil) {
		return false
	}

	type candidate struct {
		ip        netip.Addr
		keepUntil time.Time
		createdAt time.Time
	}
	var (
		evictable, replayHeld []candidate
		nextFree              time.Time
	)
	cutReplayHolds := free > 0
	// keptUntil returns until when the holds that makeRoom respects keep the
	// router.
	keptUntil := func(s *Session) time.Time {
		if cutReplayHolds {
			return s.firmlyKeptUntil()
		}
		return s.keptUntil()
	}
	for ip, s := range state.routers {
		if _, ok := pinned[ip]; ok {
			continue
		}
		if until := keptUntil(s); until.After(now) {
			if nextFree.IsZero() || until.Before(nextFree) {
				nextFree = until
			}
			continue
		}
		keepUntil := s.keptUntil()
		if keepUntil.After(now) {
			replayHeld = append(replayHeld, candidate{ip: ip, createdAt: s.createdAt})
			continue
		}
		evictable = append(evictable, candidate{ip: ip, keepUntil: keepUntil})
	}

	slices.SortFunc(evictable, func(a, b candidate) int {
		return a.keepUntil.Compare(b.keepUntil)
	})
	slices.SortFunc(replayHeld, func(a, b candidate) int {
		return b.createdAt.Compare(a.createdAt)
	})
	evictable = append(evictable, replayHeld...)
	evict := excess
	if free > 0 {
		evict += state.limit / 100
	}
	evicted := 0
	for _, c := range evictable {
		if evicted == evict {
			break
		}
		// Check the hold again: a frame may have raised it since.
		s := state.routers[c.ip]
		if !s.evict(now, cutReplayHolds) {
			if until := keptUntil(s); nextFree.IsZero() || until.Before(nextFree) {
				nextFree = until
			}
			continue
		}
		delete(state.routers, c.ip)
		state.forgetFormerPeer(s)
		evicted++
	}
	if evicted >= excess {
		return true
	}

	// Pinned routers only: look again in a minute, as a pin may end.
	if nextFree.IsZero() {
		nextFree = now.Add(time.Minute)
	}
	state.fullUntil = nextFree
	return false
}

// pinnedRouters returns the routers that are never evicted: those that the
// config names, the peers and the routers that a domain mapping names.
// state.routersLock must be held.
func (state *State) pinnedRouters() map[netip.Addr]struct{} {
	pinned := maps.Clone(state.pinned)
	maps.Copy(pinned, state.peers)
	mappings, err := state.storage.QueryMappings("")
	if err != nil {
		state.mgr.Warn(
			"failed to read domain mappings to pin their routers",
			"err", err,
		)
	}
	for _, mapping := range mappings {
		pinned[mapping.Router] = struct{}{}
	}
	return pinned
}

// clean drops the keys that were not used for keepKeys, and evicts routers
// whose holds ran out while the table holds more than its limit, as it may
// after routers were admitted past it.
func (state *State) clean(now time.Time) {
	state.routersLock.Lock()
	if len(state.routers) > state.limit {
		state.makeRoom(now, state.pinnedRouters(), 0)
	}
	sessions := slices.Collect(maps.Values(state.routers))
	state.routersLock.Unlock()

	for _, s := range sessions {
		s.dropIdleKeys(now)
	}
}

func (state *State) cleanerWorker(w *mgr.WorkerCtx) error {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-w.Done():
			return nil
		case <-ticker.C:
			state.clean(time.Now())
		}
	}
}

// load adds the stored routers to the table, with their holds: at most its
// limit, those held longest first. It leaves out routers whose identity the
// config no longer accepts, and routers whose IP does not derive from their
// key, as in a corrupted or changed state file: the table would check that
// router's frames, pings and peering requests against another key, and keep
// out the real router until the entry is evicted.
func (state *State) load(stored []*storage.StoredRouter) {
	cfg := state.instance.Config()
	stored = slices.DeleteFunc(stored, func(r *storage.StoredRouter) bool {
		return r == nil || r.Address == nil || !r.Address.IP.IsValid() ||
			!cfg.AcceptsIdentity(r.Address.Type) || r.Address.VerifyAddress() != nil
	})
	slices.SortFunc(stored, func(a, b *storage.StoredRouter) int {
		return b.KeepUntil.Compare(a.KeepUntil)
	})

	state.routersLock.Lock()
	defer state.routersLock.Unlock()

	for _, r := range stored[:min(len(stored), state.limit)] {
		s := &Session{
			id:        r.Address.IP,
			address:   r.Address,
			info:      r.PublicInfo,
			universe:  r.Universe,
			offline:   r.Offline,
			createdAt: r.CreatedAt,
			updatedAt: r.UpdatedAt,
			state:     state,
		}
		if !r.KeepUntil.IsZero() {
			s.hold(r.KeepUntil)
		}
		state.routers[s.id] = s
	}
}

// save stores the routers of the table, with their holds: at most its limit,
// those held longest first. Keys and replay state are not stored.
func (state *State) save() {
	stored := state.storedRouters()
	slices.SortFunc(stored, func(a, b *storage.StoredRouter) int {
		return b.KeepUntil.Compare(a.KeepUntil)
	})
	state.storage.SaveRouters(stored[:min(len(stored), state.limit)])
}

// storedRouters returns every router of the table as the storage keeps it.
func (state *State) storedRouters() []*storage.StoredRouter {
	state.routersLock.Lock()
	sessions := slices.Collect(maps.Values(state.routers))
	state.routersLock.Unlock()

	stored := make([]*storage.StoredRouter, 0, len(sessions))
	for _, s := range sessions {
		stored = append(stored, s.stored())
	}
	return stored
}
