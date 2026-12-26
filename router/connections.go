package router

import (
	"net/netip"
	"slices"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/mycoria/mycoria/mgr"
)

type connStateKey struct {
	localIP    netip.Addr
	remoteIP   netip.Addr
	protocol   uint8
	localPort  uint16
	remotePort uint16
}

type connStateEntry struct {
	firstSeen int64
	lastSeen  atomic.Int64

	inbound    bool
	shortLived bool
	// openable is whether the inbound policy lets the remote router open the
	// connection; see maxOpenableConnStates.
	openable bool
	status   atomic.Uint32
	notify   chan connStatus
	// unreachableAt is when the connection was marked as unreachable, in
	// Unix seconds; see currentStatus.
	unreachableAt atomic.Int64

	dataIn  atomic.Uint64
	dataOut atomic.Uint64
}

// openedHere is whether this router opened the connection: whether it sent
// its first packet, unless the inbound policy lets the other router open it,
// which then may well have, as when its first packet came while no new
// entries were kept, see maxOpenableConnStates, and its reply got a place freed
// since. A known limit: under a policy that lets other routers open a
// protocol without ports, such as the ICMPv6 service that `mycoria config
// generate` writes, the connections of that protocol that a local program
// opens never count as opened here.
func (e *connStateEntry) openedHere() bool {
	return !e.inbound && !e.openable
}

type connStatus uint32

// errorStatusTime is how recently another connection to the same router must
// have been seen for the status that an error ping set on it to carry over to
// a new connection, and how long an unreachable mark lasts; see currentStatus.
const errorStatusTime = 10 * time.Second

// maxOpenableConnStates is the most connections that the router keeps an entry
// for among those that the inbound policy lets other routers open, whichever
// router sent their first packet. A router with keys can open connections with
// ever new ports, and get the local system to answer each one, each of which
// would otherwise add an entry for up to ten minutes. While that many are
// kept, or maxConnStatesToOpen of the other router, the packets of a new such
// connection are decided by the policy one by one, which allows them in both
// directions on a service's port, the connection takes no error marks, and it
// counts as opened by the other router. The other connections, which only
// local programs open, always get an entry: without one, the packets that come
// back on them would be decided by the inbound policy, which denies them, so
// that a router that fills the entries could make this router deny the replies
// to its own connections.
const maxOpenableConnStates = 8192

// maxConnStatesToOpen is how many entries of connections with a router, also of
// those that local programs opened, the router may have for a new one that it
// may open to get an entry; see maxOpenableConnStates. Every packet to the
// router, such as a reply of a local service, and every error ping from it that
// denies or rejects a connection, goes through all of its entries under
// connStatesLock, so that a router with all of maxOpenableConnStates could make
// each cost tens of microseconds and hold up the packets of others.
const maxConnStatesToOpen = 256

const (
	connStatusUnknown connStatus = iota
	connStatusAllowed
	connStatusUnreachable // No route to dst.
	connStatusProhibited  // Denied locally.
	connStatusDenied      // Denied by the receiving router's policy.
	connStatusRejected    // Technical or operational issue.
)

// currentStatus returns the status of the connection. A connection that was
// marked as unreachable is allowed again errorStatusTime after the mark, so
// that a router that is reachable again is tried again. A router on the route
// that keeps sending "unreachable" errors keeps the connection cut off, as it
// could by dropping its frames; routers off the route cannot send them, see
// Router.onRouteTo.
func (e *connStateEntry) currentStatus(now time.Time) connStatus {
	status := connStatus(e.status.Load())
	if status == connStatusUnreachable && e.unreachableAt.Load() < now.Add(-errorStatusTime).Unix() {
		e.status.CompareAndSwap(uint32(connStatusUnreachable), uint32(connStatusAllowed))
		return connStatus(e.status.Load())
	}
	return status
}

// markUnreachable marks the connection as unreachable since at, if it is
// allowed or unreachable. A connection with another status keeps it: the
// mark expires to allowed, which must not lift a refusal.
func (e *connStateEntry) markUnreachable(at int64) bool {
	// Set the time first, so that a reader that sees the status sees it.
	e.unreachableAt.Store(at)
	return e.status.CompareAndSwap(uint32(connStatusAllowed), uint32(connStatusUnreachable)) ||
		connStatus(e.status.Load()) == connStatusUnreachable
}

func (r *Router) getConnState(key connStateKey) (*connStateEntry, bool) {
	r.connStatesLock.RLock()
	defer r.connStatesLock.RUnlock()

	state, ok := r.connStates[key]
	return state, ok
}

// setConnState saves the entry of the connection and returns true, unless it
// is a new openable one while maxOpenableConnStates openable entries are kept,
// or maxConnStatesToOpen entries of the same router.
func (r *Router) setConnState(key connStateKey, entry *connStateEntry) (saved bool) {
	r.connStatesLock.Lock()
	defer r.connStatesLock.Unlock()

	old, ok := r.connStates[key]
	switch {
	case ok && old.openable:
		r.openableConnStates--
	case !ok && entry.openable && (r.openableConnStates >= maxOpenableConnStates ||
		len(r.connStatesByRemote[key.remoteIP]) >= maxConnStatesToOpen):
		return false
	}
	r.connStates[key] = entry
	byKey := r.connStatesByRemote[key.remoteIP]
	if byKey == nil {
		byKey = make(map[connStateKey]*connStateEntry)
		r.connStatesByRemote[key.remoteIP] = byKey
	}
	byKey[key] = entry
	if entry.openable {
		r.openableConnStates++
	}
	return true
}

// removeConnState removes the entry of the connection. The caller holds
// connStatesLock for writing.
func (r *Router) removeConnState(key connStateKey, entry *connStateEntry) {
	delete(r.connStates, key)
	byKey := r.connStatesByRemote[key.remoteIP]
	delete(byKey, key)
	if len(byKey) == 0 {
		delete(r.connStatesByRemote, key.remoteIP)
	}
	if entry.openable {
		r.openableConnStates--
	}
}

// checkPolicy returns the status of the connection that the packet belongs to,
// deciding it by the policy for the first packet, a channel that reports when
// the status changes, nil for an inbound packet that the policy denies and one
// that never reports for a connection that gets no entry, and whether this
// router opened the connection. It keeps
// no entry for an inbound packet that the policy denies, only a record in the
// bounded deniedConns, so that a router cannot fill the entries with packets
// to ports without a service, and none for a new connection that the inbound
// policy lets the other router open while maxOpenableConnStates such entries
// are kept, or maxConnStatesToOpen entries of that router: their packets are
// decided one by one. A connection that the other router may open on a
// service's port is allowed in both directions, also under isolation, and no
// connection that the other router may open counts as opened here; see
// connStateEntry.openedHere. A packet that the inbound policy lets the other
// router send lifts a prohibition of its connection.
func (r *Router) checkPolicy(w *mgr.WorkerCtx, inbound bool, connKey connStateKey, dataLength int) (status connStatus, statusUpdate chan connStatus, openedHere bool) {
	// Check if we have seen this connection before.
	connState, ok := r.getConnState(connKey)
	if ok {
		// Update last seen.
		connState.lastSeen.Store(time.Now().Unix())
		// Update traffic stats.
		if inbound {
			connState.dataIn.Add(uint64(dataLength))
		} else {
			connState.dataOut.Add(uint64(dataLength))
		}
		// A packet that the inbound policy lets the other router send lifts
		// a prohibition that a local program's packet got under isolation,
		// as the connection would be allowed had this packet come first:
		// otherwise a local program's ping to a router that is not a friend
		// would make this router refuse that router's pings for as long as
		// they keep the entry. A known limit: a denial or rejection by the
		// other router is not lifted, so that a local program's ping that it
		// refused makes this router refuse its pings in turn, for as long as
		// packets in either direction keep the entry: ICMPv6 has no ports,
		// so that both have the same one.
		if inbound && connState.openable &&
			connState.status.CompareAndSwap(uint32(connStatusProhibited), uint32(connStatusAllowed)) {
			w.Debug(
				"prohibited connection allowed by incoming packet",
				"router", connKey.remoteIP,
				"protocol", connKey.protocol,
			)
		}
		// Return status and status update channel.
		return connState.currentStatus(time.Now()), connState.notify, connState.openedHere()
	}

	// If not, decide it by the policy. Keep no entry for an inbound packet
	// that the policy denies, see above, and build none: every packet of the
	// connection comes here. Log at Debug for the same reason, and record it
	// in the bounded list of denied connections instead.
	openable := r.instance.Config().CheckInboundTrafficPolicy(connKey.protocol, connKey.localPort, connKey.remoteIP)
	if inbound && !openable {
		r.deniedConns.record(connKey, dataLength, time.Now())
		w.Debug(
			"incoming connection denied",
			"router", connKey.remoteIP,
			"protocol", connKey.protocol,
			"port", connKey.localPort,
		)
		return connStatusDenied, nil, false
	}

	// Check if the protocol is short-lived.
	var shortLived bool
	switch connKey.protocol {
	case 1: // ICMP
		shortLived = true
	case 58: // ICMPv6
		shortLived = true
	}
	// Create state entry.
	connState = &connStateEntry{
		inbound:    inbound,
		shortLived: shortLived,
		openable:   openable,
		firstSeen:  time.Now().Unix(),
		notify:     make(chan connStatus),
	}
	// Update last seen.
	connState.lastSeen.Store(time.Now().Unix())
	// Update traffic stats.
	if inbound {
		connState.dataIn.Add(uint64(dataLength))
	} else {
		connState.dataOut.Add(uint64(dataLength))
	}

	if inbound {
		connState.status.Store(uint32(connStatusAllowed))
		w.Debug(
			"incoming connection allowed",
			"router", connKey.remoteIP,
			"protocol", connKey.protocol,
			"port", connKey.localPort,
		)
	} else {
		// Check outbound policy. A connection that the other router may open
		// on a service's port is allowed also under isolation, whichever
		// router sent its first packet: this router cannot tell when that
		// packet came while it kept no entry for the connection, and its
		// services must answer. Only a program bound to the port can send
		// from it. A protocol without ports, such as ICMPv6, any program can
		// send, so isolation decides it. Known limits: while
		// maxOpenableConnStates entries are kept, or maxConnStatesToOpen of
		// the router, this router then drops its
		// replies to such packets of routers that are not friends; and once
		// such a router sent such a packet that got an entry, or that lifted
		// the prohibition of one, local programs can send that protocol to it
		// for as long as packets keep the entry, in either direction.
		servicePort := connState.openable && connKey.localPort != 0
		if servicePort || r.outboundAllowedTo(connKey.remoteIP) {
			connState.status.Store(uint32(connStatusAllowed))
			w.Debug(
				"outgoing connection allowed",
				"router", connKey.remoteIP,
				"protocol", connKey.protocol,
				"port", connKey.remotePort,
			)
		} else {
			connState.status.Store(uint32(connStatusProhibited))
		}
	}

	// Save only once the connection is decided.
	saved := r.setConnState(connKey, connState)
	if connStatus(connState.status.Load()) == connStatusProhibited {
		// Log at Warn when the entry is saved, once per entry, and at Debug
		// otherwise: every packet of a connection without an entry comes
		// here, as the replies to another router's packets do while the
		// entries are full. Another router can cause a Warn line per entry,
		// as with any packet that the local system answers.
		log := w.Warn
		if !saved {
			log = w.Debug
		}
		log(
			"outgoing connection prohibited",
			"router", connKey.remoteIP,
			"protocol", connKey.protocol,
			"port", connKey.remotePort,
		)
	}
	return connStatus(connState.status.Load()), connState.notify, connState.openedHere()
}

func (r *Router) checkSimilarOutboundStatus(w *mgr.WorkerCtx, connKey connStateKey) (status connStatus) {
	connState, ok := r.getConnState(connKey)
	if !ok {
		return connStatusUnknown
	}

	r.connStatesLock.RLock()
	defer r.connStatesLock.RUnlock()

	now := time.Now()
	mustBeNewerThan := now.Add(-errorStatusTime).Unix()
stateSearch:
	for key, state := range r.connStatesByRemote[connKey.remoteIP] {
		switch {
		case state.inbound:
			// Skip inbound.
			// This is especially important as leftovers from a previous outgoing
			// connction may be recognized as an incoming connection after a restart.
		case key == connKey:
			// Skip own entry.
		case state.lastSeen.Load() < mustBeNewerThan:
		// Entry too old to take into account.
		case state.currentStatus(now) == connStatusUnreachable:
			// Router seems to be unreachable. Take over when it was marked, so
			// that the mark expires on both at once.
			if !connState.markUnreachable(state.unreachableAt.Load()) {
				break stateSearch
			}
			w.Debug(
				"outgoing connection auto-blocked due to unreachable router",
				"router", connKey.remoteIP,
				"protocol", connKey.protocol,
				"port", connKey.remoteIP,
			)
			break stateSearch

		case key.protocol == connKey.protocol &&
			key.remotePort == connKey.remotePort:
			// Router cannot handle connection.
			switch connStatus(state.status.Load()) { //nolint:exhaustive
			case connStatusDenied:
				connState.status.Store(uint32(connStatusDenied))
				w.Debug(
					"outgoing connection auto-denied due to recent similar connection",
					"router", connKey.remoteIP,
					"protocol", connKey.protocol,
					"port", connKey.remoteIP,
				)
				break stateSearch

			case connStatusRejected:
				connState.status.Store(uint32(connStatusRejected))
				w.Debug(
					"outgoing connection auto-rejected due to recent similar connection",
					"router", connKey.remoteIP,
					"protocol", connKey.protocol,
					"port", connKey.remoteIP,
				)
				break stateSearch
			}
		}
	}

	return connState.currentStatus(now)
}

func (r *Router) outboundAllowedTo(dst netip.Addr) bool {
	// Check if router is isolated.
	if !r.instance.Config().Router.Isolate {
		return true
	}

	// Check if dst is a friend.
	_, ok := r.instance.Config().FriendsByIP[dst]
	return ok
}

// markRouterUnreachable marks the connections to dst as unreachable, as an
// "unreachable" error reports, and notifies their waiting workers; see
// connStateEntry.markUnreachable for which connections take the mark.
func (r *Router) markRouterUnreachable(dst netip.Addr) {
	now := time.Now().Unix()

	r.connStatesLock.RLock()
	defer r.connStatesLock.RUnlock()

states:
	for _, entry := range r.connStatesByRemote[dst] {
		if entry.markUnreachable(now) {
			// Notify waiting workers.
			for {
				select {
				case entry.notify <- connStatusUnreachable:
				default:
					continue states
				}
			}
		}
	}
}

func (r *Router) markConnectionDst(status connStatus, dst netip.Addr, protocol uint8, port uint16) {
	r.connStatesLock.RLock()
	defer r.connStatesLock.RUnlock()

states:
	for key, entry := range r.connStatesByRemote[dst] {
		if key.protocol == protocol &&
			key.remotePort == port {
			// Mark destination service as denied.
			entry.status.Store(uint32(status))
			// Notify waiting workers.
			for {
				select {
				case entry.notify <- status:
				default:
					continue states
				}
			}
		}
	}
}

// ExportedConnection is an exported version of a connection.
type ExportedConnection struct {
	LocalIP    netip.Addr
	RemoteIP   netip.Addr
	Protocol   uint8
	LocalPort  uint16
	RemotePort uint16

	Inbound     bool
	StatusName  string
	StatusColor string
	FirstSeen   time.Time
	LastSeen    time.Time

	DataIn  uint64
	DataOut uint64
}

// ExportConnections returns the connections last seen within maxAge, with
// the inbound connections that the policy recently denied, newest first.
func (r *Router) ExportConnections(maxAge time.Duration) []ExportedConnection {
	// Export connections.
	export := r.exportConnsRaw(maxAge)
	export = append(export, r.deniedConns.export(time.Now().Add(-maxAge).Unix())...)

	// Sort.
	slices.SortFunc[[]ExportedConnection, ExportedConnection](export, func(a, b ExportedConnection) int {
		if diff := a.LastSeen.Compare(b.LastSeen); diff != 0 {
			return -diff // Newer first.
		}
		if diff := a.FirstSeen.Compare(b.FirstSeen); diff != 0 {
			return -diff // Newer first.
		}
		return 0
	})

	return export
}

func (r *Router) exportConnsRaw(maxAge time.Duration) []ExportedConnection {
	r.connStatesLock.RLock()
	defer r.connStatesLock.RUnlock()

	export := make([]ExportedConnection, 0, len(r.connStates))
	now := time.Now()
	ignoreOlderThan := now.Add(-maxAge).Unix()

	for key, entry := range r.connStates {
		if entry.lastSeen.Load() < ignoreOlderThan {
			continue
		}

		status := entry.currentStatus(now)
		export = append(export, ExportedConnection{
			LocalIP:    key.localIP,
			RemoteIP:   key.remoteIP,
			Protocol:   key.protocol,
			LocalPort:  key.localPort,
			RemotePort: key.remotePort,

			Inbound:     entry.inbound,
			StatusName:  status.Name(),
			StatusColor: status.ColorName(),
			FirstSeen:   time.Unix(entry.firstSeen, 0),
			LastSeen:    time.Unix(entry.lastSeen.Load(), 0),

			DataIn:  entry.dataIn.Load(),
			DataOut: entry.dataOut.Load(),
		})
	}

	return export
}

// HasPorts returns whether the connection has ports.
func (e *ExportedConnection) HasPorts() bool {
	switch e.Protocol {
	case 6: // TCP
		return true
	case 17: // UDP
		return true
	case 27: // RDP
		return true
	case 33: // DCCP
		return true
	case 136: // UDP-LITE
		return true
	default:
		return false
	}
}

// ProtocolName returns the protocol name, if available.
// Otherwise a string representation of the protocol number is returned.
func (e *ExportedConnection) ProtocolName() string {
	switch e.Protocol {
	case 1:
		return "ICMP"
	case 2:
		return "IGMP"
	case 6:
		return "TCP"
	case 17:
		return "UDP"
	case 27:
		return "RDP"
	case 58:
		return "ICMP6"
	case 33:
		return "DCCP"
	case 136:
		return "UDP-LITE"
	default:
		return strconv.FormatUint(uint64(e.Protocol), 10)
	}
}

// TimeDescription returns a simplified and readable description of the first
// and last seen timestamps.
func (e *ExportedConnection) TimeDescription() string {
	switch {
	case time.Since(e.FirstSeen) < 4500*time.Millisecond:
		return "now"

	case time.Since(e.LastSeen) < 4500*time.Millisecond:
		// 1m23s ago - now
		return time.Since(e.FirstSeen).Round(time.Second).String() + " ago - now"

	case e.LastSeen.Sub(e.FirstSeen) < 4500*time.Millisecond:
		// 1m23s ago
		return time.Since(e.LastSeen).Round(time.Second).String() + " ago"

	default:
		// 1m23s - 5s ago
		return time.Since(e.FirstSeen).Round(time.Second).String() + " - " +
			time.Since(e.LastSeen).Round(time.Second).String() + " ago"
	}
}

// Name returns the status name/description.
func (status connStatus) Name() string {
	switch status {
	case connStatusAllowed:
		return "allowed"
	case connStatusUnreachable:
		return "unreachable"
	case connStatusProhibited:
		return "prohibited"
	case connStatusDenied:
		return "access denied"
	case connStatusRejected:
		return "rejected"
	case connStatusUnknown:
		fallthrough
	default:
		return "unknown"
	}
}

// ColorName returns the color name.
// Eg. success, warning, danger, etc.
func (status connStatus) ColorName() string {
	switch status {
	case connStatusAllowed:
		return "success"
	case connStatusUnreachable:
		return "warning"
	case connStatusProhibited:
		return "danger"
	case connStatusDenied:
		return "danger"
	case connStatusRejected:
		return "warning"
	case connStatusUnknown:
		fallthrough
	default:
		return "secondary"
	}
}
