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
	status     atomic.Uint32
	notify     chan connStatus
	// unreachableAt is when the connection was marked as unreachable, in
	// Unix seconds; see currentStatus.
	unreachableAt atomic.Int64

	dataIn  atomic.Uint64
	dataOut atomic.Uint64
}

type connStatus uint32

// errorStatusTime is how recently another connection to the same router must
// have been seen for the status that an error ping set on it to carry over to
// a new connection, and how long an unreachable mark lasts; see currentStatus.
const errorStatusTime = 10 * time.Second

const (
	connStatusUnknown connStatus = iota
	connStatusAllowed
	connStatusUnreachable // No route to dst.
	connStatusProhibited  // Denied locally.
	connStatusDenied      // Denied by remote.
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

func (r *Router) setConnState(key connStateKey, entry *connStateEntry) {
	r.connStatesLock.Lock()
	defer r.connStatesLock.Unlock()

	r.connStates[key] = entry
	byKey := r.connStatesByRemote[key.remoteIP]
	if byKey == nil {
		byKey = make(map[connStateKey]*connStateEntry)
		r.connStatesByRemote[key.remoteIP] = byKey
	}
	byKey[key] = entry
}

// removeConnState removes the entry of the connection. The caller holds
// connStatesLock for writing.
func (r *Router) removeConnState(key connStateKey) {
	delete(r.connStates, key)
	byKey := r.connStatesByRemote[key.remoteIP]
	delete(byKey, key)
	if len(byKey) == 0 {
		delete(r.connStatesByRemote, key.remoteIP)
	}
}

// checkPolicy returns the status of the connection that the packet belongs to,
// deciding it by the policy for the first packet, a channel that reports when
// the status changes, and whether this router opened the connection.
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
		// Return status and status update channel.
		return connState.currentStatus(time.Now()), connState.notify, !connState.inbound
	}

	// If not, set up state record.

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

	// Only save after decided on connection.
	defer r.setConnState(connKey, connState)

	if inbound {
		// Check inbound policy.
		if r.instance.Config().CheckInboundTrafficPolicy(connKey.protocol, connKey.localPort, connKey.remoteIP) {
			connState.status.Store(uint32(connStatusAllowed))
			w.Debug(
				"incoming connection allowed",
				"router", connKey.remoteIP,
				"protocol", connKey.protocol,
				"port", connKey.localPort,
			)
		} else {
			connState.status.Store(uint32(connStatusDenied))
			w.Warn(
				"incoming connection denied",
				"router", connKey.remoteIP,
				"protocol", connKey.protocol,
				"port", connKey.localPort,
			)
		}
	} else {
		// Check outbound policy.
		if r.outboundAllowedTo(connKey.remoteIP) {
			connState.status.Store(uint32(connStatusAllowed))
			w.Debug(
				"outgoing connection allowed",
				"router", connKey.remoteIP,
				"protocol", connKey.protocol,
				"port", connKey.remotePort,
			)
		} else {
			connState.status.Store(uint32(connStatusProhibited))
			w.Warn(
				"outgoing connection prohibited",
				"router", connKey.remoteIP,
				"protocol", connKey.protocol,
				"port", connKey.remotePort,
			)
		}
	}

	return connStatus(connState.status.Load()), connState.notify, !connState.inbound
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

// ExportConnections returns an exported version of the connections.
func (r *Router) ExportConnections(maxAge time.Duration) []ExportedConnection {
	// Export connections.
	export := r.exportConnsRaw(maxAge)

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
