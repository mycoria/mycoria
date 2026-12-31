package router

import (
	"net/netip"
	"slices"
	"sync"
	"time"
)

// maxOpenedDashboards is how many dashboards openedDashboards keeps: enough to
// find the one that the user just opened.
const maxOpenedDashboards = 20

// OpenedDashboard is another router whose dashboard a program on this device
// opened.
type OpenedDashboard struct {
	Router netip.Addr
	// LastSeen is when the router last sent a packet on such a connection.
	LastSeen time.Time
}

// openedDashboards holds the other routers whose dashboards the programs on this
// device opened, so that the user can save them. It only knows that they answered
// at the dashboard's port, not what they are: a website can make the browser open
// any address, so nothing here is kept without the user. It keeps at most
// maxOpenedDashboards, those that answered last; a new one pushes the one out that
// was not seen for the longest time. A known limit: a router that goes on to send
// packets on a connection that was opened to it once stays among the last. The
// zero value is ready for use; it is safe for concurrent use.
type openedDashboards struct {
	lock     sync.Mutex
	lastSeen map[netip.Addr]time.Time
}

// record notes that the router answered at the dashboard's port at now.
func (o *openedDashboards) record(router netip.Addr, now time.Time) {
	o.lock.Lock()
	defer o.lock.Unlock()

	if o.lastSeen == nil {
		o.lastSeen = make(map[netip.Addr]time.Time, maxOpenedDashboards)
	}
	_, ok := o.lastSeen[router]
	if !ok && len(o.lastSeen) >= maxOpenedDashboards {
		var oldest netip.Addr
		for candidate, seen := range o.lastSeen {
			if !oldest.IsValid() || seen.Before(o.lastSeen[oldest]) {
				oldest = candidate
			}
		}
		delete(o.lastSeen, oldest)
	}
	o.lastSeen[router] = now
}

// OpenedDashboards returns the other routers whose dashboards the programs on
// this device opened since the start, the one that answered last first, up to
// maxOpenedDashboards. Some may be other services at that port. It is safe for
// concurrent use.
func (r *Router) OpenedDashboards() []OpenedDashboard {
	r.openedDashboards.lock.Lock()
	defer r.openedDashboards.lock.Unlock()

	opened := make([]OpenedDashboard, 0, len(r.openedDashboards.lastSeen))
	for router, seen := range r.openedDashboards.lastSeen {
		opened = append(opened, OpenedDashboard{Router: router, LastSeen: seen})
	}
	slices.SortFunc(opened, func(a, b OpenedDashboard) int { return b.LastSeen.Compare(a.LastSeen) })
	return opened
}
