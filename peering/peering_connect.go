package peering

import (
	"errors"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"time"

	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/mgr"
)

// TriggerPeering has the connect manager dial a lost link again, if one is due,
// and check for routers to connect to if there is no link. It returns at once
// and is safe for concurrent use.
func (p *Peering) TriggerPeering() {
	select {
	case p.triggerPeering <- struct{}{}:
	default:
	}
}

// connectMgr dials the configured routers that this router has no link to, and
// the nearest ones, if it connects to them automatically: when it starts, when
// it loses the last link, see RemoveLink, and then every minute, or more often
// in the first minute while it has no link. A link that it dialled and lost, it
// dials again at once, see redialLost. A known limit: it dials one router after
// another, as handlePeeringRequest expects, so that each address that does not
// answer holds up the next one, for up to 30 seconds, and for as long again if
// it takes the connection but does not set up a link.
func (p *Peering) connectMgr(w *mgr.WorkerCtx) error {
	var ticks int
	ticker := time.NewTicker(time.Second)
	connected := make(map[string]netip.Addr)

	p.checkConnect(w, connected)
	for {
		select {
		case <-ticker.C:
			ticks++
			p.redialLost(w)
			switch {
			case ticks%60 == 0:
				// Every minute.
				p.checkConnect(w, connected)
			case ticks < 10 && p.LinkCnt() == 0:
				// Every second for 10s while having no links.
				p.checkConnect(w, connected)
			case ticks < 60 && ticks%5 == 0 && p.LinkCnt() == 0:
				// Every 5 seconds for 1m while having no links.
				p.checkConnect(w, connected)
			}

		case <-p.triggerPeering:
			p.redialLost(w)
			if p.LinkCnt() == 0 {
				p.checkConnect(w, connected)
			}
			ticks = 0 // Signal no links.

		case <-w.Done():
			return nil
		}
	}
}

// redialTime is how long after its loss a link is dialled again; see
// redialLost.
const redialTime = time.Minute

// lostLink is a link that this router dialled and lost. Only next changes, and
// only connectMgr uses it.
type lostLink struct {
	url  *m.PeeringURL
	at   time.Time
	next time.Time // When to dial it again.
}

// redialLost dials one of the links that this router dialled and lost, if one
// is due, at the address that worked: at once, and then every 4 seconds for a
// minute until the router is linked again, as the first try fails if it is
// restarting or did not notice yet that the link is lost; and every second in
// the first 15 while this router has no link. It comes before every other dial,
// so that a short interruption is over before the other routers are told that
// the link is lost, even if many other routers do not answer. They are told
// after 15 seconds, so that the try after 12 leaves time to set up the link; see
// the router's linkLossDelay. It dials only one, and the time to the next try counts from the end of this one, so that
// lost links that do not answer cannot keep the others from being dialled.
func (p *Peering) redialLost(w *mgr.WorkerCtx) {
	router, link := p.nextLost()
	if link == nil {
		return
	}

	_, err := p.PeerWith(link.url, netip.Addr{})
	// The time to the next try is half a second short of 4 seconds or 1, as
	// connectMgr looks for due links every second.
	link.next = time.Now().Add(3500 * time.Millisecond)
	if p.LinkCnt() == 0 && time.Since(link.at) < 15*time.Second {
		link.next = time.Now().Add(500 * time.Millisecond)
	}
	if err == nil || errors.Is(err, ErrAlreadyLinked) {
		// The address is linked, maybe to a router with another identity than
		// the one that AddLink forgets.
		p.linksLock.Lock()
		delete(p.lost, router)
		p.linksLock.Unlock()
	}
	if err != nil {
		// Log network errors only on debug, as they are common.
		logLevel := setupErrorLevel(err)
		if _, ok := errors.AsType[*net.OpError](err); ok {
			logLevel = slog.LevelDebug
		}
		w.Log(
			logLevel,
			"failed to reconnect",
			"router", router,
			"peeringURL", link.url.String(),
			"err", err,
		)
	}
}

// nextLost returns a lost link to dial now, or nil if none is due, and forgets
// those that are lost for redialTime.
func (p *Peering) nextLost() (router netip.Addr, link *lostLink) {
	p.linksLock.Lock()
	defer p.linksLock.Unlock()

	maps.DeleteFunc(p.lost, func(_ netip.Addr, link *lostLink) bool {
		return time.Since(link.at) >= redialTime
	})
	for router, link := range p.lost {
		if !time.Now().Before(link.next) {
			return router, link
		}
	}
	return netip.Addr{}, nil
}

// redials returns whether redialLost dials the URL, so that nothing else needs
// to. The other addresses of the router at the URL are dialled as usual.
func (p *Peering) redials(u *m.PeeringURL) bool {
	p.linksLock.RLock()
	defer p.linksLock.RUnlock()

	for _, link := range p.lost {
		if link.url.String() == u.String() && time.Since(link.at) < redialTime {
			return true
		}
	}
	return false
}

func (p *Peering) checkConnect(w *mgr.WorkerCtx, connected map[string]netip.Addr) {
	// Check if worker is done.
	if w.IsDone() {
		return
	}

	// Check network workaround if we lost all links.
	if p.LinkCnt() == 0 {
		p.instance.TunDevice().CheckWorkarounds()
	}

	// Connect
	for _, peeringURL := range p.instance.Config().Router.Connect {
		// Check if we are already connected.
		if ip, ok := connected[peeringURL]; ok && p.GetLink(ip) != nil {
			continue
		}

		// Parse peering URL to connect.
		u, err := m.ParsePeeringURL(peeringURL)
		if err != nil {
			w.Warn(
				"invalid peering URL",
				"peeringURL", peeringURL,
				"err", err,
			)
			continue
		}

		// Connect to router.
		if p.redials(u) {
			continue
		}
		p.redialLost(w)
		newLink, err := p.PeerWith(u, netip.Addr{})
		if linked, ok := errors.AsType[*alreadyLinkedError](err); ok {
			// The router at the URL dialled this one first; check it with
			// its link from now on. A known limit: whoever answers at the
			// URL can relay the frames of any router linked to this one,
			// which signs this connection's challenge for it, and so have
			// the URL skipped while that link stands. It could keep this
			// router from peering there anyway, though only while it
			// answers.
			connected[peeringURL] = linked.router
		}
		if err != nil {
			w.Log(
				setupErrorLevel(err),
				"failed to connect",
				"peeringURL", peeringURL,
				"err", err,
			)
			continue
		}

		// Add connection to state map.
		connected[peeringURL] = newLink.Peer()
	}

	// Connect to the nearest routers in the address space.
	if p.instance.Config().Router.AutoConnect || p.instance.Config().Router.MinAutoConnect != 0 {
		p.connectNearest(w)
	}

	// Bootstrap if we have no link.
	if p.LinkCnt() == 0 {
		for _, peeringURL := range p.instance.Config().Router.Bootstrap {
			// Parse peering URL to connect.
			u, err := m.ParsePeeringURL(peeringURL)
			if err != nil {
				w.Warn(
					"invalid bootstrap peering URL",
					"peeringURL", peeringURL,
					"err", err,
				)
				continue
			}

			// Connect to router.
			if p.redials(u) {
				continue
			}
			p.redialLost(w)
			if p.LinkCnt() != 0 {
				// The lost link is back.
				return
			}
			_, err = p.PeerWith(u, netip.Addr{})
			if err != nil {
				w.Log(
					setupErrorLevel(err),
					"failed to bootstrap",
					"peeringURL", peeringURL,
					"err", err,
				)
				continue
			}

			// Bootstrapping with one router is enough.
			return
		}
	}
}

// connectNearest dials the nearest routers in the address space that this
// router has no link to, until it is linked to as many of them as configured.
func (p *Peering) connectNearest(w *mgr.WorkerCtx) {
	minConnect := p.instance.Config().Router.MinAutoConnect
	switch {
	case minConnect <= 0:
		minConnect = 2
	case minConnect < 1:
		minConnect = 1
	case minConnect > 25:
		minConnect = 25
	}

	nearest, err := p.instance.State().QueryNearestRouters(p.instance.Identity().IP, 100)
	if err != nil {
		w.Warn(
			"failed to query nearest routers",
			"err", err,
		)
		return
	}

	var connectedCnt int

connectToNearest:
	for _, near := range nearest {
		// Connect to nearest reachable routers.
		if connectedCnt >= minConnect {
			break
		}

		// Check if we are already connected.
		if p.GetLink(near.Address.IP) != nil {
			// Aleady connected!
			connectedCnt++
			continue connectToNearest
		}

		// Check if we are already connected to a peer with any of the advertised IANA IPs.
		for _, iana := range near.PublicInfo.IANA {
			if p.GetLinkByRemoteHost(iana) != nil {
				// Aleady connected to this host, but to another router.
				// This is common when a Mycoria router changes ID.
				continue connectToNearest
			}
		}

		// Attempt to connect.
		for _, listener := range near.PublicInfo.Listeners {
			u, err := m.ParsePeeringURL(listener)
			if err != nil {
				w.Warn(
					"invalid listener",
					"router", near.Address.IP,
					"value", listener,
					"err", err,
				)
				continue connectToNearest
			}

			// Try to connect on all available Domains/IPs.
			for _, iana := range near.PublicInfo.IANA {
				u.Domain = iana
				if p.redials(u) {
					continue
				}
				p.redialLost(w)
				if p.GetLink(near.Address.IP) != nil {
					// The lost link to this router is back.
					connectedCnt++
					continue connectToNearest
				}
				_, err = p.PeerWith(u, netip.Addr{})
				if err == nil {
					// Connected!
					connectedCnt++
					continue connectToNearest
				}

				// Log error according to source.
				logLevel := setupErrorLevel(err)
				if _, ok := errors.AsType[*net.OpError](err); ok {
					// Log network errors only on debug, as they are common.
					logLevel = slog.LevelDebug
				}
				w.Log(
					logLevel,
					"failed to auto connect",
					"router", near.Address.IP,
					"peeringURL", u.String(),
					"err", err,
				)
			}
		}
	}
}
