package router

import (
	"slices"
	"time"

	"github.com/mycoria/mycoria/mgr"
	"github.com/mycoria/mycoria/peering"
)

// latencySampleInterval is how often a keepalive measures the latency of a
// link, which announcements carry, also while the link receives data.
const latencySampleInterval = time.Minute

// keepAliveState is what the keepalive worker keeps of a link between checks.
type keepAliveState struct {
	// bytesIn is how many bytes the link had received when the last check
	// of it ended.
	bytesIn uint64
	// measured is when the link's latency was last measured.
	measured time.Time
}

// needsKeepAlive returns whether a link that has received bytesIn bytes
// needs a keepalive ping at now: unless it received data since the last
// check, which shows that it is alive, and its latency was measured within
// latencySampleInterval. A link that carries traffic is then pinged once per
// latencySampleInterval, a link that falls silent at the next check, and
// between peers that send each other only keepalives, each counts the
// other's pings as data, so that about one of them pings per check.
func (s keepAliveState) needsKeepAlive(bytesIn uint64, now time.Time) bool {
	return bytesIn == s.bytesIn || now.Sub(s.measured) >= latencySampleInterval
}

// check checks a link at now: it calls ping, which returns whether it
// measured the link's latency, if the link needs a keepalive or fastCheck is
// set, and returns the state to keep. It reads bytesIn after the ping, so
// that the pong does not count as data that shows the link alive at the next
// check.
func (s keepAliveState) check(now time.Time, fastCheck bool, bytesIn func() uint64, ping func() bool) keepAliveState {
	if (fastCheck || s.needsKeepAlive(bytesIn(), now)) && ping() {
		s.measured = now
	}
	s.bytesIn = bytesIn()
	return s
}

// pruneKeepAliveStates removes the states of links that are not in links,
// so that closed links are not kept.
func pruneKeepAliveStates(states map[peering.Link]keepAliveState, links []peering.Link) {
	for link := range states {
		if !slices.Contains(links, link) {
			delete(states, link)
		}
	}
}

func (r *Router) keepAliveWorker(w *mgr.WorkerCtx) error {
	lastCheck := time.Now()
	ticker := time.NewTicker(time.Second)
	var ticks uint64
	states := make(map[peering.Link]keepAliveState)

	for {
		select {
		case <-w.Done():
			return nil
		case <-ticker.C:
			ticks++
			switch {
			case clockTimeSince(lastCheck) > 5*time.Minute:
				// Check with fast fail when last check is more than 5 minutes ago.
				// This will usually happen when device was sleeping.
				lastCheck = time.Now()
				r.keepAlivePeers(w, true, states)

			case ticks%15 == 0:
				// Check every 15 ticks / 15 sec.
				lastCheck = time.Now()
				r.keepAlivePeers(w, false, states)
			}
		}
	}
}

// clockTimeSince returns the elapsed non-monotic time since t.
// This can have weird results when the system clock changes.
func clockTimeSince(t time.Time) time.Duration {
	return time.Duration(time.Now().Unix()-t.Unix()) * time.Second
}

// keepAlivePeers pings the peers whose links need a keepalive, or with
// fastCheck, every peer; states holds what it keeps of each link between
// checks, see needsKeepAlive.
func (r *Router) keepAlivePeers(w *mgr.WorkerCtx, fastCheck bool, states map[peering.Link]keepAliveState) {
	links := r.instance.Peering().GetLinks()
	pruneKeepAliveStates(states, links)

	for _, link := range links {
		// Skip closing connections.
		if link.IsClosing() {
			continue
		}

		// Keep alive peer, if needed.
		states[link] = states[link].check(time.Now(), fastCheck, link.BytesIn, func() bool {
			return r.keepAlivePeer(w, link, fastCheck)
		})

		// Check if worker is canceled.
		if w.IsDone() {
			return
		}
	}
}

// keepAlivePeer pings the peer of the link until it answers, and closes the
// link if it does not answer and received no data, and returns whether it
// measured the link's latency.
func (r *Router) keepAlivePeer(w *mgr.WorkerCtx, link peering.Link, fastCheck bool) (measured bool) {
	var (
		fails       int
		notify      <-chan struct{}
		pingID      uint64
		err         error
		sentFirstAt = time.Now()
		bytesRcvd   = link.BytesIn()
	)

	for {
		// Abort if the link is closing.
		if link.IsClosing() {
			return false
		}

		// Close if ping fails persistently.
		if fails >= 5 || (fastCheck && fails >= 1) {
			// Check if the link received any data.
			if link.BytesIn() > bytesRcvd {
				// We apparently received data, so link cannot be dead.
				w.Warn(
					"keep-alive failed, but link is active (received data)",
					"router", link.Peer(),
				)
				return false
			}

			// Link is down, close it.
			link.Close(func() {
				w.Warn(
					"link seems down, closing",
					"router", link.Peer(),
					"fast-check", fastCheck,
				)
			})
			return false
		}

		// Send keep-alive.
		notify, pingID, err = r.PingPong.Send(link.Peer(), true, pingID)
		if err != nil {
			// Abort silently if the link is closing.
			if link.IsClosing() {
				return false
			}
			fails++

			w.Warn(
				"failed to send keep-alive ping",
				"router", link.Peer(),
				"err", err,
			)

			// Try again after some time.
			if fastCheck {
				continue
			}
			select {
			case <-w.Done():
				return false
			case <-time.After(time.Second):
				continue
			}
		}

		// Wait for response.
		select {
		case <-w.Done():
			return false

		case <-notify:
			// We re-use ping IDs, so we always measure from the first ping we sent.
			// High reported latency is not too bad when we have obvious packet loss.
			// Impact is also quite low though, as we use 10x avg.
			link.AddMeasuredLatency(time.Since(sentFirstAt) / 2)

			// Update status if we printed a warning.
			if fails >= 1 {
				w.Info(
					"keep-alive succeeded",
					"router", link.Peer(),
				)
			}
			return true

		case <-time.After(time.Second * time.Duration(1+fails*2)):
			fails++
			w.Warn(
				"keep-alive timed out",
				"router", link.Peer(),
			)
		}
	}
}
