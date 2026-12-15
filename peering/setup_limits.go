package peering

import (
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	// setupsPerSecond is how many inbound link setups start in each second,
	// of which one may come from each source: an IP address, or an IPv6 /48,
	// a site's allocation, whose holder has 65536 /64s; maxSetupsPerSource is
	// how many from one source run at once. A setup costs this router a
	// signature before it reads anything, and a verification of the dialer's
	// request: about 1.4 ms for post-quantum identities. The limits bound what
	// a flood of connections costs, to about 14% of a core in all and 0.14%
	// per source. Each second has new slots, which go to the first setups in
	// it, and a refused setup takes none, so that a dialer that retries has a
	// new chance each second: during a flood, new setups wait, and dialers
	// retry. Setups in flight are at most setupsPerSecond times the setup
	// timeout: 3000 for 30 s. A known limit: a host can keep the other hosts
	// of its source, behind the same IPv4 address or in the same IPv6 /48, as
	// at a hoster that hands out /64s of one /48, from starting setups here,
	// by starting one each second; this router can still dial them.
	setupsPerSecond    = 100
	maxSetupsPerSource = 4

	// maxSetupSources is how many sources the limits track.
	maxSetupSources = 4096
)

// setupLimits bounds the inbound link setups; see setupsPerSecond. It is safe
// for concurrent use.
type setupLimits struct {
	lock sync.Mutex
	// epoch is when the limits' seconds are counted from; second is the
	// current one, and started how many setups started in it.
	epoch    time.Time
	second   int64
	started  int
	bySource map[netip.Prefix]*sourceSetups
}

// sourceSetups is what the limits know of the setups from one source.
type sourceSetups struct {
	running int
	// second is the last second in which a setup from the source started,
	// or -1.
	second int64
}

func newSetupLimits() *setupLimits {
	return &setupLimits{
		epoch:    time.Now(),
		bySource: make(map[netip.Prefix]*sourceSetups),
	}
}

// start reserves a setup of a connection from remote at now, and returns the
// function that releases it once the setup ended, which may be called more
// than once; it returns false if a limit refuses the setup. Remotes without
// an IP address, such as those of pipes, which only this router makes, count
// against the total only. A now before the current second counts in it, as
// listeners that took their times before another one took the lock would
// otherwise set the second back, and the setups started in it be forgotten.
func (l *setupLimits) start(remote net.Addr, now time.Time) (release func(), ok bool) {
	key := sourcePrefix(remote)
	second := int64(now.Sub(l.epoch) / time.Second)

	l.lock.Lock()
	defer l.lock.Unlock()

	if second > l.second {
		l.second, l.started = second, 0
	}
	second = l.second
	if l.started >= setupsPerSecond {
		return nil, false
	}
	var source *sourceSetups
	if key.IsValid() {
		source = l.bySource[key]
		if source == nil {
			l.makeRoom()
			source = &sourceSetups{second: -1}
			l.bySource[key] = source
		}
		if source.second == second || source.running >= maxSetupsPerSource {
			return nil, false
		}
		source.second = second
		source.running++
	}
	l.started++

	if source == nil {
		return func() {}, true
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			l.lock.Lock()
			defer l.lock.Unlock()

			source.running--
		})
	}, true
}

// makeRoom drops the record of a source without a setup in progress while
// the limits track maxSetupSources sources. The dropped source may start a
// setup again in the same second, within the total, while a flood from many
// sources cannot keep the sources after it out. Fewer sources than
// maxSetupSources have a setup in flight, see setupsPerSecond, so the search
// ends after as many.
func (l *setupLimits) makeRoom() {
	if len(l.bySource) < maxSetupSources {
		return
	}
	for key, source := range l.bySource {
		if source.running == 0 {
			delete(l.bySource, key)
			return
		}
	}
}

// sourcePrefix returns the IP address of the remote as the prefix of its
// source: a /32 for IPv4, a /48 for IPv6, which one holder gets as easily as
// one IPv4 address; and the invalid prefix for a remote without an IP
// address.
func sourcePrefix(remote net.Addr) netip.Prefix {
	if remote == nil {
		return netip.Prefix{}
	}
	addrPort, err := netip.ParseAddrPort(remote.String())
	if err != nil {
		return netip.Prefix{}
	}
	ip := addrPort.Addr().Unmap().WithZone("")
	bits := 32
	if ip.Is6() {
		bits = 48
	}
	prefix, err := ip.Prefix(bits)
	if err != nil {
		return netip.Prefix{}
	}
	return prefix
}
