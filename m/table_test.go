package m

import (
	"crypto/rand"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/brianvoe/gofakeit"
)

var (
	myPrefix = MustPrefix([]byte{0xfd, 0x1f, 0x00}, 18)
	myIP     = makeRandomAddress(myPrefix)
)

// TestTable checks that the routing table stays sorted as peer, gossip and
// discovered routes are added, that a lookup finds the nearest route and the
// shortest path to it, and that removing a next hop and cleaning shrink the
// table to the expected size.
func TestTable(t *testing.T) { //nolint:maintidx
	t.Parallel()

	// Make routable prefixes for testing.
	entriesPerPrefix := 5
	rps := []RoutablePrefix{
		{ // Continent Prefixes.
			BasePrefix:       RoutingAddressPrefix,
			RoutingBits:      RegionPrefixBits,
			EntryTTL:         3 * time.Hour,
			EntriesPerPrefix: entriesPerPrefix,
		},
	}
	tbl := NewRoutingTable(RoutingTableConfig{
		RoutablePrefixes: rps,
		RouterIP:         myIP,
	})

	var (
		addRandomGossipPrefixes          = 10
		addRandomGossipEntriesPerPrefix  = 20
		addRandomPeerEntries             = 10
		addRandomDiscoveredEntries       = 10
		expectedSizeAfterRemovingNextHop = ((addRandomGossipPrefixes * (entriesPerPrefix + (entriesPerPrefix / 2))) +
			addRandomPeerEntries +
			addRandomDiscoveredEntries) * 9 / 10
		expectedSizeAfterClean = (addRandomGossipPrefixes * entriesPerPrefix) +
			(addRandomPeerEntries+
				addRandomDiscoveredEntries)*9/10

		testLookups = 10000

		peers    = make([]netip.Addr, 0, addRandomPeerEntries)
		prefixes = make(map[string]struct{})

		disconnectRouters = make([]netip.Addr, 0, 100)
	)

	t.Logf("testing empty lookup...")
	ip := makeRandomAddress(RoutingAddressPrefix)
	entry, _ := tbl.LookupNearestRoute(ip)
	if entry != nil {
		t.Errorf("lookup in the empty table returned %s", entry.DstIP)
	}

	t.Logf("adding peer entries...")
	for i := range addRandomPeerEntries {
		ip := makeRandomAddress(myPrefix)
		peers = append(peers, ip)
		_, err := tbl.AddRoute(RoutingTableEntry{
			DstIP:   ip,
			NextHop: ip,
			Path:    makeRandomSwitchPath(ip, 0, 0),
			Stub:    i%5 == 0,
			Source:  RouteSourcePeer,
		})
		if err != nil {
			t.Fatalf("add peer entry %d: %s", i, err)
		}

		// Add some entry for disconnecting later.
		if i%2 == 0 {
			disconnectRouters = append(disconnectRouters, ip)
		}

		// Check if tables is sorted.
		if !slices.IsSortedFunc[[]*RoutingTableEntry, *RoutingTableEntry](tbl.entries, tbl.stdSort) {
			t.Fatal("table is not sorted after adding peer entry")
		}

		// Check the lookup of the peer and of the addresses next to it.
		for _, lookup := range []struct {
			ip    netip.Addr
			isDst bool
		}{{ip, true}, {ip.Prev(), false}, {ip.Next(), false}} {
			entry, isDestination := tbl.LookupNearest(lookup.ip)
			switch {
			case entry == nil:
				t.Fatalf("peer lookup %d of %s returned no entry", i, lookup.ip)
			case entry.DstIP != ip || isDestination != lookup.isDst:
				t.Errorf("peer lookup %d of %s returned %s (destination %t), want %s (destination %t)",
					i, lookup.ip, entry.DstIP, isDestination, ip, lookup.isDst)
			}
		}

		// t.Logf("added peer %s", ip)
	}

	t.Logf("adding gossip entries...")
	// Leave out the peers' prefix: they fill its gossip limit, so that it
	// would refuse the gossip entries that the checks below look up.
	peerRP, ok := tbl.getRoutablePrefixConfig(myIP)
	if !ok {
		t.Fatalf("failed to get routable prefix config for %s", myIP)
	}
	peerPrefix, err := myIP.Prefix(peerRP.RoutingBits)
	if err != nil {
		t.Fatal(err)
	}
	prefixes[peerPrefix.String()] = struct{}{}
	for range addRandomGossipPrefixes {
		var prefix netip.Prefix
		for {
			prefixIP := makeRandomAddress(RoutingAddressPrefix)
			rp, ok := tbl.getRoutablePrefixConfig(prefixIP)
			if !ok {
				t.Fatalf("failed to get routable prefix config for %s", prefixIP)
				continue
			}
			var err error
			prefix, err = prefixIP.Prefix(rp.RoutingBits)
			if err != nil {
				t.Fatal(err)
				continue
			}
			// Check if prefix is new so that test is reproducible.
			_, ok = prefixes[prefix.String()]
			if !ok {
				prefixes[prefix.String()] = struct{}{}
				break
			}
		}

		// Generate addresses per prefix.
		for i := range addRandomGossipEntriesPerPrefix {

			// Add up to five entries.
			ip := makeRandomAddress(prefix)
			for j := range (i + 1) % 5 {
				rte := RoutingTableEntry{
					DstIP:   ip,
					NextHop: peers[j%len(peers)],
					Path:    makeRandomSwitchPath(peers[j%len(peers)], j+2, j+2),
					Stub:    i%5 == 0,
					Source:  RouteSourceGossip,
				}
				_, err := tbl.AddRoute(rte)
				if err != nil {
					t.Fatalf("add gossip entry %d/%d: %s", i, j, err)
				}

				// Add identical route with different delay.
				if j == 4 {
					for k := range len(rte.Path.Hops) {
						rte.Path.Hops[k].Delay = gofakeit.Uint16()
					}
					rte.Path.CalculateTotals()
					_, err := tbl.AddRoute(rte)
					if err != nil {
						t.Fatalf("add gossip entry %d/%d with other delays: %s", i, j, err)
					}
				}
			}

			// Add some entry for disconnecting later.
			if i%2 == 0 {
				disconnectRouters = append(disconnectRouters, ip)
			}

			// Check if tables is sorted.
			if !slices.IsSortedFunc[[]*RoutingTableEntry, *RoutingTableEntry](tbl.entries, tbl.stdSort) {
				t.Fatal("table is not sorted after adding gossip entry")
			}

			if i < entriesPerPrefix/2 {
				// Check lookup.
				entry, isDestination := tbl.LookupNearestRoute(ip)
				switch {
				case entry == nil:
					t.Fatalf("gossip lookup %d of %s returned no entry", i, ip)
				case entry.DstIP != ip || !isDestination:
					t.Errorf("gossip lookup %d of %s returned %s (destination %t)", i, ip, entry.DstIP, isDestination)
				case entry.Path.TotalHops != 2:
					t.Errorf("gossip lookup %d of %s returned a route with %d hops, want the shortest, with 2",
						i, ip, entry.Path.TotalHops)
				}
			}
		}
	}

	t.Logf("adding discovered entries...")
	for i := range addRandomDiscoveredEntries {
		ip := makeRandomAddress(RoutingAddressPrefix)
		_, err := tbl.AddRoute(RoutingTableEntry{
			DstIP:   ip,
			NextHop: peers[i%len(peers)],
			Path:    makeRandomSwitchPath(peers[i%len(peers)], 2, 5),
			Stub:    i%5 == 0,
			Source:  RouteSourceDiscovered,
			Expires: time.Now().Add(1 * time.Hour),
		})
		if err != nil {
			t.Fatalf("add discovered entry %d: %s", i, err)
		}

		// Add some entry for disconnecting later.
		if i%2 == 0 {
			disconnectRouters = append(disconnectRouters, ip)
		}
	}

	t.Logf("testing lookups...")
	for range testLookups {
		ip := makeRandomAddress(RoutingAddressPrefix)
		entry, _ := tbl.LookupNearestRoute(ip)
		if entry == nil {
			t.Fatalf("lookup of %s returned no entry", ip)
		}
	}

	// DEBUG:
	// fmt.Println(tbl.Format())

	// Remove next hop and check size afterwards.
	tbl.RemoveNextHop(peers[0])
	t.Logf("table size after removing one next hop: %d", len(tbl.entries))
	if size := len(tbl.entries); size > expectedSizeAfterRemovingNextHop ||
		size < expectedSizeAfterRemovingNextHop*9/10 {
		t.Errorf("table size after removing a next hop is %d, want %d to %d",
			size, expectedSizeAfterRemovingNextHop*9/10, expectedSizeAfterRemovingNextHop)
	}

	// Clean and check size afterwards.
	tbl.Clean()
	t.Logf("table size after clean: %d", len(tbl.entries))

	// DEBUG:
	// fmt.Println(tbl.Format())

	if size := len(tbl.entries); size > expectedSizeAfterClean || size < expectedSizeAfterClean*8/10 {
		t.Errorf("table size after cleaning is %d, want %d to %d",
			size, expectedSizeAfterClean*8/10, expectedSizeAfterClean)
	}

	// Randomly remove routes.
	for i, disconnect := range disconnectRouters {
		var removed int
		if i%2 == 0 {
			removed = tbl.RemoveDisconnected(disconnect, nil)
		} else {
			removed = tbl.RemoveDisconnected(disconnect, []netip.Addr{makeRandomAddress(RoutingAddressPrefix)})
		}
		// t.Logf("removed %d with %s", removed, disconnect)
		_ = removed
	}
}

func makeRandomAddress(prefix netip.Prefix) netip.Addr {
	// Get random bytes.
	var buf [16]byte
	_, err := rand.Read(buf[:])
	if err != nil {
		panic(err)
	}

	// Copy prefix to buf.
	prefixBuf := prefix.Addr().AsSlice()
	// Copy full bytes.
	var index int
	for ; index < prefix.Bits()/8; index++ {
		buf[index] = prefixBuf[index]
	}
	// Copy last partial byte.
	remainingBits := prefix.Bits() % 8
	if remainingBits > 0 {
		buf[index] = prefixBuf[index] | (buf[index] >> byte(remainingBits))
	}

	// Create IP and check it.
	ip := netip.AddrFrom16(buf)
	if !prefix.Contains(ip) {
		panic("random ip not in prefix")
	}

	return ip
}

func makeRandomSwitchPath(peer netip.Addr, minHops, maxHops int) SwitchPath {
	sp := SwitchPath{}

	// Generate hops.
	hopCnt := gofakeit.Number(minHops+1, maxHops+1)
	if minHops == 0 {
		hopCnt = 2
	}
	sp.Hops = make([]SwitchHop, hopCnt)
	// First entry
	sp.Hops[0] = SwitchHop{
		Router:       peer,
		Delay:        gofakeit.Uint16(),
		ForwardLabel: SwitchLabel(gofakeit.Uint16()),
		ReturnLabel:  0,
	}
	// Middle entries
	for i := 1; i < hopCnt-1; i++ {
		sp.Hops[i] = SwitchHop{
			Router:       makeRandomAddress(RoutingAddressPrefix),
			Delay:        gofakeit.Uint16(),
			ForwardLabel: SwitchLabel(gofakeit.Uint16()),
			ReturnLabel:  SwitchLabel(gofakeit.Uint16()),
		}
	}
	// Last entry
	sp.Hops[len(sp.Hops)-1] = SwitchHop{
		Router:       makeRandomAddress(RoutingAddressPrefix),
		Delay:        gofakeit.Uint16(),
		ForwardLabel: 0,
		ReturnLabel:  SwitchLabel(gofakeit.Uint16()),
	}

	// Calculate remainging data.
	err := sp.BuildBlocks()
	if err != nil {
		panic(err)
	}
	sp.CalculateTotals()

	return sp
}

// TestLookupPossiblePaths checks that the possible paths to a destination
// start with its best route, also when it is the only one, and that the
// filters and limits apply to that route as to the others, so that a caller
// that looks for alternatives neither misses the best route nor gets one that
// it asked to avoid.
func TestLookupPossiblePaths(t *testing.T) {
	t.Parallel()

	self := netip.MustParseAddr("fd1f::1")
	dst := netip.MustParseAddr("fd1f::10")
	near, far := netip.MustParseAddr("fd1f::11"), netip.MustParseAddr("fd2f::1")
	a, b, c := netip.MustParseAddr("fd1f::a"), netip.MustParseAddr("fd1f::b"), netip.MustParseAddr("fd1f::c")
	paths := [][]netip.Addr{
		{a, dst},
		{a, c, dst},
		{b, c, c, dst},
		{b, near},
		{b, far},
	}

	for _, test := range []struct {
		name        string
		paths       [][]netip.Addr // in the table, each from the next hop to the destination
		maxMatches  int
		maxDistance AddrDistance
		distinct    bool
		avoid       []netip.Addr
		want        [][]netip.Addr
	}{
		{name: "empty table", maxMatches: 10},
		{name: "only route", paths: paths[:1], maxMatches: 10, want: paths[:1]},
		{name: "best first", paths: paths, maxMatches: 10, want: paths},
		{name: "best only", paths: paths, maxMatches: 1, want: paths[:1]},
		{name: "distinct next hops", paths: paths, maxMatches: 10, distinct: true, want: [][]netip.Addr{paths[0], paths[2]}},
		{name: "avoid the best", paths: paths, maxMatches: 10, avoid: []netip.Addr{a}, want: paths[2:]},
		{name: "within a distance", paths: paths, maxMatches: 10, maxDistance: IPDistance(dst, near), want: paths[:4]},
		{name: "none within a distance", paths: paths[4:], maxMatches: 10, maxDistance: IPDistance(dst, near)},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			tbl := NewRoutingTable(RoutingTableConfig{
				RoutablePrefixes: GetRoutablePrefixesFor(self, netip.PrefixFrom(self, RegionPrefixBits)),
				RouterIP:         self,
			})
			for _, path := range test.paths {
				hops := []SwitchHop{{Router: self}}
				for _, router := range path {
					hops = append(hops, SwitchHop{Router: router})
				}
				added, err := tbl.AddRoute(RoutingTableEntry{
					DstIP:   path[len(path)-1],
					NextHop: path[0],
					Path:    SwitchPath{Hops: hops},
					Source:  RouteSourceGossip,
					Expires: time.Now().Add(time.Hour),
				})
				if err != nil || !added {
					t.Fatalf("add %v: %v, %v", path, added, err)
				}
			}

			var got [][]netip.Addr
			for _, rte := range tbl.LookupPossiblePaths(dst, test.maxMatches, test.maxDistance, test.distinct, test.avoid) {
				var path []netip.Addr
				for _, hop := range rte.Path.Hops[1:] {
					path = append(path, hop.Router)
				}
				got = append(got, path)
			}
			if !slices.EqualFunc(got, test.want, slices.Equal) {
				t.Errorf("got %v, want %v", got, test.want)
			}
		})
	}
}

func BenchmarkTableLookup(b *testing.B) {
	tbl := NewRoutingTable(RoutingTableConfig{
		RoutablePrefixes: GetRoutablePrefixesFor(myIP, myPrefix),
	})

	var (
		addRandomGossipEntries     = 890
		addRandomPeerEntries       = 10
		addRandomDiscoveredEntries = 100
	)

	b.Logf("adding peer entries...")
	for i := 0; i < addRandomPeerEntries; i++ {
		ip := makeRandomAddress(myPrefix)
		_, _ = tbl.AddRoute(RoutingTableEntry{
			DstIP:  ip,
			Source: RouteSourcePeer,
		})
	}
	b.Logf("adding gossip entries...")
	for i := 0; i < addRandomGossipEntries; i++ {
		ip := makeRandomAddress(RoutingAddressPrefix)
		_, _ = tbl.AddRoute(RoutingTableEntry{
			DstIP:  ip,
			Source: RouteSourceGossip,
		})
	}
	b.Logf("adding discovered entries...")
	for i := 0; i < addRandomDiscoveredEntries; i++ {
		ip := makeRandomAddress(RoutingAddressPrefix)
		_, _ = tbl.AddRoute(RoutingTableEntry{
			DstIP:  ip,
			Source: RouteSourceDiscovered,
		})
	}

	ips := make([]netip.Addr, 1000)
	for i := 0; i < len(ips); i++ {
		ips[i] = makeRandomAddress(RoutingAddressPrefix)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		entry, _ := tbl.LookupNearestRoute(ips[i%1000])
		if entry == nil {
			b.Fatal("lookup failed")
		}
	}
}

func BenchmarkMapTableLookup(b *testing.B) {
	tbl := make(map[netip.Addr]RoutingTableEntry, 1000)
	ips := make([]netip.Addr, 0, 1000)

	var (
		addRandomGossipEntries     = 890
		addRandomPeerEntries       = 10
		addRandomDiscoveredEntries = 100
	)

	b.Logf("adding peer entries...")
	for i := 0; i < addRandomPeerEntries; i++ {
		ip := makeRandomAddress(myPrefix)
		ips = append(ips, ip)
		tbl[ip] = RoutingTableEntry{
			DstIP:  ip,
			Source: RouteSourcePeer,
		}
	}
	b.Logf("adding gossip entries...")
	for i := 0; i < addRandomGossipEntries; i++ {
		ip := makeRandomAddress(RoutingAddressPrefix)
		ips = append(ips, ip)
		tbl[ip] = RoutingTableEntry{
			DstIP:  ip,
			Source: RouteSourceGossip,
		}
	}
	b.Logf("adding discovered entries...")
	for i := 0; i < addRandomDiscoveredEntries; i++ {
		ip := makeRandomAddress(RoutingAddressPrefix)
		ips = append(ips, ip)
		tbl[ip] = RoutingTableEntry{
			DstIP:  ip,
			Source: RouteSourceDiscovered,
		}
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rte := tbl[ips[i%1000]]
		if !rte.DstIP.IsValid() {
			b.Fatal(rte.DstIP)
		}
	}
}

func BenchmarkTableCleaning(b *testing.B) {
	tbl := NewRoutingTable(RoutingTableConfig{
		RoutablePrefixes: GetRoutablePrefixesFor(myIP, myPrefix),
		RouterIP:         myIP,
	})

	var (
		addRandomGossipEntries     = 890
		addRandomPeerEntries       = 10
		addRandomDiscoveredEntries = 100
	)

	b.Logf("adding peer entries...")
	for i := 0; i < addRandomPeerEntries; i++ {
		ip := makeRandomAddress(myPrefix)
		_, err := tbl.AddRoute(RoutingTableEntry{
			DstIP:   ip,
			NextHop: ip,
			Path:    makeRandomSwitchPath(ip, 1, 3),
			Source:  RouteSourcePeer,
			Expires: time.Now().Add(1 * time.Hour),
		})
		if err != nil {
			b.Fatal(err)
		}
	}
	b.Logf("adding gossip entries...")
	for i := 0; i < addRandomGossipEntries; i++ {
		ip := makeRandomAddress(RoutingAddressPrefix)
		_, err := tbl.AddRoute(RoutingTableEntry{
			DstIP:   ip,
			NextHop: ip,
			Path:    makeRandomSwitchPath(ip, 1, 3),
			Source:  RouteSourceGossip,
			Expires: time.Now().Add(1 * time.Hour),
		})
		if err != nil {
			b.Fatal(err)
		}
	}
	b.Logf("adding discovered entries...")
	for i := 0; i < addRandomDiscoveredEntries; i++ {
		ip := makeRandomAddress(RoutingAddressPrefix)
		_, err := tbl.AddRoute(RoutingTableEntry{
			DstIP:   ip,
			NextHop: ip,
			Path:    makeRandomSwitchPath(ip, 1, 3),
			Source:  RouteSourceDiscovered,
			Expires: time.Now().Add(1 * time.Hour),
		})
		if err != nil {
			b.Fatal(err)
		}
	}

	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		tbl.sortForCleaning()
		tbl.sortForRouting()
	}
}
