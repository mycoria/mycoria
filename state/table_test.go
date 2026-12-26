package state

import (
	"errors"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mycoria/crop"
	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/storage"
)

// newTestTable returns a state whose router table holds limit routers and
// whose config names friend as a friend.
func newTestTable(t *testing.T, limit int, friend netip.Addr) *State {
	t.Helper()

	st := New(&instanceStub{
		IdentityStub: &m.Address{IP: testRouterA},
		ConfigStub: &config.Config{
			Friends: []config.Friend{{Name: "friend", IP: friend}},
		},
	}, nil)
	st.limit = limit
	return st
}

// addHeld adds the router ip to the table, held until until.
func addHeld(t *testing.T, st *State, ip netip.Addr, until time.Time) *Session {
	t.Helper()

	return addHeldAddress(t, st, &m.PublicAddress{IP: ip, Type: crop.KeyPairTypeEd25519}, until)
}

// addHeldAddress adds the router of the address to the table, held until
// until.
func addHeldAddress(t *testing.T, st *State, addr *m.PublicAddress, until time.Time) *Session {
	t.Helper()

	err := st.AddRouter(addr, true)
	if err != nil {
		t.Fatal(err)
	}
	s := st.GetSession(addr.IP)
	setHeld(s, until)
	return s
}

// setHeld sets the router's holds to end at until, as holds that a newcomer
// to a full table does not cut.
func setHeld(s *Session, until time.Time) {
	s.keepUntil.Store(until.UnixNano())
	s.firmUntil.Store(until.UnixNano())
}

// testAddress returns a new address of the key pair type, which verifies.
func testAddress(t *testing.T, kpt crop.KeyPairType) *m.PublicAddress {
	t.Helper()

	addr, _, err := m.GeneratePrivacyAddressOfType(t.Context(), kpt)
	if err != nil {
		t.Fatal(err)
	}
	return &addr.PublicAddress
}

// TestTableEvictsLeastHeld checks that a full router table evicts for a new
// router the one whose holds ran out first, and only one whose holds ran out,
// so that more important state stays longer; that it refuses the new router
// while every router is held, so that a router's latest time is not lost while
// a replay could pass; that it never evicts a pinned router — a configured
// friend, a peer or a mapped router; and that it admits pinned routers and
// those added past its limit also when full.
func TestTableEvictsLeastHeld(t *testing.T) {
	t.Parallel()

	var (
		now      = time.Now()
		friend   = testIP(10)
		peer     = testIP(11)
		mapped   = testIP(12)
		newcomer = testIP(20)
	)
	tests := []struct {
		name      string
		holds     map[netip.Addr]time.Duration // From now.
		newcomer  netip.Addr
		pastLimit bool
		want      error
		evicted   []netip.Addr
	}{
		{"room", map[netip.Addr]time.Duration{testIP(0): -time.Hour, testIP(1): -time.Hour}, newcomer, false, nil, nil},
		{"evicts the hold that ran out first", map[netip.Addr]time.Duration{testIP(0): -time.Hour, testIP(1): -2 * time.Hour, testIP(2): time.Hour}, newcomer, false, nil, []netip.Addr{testIP(1)}},
		{"refuses while all are held", map[netip.Addr]time.Duration{testIP(0): time.Minute, testIP(1): time.Hour, testIP(2): 7 * 24 * time.Hour}, newcomer, false, ErrTableFull, nil},
		{"admits a pinned router while all are held", map[netip.Addr]time.Duration{testIP(0): time.Minute, testIP(1): time.Hour, testIP(2): time.Hour}, friend, false, nil, nil},
		{"admits past the limit while all are held", map[netip.Addr]time.Duration{testIP(0): time.Minute, testIP(1): time.Hour, testIP(2): time.Hour}, newcomer, true, nil, nil},
		{"keeps a configured friend", map[netip.Addr]time.Duration{friend: -2 * time.Hour, testIP(1): -time.Hour, testIP(2): time.Hour}, newcomer, false, nil, []netip.Addr{testIP(1)}},
		{"keeps a peer", map[netip.Addr]time.Duration{peer: -2 * time.Hour, testIP(1): -time.Hour, testIP(2): time.Hour}, newcomer, false, nil, []netip.Addr{testIP(1)}},
		{"keeps a mapped router", map[netip.Addr]time.Duration{mapped: -2 * time.Hour, testIP(1): -time.Hour, testIP(2): time.Hour}, newcomer, false, nil, []netip.Addr{testIP(1)}},
		{"refuses when only pinned ones ran out", map[netip.Addr]time.Duration{friend: -2 * time.Hour, peer: -2 * time.Hour, mapped: -2 * time.Hour}, newcomer, false, ErrTableFull, nil},
		{"refuses above the limit while too few ran out", map[netip.Addr]time.Duration{testIP(0): -time.Hour, testIP(1): time.Hour, testIP(2): time.Hour, testIP(3): time.Hour, testIP(4): time.Hour}, newcomer, false, ErrTableFull, []netip.Addr{testIP(0)}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			st := newTestTable(t, 3, friend)
			st.LinkUp(peer)
			err := st.storage.SaveMapping("mapped.myco", mapped)
			if err != nil {
				t.Fatal(err)
			}
			for ip, hold := range test.holds {
				addHeld(t, st, ip, now.Add(hold))
			}

			err = st.AddRouter(&m.PublicAddress{IP: test.newcomer, Type: crop.KeyPairTypeEd25519}, test.pastLimit)
			if !errors.Is(err, test.want) {
				t.Fatalf("got %v, want %v", err, test.want)
			}
			if added := st.GetSession(test.newcomer) != nil; added != (test.want == nil) {
				t.Errorf("newcomer added: %v", added)
			}
			for ip := range test.holds {
				evicted := st.GetSession(ip) == nil
				want := false
				for _, e := range test.evicted {
					want = want || e == ip
				}
				if evicted != want {
					t.Errorf("router %s evicted: %v, want %v", ip, evicted, want)
				}
			}
		})
	}
}

// TestTableRefusesUntilHoldRunsOut checks that a full router table whose
// routers are all held refuses new routers until the first hold runs out,
// without scanning the table again, and then evicts that router; and that it
// evicts a hundredth of its limit more than it needs, so that a flood of
// newcomers does not scan it for each.
func TestTableRefusesUntilHoldRunsOut(t *testing.T) {
	t.Parallel()

	start := time.Now()
	st := newTestTable(t, 2, netip.Addr{})
	addHeld(t, st, testIP(0), start.Add(time.Minute))
	addHeld(t, st, testIP(1), start.Add(time.Hour))

	st.routersLock.Lock()
	defer st.routersLock.Unlock()
	pinned := st.pinnedRouters()
	if st.makeRoom(start, pinned, 1) {
		t.Fatal("made room while all routers are held")
	}
	if !st.fullUntil.Equal(start.Add(time.Minute)) {
		t.Fatalf("refuses until %v, want the first hold's end", st.fullUntil)
	}
	setHeld(st.routers[testIP(1)], start.Add(-time.Hour))
	if st.makeRoom(start.Add(30*time.Second), pinned, 1) {
		t.Fatal("scanned the table again before the first hold ran out")
	}
	setHeld(st.routers[testIP(1)], start.Add(time.Hour))
	if st.makeRoom(start.Add(time.Minute).Add(time.Nanosecond), pinned, 1) != true || st.routers[testIP(0)] != nil {
		t.Fatal("did not evict the router whose hold ran out")
	}

	// Batches: a hundredth of the limit more.
	flooded := newTestTable(t, 200, netip.Addr{})
	for i := range 200 {
		addHeld(t, flooded, testIP(100+i), start.Add(-time.Hour))
	}
	err := flooded.AddRouter(&m.PublicAddress{IP: testIP(0), Type: crop.KeyPairTypeEd25519}, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(flooded.routers); got != 198 {
		t.Fatalf("table holds %d routers after a newcomer, want 198", got)
	}
}

// TestTableCutsReplayHoldsForNewcomers checks that a full router table evicts
// for a new router one that only the replay hold of a signed frame keeps, once
// no router's holds ran out, so that signed frames from many identities cannot
// keep newcomers out; that it evicts the one that entered last first, so that
// a flood of newcomers evicts its own entries and the routers that were there
// before keep their latest times; that the cleanup, which evicts only above
// the limit, keeps such routers; and that the evicted entry refuses the
// frame's replay. The steps run in order on one table.
func TestTableCutsReplayHoldsForNewcomers(t *testing.T) {
	t.Parallel()

	st := newTestTable(t, 3, netip.Addr{})
	addHeld(t, st, testIP(0), time.Now().Add(-time.Hour))
	// The newer router's replay hold ends later, so that the order is not
	// that of the holds' ends.
	seqTime := time.Now()
	signed := make([]*Session, 0, 2)
	for i, ip := range []netip.Addr{testIP(1), testIP(2)} {
		err := st.AddRouter(&m.PublicAddress{IP: ip, Type: crop.KeyPairTypeEd25519}, false)
		if err != nil {
			t.Fatal(err)
		}
		s := st.GetSession(ip)
		err = s.CheckSignedTime(seqTime.Add(time.Duration(i) * time.Second))
		if err != nil {
			t.Fatal(err)
		}
		signed = append(signed, s)
	}
	older, newer := signed[0], signed[1]
	st.routersLock.Lock()
	older.createdAt = newer.createdAt.Add(-time.Hour)
	st.routersLock.Unlock()
	addHeld(t, st, testIP(3), time.Now().Add(-time.Hour))

	st.routersLock.Lock()
	st.makeRoom(time.Now(), st.pinnedRouters(), 0)
	st.routersLock.Unlock()
	if st.GetSession(testIP(1)) == nil || st.GetSession(testIP(2)) == nil {
		t.Fatal("cleanup evicted a router that a replay hold keeps")
	}

	err := st.AddRouter(&m.PublicAddress{IP: testIP(4), Type: crop.KeyPairTypeEd25519}, false)
	if err != nil {
		t.Fatal(err)
	}
	if st.GetSession(testIP(1)) == nil || st.GetSession(testIP(2)) == nil {
		t.Fatal("evicted a router that a replay hold keeps before one whose hold ran out")
	}
	setHeld(st.GetSession(testIP(4)), time.Now().Add(time.Hour))
	err = st.AddRouter(&m.PublicAddress{IP: testIP(5), Type: crop.KeyPairTypeEd25519}, false)
	if err != nil {
		t.Fatalf("newcomer while only replay holds keep routers: %v", err)
	}
	if st.GetSession(testIP(2)) != nil {
		t.Fatal("kept the router that entered last and only a replay hold keeps")
	}
	if st.GetSession(testIP(1)) == nil {
		t.Fatal("evicted the router that entered before the newer one")
	}
	err = newer.CheckSignedTime(seqTime.Add(time.Second))
	if !errors.Is(err, ErrRouterEvicted) {
		t.Fatalf("replay on the evicted entry: got %v, want %v", err, ErrRouterEvicted)
	}
}

// TestTableHolds checks the time for which each event holds a router: a week
// for a connection that this router opened and for a former peer, an hour for
// a connection that the router opened and for keys that were set up, or
// sealed or opened a frame; and that a shorter hold does not cut a longer
// one.
func TestTableHolds(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		event func(st *State, s *Session)
		want  time.Duration
	}{
		{"connection opened here", func(_ *State, s *Session) { s.RecordTraffic(true) }, keepOpenedHere},
		{"connection opened there", func(_ *State, s *Session) { s.RecordTraffic(false) }, keepOpenedThere},
		{"former peer", func(st *State, s *Session) { st.LinkUp(s.id); st.LinkDown(s.id, netip.Prefix{}) }, keepFormerPeer},
		{"keys set up", func(_ *State, s *Session) { s.SetEncryptionSession(setUpEncryption(t)) }, keepKeys},
		{"keys used", func(_ *State, s *Session) { s.RecordKeysUsed() }, keepKeys},
		{"keys without keys", func(_ *State, s *Session) { s.SetEncryptionSession(sessionOfA()) }, 0},
		{"shorter after longer", func(_ *State, s *Session) { s.RecordTraffic(true); s.RecordTraffic(false) }, keepOpenedHere},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			st := newTestTable(t, 10, netip.Addr{})
			before := time.Now()
			s := addHeld(t, st, testIP(0), before)
			test.event(st, s)
			after := time.Now()

			got := s.keptUntil()
			if got.Before(before.Add(test.want)) || got.After(after.Add(test.want)) {
				t.Fatalf("held until %v, want %v from now", got, test.want)
			}
		})
	}
}

// TestCleanDropsIdleKeys checks that cleaning drops and burns encryption
// sessions that were not used for keepKeys, with keys or without, so that keys
// of idle routers do not stay; and keeps keys that were set up since, and a session
// created since, as for a key exchange in progress.
func TestCleanDropsIdleKeys(t *testing.T) {
	t.Parallel()

	now := time.Now()
	st := newTestTable(t, 10, netip.Addr{})
	idle := addHeld(t, st, testIP(0), now)
	idleKeys := setUpEncryption(t)
	idle.SetEncryptionSession(idleKeys)
	idle.keysUsed = now.Add(-keepKeys - time.Second)
	used := addHeld(t, st, testIP(1), now)
	used.SetEncryptionSession(setUpEncryption(t))
	empty := addHeld(t, st, testIP(2), now)
	empty.Encryption()
	empty.keysUsed = now.Add(-keepKeys - time.Second)
	exchanging := addHeld(t, st, testIP(3), now)
	exchanging.Encryption()

	st.clean(now.Add(keepKeys - time.Minute))

	if idle.encryption != nil || empty.encryption != nil {
		t.Error("idle keys or idle empty encryption session kept")
	}
	if idleKeys.IsSetUp() {
		t.Error("dropped idle keys not burned")
	}
	if used.encryption == nil || exchanging.encryption == nil {
		t.Error("keys set up or encryption session created since dropped")
	}
}

// TestCleanShrinksTable checks that cleaning evicts routers whose holds ran
// out while the table holds more than its limit, as it may after routers
// were admitted past it, also while the table refuses newcomers, and keeps
// held ones.
func TestCleanShrinksTable(t *testing.T) {
	t.Parallel()

	now := time.Now()
	st := newTestTable(t, 2, netip.Addr{})
	addHeld(t, st, testIP(0), now.Add(-2*time.Hour))
	addHeld(t, st, testIP(1), now.Add(-time.Hour))
	addHeld(t, st, testIP(2), now.Add(time.Hour))
	addHeld(t, st, testIP(3), now.Add(time.Hour))
	st.fullUntil = now.Add(time.Hour)

	st.clean(now)

	if st.GetSession(testIP(0)) != nil || st.GetSession(testIP(1)) != nil {
		t.Error("router whose hold ran out kept above the limit")
	}
	if st.GetSession(testIP(2)) == nil || st.GetSession(testIP(3)) == nil {
		t.Error("held router evicted")
	}
}

// TestFormerPeerPerNetwork checks that the router table holds for
// keepFormerPeer only the latest former peer of each network that links came
// from, so that a host that peers with one new identity after another and
// hangs up cannot fill the table with routers that newcomers cannot evict;
// that a peer that came back through another network moves there, and keeps
// its hold when the next peer of its old network goes; that links without a
// network hold their peers all the same; and that an evicted former peer
// frees its network. The steps run in order on one table.
func TestFormerPeerPerNetwork(t *testing.T) {
	t.Parallel()

	st := newTestTable(t, 10, netip.Addr{})
	ipv4, ipv6 := netip.MustParsePrefix("192.0.2.1/32"), netip.MustParsePrefix("2001:db8::/48")
	routers := make([]*Session, 6)
	for i := range routers {
		routers[i] = addHeld(t, st, testIP(i), time.Now().Add(-time.Hour))
	}
	held := func(i int) bool {
		return routers[i].firmlyKeptUntil().After(time.Now().Add(keepFormerPeer - time.Hour))
	}
	for _, step := range []struct {
		peer    int
		network netip.Prefix
		held    []int
	}{
		{0, ipv4, []int{0}},
		{1, ipv4, []int{1}},
		{2, ipv6, []int{1, 2}},
		{1, ipv6, []int{1}},
		{3, ipv4, []int{1, 3}},
		{4, netip.Prefix{}, []int{1, 3, 4}},
		{5, netip.Prefix{}, []int{1, 3, 4, 5}},
	} {
		st.LinkUp(routers[step.peer].id)
		st.LinkDown(routers[step.peer].id, step.network)
		for i := range routers {
			if want := slices.Contains(step.held, i); held(i) != want {
				t.Fatalf("after peer %d of %s went: router %d held %v, want %v", step.peer, step.network, i, held(i), want)
			}
		}
	}

	// Router 3's hold ran out first, so that it is the one evicted.
	setHeld(routers[3], time.Now().Add(-3*time.Hour))
	routers[3].formerUntil.Store(0)
	st.routersLock.Lock()
	st.limit = len(st.routers) - 1
	st.makeRoom(time.Now(), st.pinnedRouters(), 0)
	_, ipv4Kept := st.formerPeers[ipv4]
	st.routersLock.Unlock()
	if st.GetSession(routers[3].id) != nil {
		t.Fatal("kept a former peer whose hold ran out")
	}
	if ipv4Kept {
		t.Fatal("an evicted former peer kept its network")
	}
}

// TestSaveAndLoad checks that the state stores at stop at most its limit of
// routers, those held longest first, with their holds and router info, but
// without replay holds, which a restart's floor makes useless and which would
// otherwise return as holds that a newcomer does not cut; and
// that it loads at most its limit of them, those held longest first, with
// their holds, so that what is held across a restart stays held, and skips
// stored routers without an address.
func TestSaveAndLoad(t *testing.T) {
	t.Parallel()

	now := time.Now().Round(0)
	info := &m.RouterInfo{Version: "v1.2.3"}
	st := newTestTable(t, 3, netip.Addr{})
	addrs := make([]*m.PublicAddress, 4)
	for i, until := range []time.Time{
		now.Add(time.Hour), now.Add(-time.Hour), now.Add(7 * 24 * time.Hour), now.Add(-2 * time.Hour),
	} {
		addrs[i] = testAddress(t, crop.KeyPairTypeEd25519)
		addHeldAddress(t, st, addrs[i], until)
	}
	err := st.AddPublicRouterInfo(addrs[2].IP, info)
	if err != nil {
		t.Fatal(err)
	}
	err = st.GetSession(addrs[1].IP).CheckSignedTime(time.Now())
	if err != nil {
		t.Fatal(err)
	}

	err = st.Stop()
	if err != nil {
		t.Fatal(err)
	}

	stored := st.storage.LoadRouters()
	if len(stored) != 3 {
		t.Fatalf("stored %d routers, want the limit of 3", len(stored))
	}
	byIP := make(map[netip.Addr]*storage.StoredRouter)
	for _, r := range stored {
		byIP[r.Address.IP] = r
	}
	if byIP[addrs[3].IP] != nil {
		t.Error("stored the router whose hold ran out first")
	}
	if r := byIP[addrs[2].IP]; r == nil || !r.KeepUntil.Equal(now.Add(7*24*time.Hour)) || r.PublicInfo != info {
		t.Errorf("stored %+v, want the hold and router info", r)
	}
	if r := byIP[addrs[1].IP]; r == nil || !r.KeepUntil.Equal(now.Add(-time.Hour)) {
		t.Errorf("stored %+v, want the hold without the replay hold", r)
	}

	store := storage.NewMemStorage()
	store.SaveRouters(append(stored, &storage.StoredRouter{}))
	loaded := New(&instanceStub{ConfigStub: &config.Config{
		Router: config.Router{NetworkSize: 2},
	}}, store)
	if len(loaded.routers) != 2 || loaded.GetSession(addrs[1].IP) != nil {
		t.Fatalf("loaded %d routers, want the two held longest", len(loaded.routers))
	}
	if got := loaded.GetSession(addrs[2].IP).keptUntil(); !got.Equal(now.Add(7 * 24 * time.Hour)) {
		t.Fatalf("loaded hold %v, want the stored one", got)
	}
}

// TestLoadDropsUnverifiedRouters checks that the state leaves out a stored
// router whose IP does not derive from its key, such as one whose entry holds
// another router's key, and keeps those that verify, so that a corrupted or
// changed state file cannot make the table check a router's messages against
// another key; and that the real router can then be added.
func TestLoadDropsUnverifiedRouters(t *testing.T) {
	t.Parallel()

	valid := testAddress(t, crop.KeyPairTypeEd25519)
	victim := testAddress(t, crop.KeyPairTypeEd25519)
	other := testAddress(t, crop.KeyPairTypeEd25519)
	swapped := *victim
	swapped.PublicKey = other.PublicKey
	changedEasing := *other
	changedEasing.Easing++

	st := newTestTable(t, 10, netip.Addr{})
	st.load([]*storage.StoredRouter{{Address: valid}, {Address: &swapped}, {Address: &changedEasing}})
	if st.GetSession(valid.IP) == nil {
		t.Error("left out a router that verifies")
	}
	if st.GetSession(victim.IP) != nil {
		t.Error("loaded a router with another router's key")
	}
	if st.GetSession(other.IP) != nil {
		t.Error("loaded a router whose easing was changed")
	}

	err := st.AddRouter(victim, false)
	if err != nil {
		t.Fatal(err)
	}
	if s := st.GetSession(victim.IP); s == nil || !slices.Equal(s.address.PublicKey, victim.PublicKey) {
		t.Error("the real router was not added with its key")
	}
}

// TestTableConcurrent checks that adding, holding, cleaning and reading
// routers from many goroutines is safe; run it with the race detector.
func TestTableConcurrent(t *testing.T) {
	t.Parallel()

	st := newTestTable(t, 50, netip.Addr{})
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for j := range 100 {
				ip := testIP(i*100 + j)
				err := st.AddRouter(&m.PublicAddress{IP: ip, Type: crop.KeyPairTypeEd25519}, false)
				if err != nil && !errors.Is(err, ErrTableFull) {
					t.Error(err)
				}
				if s := st.GetSession(ip); s != nil {
					s.RecordTraffic(j%2 == 0)
					_ = s.CheckSignedTime(time.Now())
				}
				st.ReplayInfo(ip)
				if j%25 == 0 {
					st.clean(time.Now())
					st.LinkUp(ip)
					st.LinkDown(ip, netip.Prefix{})
				}
			}
		})
	}
	wg.Wait()
	_ = st.QueryRouters(storage.NewRouterQuery(nil, nil, 10))
}

// setUpEncryption returns an encryption session with keys.
func setUpEncryption(t *testing.T) *EncryptionSession {
	t.Helper()

	client := sessionOfA()
	kxKey, err := client.InitKeyClientStart([]string{m.DefaultSuite})
	if err != nil {
		t.Fatal(err)
	}
	reply, replyType, err := sessionOfB().InitKeyServer(kxKey, []string{m.DefaultSuite})
	if err != nil {
		t.Fatal(err)
	}
	err = client.InitKeyClientComplete(reply, replyType)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

// TestTableEvictsNewRoutersLast checks that a new router is held until it was
// added, so that a full table evicts the routers whose holds ran out before
// it first.
func TestTableEvictsNewRoutersLast(t *testing.T) {
	t.Parallel()

	st := newTestTable(t, 2, netip.Addr{})
	addHeld(t, st, testIP(0), time.Now().Add(-time.Hour))
	for _, ip := range []netip.Addr{testIP(1), testIP(2)} {
		err := st.AddRouter(&m.PublicAddress{IP: ip, Type: crop.KeyPairTypeEd25519}, false)
		if err != nil {
			t.Fatal(err)
		}
	}

	if st.GetSession(testIP(0)) != nil {
		t.Error("kept the router whose hold ran out first")
	}
	if st.GetSession(testIP(1)) == nil {
		t.Error("evicted the new router for the next one")
	}
}

// TestEvictedRouterRefusesSignedFrames checks that eviction checks a router's
// hold again under the lock under which a signed frame raises it, and keeps
// the router if a frame raised it since the table was scanned; and that an
// evicted entry refuses signed frames, so that a frame checked on it while
// the router is evicted cannot pass the replay check again on the router's
// next entry.
func TestEvictedRouterRefusesSignedFrames(t *testing.T) {
	t.Parallel()

	now := time.Now()
	st := newTestTable(t, 1, netip.Addr{})
	s := addHeld(t, st, testIP(0), now.Add(-time.Hour))

	err := s.CheckSignedTime(now)
	if err != nil {
		t.Fatal(err)
	}
	if s.evict(now, false) {
		t.Fatal("evicted a router that a signed frame holds")
	}

	setHeld(s, now.Add(-time.Hour))
	err = st.AddRouter(&m.PublicAddress{IP: testIP(1), Type: crop.KeyPairTypeEd25519}, false)
	if err != nil {
		t.Fatal(err)
	}
	if st.GetSession(testIP(0)) != nil {
		t.Fatal("kept the router whose hold ran out")
	}
	err = s.CheckSignedTime(now.Add(time.Second))
	if !errors.Is(err, ErrRouterEvicted) {
		t.Fatalf("got %v, want %v", err, ErrRouterEvicted)
	}
}

// TestSessionBurnsReplacedKeys checks that a router session burns the
// encryption session that it replaces or drops, but not one that is set
// again; that recording the keys of a key exchange set up in place records
// them only while their session is the router's, and puts back neither a
// replaced session nor burns its replacement; and that eviction burns the
// keys of the evicted router. Keys that a router no longer uses must not stay
// usable, and a key exchange that a replacement overtook must not destroy it.
func TestSessionBurnsReplacedKeys(t *testing.T) {
	t.Parallel()

	now := time.Now()
	st := newTestTable(t, 1, netip.Addr{})
	s := addHeld(t, st, testIP(0), now)
	first, second := setUpEncryption(t), setUpEncryption(t)

	s.SetEncryptionSession(first)
	s.SetEncryptionSession(first)
	if !first.IsSetUp() {
		t.Fatal("setting the session again burned it")
	}
	if !s.RecordKeysSetUp(first) {
		t.Fatal("keys of the router's session not recorded")
	}
	s.SetEncryptionSession(second)
	if first.IsSetUp() {
		t.Fatal("replaced session not burned")
	}
	if s.RecordKeysSetUp(first) {
		t.Fatal("recorded the keys of a replaced session")
	}
	if s.RecordKeysSetUp(setUpEncryption(t)) {
		t.Fatal("recorded the keys of another session")
	}
	if s.Encryption() != second || !second.IsSetUp() {
		t.Fatal("recording another session's keys changed the router's")
	}
	s.SetEncryptionSession(nil)
	if second.IsSetUp() {
		t.Fatal("dropped session not burned")
	}

	third := setUpEncryption(t)
	s.SetEncryptionSession(third)
	setHeld(s, now.Add(-time.Hour))
	err := st.AddRouter(&m.PublicAddress{IP: testIP(1), Type: crop.KeyPairTypeEd25519}, false)
	if err != nil {
		t.Fatal(err)
	}
	if st.GetSession(testIP(0)) != nil {
		t.Fatal("kept the router whose hold ran out")
	}
	if third.IsSetUp() {
		t.Fatal("evicted router's keys not burned")
	}
}

// TestDropEncryptionSession checks that dropping an encryption session drops
// and burns it only while it is the router's, so that keys that a frame found
// to be broken are not used again, and a session that replaced them stays.
func TestDropEncryptionSession(t *testing.T) {
	t.Parallel()

	st := newTestTable(t, 10, netip.Addr{})
	s := addHeld(t, st, testIP(0), time.Now())
	current, other := setUpEncryption(t), setUpEncryption(t)
	s.SetEncryptionSession(current)

	if s.DropEncryptionSession(other) || !other.IsSetUp() {
		t.Fatal("dropped or burned a session that is not the router's")
	}
	if s.Encryption() != current || !current.IsSetUp() {
		t.Fatal("dropping another session changed the router's")
	}
	if !s.DropEncryptionSession(current) {
		t.Fatal("did not drop the router's session")
	}
	if current.IsSetUp() || s.Encryption() == current {
		t.Fatal("dropped session not burned or still the router's")
	}
}

// TestIdentitySuites checks that a router whose config accepts identities of
// some suites only refuses other routers with an identity of another suite,
// with ErrIdentityNotAccepted, and leaves them out when it loads its stored
// routers, so that such a router never gets into its table; and that it
// takes routers of an accepted suite.
func TestIdentitySuites(t *testing.T) {
	t.Parallel()

	classic := testAddress(t, crop.KeyPairTypeEd25519)
	solid := testAddress(t, crop.SolidV1.KeyPairType())
	newState := func() *State {
		return New(&instanceStub{
			IdentityStub: &m.Address{IP: testRouterA},
			ConfigStub:   &config.Config{Router: config.Router{IdentitySuites: []string{"SolidV1"}}},
		}, nil)
	}

	added := newState()
	err := added.AddRouter(classic, true)
	if !errors.Is(err, ErrIdentityNotAccepted) {
		t.Fatalf("added a router of a suite that is not accepted: %v", err)
	}
	err = added.AddRouter(solid, false)
	if err != nil {
		t.Fatal(err)
	}

	loaded := newState()
	loaded.load([]*storage.StoredRouter{{Address: classic}, {Address: solid}})
	for name, st := range map[string]*State{"added": added, "loaded": loaded} {
		if st.GetSession(classic.IP) != nil {
			t.Errorf("%s: table holds a router of a suite that is not accepted", name)
		}
		if st.GetSession(solid.IP) == nil {
			t.Errorf("%s: table lacks a router of an accepted suite", name)
		}
	}
}

// TestNearestRoutersOffline checks that a router that said that it goes offline
// is not among the nearest routers, which this router dials, until it announces
// itself again, but no longer than offlineTime after its last announcement: a
// router that restarted and dials nobody has no link to announce itself on, and
// would otherwise stay cut off.
func TestNearestRoutersOffline(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		st := newTestTable(t, 10, netip.Addr{})
		router := testAddress(t, crop.KeyPairTypeEd25519)
		err := st.AddRouter(router, false)
		if err != nil {
			t.Fatal(err)
		}
		announce := func() {
			err := st.AddPublicRouterInfo(router.IP, &m.RouterInfo{IANA: []string{"192.0.2.1"}, Listeners: []string{"tcp:47369"}})
			if err != nil {
				t.Fatal(err)
			}
		}
		check := func(when string, want int) {
			t.Helper()
			nearest, err := st.QueryNearestRouters(router.IP, 10)
			if err != nil {
				t.Fatal(err)
			}
			if len(nearest) != want {
				t.Errorf("%s: %d nearest routers, want %d", when, len(nearest), want)
			}
		}

		announce()
		check("announced", 1)
		err = st.MarkRouterOffline(router.IP)
		if err != nil {
			t.Fatal(err)
		}
		check("offline", 0)
		announce()
		check("announced again", 1)
		err = st.MarkRouterOffline(router.IP)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(offlineTime - time.Second)
		check("offline for almost offlineTime", 0)
		time.Sleep(time.Second)
		check("offline for offlineTime", 1)
	})
}
