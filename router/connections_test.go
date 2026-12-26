package router

import (
	"context"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/mycoria/mycoria/config"
)

// TestUnreachableMarkExpires checks that an "unreachable" error from a router
// on the route marks the allowed connections to the router that it names as
// unreachable only for errorStatusTime, after which they are allowed again,
// also as the dashboard shows them, so that a router that is reachable again
// is tried again; and that it leaves connections that are prohibited or
// denied as they are, so that the mark's expiry cannot lift a refusal.
func TestUnreachableMarkExpires(t *testing.T) {
	t.Parallel()

	r := newTestRouter(t)
	dst, reporter := netip.MustParseAddr("fd00::1"), netip.MustParseAddr("fd00::2")
	addTestRoute(t, r, dst, reporter)
	allowed, allowedKey := testConn(r, dst, 1000, connStatusAllowed)
	prohibited, _ := testConn(r, dst, 1001, connStatusProhibited)
	denied, _ := testConn(r, dst, 1002, connStatusDenied)
	data, err := cbor.Marshal(&unreachableMsg{Unreachable: dst})
	if err != nil {
		t.Fatal(err)
	}

	err = r.ErrorPing.Handle(testWorker(t),
		testPingFrame(t, reporter, r.instance.Identity().IP, data),
		&PingHeader{PingType: errorPingType, PingCode: uint8(pingCodeErrorUnreachable)}, data,
	)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	if got := allowed.currentStatus(now); got != connStatusUnreachable {
		t.Fatalf("allowed connection is %s after the error, want unreachable", got.Name())
	}
	if prohibited.currentStatus(now) != connStatusProhibited || denied.currentStatus(now) != connStatusDenied {
		t.Fatal("marked a refused connection as unreachable")
	}
	allowed.unreachableAt.Add(-int64(errorStatusTime/time.Second) - 1)
	for _, conn := range r.exportConnsRaw(time.Minute) {
		if conn.LocalPort == allowedKey.localPort && conn.StatusName != connStatusAllowed.Name() {
			t.Fatalf("dashboard shows the connection as %s after the mark expired, want allowed", conn.StatusName)
		}
	}
	// Mark the connection again, with the expired time, as the dashboard
	// check expired it: checkPolicy must expire it itself.
	allowed.status.Store(uint32(connStatusUnreachable))
	status, _, _ := r.checkPolicy(testWorker(t), false, allowedKey, 10)
	if status != connStatusAllowed {
		t.Fatalf("connection is %s after the mark expired, want allowed", status.Name())
	}
}

// TestSimilarUnreachableExpires checks that a new connection to a router takes
// over another connection's unreachable mark only while the mark lasts, and
// with the time of the mark, so that both expire at once; and that a new
// connection that the policy prohibits stays prohibited.
func TestSimilarUnreachableExpires(t *testing.T) {
	t.Parallel()

	r := newTestRouter(t)
	w := testWorker(t)
	dst := netip.MustParseAddr("fd00::1")
	marked, _ := testConn(r, dst, 1000, connStatusAllowed)
	marked.markUnreachable(time.Now().Unix() - 1)

	fresh, freshKey := testConn(r, dst, 1001, connStatusAllowed)
	if got := r.checkSimilarOutboundStatus(w, freshKey); got != connStatusUnreachable ||
		fresh.unreachableAt.Load() != marked.unreachableAt.Load() {
		t.Fatalf("new connection is %s, marked at %d, want the mark of %d", got.Name(), fresh.unreachableAt.Load(), marked.unreachableAt.Load())
	}
	_, prohibitedKey := testConn(r, dst, 1002, connStatusProhibited)
	if got := r.checkSimilarOutboundStatus(w, prohibitedKey); got != connStatusProhibited {
		t.Fatalf("prohibited connection is %s, want prohibited", got.Name())
	}

	expired := time.Now().Add(-errorStatusTime - time.Second).Unix()
	marked.unreachableAt.Store(expired)
	fresh.unreachableAt.Store(expired)
	_, laterKey := testConn(r, dst, 1003, connStatusAllowed)
	if got := r.checkSimilarOutboundStatus(w, laterKey); got != connStatusAllowed {
		t.Fatalf("new connection is %s after the mark expired, want allowed", got.Name())
	}
}

// BenchmarkCheckSimilarOutboundStatus measures the check that every outbound
// packet runs, with as many entries as the router keeps of connections that
// other routers can open: spread over 1024 routers, and over as few as
// maxConnStatesToOpen allows, which is what a router can bring about for the
// packets to itself.
func BenchmarkCheckSimilarOutboundStatus(b *testing.B) {
	for _, routers := range []int{1024, maxOpenableConnStates / maxConnStatesToOpen} {
		b.Run(fmt.Sprintf("%d routers", routers), func(b *testing.B) {
			r := newTestRouter(b)
			remote := func(i int) netip.Addr {
				return netip.MustParseAddr(fmt.Sprintf("fd00::%x", i%routers+1))
			}
			for i := range maxOpenableConnStates {
				entry := &connStateEntry{openable: true}
				entry.lastSeen.Store(time.Now().Unix())
				entry.status.Store(uint32(connStatusAllowed))
				r.setConnState(connStateKey{remoteIP: remote(i), protocol: 6, remotePort: uint16(i)}, entry)
			}
			key := connStateKey{remoteIP: remote(1), protocol: 6, remotePort: 1}
			w := testWorker(b)

			for b.Loop() {
				r.checkSimilarOutboundStatus(w, key)
			}
		})
	}
}

// TestConnStatesIndex checks that the index of the connection entries by
// remote router holds exactly the entries that the router keeps, after
// entries are saved, replaced and removed, also by the cleaner, so that the
// checks that look a router's entries up through it see every entry and no
// removed one, and that the index drops a router without entries, so that it
// does not grow with every router ever seen. The steps run in order on one
// router.
func TestConnStatesIndex(t *testing.T) {
	t.Parallel()

	r := newTestRouter(t)
	check := func(step string) {
		t.Helper()

		r.connStatesLock.RLock()
		defer r.connStatesLock.RUnlock()

		indexed := 0
		for remote, byKey := range r.connStatesByRemote {
			if len(byKey) == 0 {
				t.Errorf("%s: index keeps %s without entries", step, remote)
			}
			for key, entry := range byKey {
				indexed++
				if key.remoteIP != remote || r.connStates[key] != entry {
					t.Errorf("%s: index holds %v under %s, not as kept", step, key, remote)
				}
			}
		}
		if indexed != len(r.connStates) {
			t.Errorf("%s: index holds %d entries, router keeps %d", step, indexed, len(r.connStates))
		}
	}
	newEntry := func(lastSeen time.Time) *connStateEntry {
		entry := &connStateEntry{}
		entry.lastSeen.Store(lastSeen.Unix())
		return entry
	}

	a, b := testConnKey(r, "fd00::1", 1, 1), testConnKey(r, "fd00::2", 1, 1)
	r.setConnState(a, newEntry(time.Now()))
	r.setConnState(b, newEntry(time.Now().Add(-time.Hour)))
	check("saved")
	r.setConnState(a, newEntry(time.Now()))
	check("replaced")
	r.cleanConnStates()
	check("cleaned")
	if _, ok := r.connStatesByRemote[b.remoteIP]; ok {
		t.Error("index keeps a router whose entries the cleaner removed")
	}
	r.connStatesLock.Lock()
	r.removeConnState(a, r.connStates[a])
	r.connStatesLock.Unlock()
	check("removed")
}

// TestDeniedConnsBounded checks that the list of denied connections keeps at
// most maxDeniedConns records, one per connection, each with the bytes of all
// its packets, the time of its first and of its last packet, and that a new
// connection overwrites the one that came first, so that a router that sends
// packets to ever new ports cannot grow it. The steps run in order on one
// list.
func TestDeniedConnsBounded(t *testing.T) {
	t.Parallel()

	var d deniedConns
	start := time.Unix(1_000_000, 0)
	key := func(port int) connStateKey {
		return connStateKey{
			localIP:   netip.MustParseAddr("fd00::1"),
			remoteIP:  netip.MustParseAddr("fd00::2"),
			protocol:  6,
			localPort: uint16(port), //nolint:gosec // The test's ports fit.
		}
	}
	for port := range maxDeniedConns + 10 {
		d.record(key(port), 10, start.Add(time.Duration(port)*time.Second))
	}
	d.record(key(20), 5, start.Add(time.Hour))

	records := map[uint16]ExportedConnection{}
	for _, conn := range d.export(0) {
		records[conn.LocalPort] = conn
	}
	if len(records) != maxDeniedConns || len(d.index) != maxDeniedConns {
		t.Fatalf("kept %d records, %d in the index; want %d", len(records), len(d.index), maxDeniedConns)
	}
	for port := range 10 {
		if _, ok := records[uint16(port)]; ok { //nolint:gosec // The test's ports fit.
			t.Errorf("connection %d of the first ten kept", port)
		}
	}
	got := records[20]
	want := ExportedConnection{
		LocalIP:     key(20).localIP,
		RemoteIP:    key(20).remoteIP,
		Protocol:    6,
		LocalPort:   20,
		Inbound:     true,
		StatusName:  connStatusDenied.Name(),
		StatusColor: connStatusDenied.ColorName(),
		FirstSeen:   start.Add(20 * time.Second),
		LastSeen:    start.Add(time.Hour),
		DataIn:      15,
	}
	if got != want {
		t.Errorf("record of a connection with two packets is %+v, want %+v", got, want)
	}
	if n := len(d.export(start.Add(time.Hour).Unix())); n != 1 {
		t.Errorf("exported %d records seen since the last packet, want 1", n)
	}
}

// TestDeniedConnsInExport checks that an inbound connection that the policy
// denies shows in the exported connections as denied and inbound, with the
// bytes of its packets, and still gets no connection entry, so that the
// dashboard shows what the policy refused without a router filling the
// entries.
func TestDeniedConnsInExport(t *testing.T) {
	t.Parallel()

	r := newTestRouter(t)
	w := testWorker(t)
	key := testConnKey(r, "fd00::1", 22, 1000)
	for range 2 {
		r.checkPolicy(w, true, key, 100)
	}

	conns := r.ExportConnections(time.Minute)
	if len(conns) != 1 {
		t.Fatalf("exported %d connections, want the denied one", len(conns))
	}
	conn := conns[0]
	if conn.RemoteIP != key.remoteIP || conn.LocalPort != 22 || !conn.Inbound ||
		conn.StatusName != connStatusDenied.Name() || conn.DataIn != 200 {
		t.Errorf("exported %+v, want the denied inbound connection with 200 bytes", conn)
	}
	if _, ok := r.getConnState(key); ok {
		t.Error("kept an entry for a denied inbound connection")
	}
}

// recordedLog is a log line that recordingHandler recorded.
type recordedLog struct {
	level slog.Level
	msg   string
}

// recordingHandler records the level and message of every log line.
type recordingHandler struct {
	lines *[]recordedLog
}

func (h recordingHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h recordingHandler) WithAttrs([]slog.Attr) slog.Handler       { return h }
func (h recordingHandler) WithGroup(string) slog.Handler            { return h }
func (h recordingHandler) Handle(_ context.Context, r slog.Record) error {
	*h.lines = append(*h.lines, recordedLog{r.Level, r.Message})
	return nil
}

// TestConnPolicyLogLevels checks the levels at which the connection policy
// logs: at Debug what any router can cause once per packet, the denied
// inbound packets, the prohibited packets that get no entry and the lifted
// prohibitions, so that a router cannot fill the log at the default level;
// and at Warn a prohibited connection when its entry is saved, once per
// entry. It changes the default logger, which a manager takes when it is
// made, and with it the output of the log package, so it does not run in
// parallel, and it restores both. The steps run in order on one router.
func TestConnPolicyLogLevels(t *testing.T) {
	// Setting a logger that is not the default one redirects the log
	// package, which restoring the default one does not undo.
	defer func(old *slog.Logger, w io.Writer, flags int) {
		slog.SetDefault(old)
		log.SetOutput(w)
		log.SetFlags(flags)
	}(slog.Default(), log.Writer(), log.Flags())
	var lines []recordedLog
	slog.SetDefault(slog.New(recordingHandler{&lines}))

	r := newTestRouterWithConfig(t, config.MakeTestConfig(config.Store{
		Router:         config.Router{Isolate: true},
		ServiceConfigs: testServiceConfigs(),
	}))
	w := testWorker(t)
	icmp := func(remote string) connStateKey {
		return connStateKey{localIP: r.instance.Identity().IP, remoteIP: netip.MustParseAddr(remote), protocol: 58}
	}
	const prohibited = "outgoing connection prohibited"
	for _, step := range []struct {
		name    string
		fill    bool
		inbound bool
		key     connStateKey
		want    []recordedLog
	}{
		{
			"inbound packet without a service", false, true, testConnKey(r, "fd00::1", 22, 1000),
			[]recordedLog{{slog.LevelDebug, "incoming connection denied"}},
		},
		{
			"connection to a router that is not a friend", false, false, testConnKey(r, "fd00::2", 1000, 443),
			[]recordedLog{{slog.LevelWarn, prohibited}},
		},
		{
			"ICMPv6 to a router that is not a friend", false, false, icmp("fd00::3"),
			[]recordedLog{{slog.LevelWarn, prohibited}},
		},
		{
			"ICMPv6 from that router", false, true, icmp("fd00::3"),
			[]recordedLog{{slog.LevelDebug, "prohibited connection allowed by incoming packet"}},
		},
		{
			"ICMPv6 to a router that is not a friend over the limit", true, false, icmp("fd00::4"),
			[]recordedLog{{slog.LevelDebug, prohibited}},
		},
	} {
		if step.fill {
			fillOpenableConnStates(r)
		}
		lines = nil
		r.checkPolicy(w, step.inbound, step.key, 10)
		if !slices.Equal(lines, step.want) {
			t.Errorf("%s: logged %v, want %v", step.name, lines, step.want)
		}
	}
}
