package router

import (
	"sync"
	"time"
)

// maxDeniedConns is how many denied inbound connections deniedConns keeps:
// enough to show what the policy recently refused, in about 20 KiB.
const maxDeniedConns = 256

// deniedConns holds the most recent inbound connections that the policy
// denied, which get no entry in the connection states, so that the dashboard
// can still show them. It keeps at most maxDeniedConns records and does a map
// lookup per packet, so that a router that sends packets to ever new ports
// cannot grow it, nor make this router do more per packet; such a router can
// push the others out, as a known limit. A new connection overwrites the one
// that came first. The zero value is ready for use; it is safe for
// concurrent use.
type deniedConns struct {
	lock    sync.Mutex
	records [maxDeniedConns]deniedConn
	// index holds the slot of each record's key. The slots fill in order,
	// so that until all are used, next is the number of records.
	index map[connStateKey]int
	// next is the slot that the next new connection takes.
	next int
}

// deniedConn is the record of a denied inbound connection.
type deniedConn struct {
	key       connStateKey
	dataIn    uint64
	firstSeen int64
	lastSeen  int64
}

// record adds a denied inbound packet of dataLength bytes of the connection
// key, received at now.
func (d *deniedConns) record(key connStateKey, dataLength int, now time.Time) {
	d.lock.Lock()
	defer d.lock.Unlock()

	if d.index == nil {
		d.index = make(map[connStateKey]int, maxDeniedConns)
	}
	slot, ok := d.index[key]
	if !ok {
		slot = d.next
		if len(d.index) == maxDeniedConns {
			delete(d.index, d.records[slot].key)
		}
		d.records[slot] = deniedConn{key: key, firstSeen: now.Unix()}
		d.index[key] = slot
		d.next = (slot + 1) % maxDeniedConns
	}
	d.records[slot].dataIn += uint64(dataLength) //nolint:gosec // A packet's length is not negative.
	d.records[slot].lastSeen = now.Unix()
}

// export returns the denied connections last seen at or after since, in
// Unix seconds, as inbound connections that the policy denied.
func (d *deniedConns) export(since int64) []ExportedConnection {
	d.lock.Lock()
	defer d.lock.Unlock()

	var export []ExportedConnection
	for _, slot := range d.index {
		rec := &d.records[slot]
		if rec.lastSeen < since {
			continue
		}
		export = append(export, ExportedConnection{
			LocalIP:    rec.key.localIP,
			RemoteIP:   rec.key.remoteIP,
			Protocol:   rec.key.protocol,
			LocalPort:  rec.key.localPort,
			RemotePort: rec.key.remotePort,

			Inbound:     true,
			StatusName:  connStatusDenied.Name(),
			StatusColor: connStatusDenied.ColorName(),
			FirstSeen:   time.Unix(rec.firstSeen, 0),
			LastSeen:    time.Unix(rec.lastSeen, 0),

			DataIn: rec.dataIn,
		})
	}
	return export
}
