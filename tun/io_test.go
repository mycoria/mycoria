package tun

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"runtime"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/frame"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/mgr"
	"github.com/mycoria/mycoria/state"
)

// fakeTUN is a TUN device of the TUN library without a system behind it. It
// behaves as the library does on the system of the test. Its unset methods
// panic.
type fakeTUN struct {
	tun.Device

	// toRead are the packets that Read returns, one at a time.
	toRead chan []byte
	// written gets a copy of each packet that Write is called with.
	written chan []byte
	// failWrite makes Write return that it wrote nothing.
	failWrite bool
}

// errFakeClosed is the error of a Read when there are no more packets.
var errFakeClosed = errors.New("fake device closed")

func (f *fakeTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	packet, ok := <-f.toRead
	if !ok {
		return 0, errFakeClosed
	}
	if runtime.GOOS == "darwin" {
		// Panics if there is no space for the address family in front of the
		// packet, as the library does.
		_ = bufs[0][offset-4:]
	}
	sizes[0] = copy(bufs[0][offset:], packet)
	return 1, nil
}

func (f *fakeTUN) Write(bufs [][]byte, offset int) (int, error) {
	f.written <- bytes.Clone(bufs[0][offset:])
	switch {
	case f.failWrite:
		return 0, nil
	case runtime.GOOS == "linux":
		return len(bufs[0]), nil // The bytes.
	default:
		return 1, nil // The packets.
	}
}

// tunInstance is a stub of what a Device needs of the router.
type tunInstance struct {
	config  *config.Config
	builder *frame.Builder
}

func (i *tunInstance) Version() string              { return "test" }
func (i *tunInstance) Config() *config.Config       { return i.config }
func (i *tunInstance) Identity() *m.Address         { return nil }
func (i *tunInstance) State() *state.State          { return nil }
func (i *tunInstance) FrameBuilder() *frame.Builder { return i.builder }

// newTestDevice returns a device on fake with the MTU, whose workers stop
// when the test ends.
func newTestDevice(t *testing.T, fake *fakeTUN, mtu int) *Device {
	t.Helper()

	c := &config.Config{}
	c.SetTunMTU(mtu)
	d := &Device{
		mgr:           mgr.New("tundevice"),
		tun:           fake,
		RecvRaw:       make(chan []byte, 10),
		SendRaw:       make(chan []byte, 10),
		SendFrame:     make(chan frame.Frame, 10),
		sendRawOffset: 10,
		instance:      &tunInstance{config: c, builder: frame.NewFrameBuilder()},
	}
	t.Cleanup(d.mgr.Cancel)
	return d
}

// testPacket returns an IPv6 packet of the size whose bytes differ from their
// neighbours', so that a packet that is moved by some bytes is another one.
func testPacket(size int) []byte {
	packet := make([]byte, size)
	for i := range packet {
		packet[i] = byte(i % 251)
	}
	packet[0] = 6 << 4
	return packet
}

// TestTunReader checks that the reader hands on each packet as the device
// returned it, also one that fills the MTU, and at the start of a whole slice
// of the pool: the TUN library needs space in front of a packet on macOS,
// without which it panics, or cuts off the end of the packet if the slice is
// not larger for it; and the pool drops a slice that is cut at the front,
// which costs an allocation for each packet.
func TestTunReader(t *testing.T) {
	t.Parallel()

	// A packet of 1600 bytes fills one of the pool's slices.
	for _, mtu := range []int{config.MinTunMTU, 1600, config.DefaultTunMTU, config.MaxTunMTU} {
		t.Run(fmt.Sprintf("MTU %d", mtu), func(t *testing.T) {
			t.Parallel()

			fake := &fakeTUN{toRead: make(chan []byte, 10)}
			d := newTestDevice(t, fake, mtu)
			wantCap := cap(d.instance.FrameBuilder().GetPooledSlice(readOffset + mtu))

			// Read more than one packet, so that the reader refills its slices.
			packets := [][]byte{testPacket(mtu), testPacket(44), testPacket(mtu)}
			for _, packet := range packets {
				fake.toRead <- packet
			}
			d.mgr.Go("read packets", d.tunReader)
			for i, want := range packets {
				select {
				case got := <-d.RecvRaw:
					if !bytes.Equal(got, want) {
						t.Errorf("packet %d of %d bytes arrived changed, with %d bytes", i, len(want), len(got))
					}
					if cap(got) != wantCap {
						t.Errorf("packet %d is in a slice of %d bytes, want a whole one of %d", i, cap(got), wantCap)
					}
				case <-time.After(10 * time.Second):
					t.Fatalf("packet %d did not arrive", i)
				}
			}

			// End the reader: it stops when a read fails after the manager
			// was canceled.
			d.mgr.Cancel()
			close(fake.toRead)
			if !d.mgr.WaitForWorkers(10 * time.Second) {
				t.Error("the reader did not stop")
			}
		})
	}
}

// TestTunWriter checks that the writer reports a packet that the device did
// not write in full, and only such a one, by what the TUN library returns on
// each system: the bytes on Linux, the packets elsewhere. It changes the
// default logger, which a manager takes when it is made, and with it the
// output of the log package, so it does not run in parallel, and it restores
// both.
func TestTunWriter(t *testing.T) { //nolint:paralleltest // See above.
	// Setting a logger that is not the default one redirects the log
	// package, which restoring the default one does not undo.
	defer func(old *slog.Logger, w io.Writer, flags int) {
		slog.SetDefault(old)
		log.SetOutput(w)
		log.SetFlags(flags)
	}(slog.Default(), log.Writer(), log.Flags())

	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprintf("fail %v", fail), func(t *testing.T) {
			var logs bytes.Buffer
			slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelError})))

			fake := &fakeTUN{written: make(chan []byte, 10), failWrite: fail}
			d := newTestDevice(t, fake, config.DefaultTunMTU)
			d.mgr.Go("write packets", d.tunWriter)

			want := testPacket(100)
			data, _ := d.AddSendRawOffset(want)
			d.SendRaw <- data
			select {
			case got := <-fake.written:
				if !bytes.Equal(got, want) {
					t.Errorf("wrote %x, want %x", got, want)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the packet was not written")
			}

			// The writer checks the result before it stops, so the log is
			// complete, and nobody writes to it, once it has.
			d.mgr.Cancel()
			if !d.mgr.WaitForWorkers(10 * time.Second) {
				t.Fatal("the writer did not stop")
			}
			if got := logs.Len() > 0; got != fail {
				t.Errorf("reported an error: %v, want %v; log: %s", got, fail, logs.String())
			}
		})
	}
}
