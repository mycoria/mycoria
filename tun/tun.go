package tun

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/frame"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/mgr"
	"github.com/mycoria/mycoria/state"
)

// Device represents a tun device.
type Device struct {
	mgr *mgr.Manager

	linkName  string
	linkIndex int //nolint:structcheck,unused // Used on Linux and macOS.

	tun tun.Device

	primaryAddress netip.Prefix
	secondaryIPs   []netip.Prefix

	RecvRaw   chan []byte
	SendRaw   chan []byte
	SendFrame chan frame.Frame

	sendRawOffset int

	instance instance
}

// instance is an interface subset of inst.Ance.
type instance interface {
	Version() string
	Config() *config.Config
	Identity() *m.Address
	State() *state.State
	FrameBuilder() *frame.Builder
}

// Create creates a tun device and returns it.
func Create(instance instance) (*Device, error) {
	// Get parameters.
	linkName := instance.Config().System.TunName
	if linkName == "" {
		linkName = DefaultTunName
	}
	err := checkTunName(linkName)
	if err != nil {
		return nil, err
	}
	primaryAddress := netip.PrefixFrom(instance.Identity().IP, 8)
	if !primaryAddress.IsValid() {
		return nil, fmt.Errorf("primary interface IP %v is invalid", primaryAddress)
	}

	// Create device struct.
	d := &Device{
		mgr:            mgr.New("tundevice"),
		linkName:       linkName,
		primaryAddress: primaryAddress,
		secondaryIPs:   make([]netip.Prefix, 0, 2),
		RecvRaw:        make(chan []byte, 1000),
		SendRaw:        make(chan []byte, 1000),
		SendFrame:      make(chan frame.Frame, 1000),
		sendRawOffset:  10,
		instance:       instance,
	}

	// Prep.
	d.PrepTUN()

	// Create tun device.
	t, err := tun.CreateTUN(linkName, instance.Config().TunMTU()) // TODO: Calculate MTU as needed.
	if err != nil {
		return nil, err
	}
	d.tun = t

	// Add primary address to interface.
	if err := d.InitInterface(primaryAddress); err != nil {
		_ = t.Close()
		return nil, fmt.Errorf("failed to add primary address %v: %w", primaryAddress, err)
	}

	return d, nil
}

// Manager returns the module's manager.
func (d *Device) Manager() *mgr.Manager {
	return d.mgr
}

// Start starts brings the device online and starts workers.
func (d *Device) Start() error {
	if err := d.StartInterface(); err != nil {
		return err
	}
	err := routeAPIAddress(d.AddRoute)
	if err != nil {
		// Only networks with a route that covers the API address need this one.
		d.mgr.Warn(
			"failed to add route to the API address, the dashboard and .myco names may be unreachable",
			"address", config.DefaultAPIAddress,
			"err", err,
		)
	}
	d.CheckWorkarounds()

	d.mgr.Go("read packets", d.tunReader)
	d.mgr.Go("write packets", d.tunWriter)
	d.mgr.Go("handle tun events", d.handleTunEvents)
	return nil
}

// routeAPIAddress adds a route to the API address alone with addRoute, the
// AddRoute method of a device whose interface is up. The interface's route to
// all of Mycoria is not enough: a home router that hands out addresses from
// fd00::/64 gives the system a more specific route, which covers the API
// address and would send the packets for the dashboard and the resolver to the
// local network. The route has high priority, so that on Linux, it also wins
// against another one to the API address alone. If another interface has the
// same route already, such as the one of a second router on the device, packets
// keep going there, and the error is an fs.ErrExist. On Windows, there is no
// error then: see AddRoute there.
func routeAPIAddress(addRoute func(prefix netip.Prefix, highPrio bool) error) error {
	apiAddress := config.DefaultAPIAddress
	err := addRoute(netip.PrefixFrom(apiAddress, apiAddress.BitLen()), true)
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("another interface has this route: %w", err)
	}
	return err
}

// Stop closes the interface and stops workers.
func (d *Device) Stop() error {
	d.mgr.Cancel()
	return d.Close()
}

// CheckWorkarounds may be called to make sure any workarounds are correctly
// applied after the network or related resources have changed.
func (d *Device) CheckWorkarounds() {
	// Ignore call if device is nil.
	if d == nil {
		return
	}

	// Apply Chromium workaround.
	if err := d.applyChromiumWorkaround(d.mgr); err != nil {
		d.mgr.Warn(
			"failed to apply chromium workaround",
			"err", err,
		)
	}
}

// applyChromiumWorkaround applies a workaround to enable Chromium to query AAAA records.
func (d *Device) applyChromiumWorkaround(mgr *mgr.Manager) error {
	// Chromium Workaround.
	// Workaround to get Chromium based browsers to resolve IPv6/AAAA even when
	// no global IPv6 connectivity is available.
	// Chromium Docs:
	// https://chromium.googlesource.com/chromium/src/+/refs/heads/main/net/dns/README.md#IPv6-and-connectivity
	// TL;DR: `ip -6 route get 2001:4860:4860::8888` must succeed.

	// Check if disabled.
	if d.instance.Config().System.DisableChromiumWorkaround {
		return nil
	}

	// Parse IP address (+net) that Chromium checks.
	workaroundNet := netip.MustParsePrefix("2001:4860:4860::8888/128")

	// Check if the OS has a route to the IP.
	conn, err := net.DialUDP("udp6", nil, &net.UDPAddr{
		IP:   net.IP(workaroundNet.Addr().AsSlice()),
		Port: 53,
	})
	switch {
	case err == nil:
		// Global IPv6 connectivity seems to be available.
		_ = conn.Close()
	case isNoRoute(err):
		// If not route exists, fake it.
		if err := d.AddRoute(workaroundNet, false); err != nil {
			return fmt.Errorf("add route: %w", err)
		}
		mgr.Debug(
			"chromium workaround applied",
			"workaround-check", err,
		)
	default:
		// Another error occurred.
		mgr.Warn(
			"chromium workaround check failed",
			"err", err,
		)
	}

	return nil
}

// Read one or more packets from the Device (without any additional headers).
// On a successful read it returns the number of packets read, and sets
// packet lengths within the sizes slice. len(sizes) must be >= len(bufs).
// A nonzero offset can be used to instruct the Device on where to begin
// reading into each element of the bufs slice.
func (d *Device) Read(bufs [][]byte, sizes []int, offset int) (n int, err error) {
	return d.tun.Read(bufs, sizes, offset)
}

// Write one or more packets to the device (without any additional headers).
// On a successful write it returns the number of packets written. A nonzero
// offset can be used to instruct the Device on where to begin writing from
// each packet contained within the bufs slice.
func (d *Device) Write(bufs [][]byte, offset int) (int, error) {
	return d.tun.Write(bufs, offset)
}

// TunEvents returns a channel of type Event, which is fed Device events.
func (d *Device) TunEvents() <-chan tun.Event {
	return d.tun.Events()
}

// Close stops the Device and closes the Event channel.
func (d *Device) Close() error {
	return d.tun.Close()
}

// BatchSize returns the preferred/max number of packets that can be read or
// written in a single read/write call. BatchSize must not change over the
// lifetime of a Device.
func (d *Device) BatchSize() int {
	return d.tun.BatchSize()
}

// SendRawOffset returns the required offset of packets submitted via SendRaw.
func (d *Device) SendRawOffset() int {
	return d.sendRawOffset
}

// AddSendRawOffset returns the given data with the required offset of packets
// submitted via SendRaw.
func (d *Device) AddSendRawOffset(data []byte) (withOffset []byte, copied bool) {
	// Don't do anything if there is no required offset.
	if d.sendRawOffset == 0 {
		return data, false
	}

	// Create new slice with offset and copy data.
	withOffset = make([]byte, len(data)+d.sendRawOffset)
	copy(withOffset[d.sendRawOffset:], data)
	return withOffset, true
}

func (d *Device) handleTunEvents(w *mgr.WorkerCtx) error {
	for {
		select {
		case event := <-d.TunEvents():
			switch event {
			case 0:
				w.Info("tun interface event", "event", "closed", "eventID", event)
				return nil
			case tun.EventUp:
				w.Info("tun interface event", "event", "EventUp", "eventID", event)
			case tun.EventDown:
				w.Info("tun interface event", "event", "EventDown", "eventID", event)
			case tun.EventMTUUpdate:
				// TODO: What is being updated here? How can we use this information?
				mtu, err := d.tun.MTU()
				if err != nil {
					w.Warn("failed to get tun mtu", "err", err)
				} else {
					w.Info("tun interface event", "event", "EventMTUUpdate", "eventID", event, "mtu", mtu)
				}
			default:
				w.Info("tun interface event", "event", "unknown", "eventID", event)
			}
		case <-w.Done():
			return nil
		}
	}
}
