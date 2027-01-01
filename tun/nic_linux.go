package tun

import (
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"slices"

	"github.com/vishvananda/netlink"
	"go4.org/netipx"
)

func (d *Device) netLink() (netlink.Link, error) {
	// Get link by index and check if the name matches.
	nl, err := netlink.LinkByIndex(d.linkIndex)
	if err == nil && nl.Attrs().Name == d.linkName {
		return nl, nil
	}

	// Otherwise, get link by name and save the index.
	nl, err = netlink.LinkByName(d.linkName)
	if err != nil {
		return nil, fmt.Errorf("get link %q by name: %w", d.linkName, err)
	}
	d.linkIndex = nl.Attrs().Index

	return nl, nil
}

// PrepTUN prepares the creation of the TUN device.
func (d *Device) PrepTUN() {}

// InitInterface initializes the interface.
func (d *Device) InitInterface(prefix netip.Prefix) error {
	nl, err := d.netLink()
	if err != nil {
		return err
	}

	// Set primary address.
	err = netlink.AddrReplace(nl, &netlink.Addr{
		IPNet: netipx.PrefixIPNet(prefix),
	})
	if err != nil {
		return fmt.Errorf("set primary address: %w", err)
	}

	// Set interface flags.
	err = netlink.LinkSetARPOff(nl)
	if err != nil {
		return fmt.Errorf("disable ARP: %w", err)
	}
	err = netlink.LinkSetAllmulticastOff(nl)
	if err != nil {
		return fmt.Errorf("disable multicast: %w", err)
	}

	return nil
}

// StartInterface starts the interface and brings it online.
func (d *Device) StartInterface() error {
	nl, err := d.netLink()
	if err != nil {
		return err
	}

	// Take the interface online.
	err = netlink.LinkSetUp(nl)
	if err != nil {
		return fmt.Errorf("set link to up: %w", err)
	}

	return nil
}

// AddAddress adds an address to the interface.
func (d *Device) AddAddress(prefix netip.Prefix) error {
	nl, err := d.netLink()
	if err != nil {
		return err
	}

	return netlink.AddrReplace(nl, &netlink.Addr{
		IPNet: netipx.PrefixIPNet(prefix),
	})
}

// RemoveAddress removes an address from the interface.
func (d *Device) RemoveAddress(prefix netip.Prefix) error {
	nl, err := d.netLink()
	if err != nil {
		return err
	}

	return netlink.AddrDel(nl, &netlink.Addr{
		IPNet: netipx.PrefixIPNet(prefix),
	})
}

// AddRoute adds a route to the interface. A route that the interface has
// already is no error, as a persistent TUN device keeps its routes while no
// router runs. If another interface has a route to the prefix with the same
// priority, Linux does not add a second one, and the error is an fs.ErrExist.
// It is not one if the router cannot find out which interface has the route.
func (d *Device) AddRoute(prefix netip.Prefix, highPrio bool) error {
	metric := 0x7FFF_FFFF
	if highPrio {
		metric = 1
	}

	route := &netlink.Route{
		LinkIndex: d.linkIndex,
		Dst:       netipx.PrefixIPNet(prefix),
		Priority:  metric,
		Family:    netlink.FAMILY_V6,
	}
	err := netlink.RouteAdd(route)
	if !errors.Is(err, fs.ErrExist) {
		return err
	}

	// The error does not say which interface has the route.
	existing, listErr := netlink.RouteListFiltered(netlink.FAMILY_V6, route, netlink.RT_FILTER_DST)
	if listErr != nil {
		return fmt.Errorf("the route exists already, and finding its interface failed: %w", listErr)
	}
	if hasRoute(existing, route) {
		return nil
	}
	return err
}

// hasRoute reports whether existing, the system's routes to the destination of
// route, has one with the interface and the priority of route. The priority
// counts too: packets do not take a route of the interface if another
// interface has one with a higher priority.
func hasRoute(existing []netlink.Route, route *netlink.Route) bool {
	return slices.ContainsFunc(existing, func(r netlink.Route) bool {
		return r.LinkIndex == route.LinkIndex && r.Priority == route.Priority
	})
}

// RemoveRoute removes a route to the interface.
func (d *Device) RemoveRoute(prefix netip.Prefix) error {
	return netlink.RouteDel(&netlink.Route{
		LinkIndex: d.linkIndex,
		Dst:       netipx.PrefixIPNet(prefix),
		Priority:  0,
		Family:    netlink.FAMILY_V6,
	})
}
