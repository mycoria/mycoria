package storage

import (
	"net/netip"
	"time"
)

// MyRouter is another router that the user saved, to open its dashboard.
type MyRouter struct {
	// Address is the router's address. The storage's file has it as the key.
	Address netip.Addr `json:"-" yaml:"-"`
	// Name is what the user calls the router; it may be empty.
	Name    string    `json:"name"    yaml:"name"`
	Created time.Time `json:"created" yaml:"created"`
}
