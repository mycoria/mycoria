package storage

import (
	"net/netip"
	"time"
)

// StoredMapping is the format used to store domain mappings. Up to v0.6.2, the
// names of its fields started with an upper case letter; reading JSON ignores the
// case.
type StoredMapping struct {
	Domain  string     `json:"domain"  yaml:"domain"`
	Router  netip.Addr `json:"router"  yaml:"router"`
	Created time.Time  `json:"created" yaml:"created"`
}
