package config

// DefaultTunMTU is used for tun devices.
const DefaultTunMTU = 9000

// MinTunMTU is the smallest MTU of tun devices: IPv6's minimum link MTU
// (RFC 8200), as routers carry IPv6 only.
const MinTunMTU = 1280

// MaxTunMTU is the largest MTU of tun devices: the most message data that a
// frame takes, which is what its 16-bit message length holds less the 32
// bytes that sealing adds, so that every packet fits a frame.
const MaxTunMTU = 0xFFFF - 32

// TunMTU returns the MTU to be used for tun devices.
func (c *Config) TunMTU() int {
	return int(c.tunMTU.Load())
}

// SetTunMTU sets the MTU to be used for tun devices.
func (c *Config) SetTunMTU(mtu int) {
	c.tunMTU.Store(int32(mtu))
}
