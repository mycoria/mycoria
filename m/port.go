package m

import (
	"crypto/rand"
	"math/big"
)

// GetRandomPrivatePort returns a random private port to use.
func GetRandomPrivatePort() (uint16, error) {
	// crypto/rand.Int returns a uniform number in [0, max), panics for max
	// <= 0, and fails only when the reader does, which crypto/rand.Reader
	// never does. The port needs no secrecy; it is random to avoid clashes.
	p, err := rand.Int(rand.Reader, big.NewInt(9998))
	if err != nil {
		return 0, err
	}

	return uint16(p.Int64() + 50001), nil
}
