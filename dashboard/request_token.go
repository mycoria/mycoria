package dashboard

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"

	"github.com/mycoria/crop"
)

const (
	tokenSecretSize = 32
	tokenNonceSize  = 8
)

// RequestToken is used for CSRF protection.
type RequestToken struct {
	Nonce string `json:"nonce"`
	Token string `json:"token"`
}

// CreateRequestToken creates a new request token with the given actions as context.
func (d *Dashboard) CreateRequestToken(actions ...string) (*RequestToken, error) {
	// Generate nonce: crypto/rand.Read never returns an error. The nonce
	// makes each token differ; the secret makes it unforgeable.
	nonceData := make([]byte, tokenNonceSize)
	_, err := rand.Read(nonceData)
	if err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}
	nonce := base64.RawURLEncoding.EncodeToString(nonceData)

	// Return Request Token.
	return &RequestToken{
		Nonce: nonce,
		Token: d.calculateToken(nonce, actions...),
	}, nil
}

// CheckRequestToken checks the given token and action context.
// The given actions must be same as when the token was created.
func (d *Dashboard) CheckRequestToken(nonce, token string, actions ...string) (ok bool) {
	// subtle.ConstantTimeCompare returns 1 only for equal slices, in a time
	// that depends on their length alone, and 0 at once for slices of
	// different lengths: the time reveals nothing of the expected token.
	return subtle.ConstantTimeCompare(
		[]byte(d.calculateToken(nonce, actions...)),
		[]byte(token),
	) == 1
}

func (d *Dashboard) calculateToken(nonce string, actions ...string) string {
	// crop.Hash.New returns nil for a hash that crop does not know;
	// BLAKE2b_256 is a constant that it knows. Hashing the secret first makes
	// a keyed hash, which BLAKE2b allows, as it has no length extension. The
	// hash.Hash's Write never fails.
	hasher := crop.BLAKE2b_256.New()

	// Write secret, nonce and lengths.
	_, _ = hasher.Write(d.tokenSecret)
	_, _ = hasher.Write([]byte{uint8(len(nonce)), uint8(len(actions))})
	_, _ = hasher.Write([]byte(nonce))

	// Write actions.
	for i, action := range actions {
		_, _ = hasher.Write([]byte{uint8(i), uint8(len(action))})
		_, _ = hasher.Write([]byte(action))
	}

	defer hasher.Reset() // Internal state may leak data if kept in memory.
	return base64.RawURLEncoding.EncodeToString(hasher.Sum(nil))
}
