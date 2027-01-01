package httpapi

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/mycoria/crop"
	"github.com/mycoria/mycoria/config"
)

const (
	// CodeParam is the query parameter that holds a login code, on any path.
	CodeParam = "code"
	// LoginCodeLifetime is how long a login code can be used.
	LoginCodeLifetime = 5 * time.Minute

	// loginCookieLifetime is how long a browser stays logged in.
	loginCookieLifetime = 30 * 24 * time.Hour
	// loginRequestLifetime is how long the login of a single request holds.
	loginRequestLifetime = time.Minute

	// The contexts keep what is derived from the key for one use apart from the
	// others, so that a code is no cookie and the reverse.
	loginCodeContext       = "mycoria dashboard login code"
	loginCookieContext     = "mycoria dashboard login cookie"
	loginCookieNameContext = "mycoria dashboard login cookie name"

	// A token is its end in Unix seconds, a random nonce and a proof of both.
	loginEndSize     = 8
	loginNonceSize   = 16
	loginPayloadSize = loginEndSize + loginNonceSize
	loginProofSize   = 32
	loginTokenSize   = loginPayloadSize + loginProofSize
)

// Login makes and checks the codes that log a browser in to the dashboard and
// the API, and the cookies that keep it logged in. Whoever has the key can make
// both, so that `mycoria dashboard` makes codes without a connection to the
// router. Both hold their end, so that nothing is stored for a login, and a
// cookie outlives a restart of the router. Safe for concurrent use.
type Login struct {
	keys       crop.KeyMaker
	cookieName string

	// used holds the codes that were used, without their proofs, until they
	// end. Only valid codes get in, so only who has the key can fill it.
	used     map[string]time.Time
	usedLock sync.Mutex
}

// NewLogin returns the login of the key, which must be a secret of at least 32
// random bytes. It copies the key.
func NewLogin(key []byte) (*Login, error) {
	// crop.Suite.NewKeyMaker makes the suite's key maker, which derives keys
	// that look random and independent of each other to anyone without the key,
	// for each context and party. It fails for a key under 32 bytes or of zeros
	// only. It uses the slice without copying it, so it gets one of its own.
	keys, err := crop.SolidV1.NewKeyMaker(bytes.Clone(key))
	if err != nil {
		return nil, fmt.Errorf("make key maker: %w", err)
	}
	// Browsers send cookies to every port of a host. Routers whose dashboards
	// are all opened on localhost, as through SSH tunnels, need cookies of
	// different names, or each login would end the one before. A name
	// from the key tells other programs on localhost nothing about the router.
	// crop.KeyMaker.DeriveKey returns the same bytes for the same arguments; it
	// fails for a length under 16 bytes and after Burn only.
	name, err := keys.DeriveKey(loginCookieNameContext, "", 16)
	if err != nil {
		return nil, fmt.Errorf("derive cookie name: %w", err)
	}
	return &Login{
		keys:       keys,
		cookieName: "mycoria-login-" + hex.EncodeToString(name),
		used:       make(map[string]time.Time),
	}, nil
}

// NewCode returns a new code, which logs one browser in within
// LoginCodeLifetime.
func (l *Login) NewCode() (string, error) {
	return l.newToken(loginCodeContext, time.Now().Add(LoginCodeLifetime))
}

// Authorize logs the request in for a minute, without a code.
func (l *Login) Authorize(r *http.Request) error {
	token, err := l.newToken(loginCookieContext, time.Now().Add(loginRequestLifetime))
	if err != nil {
		return err
	}
	r.AddCookie(&http.Cookie{Name: l.cookieName, Value: token}) //nolint:gosec // Set-Cookie attributes; a request has none.
	return nil
}

// redeem returns the cookie that logs a browser in, if the code is valid at
// now and was not used before.
func (l *Login) redeem(code string, now time.Time) (*http.Cookie, bool) {
	payload, end, ok := l.checkToken(loginCodeContext, strings.TrimSpace(code), now)
	if !ok {
		return nil, false
	}
	if !l.markUsed(payload, end, now) {
		return nil, false
	}

	cookieEnd := now.Add(loginCookieLifetime)
	token, err := l.newToken(loginCookieContext, cookieEnd)
	if err != nil {
		return nil, false
	}
	return &http.Cookie{ //nolint:gosec // Not Secure, as the dashboard uses HTTP.
		Name:     l.cookieName,
		Value:    token,
		Path:     "/",
		Expires:  cookieEnd,
		HttpOnly: true, // Scripts have no use for it.
		// Links from websites to http://open.myco/open/... need the cookie;
		// their forms and scripts do not get it.
		SameSite: http.SameSiteLaxMode,
	}, true
}

// markUsed records the code with the payload, and reports whether it was not
// used before. A known limit: a restarted router forgets the codes used in the
// last LoginCodeLifetime.
func (l *Login) markUsed(payload string, end, now time.Time) bool {
	l.usedLock.Lock()
	defer l.usedLock.Unlock()

	for other, otherEnd := range l.used {
		if !now.Before(otherEnd) {
			delete(l.used, other)
		}
	}
	_, used := l.used[payload]
	if used {
		return false
	}
	l.used[payload] = end
	return true
}

// loggedIn reports whether the request has a cookie that is valid at now.
func (l *Login) loggedIn(r *http.Request, now time.Time) bool {
	for _, cookie := range r.CookiesNamed(l.cookieName) {
		_, _, ok := l.checkToken(loginCookieContext, cookie.Value, now)
		if ok {
			return true
		}
	}
	return false
}

// newToken returns a new token for the context that is valid until end.
func (l *Login) newToken(context string, end time.Time) (string, error) {
	token := binary.BigEndian.AppendUint64(make([]byte, 0, loginTokenSize), uint64(end.Unix())) //nolint:gosec // After 1970.
	// crypto/rand.Read never returns an error; it crashes the program instead.
	// The nonce tells codes apart, so that each can be used once.
	nonce := make([]byte, loginNonceSize)
	_, err := rand.Read(nonce)
	if err != nil {
		return "", fmt.Errorf("make nonce: %w", err)
	}
	token = append(token, nonce...)
	proof, err := l.proof(context, token)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(append(token, proof...)), nil
}

// checkToken reports whether the token was made with the key for the context
// and is valid at now, and returns its payload and end if so.
func (l *Login) checkToken(context, token string, now time.Time) (payload string, end time.Time, ok bool) {
	// Check the size first, so that a request cannot make the router decode and
	// hash more than a token.
	if len(token) != base64.RawURLEncoding.EncodedLen(loginTokenSize) {
		return "", time.Time{}, false
	}
	data, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return "", time.Time{}, false
	}
	// DecodeString skips line breaks, so the data can be shorter.
	if len(data) != loginTokenSize {
		return "", time.Time{}, false
	}

	want, err := l.proof(context, data[:loginPayloadSize])
	if err != nil {
		return "", time.Time{}, false
	}
	// subtle.ConstantTimeCompare returns 1 only for equal slices, in a time that
	// depends on their length alone, so that nobody can find a proof byte by
	// byte. Both have loginProofSize bytes.
	if subtle.ConstantTimeCompare(data[loginPayloadSize:], want) != 1 {
		return "", time.Time{}, false
	}
	// The proof covers the end, so it is one that newToken wrote.
	end = time.Unix(int64(binary.BigEndian.Uint64(data)), 0) //nolint:gosec // As newToken wrote it.
	return string(data[:loginPayloadSize]), end, now.Before(end)
}

// proof returns the proof that who made the payload has the key.
func (l *Login) proof(context string, payload []byte) ([]byte, error) {
	// crop.KeyMaker.DeriveKey is a keyed function of the context and the party,
	// which it keeps apart: without the key, nobody can tell its result for a
	// payload that they have not seen it for. It fails for a length under 16
	// bytes and after Burn only.
	proof, err := l.keys.DeriveKey(context, string(payload), loginProofSize)
	if err != nil {
		return nil, fmt.Errorf("derive proof: %w", err)
	}
	return proof, nil
}

// URL returns the URL of the dashboard and the API of a router with the config
// c, without a slash at the end: the one for the router's device, or if that
// cannot open it, see config.Config.DashboardOnDevice, the one for other routers,
// for which own is the router's address.
func URL(c *config.Config, own netip.Addr) string {
	addr := c.APIListen
	switch {
	case !c.DashboardOnDevice():
		return RemoteURL(own)
	case !addr.IsValid():
		return "http://[" + config.DefaultAPIAddress.String() + "]"
	case addr.Addr().Is4() && addr.Addr().IsUnspecified():
		addr = netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), addr.Port())
	case addr.Addr().IsUnspecified():
		addr = netip.AddrPortFrom(netip.IPv6Loopback(), addr.Port())
	}
	return "http://" + addr.String()
}

// RemoteURL returns the URL, without a slash at the end, at which the routers in
// system.dashboard_for open the dashboard and the API of the router with the
// address own.
func RemoteURL(own netip.Addr) string {
	return "http://" + netip.AddrPortFrom(own, config.RemoteDashboardPort).String()
}

// LoginURL returns the URL that logs a browser in with the code to the dashboard
// at base, a URL of URL or RemoteURL.
func LoginURL(base, code string) string {
	return base + loginPath + "?" + CodeParam + "=" + code
}
