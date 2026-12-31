package httpapi

import (
	"bytes"
	"cmp"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/state"
	"github.com/mycoria/mycoria/testutil"
)

// testInstance is an instance with only a config.
type testInstance struct {
	config *config.Config
}

func (i *testInstance) Version() string        { return "test" }
func (i *testInstance) Config() *config.Config { return i.config }
func (i *testInstance) Identity() *m.Address {
	return &m.Address{IP: netip.MustParseAddr(testRouterIP)}
}
func (i *testInstance) State() *state.State { return nil }

const (
	testAnswer = "secret" // The answer of the handler of newTestAPI.
	// testEvilHost is the name of a website.
	testEvilHost = "evil.example"
	testAsset    = "asset" // The answer of a public handler.

	testLink   = "/open/test.myco/fd00::1/"
	testListen = "127.0.0.1:8080"
	// testRouterIP is the address of the test router.
	testRouterIP = "fd1f::909"
	// testOtherIP is the address of another router, in system.dashboard_for.
	testOtherIP = "fd1f::1"
	// testAPIDomain is a name that the config resolves to the API's own address,
	// and testThirdDomain one that it resolves to a third router.
	testAPIDomain   = "status.myco"
	testThirdDomain = "printer.myco"
	// testHomeDomain is a name that the config resolves to the test router.
	testHomeDomain = "home.myco"
	// testEvilOrigin is the origin of a website.
	testEvilOrigin = "http://evil.example"
)

// requestCookie returns a cookie as a browser sends it.
func requestCookie(name, value string) *http.Cookie {
	return &http.Cookie{Name: name, Value: value} //nolint:gosec // Set-Cookie attributes; a request has none.
}

// openSystem returns the settings of a router that sets an address to listen on
// and turns the login off.
func openSystem() config.System {
	return config.System{APIListen: testListen, DashboardLogin: new(false)}
}

// newTestAPI returns an API whose login, if system asks for one, uses the key of
// testLogin(t, 1), with a handler for / that answers with secret.
func newTestAPI(t *testing.T, system config.System) *API {
	t.Helper()

	api, err := New(
		&testInstance{config: config.MakeTestConfig(config.Store{System: system})},
		nil, bytes.Repeat([]byte{1}, 32),
	)
	if err != nil {
		t.Fatal(err)
	}
	api.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(testAnswer)) })
	return api
}

// TestHostCheck checks that the API without a login serves a request only if
// its Host header is the API's own address or a name that a website cannot point
// at the API: with DNS rebinding, a website's own name resolves to the API, so
// that the browser takes the API for the website and lets it read the dashboard
// and its request tokens. The origin check does not stop that, as the origin and
// the host are then the same. Nor may the host be localhost, whose cookies the
// browser also sends to other services, unless the config sets an address to
// listen on and turns the login off.
func TestHostCheck(t *testing.T) {
	t.Parallel()

	resolve := map[string]string{
		testAPIDomain:   config.DefaultAPIAddress.String(),
		testThirdDomain: "fd00::7",
	}
	newAPI := func(system config.System) *API {
		api, err := New(&testInstance{config: config.MakeTestConfig(config.Store{System: system, ResolveConfig: resolve})}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		api.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
		return api
	}
	byDefault := newAPI(config.System{})
	listening := newAPI(openSystem())

	for _, tt := range []struct {
		host      string
		byDefault bool
		listening bool // With an address to listen on, and the login turned off.
	}{
		{"[fd00::b909]", true, true},
		{"[fd00::b909]:80", true, true},
		{"router.myco", true, true},
		{"router.myco:80", true, true},
		{"Router.Myco", true, true},
		{"open.myco", true, true},
		{testAPIDomain, true, true}, // From resolve in the config.

		{"127.0.0.1:8080", false, true},
		{"[::1]:8080", false, true},
		{"localhost:8080", false, true}, // Such as through an SSH tunnel.
		{"LOCALHOST", false, true},
		{"192.0.2.1", false, true},
		{"[fd00::7]", false, true},

		{testEvilHost, false, false},
		{"evil.example:80", false, false},
		{"evil.router.myco", false, false},
		{"router.myco.evil.example", false, false},
		{"localhost.evil.example", false, false},
		{"evil.localhost", false, false},
		{"127.0.0.1.evil.example", false, false},
		{"127.0.0.1.nip.io", false, false}, // Resolves to 127.0.0.1.
		{"evil.myco", false, false},
		{testThirdDomain, false, false}, // Resolves to another router.
		{"", false, false},
	} {
		for name, api := range map[string]*API{"byDefault": byDefault, "listening": listening} {
			t.Run(name+", host "+tt.host, func(t *testing.T) {
				t.Parallel()

				want := http.StatusForbidden
				if (api == byDefault && tt.byDefault) || (api == listening && tt.listening) {
					want = http.StatusOK
				}
				for _, origin := range []string{"", "http://" + tt.host} {
					req := httptest.NewRequest(http.MethodPost, "/", nil)
					req.Host = tt.host
					req.Header.Set(ProgramHeader, "1")
					if origin != "" && tt.host != "" {
						req.Header.Set("Origin", origin)
					}
					rec := httptest.NewRecorder()
					api.ServeHTTP(rec, req)
					if rec.Code != want {
						t.Errorf("origin %q: got status %d, want %d", origin, rec.Code, want)
					}
					if got := rec.Header().Get("Access-Control-Allow-Origin"); want != http.StatusOK && got != "" {
						t.Errorf("origin %q: refused request allows the origin %q", origin, got)
					}
				}
			})
		}
	}
}

// TestCrossSiteRequests checks that the API refuses what a page of another
// origin requests where the browser tells of it, also a page on another port of
// the same host, with whose requests the browser sends the cookie of the login
// or the visit; that links from other sites work,
// as those to /open/ need; and that no answer lets a page of another origin read
// it, or embed it, which the browser enforces where it does not tell.
func TestCrossSiteRequests(t *testing.T) {
	t.Parallel()

	const (
		tunnel = "localhost:8080"
		router = "router.myco"

		otherPort = "http://localhost:3000"
	)
	for _, tt := range []struct {
		name    string
		method  string
		host    string
		origin  string
		fetch   string // The headers Sec-Fetch-Site, -Mode and -Dest.
		refused bool
	}{
		{name: "typed address", host: tunnel, fetch: "none navigate document"},
		{name: "own link", host: tunnel, fetch: "same-origin navigate document"},
		{name: "own form", method: http.MethodPost, host: tunnel, origin: "http://localhost:8080", fetch: "same-origin navigate document"},
		{name: "own style sheet", host: tunnel, fetch: "same-origin no-cors style"},
		{name: "link", host: tunnel, fetch: "cross-site navigate document"},
		{name: "link from another port", host: tunnel, fetch: "same-site navigate document"},
		{name: "link without Sec-Fetch headers", host: router},
		{name: "own form without Sec-Fetch headers", method: http.MethodPost, host: router, origin: "http://router.myco"},
		{name: "own form behind a proxy without the port", method: http.MethodPost, host: router, origin: "http://router.myco:8080"},

		{name: "image", host: tunnel, fetch: "cross-site no-cors image", refused: true},
		{name: "image on another port", host: tunnel, fetch: "same-site no-cors image", refused: true},
		{name: "frame", host: tunnel, fetch: "cross-site navigate iframe", refused: true},
		{name: "form", method: http.MethodPost, host: tunnel, fetch: "cross-site navigate document", refused: true},
		{name: "script", host: tunnel, origin: testEvilOrigin, fetch: "cross-site cors empty", refused: true},
		{name: "script on another port", host: tunnel, origin: otherPort, fetch: "same-site cors empty", refused: true},
		{name: "script on another port in an old browser", host: tunnel, origin: otherPort, refused: true},
		{name: "form on another port of an IP address", method: http.MethodPost, host: "192.0.2.1:8080", origin: "http://192.0.2.1:3000", refused: true},
		{name: "script on localhost", host: router, origin: otherPort, refused: true},
		{name: "script on [::1]", host: router, origin: "http://[::1]:3000", refused: true},
		{name: "script without Sec-Fetch headers", host: router, origin: testEvilOrigin, refused: true},
		{name: "preflight on localhost", method: http.MethodOptions, host: router, origin: otherPort, refused: true},
		{name: "sandboxed page", method: http.MethodPost, host: router, origin: "null", refused: true},
	} {
		for _, login := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, login %v", tt.name, login), func(t *testing.T) {
				t.Parallel()

				// The user has opened the dashboard, and the browser sends the
				// cookie.
				req := httptest.NewRequest(cmp.Or(tt.method, http.MethodGet), "http://"+tt.host+"/", nil)
				var api *API
				if login {
					api = newTestAPI(t, config.System{DashboardLogin: new(true)})
					err := testLogin(t, 1).Authorize(req)
					if err != nil {
						t.Fatal(err)
					}
				} else {
					api = newTestAPI(t, openSystem())
					req.AddCookie(requestCookie(visitName, api.visitToken))
				}
				if tt.origin != "" {
					req.Header.Set("Origin", tt.origin)
				}
				for i, value := range strings.Fields(tt.fetch) {
					req.Header.Set([]string{"Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-Dest"}[i], value)
				}
				rec := httptest.NewRecorder()
				api.ServeHTTP(rec, req)

				want := http.StatusOK
				if tt.refused {
					want = http.StatusForbidden
				}
				if rec.Code != want {
					t.Errorf("got status %d, want %d", rec.Code, want)
				}
				if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
					t.Errorf("scripts of %s may read the answer", got)
				}
				if got := rec.Header().Get("Cross-Origin-Resource-Policy"); got != "same-origin" {
					t.Errorf("other sites may embed the answer: got the policy %q", got)
				}
			})
		}
	}
}

// TestLogTextCut checks that the log gets only the start of what a refused request
// asks for, whatever it is refused for: a website whose requests are refused could
// else fill the disk in minutes, with paths of up to 1 MB. It changes the default
// logger, so it does not run in parallel.
func TestLogTextCut(t *testing.T) { //nolint:paralleltest // Changes the default logger.
	logged := testutil.CaptureLog(t)
	api := newTestAPI(t, config.System{})
	api.HandleFunc("/panic/", func(http.ResponseWriter, *http.Request) { panic("x") })
	long := strings.Repeat("a", 100_000)
	for name, change := range map[string]func(r *http.Request){
		"method":              func(r *http.Request) { r.Method = long },
		"path":                func(r *http.Request) { r.URL.Path = "/" + long },
		"path of a panic":     func(r *http.Request) { r.URL.Path = "/panic/" + long; r.Header.Set(ProgramHeader, "1") },
		"host":                func(r *http.Request) { r.Host = long },
		"origin":              func(r *http.Request) { r.Header.Set("Origin", "http://"+long) },
		"origin with a fault": func(r *http.Request) { r.Header.Set("Origin", "http://["+long) },
	} {
		logged.Reset()
		req := httptest.NewRequest(http.MethodGet, "http://router.myco/", nil)
		change(req)
		api.ServeHTTP(httptest.NewRecorder(), req)
		if n := logged.Len(); n == 0 || n > 1000 {
			t.Errorf("%s: logged %d bytes, want some, and at most 1000", name, n)
		}
	}
}
