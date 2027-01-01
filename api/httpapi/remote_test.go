package httpapi

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/testutil"
)

// newRemoteAPI returns an API with a handler for / that answers with secret,
// and the handler that serves the routers in system.dashboard_for. The config
// resolves testHomeDomain to the router, and testAPIDomain to the API's own address.
func newRemoteAPI(t *testing.T, login bool) (*API, http.Handler) {
	t.Helper()

	system := config.System{DashboardFor: []string{testOtherIP}}
	if login {
		system.DashboardLogin = new(true)
	}
	api, err := New(&testInstance{config: config.MakeTestConfig(config.Store{
		System: system,
		ResolveConfig: map[string]string{
			testHomeDomain:  testRouterIP,
			testAPIDomain:   config.DefaultAPIAddress.String(),
			testThirdDomain: "fd1f::7",
		},
	})}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	api.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(testAnswer)) })
	api.ServeRemote(nil)
	return api, api.remoteServer.Handler
}

// TestRemoteHostCheck checks that the API without a login serves another router
// only under this router's address and the names that the config resolves to it.
// A website that the user of the other device opens can point its own name at
// this router, and would else read the dashboard with DNS rebinding. The names of
// the API's own address are no names of this router there: router.myco leads to
// the other device's own router. Nor does this router's address open the API on
// this device, whose own address does.
func TestRemoteHostCheck(t *testing.T) {
	t.Parallel()

	api, remote := newRemoteAPI(t, false)
	for _, tt := range []struct {
		host   string
		remote bool // Whether another router gets the page.
		here   bool // Whether this device does.
	}{
		{"[fd1f::909]:909", true, false},
		{"[FD1F::909]:909", true, false},
		{testHomeDomain + ":909", true, false},
		{"Home.Myco:909", true, false},

		{"router.myco:909", false, true},
		{"status.myco:909", false, true},
		{"[fd00::b909]:909", false, true},

		{"printer.myco:909", false, false}, // Resolves to a third router.
		{"[fd1f::909%25eth0]:909", false, false},
		{"[::]:909", false, false},
		{"localhost:909", false, false},
		{"127.0.0.1:909", false, false},
		{testEvilHost, false, false},
		{"evil.myco:909", false, false},
		{"home.myco.evil.example:909", false, false},
		{"fd1f::909.evil.example", false, false},
		{"", false, false},
	} {
		for name, handler := range map[string]http.Handler{"remote": remote, "here": api} {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Host = tt.host
			req.Header.Set(ProgramHeader, "1")
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			want := http.StatusForbidden
			if (name == "remote" && tt.remote) || (name == "here" && tt.here) {
				want = http.StatusOK
			}
			if rec.Code != want || (rec.Body.String() == testAnswer) != (want == http.StatusOK) {
				t.Errorf("%s, host %q: got status %d and %q, want status %d", name, tt.host, rec.Code, rec.Body, want)
			}
		}
	}
}

// TestIsRemote checks that a handler can tell the requests of other routers from
// those of this device, whatever host they name: with the login, any host will do.
func TestIsRemote(t *testing.T) {
	t.Parallel()

	api, remote := newRemoteAPI(t, true)
	var got bool
	api.HandlePublicFunc("/who", func(_ http.ResponseWriter, r *http.Request) { got = IsRemote(r) })
	for _, host := range []string{"[" + testRouterIP + "]:909", testAPIDomain, "open.myco"} {
		for want, handler := range map[bool]http.Handler{true: remote, false: api} {
			got = !want
			req := httptest.NewRequest(http.MethodGet, "/who", nil)
			req.Host = host
			handler.ServeHTTP(httptest.NewRecorder(), req)
			if got != want {
				t.Errorf("host %q: a request is remote: %v, want %v", host, got, want)
			}
		}
	}
	if IsRemote(httptest.NewRequest(http.MethodGet, "/", nil)) {
		t.Error("a request that no API got is remote")
	}
}

// TestRemoteGuards checks that other routers get in the same way as this
// device: a browser through a visit, and with the login only with a code, then
// also under any name; and that a page of another origin on their devices does
// not get in, also one on another port of this router, to which the browser
// sends the same cookies.
func TestRemoteGuards(t *testing.T) {
	t.Parallel()

	const address = "[" + testRouterIP + "]:909"
	api, remote := newRemoteAPI(t, false)
	loginAPI, loginRemote := newRemoteAPI(t, true)
	code, err := loginAPI.login.NewCode()
	if err != nil {
		t.Fatal(err)
	}
	visit := requestCookie(visitName, api.visitToken)

	for _, tt := range []struct {
		name    string
		handler http.Handler
		method  string
		host    string
		path    string
		header  map[string]string
		origin  string // The header Origin, if set.
		cookie  *http.Cookie
		status  int
		want    string // A part of the answer.
	}{
		{name: "first request", handler: remote, host: address, header: map[string]string{"Accept": acceptHTML}, status: http.StatusOK, want: "http-equiv"},
		{name: "visit", handler: remote, host: address, header: map[string]string{"Accept": acceptHTML}, cookie: visit, status: http.StatusOK, want: testAnswer},
		{name: "change of a visit", handler: remote, method: http.MethodPost, host: address, origin: "http://" + address, cookie: visit, status: http.StatusOK, want: testAnswer},
		{name: "page of a website", handler: remote, host: address, origin: testEvilOrigin, cookie: visit, status: http.StatusForbidden, want: "Cross-Origin"},
		{name: "page on another port of the router", handler: remote, method: http.MethodPost, host: address, origin: "http://[" + testRouterIP + "]", cookie: visit, status: http.StatusForbidden, want: "Cross-Origin"},
		{name: "program without the header", handler: remote, host: address, status: http.StatusForbidden, want: "'http://" + address + "/table'"},
		{name: "wrong name", handler: remote, host: testEvilHost, status: http.StatusForbidden, want: "Open http://" + address + "."},

		{name: "not logged in", handler: loginRemote, host: address, header: map[string]string{ProgramHeader: "1"}, status: http.StatusForbidden, want: "Not logged in"},
		{name: "code under any name", handler: loginRemote, host: "laptop.example:909", path: "?code=" + code, status: http.StatusSeeOther},
	} {
		if tt.method == "" {
			tt.method = http.MethodGet
		}
		req := httptest.NewRequest(tt.method, "/"+tt.path, nil)
		req.Host = tt.host
		for key, value := range tt.header {
			req.Header.Set(key, value)
		}
		if tt.origin != "" {
			req.Header.Set("Origin", tt.origin)
		}
		if tt.cookie != nil {
			req.AddCookie(tt.cookie)
		}
		rec := httptest.NewRecorder()
		tt.handler.ServeHTTP(rec, req)
		if rec.Code != tt.status || !strings.Contains(rec.Body.String(), tt.want) {
			t.Errorf("%s: got status %d and %q, want status %d and %q", tt.name, rec.Code, rec.Body, tt.status, tt.want)
		}
		if tt.want != testAnswer && strings.Contains(rec.Body.String(), testAnswer) {
			t.Errorf("%s: got the page", tt.name)
		}
	}
}

// TestRemoteRequestSize checks that the API reads only so much of a request of
// another router, as a program on its device could else use up the memory of a
// small router with a few of them.
func TestRemoteRequestSize(t *testing.T) {
	t.Parallel()

	api, _ := newRemoteAPI(t, false)
	api.HandleFunc("POST /form", func(w http.ResponseWriter, r *http.Request) {
		err := r.ParseForm()
		if err != nil {
			http.Error(w, err.Error(), http.StatusRequestEntityTooLarge)
		}
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	api.ServeRemote(ln)
	err = api.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer api.Stop() //nolint:errcheck // Logs its errors.

	for _, tt := range []struct {
		name         string
		header, body int
		want         int
	}{
		{"small", 100, 100, http.StatusOK},
		{"big header", 2 * maxRemoteRequest, 100, http.StatusRequestHeaderFieldsTooLarge},
		{"big body", 100, 2 * maxRemoteRequest, http.StatusRequestEntityTooLarge},
	} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+ln.Addr().String()+"/form",
			strings.NewReader("a="+strings.Repeat("x", tt.body)))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "[" + testRouterIP + "]:909"
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set(ProgramHeader, "1")
		req.Header.Set("X-Long", strings.Repeat("x", tt.header))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != tt.want {
			t.Errorf("%s: got status %d, want %d", tt.name, resp.StatusCode, tt.want)
		}
	}
}

// pipeListener is a listener to which one connection comes, conn.
type pipeListener struct {
	net.Listener

	conn   chan net.Conn
	closed chan struct{}
}

func (ln *pipeListener) Accept() (net.Conn, error) {
	select {
	case conn := <-ln.conn:
		return conn, nil
	case <-ln.closed:
		return nil, net.ErrClosed
	}
}

func (ln *pipeListener) Close() error {
	close(ln.closed)
	return nil
}

// closeNoter is a connection that notes when it is closed.
type closeNoter struct {
	net.Conn

	closed atomic.Bool
}

func (c *closeNoter) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

// TestRemoteTimeouts checks that the API closes the connection of another router
// that sends nothing, or that does not take the answer. The listener serves only
// so many of them at a time, so a program on one of their devices could else keep
// the others waiting for good.
func TestRemoteTimeouts(t *testing.T) {
	t.Parallel()

	for name, request := range map[string]string{
		"sends nothing":         "",
		"does not read answers": "GET / HTTP/1.1\r\nHost: " + testHomeDomain + ":909\r\n\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				api, _ := newRemoteAPI(t, true)
				ln := &pipeListener{conn: make(chan net.Conn, 1), closed: make(chan struct{})}
				api.ServeRemote(ln)
				err := api.Start()
				if err != nil {
					t.Fatal(err)
				}

				// A pipe has no buffer: a write waits until the other side reads.
				server, client := net.Pipe()
				conn := &closeNoter{Conn: server}
				ln.conn <- conn
				if request != "" {
					_, err = io.WriteString(client, request)
					if err != nil {
						t.Fatal(err)
					}
				}
				time.Sleep(remoteTimeout - time.Second)
				synctest.Wait()
				if conn.closed.Load() {
					t.Error("the API closed the connection too early")
				}
				time.Sleep(2 * time.Second)
				synctest.Wait()
				if !conn.closed.Load() {
					t.Error("the API did not close the connection")
				}

				err = api.Stop()
				if err != nil {
					t.Error(err)
				}
				api.mgr.Cancel()
			})
		})
	}
}

// TestSlowHandlerAnswers checks that a request of this device gets its answer also
// if the handler takes seconds, as one that saves something on a slow disk does:
// the browser would show an error for a change that was saved.
func TestSlowHandlerAnswers(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		ln := &pipeListener{conn: make(chan net.Conn, 1), closed: make(chan struct{})}
		api, err := New(&testInstance{config: config.MakeTestConfig(config.Store{})}, ln, nil)
		if err != nil {
			t.Fatal(err)
		}
		api.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
			time.Sleep(5 * time.Second)
			_, _ = w.Write([]byte(testAnswer))
		})
		err = api.Start()
		if err != nil {
			t.Fatal(err)
		}

		server, client := net.Pipe()
		ln.conn <- server
		_, err = io.WriteString(client, "GET / HTTP/1.1\r\nHost: router.myco\r\n"+ProgramHeader+": 1\r\nConnection: close\r\n\r\n")
		if err != nil {
			t.Fatal(err)
		}
		answer, err := io.ReadAll(client)
		if err != nil || !strings.HasSuffix(string(answer), testAnswer) {
			t.Errorf("got the answer %q with error %v, want one that ends with %q", answer, err, testAnswer)
		}

		err = api.Stop()
		if err != nil {
			t.Error(err)
		}
		api.mgr.Cancel()
	})
}

// TestRemoteFailuresNotLogged checks that a request of another router that is
// refused or fails is not logged at the default level, whatever the reason: a
// program on one of their devices, which need not be logged in, could else fill
// the disk with the long paths and hosts that it asks for. Those of this device
// are logged. It changes the default logger, so it does not run in parallel.
func TestRemoteFailuresNotLogged(t *testing.T) { //nolint:paralleltest // Changes the default logger.
	logged := testutil.CaptureLog(t)
	const origin = "Origin"
	for _, tt := range []struct {
		name          string
		login         bool
		host          string // Not one of the router's names, if set.
		header, value string
		status        int
	}{
		{name: "not logged in", login: true, status: http.StatusForbidden},
		{name: "wrong host", host: testEvilHost, status: http.StatusForbidden},
		{name: "no visit", status: http.StatusForbidden},
		{name: "null origin", header: origin, value: "null", status: http.StatusForbidden},
		{name: "broken origin", header: origin, value: "http://[", status: http.StatusForbidden},
		{name: "other origin", header: origin, value: testEvilOrigin, status: http.StatusForbidden},
		{name: "other site", header: "Sec-Fetch-Site", value: "cross-site", status: http.StatusForbidden},
		{name: "failure", header: ProgramHeader, value: "1", status: http.StatusInternalServerError},
	} {
		// The manager takes the default logger when the API is made.
		api, remote := newRemoteAPI(t, tt.login)
		api.HandleFunc("/fail", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "x", http.StatusInternalServerError) })
		for _, from := range []struct {
			name    string
			handler http.Handler
			host    string // One of the names of the router for this client.
			logged  bool
		}{
			{"another router", remote, testHomeDomain, false},
			{"this device", api, testAPIDomain, true},
		} {
			logged.Reset()
			host := from.host
			if tt.host != "" {
				host = tt.host
			}
			req := httptest.NewRequest(http.MethodGet, "http://"+host+"/fail", nil)
			if tt.header != "" {
				req.Header.Set(tt.header, tt.value)
			}
			rec := httptest.NewRecorder()
			from.handler.ServeHTTP(rec, req)
			if rec.Code != tt.status {
				t.Errorf("%s, %s: got status %d, want %d", tt.name, from.name, rec.Code, tt.status)
			}
			if got := logged.Len() > 0; got != from.logged {
				t.Errorf("%s, %s: logged %v, want %v: %s", tt.name, from.name, got, from.logged, logged.String())
			}
			// Each check has a line of its own: the case must not end at another one.
			hostRefused := strings.Contains(logged.String(), "host not allowed")
			if from.logged && hostRefused != (tt.host != "") {
				t.Errorf("%s, %s: refused for the host: %v", tt.name, from.name, hostRefused)
			}
		}
	}
}
